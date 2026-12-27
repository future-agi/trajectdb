//! Dynamic Shredded Subcolumn Attribute Store (ClickHouse JSON/Variant & Parquet Variant Shredding).
//!
//! Optimized for traces with 1,000–10,000+ heterogeneous attributes:
//! - Automatically shreds hot attribute paths (up to `max_dynamic_paths`) into independent,
//!   sparse, strongly-typed compressed subcolumns (Delta+BitPack i64, Gorilla f64, Dict String, Bitset Bool).
//! - Maintains per-attribute Min/Max Zonemaps and an Attribute-Key Bloom Filter for O(1) skipping.
//! - Routes rare overflow tail keys into a compact LZ4-compressed `shared_tail` block,
//!   eliminating small-file explosion while keeping 100% lossless schema flexibility.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::codec::columnar::{
    decode_f64_column, decode_i64_column, decode_string_column_at_indices,
    decode_string_column_dict, decode_u64_column, encode_f64_column_with_profile,
    encode_i64_column_with_profile, encode_string_column_fast_fsst, encode_u64_column_fast,
    DecodedStringCol, FsstStringCol,
};
use crate::codec::compress::CompressionProfile;
use crate::codec::json::{self, JsonValue};
use crate::codec::lz4;
use crate::codec::varint;
use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};
use crate::storage::bloom::BloomFilter;

pub const DEFAULT_MAX_DYNAMIC_PATHS: usize = 2048;
/// Hard safety guardrails protecting against hostile deeply-nested or runaway-cardinality customer JSON.
pub const MAX_ATTR_NESTING_DEPTH: usize = 16;
pub const MAX_ATTR_KEYS_PER_SPAN: usize = 4096;
const TAIL_BUCKETS_V2: usize = 64;
const TAIL_MAGIC_V2: &[u8; 4] = b"TB64";
/// Direct-seek directory magic for `ShreddedAttrBlock` v2 (reads 1 key without decoding 2,047 others!).
const SHREDDED_MAGIC_V2: &[u8; 4] = b"SA02";
// The count is bounded by the number of dedicated paths. Its high bit is
// reserved for blocks whose per-span index budget was exceeded.
const PARTIAL_PATHS: u32 = 1 << 31;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AttrColType {
    Int64 = 1,
    Float64 = 2,
    Bool = 3,
    String = 4,
}

impl AttrColType {
    fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(AttrColType::Int64),
            2 => Ok(AttrColType::Float64),
            3 => Ok(AttrColType::Bool),
            4 => Ok(AttrColType::String),
            other => Err(DbError::Corruption(format!("invalid attr col type {other}"))),
        }
    }

    /// Deterministically widen two observed column types for mixed-type attribute keys.
    #[inline]
    pub fn merge(self, other: Self) -> Self {
        if self == other {
            self
        } else if matches!(
            (self, other),
            (AttrColType::Int64, AttrColType::Float64) | (AttrColType::Float64, AttrColType::Int64)
        ) {
            AttrColType::Float64
        } else {
            AttrColType::String
        }
    }
}

#[derive(Debug, Clone)]
pub struct AttrZoneMap {
    pub col_type: AttrColType,
    pub non_null_count: u32,
    pub min_num: Option<f64>,
    pub max_num: Option<f64>,
}

/// Decoded sparse attribute column for one attribute path across a segment's rows.
/// Uses compact typed columnar arrays (`DictStr`, `Ints`, `Floats`, `Bools`) for shredded
/// subcolumns (10× smaller & 25× faster in the 128 MiB L1 column buffer pool than `HashMap<u32, JsonValue>`!),
/// with `Map` retained for overflow tail keys.
#[derive(Debug, Clone)]
pub enum DecodedAttrColRepr {
    Empty,
    DictStr {
        row_ids: Vec<u32>,
        dict: Vec<String>,
        val_ids: Vec<u32>,
    },
    DictStrRle {
        row_ids: Vec<u32>,
        dict: Vec<String>,
        run_ids: Vec<u32>,
        run_ends: Vec<u32>,
    },
    FsstStr {
        row_ids: Vec<u32>,
        col: FsstStringCol,
    },
    DirectStr {
        row_ids: Vec<u32>,
        vals: Vec<String>,
    },
    Ints {
        row_ids: Vec<u32>,
        vals: Vec<i64>,
    },
    Floats {
        row_ids: Vec<u32>,
        vals: Vec<f64>,
    },
    Bools {
        row_ids: Vec<u32>,
        vals: Vec<bool>,
    },
    Map(HashMap<u32, JsonValue>),
}

#[derive(Debug, Clone)]
pub struct DecodedAttrColumn {
    pub repr: DecodedAttrColRepr,
}

impl DecodedAttrColumn {
    pub fn empty() -> Self {
        Self {
            repr: DecodedAttrColRepr::Empty,
        }
    }

    pub fn from_map(map: HashMap<u32, JsonValue>) -> Self {
        if map.is_empty() {
            Self::empty()
        } else {
            Self {
                repr: DecodedAttrColRepr::Map(map),
            }
        }
    }

    fn from_dense_values(row_ids: Vec<u32>, values: Vec<JsonValue>) -> Self {
        debug_assert_eq!(row_ids.len(), values.len());
        if row_ids.is_empty() {
            return Self::empty();
        }
        if values.iter().all(|v| matches!(v, JsonValue::Int(_))) {
            let vals = values
                .into_iter()
                .map(|v| match v {
                    JsonValue::Int(i) => i,
                    _ => unreachable!(),
                })
                .collect();
            return Self {
                repr: DecodedAttrColRepr::Ints { row_ids, vals },
            };
        }
        if values.iter().all(|v| matches!(v, JsonValue::Float(_))) {
            let vals = values
                .into_iter()
                .map(|v| match v {
                    JsonValue::Float(f) => f,
                    _ => unreachable!(),
                })
                .collect();
            return Self {
                repr: DecodedAttrColRepr::Floats { row_ids, vals },
            };
        }
        if values.iter().all(|v| matches!(v, JsonValue::Bool(_))) {
            let vals = values
                .into_iter()
                .map(|v| match v {
                    JsonValue::Bool(b) => b,
                    _ => unreachable!(),
                })
                .collect();
            return Self {
                repr: DecodedAttrColRepr::Bools { row_ids, vals },
            };
        }
        if values.iter().all(|v| matches!(v, JsonValue::String(_))) {
            let vals = values
                .into_iter()
                .map(|v| match v {
                    JsonValue::String(s) => s,
                    _ => unreachable!(),
                })
                .collect();
            return Self {
                repr: DecodedAttrColRepr::DirectStr { row_ids, vals },
            };
        }
        let mut map = HashMap::with_capacity(row_ids.len());
        for (rid, v) in row_ids.into_iter().zip(values) {
            if !matches!(v, JsonValue::Null) {
                map.insert(rid, v);
            }
        }
        Self::from_map(map)
    }

    fn coerce_string_dict_no_default(
        dict: &[String],
        col_type: &crate::storage::custom_tables::CustomColType,
    ) -> Option<(Vec<String>, Vec<u32>)> {
        let mut new_dict: Vec<String> = Vec::with_capacity(dict.len());
        let mut remap: Vec<u32> = Vec::with_capacity(dict.len());
        let mut index: HashMap<String, u32> = HashMap::with_capacity(dict.len());
        for entry in dict {
            let JsonValue::String(coerced) = col_type.coerce_value(&JsonValue::String(entry.clone()))
            else {
                return None;
            };
            let id = if let Some(&existing) = index.get(&coerced) {
                existing
            } else {
                let next = new_dict.len() as u32;
                index.insert(coerced.clone(), next);
                new_dict.push(coerced);
                next
            };
            remap.push(id);
        }
        Some((new_dict, remap))
    }

    fn coerce_string_dict_with_default(
        dict: &[String],
        col_type: &crate::storage::custom_tables::CustomColType,
        def_str: &str,
    ) -> Option<(Vec<String>, Vec<u32>, u32)> {
        let mut new_dict: Vec<String> = Vec::with_capacity(dict.len().saturating_add(1));
        let mut remap: Vec<u32> = Vec::with_capacity(dict.len());
        let mut index: HashMap<String, u32> = HashMap::with_capacity(dict.len().saturating_add(1));
        for entry in dict {
            let JsonValue::String(coerced) = col_type.coerce_value(&JsonValue::String(entry.clone()))
            else {
                return None;
            };
            let id = if let Some(&existing) = index.get(&coerced) {
                existing
            } else {
                let next = new_dict.len() as u32;
                index.insert(coerced.clone(), next);
                new_dict.push(coerced);
                next
            };
            remap.push(id);
        }
        let def_id = if let Some(&existing) = index.get(def_str) {
            existing
        } else {
            let next = new_dict.len() as u32;
            new_dict.push(def_str.to_string());
            next
        };
        Some((new_dict, remap, def_id))
    }

    /// Return a filled column across rows `0..row_count` where stored non-null values pass
    /// through `col_type.coerce_value` and missing rows take `default` (already coerced to
    /// `col_type`).
    ///
    /// A segment without the attribute (`Empty`) and a string default produces a single-run
    /// `DictStrRle`. Dictionary-backed string columns reuse an existing dictionary entry when
    /// `default` is already present after coercion.
    pub fn with_default(
        &self,
        row_count: usize,
        col_type: &crate::storage::custom_tables::CustomColType,
        default: &JsonValue,
    ) -> Self {
        if row_count == 0 {
            return Self::empty();
        }
        if matches!(default, JsonValue::Null) {
            let limit = row_count as u32;
            return match &self.repr {
                DecodedAttrColRepr::Empty => Self::empty(),
                DecodedAttrColRepr::DictStr {
                    row_ids,
                    dict,
                    val_ids,
                } => {
                    if let Some((new_dict, remap)) =
                        Self::coerce_string_dict_no_default(dict, col_type)
                    {
                        let mut out_row_ids = Vec::with_capacity(row_ids.len());
                        let mut out_val_ids = Vec::with_capacity(val_ids.len());
                        for (&rid, &vid) in row_ids.iter().zip(val_ids.iter()) {
                            if rid < limit
                                && let Some(&mapped) = remap.get(vid as usize)
                            {
                                out_row_ids.push(rid);
                                out_val_ids.push(mapped);
                            }
                        }
                        if out_row_ids.is_empty() {
                            return Self::empty();
                        }
                        return Self {
                            repr: DecodedAttrColRepr::DictStr {
                                row_ids: out_row_ids,
                                dict: new_dict,
                                val_ids: out_val_ids,
                            },
                        };
                    }
                    let coerced_dict: Vec<JsonValue> = dict
                        .iter()
                        .map(|s| col_type.coerce_value(&JsonValue::String(s.clone())))
                        .collect();
                    let mut out_rids = Vec::with_capacity(row_ids.len());
                    let mut out_vals = Vec::with_capacity(row_ids.len());
                    for (&rid, &vid) in row_ids.iter().zip(val_ids.iter()) {
                        if rid < limit
                            && let Some(cv) = coerced_dict.get(vid as usize)
                            && !matches!(cv, JsonValue::Null)
                        {
                            out_rids.push(rid);
                            out_vals.push(cv.clone());
                        }
                    }
                    Self::from_dense_values(out_rids, out_vals)
                }
                DecodedAttrColRepr::DictStrRle {
                    row_ids,
                    dict,
                    run_ids,
                    run_ends,
                } => {
                    if let Some((new_dict, remap)) =
                        Self::coerce_string_dict_no_default(dict, col_type)
                    {
                        let mut out_row_ids = Vec::with_capacity(row_ids.len());
                        let mut out_run_ids = Vec::with_capacity(run_ids.len());
                        let mut out_run_ends = Vec::with_capacity(run_ends.len());
                        let mut pos_start = 0usize;
                        for (&run_id, &pos_end_u32) in run_ids.iter().zip(run_ends.iter()) {
                            let pos_end = (pos_end_u32 as usize).min(row_ids.len());
                            if let Some(&mapped) = remap.get(run_id as usize) {
                                let before = out_row_ids.len();
                                for &rid in &row_ids[pos_start..pos_end] {
                                    if rid >= limit {
                                        break;
                                    }
                                    out_row_ids.push(rid);
                                }
                                let after = out_row_ids.len();
                                if after > before {
                                    if out_run_ids.last() == Some(&mapped) {
                                        if let Some(last_end) = out_run_ends.last_mut() {
                                            *last_end = after as u32;
                                        }
                                    } else {
                                        out_run_ids.push(mapped);
                                        out_run_ends.push(after as u32);
                                    }
                                }
                            }
                            pos_start = pos_end;
                        }
                        if out_row_ids.is_empty() {
                            return Self::empty();
                        }
                        return Self {
                            repr: DecodedAttrColRepr::DictStrRle {
                                row_ids: out_row_ids,
                                dict: new_dict,
                                run_ids: out_run_ids,
                                run_ends: out_run_ends,
                            },
                        };
                    }
                    let coerced_dict: Vec<JsonValue> = dict
                        .iter()
                        .map(|s| col_type.coerce_value(&JsonValue::String(s.clone())))
                        .collect();
                    let mut out_rids = Vec::with_capacity(row_ids.len());
                    let mut out_vals = Vec::with_capacity(row_ids.len());
                    let mut pos_start = 0usize;
                    for (&run_id, &pos_end_u32) in run_ids.iter().zip(run_ends.iter()) {
                        let pos_end = (pos_end_u32 as usize).min(row_ids.len());
                        if let Some(cv) = coerced_dict.get(run_id as usize)
                            && !matches!(cv, JsonValue::Null)
                        {
                            for &rid in &row_ids[pos_start..pos_end] {
                                if rid < limit {
                                    out_rids.push(rid);
                                    out_vals.push(cv.clone());
                                }
                            }
                        }
                        pos_start = pos_end;
                    }
                    Self::from_dense_values(out_rids, out_vals)
                }
                DecodedAttrColRepr::FsstStr { row_ids, col } => {
                    let mut out_rids = Vec::with_capacity(row_ids.len());
                    let mut out_vals = Vec::with_capacity(row_ids.len());
                    for (pos, &rid) in row_ids.iter().enumerate() {
                        if rid < limit {
                            let cv = col_type.coerce_value(&JsonValue::String(col.get_owned(pos)));
                            if !matches!(cv, JsonValue::Null) {
                                out_rids.push(rid);
                                out_vals.push(cv);
                            }
                        }
                    }
                    Self::from_dense_values(out_rids, out_vals)
                }
                DecodedAttrColRepr::DirectStr { row_ids, vals } => {
                    let mut out_rids = Vec::with_capacity(row_ids.len());
                    let mut out_vals = Vec::with_capacity(row_ids.len());
                    for (&rid, s) in row_ids.iter().zip(vals.iter()) {
                        if rid < limit {
                            let cv = col_type.coerce_value(&JsonValue::String(s.clone()));
                            if !matches!(cv, JsonValue::Null) {
                                out_rids.push(rid);
                                out_vals.push(cv);
                            }
                        }
                    }
                    Self::from_dense_values(out_rids, out_vals)
                }
                DecodedAttrColRepr::Ints { row_ids, vals } => {
                    let mut out_rids = Vec::with_capacity(row_ids.len());
                    let mut out_vals = Vec::with_capacity(row_ids.len());
                    for (&rid, &v) in row_ids.iter().zip(vals.iter()) {
                        if rid < limit {
                            let cv = col_type.coerce_value(&JsonValue::Int(v));
                            if !matches!(cv, JsonValue::Null) {
                                out_rids.push(rid);
                                out_vals.push(cv);
                            }
                        }
                    }
                    Self::from_dense_values(out_rids, out_vals)
                }
                DecodedAttrColRepr::Floats { row_ids, vals } => {
                    let mut out_rids = Vec::with_capacity(row_ids.len());
                    let mut out_vals = Vec::with_capacity(row_ids.len());
                    for (&rid, &v) in row_ids.iter().zip(vals.iter()) {
                        if rid < limit {
                            let cv = col_type.coerce_value(&JsonValue::Float(v));
                            if !matches!(cv, JsonValue::Null) {
                                out_rids.push(rid);
                                out_vals.push(cv);
                            }
                        }
                    }
                    Self::from_dense_values(out_rids, out_vals)
                }
                DecodedAttrColRepr::Bools { row_ids, vals } => {
                    let mut out_rids = Vec::with_capacity(row_ids.len());
                    let mut out_vals = Vec::with_capacity(row_ids.len());
                    for (&rid, &v) in row_ids.iter().zip(vals.iter()) {
                        if rid < limit {
                            let cv = col_type.coerce_value(&JsonValue::Bool(v));
                            if !matches!(cv, JsonValue::Null) {
                                out_rids.push(rid);
                                out_vals.push(cv);
                            }
                        }
                    }
                    Self::from_dense_values(out_rids, out_vals)
                }
                DecodedAttrColRepr::Map(map) => {
                    let mut pairs: Vec<(u32, JsonValue)> = Vec::with_capacity(map.len());
                    for (&rid, jv) in map {
                        if rid < limit && !matches!(jv, JsonValue::Null) {
                            let cv = col_type.coerce_value(jv);
                            if !matches!(cv, JsonValue::Null) {
                                pairs.push((rid, cv));
                            }
                        }
                    }
                    pairs.sort_unstable_by_key(|(rid, _)| *rid);
                    let (out_rids, out_vals): (Vec<u32>, Vec<JsonValue>) =
                        pairs.into_iter().unzip();
                    Self::from_dense_values(out_rids, out_vals)
                }
            };
        }
        match &self.repr {
            DecodedAttrColRepr::Empty => match default {
                JsonValue::Null => Self::empty(),
                JsonValue::String(s) => Self {
                    repr: DecodedAttrColRepr::DictStrRle {
                        row_ids: (0..row_count as u32).collect(),
                        dict: vec![s.clone()],
                        run_ids: vec![0],
                        run_ends: vec![row_count as u32],
                    },
                },
                JsonValue::Int(i) => Self {
                    repr: DecodedAttrColRepr::Ints {
                        row_ids: (0..row_count as u32).collect(),
                        vals: vec![*i; row_count],
                    },
                },
                JsonValue::Float(f) => Self {
                    repr: DecodedAttrColRepr::Floats {
                        row_ids: (0..row_count as u32).collect(),
                        vals: vec![*f; row_count],
                    },
                },
                JsonValue::Bool(b) => Self {
                    repr: DecodedAttrColRepr::Bools {
                        row_ids: (0..row_count as u32).collect(),
                        vals: vec![*b; row_count],
                    },
                },
                other => Self::from_map(
                    (0..row_count as u32)
                        .map(|r| (r, other.clone()))
                        .collect(),
                ),
            },
            DecodedAttrColRepr::DictStr {
                row_ids,
                dict,
                val_ids,
            } if matches!(default, JsonValue::String(_)) => {
                let JsonValue::String(def_str) = default else {
                    unreachable!();
                };
                if let Some((new_dict, remap, def_id)) =
                    Self::coerce_string_dict_with_default(dict, col_type, def_str)
                {
                    let out_row_ids: Vec<u32> = (0..row_count as u32).collect();
                    let mut out_val_ids = vec![def_id; row_count];
                    for (&rid, &vid) in row_ids.iter().zip(val_ids.iter()) {
                        if let Some(slot) = out_val_ids.get_mut(rid as usize)
                            && let Some(&mapped) = remap.get(vid as usize)
                        {
                            *slot = mapped;
                        }
                    }
                    return Self {
                        repr: DecodedAttrColRepr::DictStr {
                            row_ids: out_row_ids,
                            dict: new_dict,
                            val_ids: out_val_ids,
                        },
                    };
                }
                let coerced_dict: Vec<JsonValue> = dict
                    .iter()
                    .map(|s| col_type.coerce_value(&JsonValue::String(s.clone())))
                    .collect();
                let mut values = vec![default.clone(); row_count];
                for (&rid, &vid) in row_ids.iter().zip(val_ids.iter()) {
                    if let Some(slot) = values.get_mut(rid as usize)
                        && let Some(cv) = coerced_dict.get(vid as usize)
                    {
                        *slot = cv.clone();
                    }
                }
                Self::from_dense_values((0..row_count as u32).collect(), values)
            }
            DecodedAttrColRepr::DictStrRle {
                row_ids,
                dict,
                run_ids,
                run_ends,
            } if matches!(default, JsonValue::String(_)) => {
                let JsonValue::String(def_str) = default else {
                    unreachable!();
                };
                if let Some((new_dict, remap, def_id)) =
                    Self::coerce_string_dict_with_default(dict, col_type, def_str)
                {
                    let out_row_ids: Vec<u32> = (0..row_count as u32).collect();
                    let cap = run_ids.len().saturating_mul(2).saturating_add(1);
                    let mut out_run_ids: Vec<u32> = Vec::with_capacity(cap);
                    let mut out_run_ends: Vec<u32> = Vec::with_capacity(cap);
                    let mut push_run = |id: u32, end_row: u32| {
                        let prev_end = out_run_ends.last().copied().unwrap_or(0);
                        if end_row <= prev_end {
                            return;
                        }
                        if out_run_ids.last() == Some(&id) {
                            if let Some(last_end) = out_run_ends.last_mut() {
                                *last_end = end_row;
                            }
                        } else {
                            out_run_ids.push(id);
                            out_run_ends.push(end_row);
                        }
                    };
                    let mut cursor: u32 = 0;
                    let mut pos_start: usize = 0;
                    let limit = row_count as u32;
                    for (&run_id, &pos_end_u32) in run_ids.iter().zip(run_ends.iter()) {
                        let pos_end = (pos_end_u32 as usize).min(row_ids.len());
                        let mapped = remap.get(run_id as usize).copied().unwrap_or(def_id);
                        for &rid in &row_ids[pos_start..pos_end] {
                            if rid >= limit {
                                break;
                            }
                            if rid > cursor {
                                push_run(def_id, rid);
                            }
                            let next = rid.saturating_add(1);
                            push_run(mapped, next);
                            cursor = next;
                        }
                        pos_start = pos_end;
                    }
                    if cursor < limit {
                        push_run(def_id, limit);
                    }
                    return Self {
                        repr: DecodedAttrColRepr::DictStrRle {
                            row_ids: out_row_ids,
                            dict: new_dict,
                            run_ids: out_run_ids,
                            run_ends: out_run_ends,
                        },
                    };
                }
                let coerced_dict: Vec<JsonValue> = dict
                    .iter()
                    .map(|s| col_type.coerce_value(&JsonValue::String(s.clone())))
                    .collect();
                let mut values = vec![default.clone(); row_count];
                let mut pos_start = 0usize;
                for (&run_id, &pos_end_u32) in run_ids.iter().zip(run_ends.iter()) {
                    let pos_end = (pos_end_u32 as usize).min(row_ids.len());
                    if let Some(cv) = coerced_dict.get(run_id as usize) {
                        for &rid in &row_ids[pos_start..pos_end] {
                            if let Some(slot) = values.get_mut(rid as usize) {
                                *slot = cv.clone();
                            }
                        }
                    }
                    pos_start = pos_end;
                }
                Self::from_dense_values((0..row_count as u32).collect(), values)
            }
            other => {
                let mut values = vec![default.clone(); row_count];
                match other {
                    DecodedAttrColRepr::Empty => {}
                    DecodedAttrColRepr::DictStr {
                        row_ids,
                        dict,
                        val_ids,
                    } => {
                        let coerced_dict: Vec<JsonValue> = dict
                            .iter()
                            .map(|s| col_type.coerce_value(&JsonValue::String(s.clone())))
                            .collect();
                        for (&rid, &vid) in row_ids.iter().zip(val_ids.iter()) {
                            if let Some(slot) = values.get_mut(rid as usize)
                                && let Some(cv) = coerced_dict.get(vid as usize)
                            {
                                *slot = cv.clone();
                            }
                        }
                    }
                    DecodedAttrColRepr::DictStrRle {
                        row_ids,
                        dict,
                        run_ids,
                        run_ends,
                    } => {
                        let coerced_dict: Vec<JsonValue> = dict
                            .iter()
                            .map(|s| col_type.coerce_value(&JsonValue::String(s.clone())))
                            .collect();
                        let mut pos_start = 0usize;
                        for (&run_id, &pos_end_u32) in run_ids.iter().zip(run_ends.iter()) {
                            let pos_end = (pos_end_u32 as usize).min(row_ids.len());
                            if let Some(cv) = coerced_dict.get(run_id as usize) {
                                for &rid in &row_ids[pos_start..pos_end] {
                                    if let Some(slot) = values.get_mut(rid as usize) {
                                        *slot = cv.clone();
                                    }
                                }
                            }
                            pos_start = pos_end;
                        }
                    }
                    DecodedAttrColRepr::FsstStr { row_ids, col } => {
                        for (pos, &rid) in row_ids.iter().enumerate() {
                            if let Some(slot) = values.get_mut(rid as usize) {
                                *slot = col_type.coerce_value(&JsonValue::String(col.get_owned(pos)));
                            }
                        }
                    }
                    DecodedAttrColRepr::DirectStr { row_ids, vals } => {
                        for (&rid, s) in row_ids.iter().zip(vals.iter()) {
                            if let Some(slot) = values.get_mut(rid as usize) {
                                *slot = col_type.coerce_value(&JsonValue::String(s.clone()));
                            }
                        }
                    }
                    DecodedAttrColRepr::Ints { row_ids, vals } => {
                        for (&rid, &v) in row_ids.iter().zip(vals.iter()) {
                            if let Some(slot) = values.get_mut(rid as usize) {
                                *slot = col_type.coerce_value(&JsonValue::Int(v));
                            }
                        }
                    }
                    DecodedAttrColRepr::Floats { row_ids, vals } => {
                        for (&rid, &v) in row_ids.iter().zip(vals.iter()) {
                            if let Some(slot) = values.get_mut(rid as usize) {
                                *slot = col_type.coerce_value(&JsonValue::Float(v));
                            }
                        }
                    }
                    DecodedAttrColRepr::Bools { row_ids, vals } => {
                        for (&rid, &v) in row_ids.iter().zip(vals.iter()) {
                            if let Some(slot) = values.get_mut(rid as usize) {
                                *slot = col_type.coerce_value(&JsonValue::Bool(v));
                            }
                        }
                    }
                    DecodedAttrColRepr::Map(map) => {
                        for (&rid, jv) in map {
                            if !matches!(jv, JsonValue::Null)
                                && let Some(slot) = values.get_mut(rid as usize)
                            {
                                *slot = col_type.coerce_value(jv);
                            }
                        }
                    }
                }
                Self::from_dense_values((0..row_count as u32).collect(), values)
            }
        }
    }

    /// Fill only the sorted target `row_ids` (used by point-read Top-K scans so narrow
    /// projections never allocate a full segment-length column).
    pub fn with_default_at_rows(
        &self,
        sorted_rows: &[u32],
        col_type: &crate::storage::custom_tables::CustomColType,
        default: &JsonValue,
    ) -> Self {
        if sorted_rows.is_empty() {
            return Self::empty();
        }
        if matches!(self.repr, DecodedAttrColRepr::Empty) {
            return match default {
                JsonValue::Null => Self::empty(),
                JsonValue::String(s) => Self {
                    repr: DecodedAttrColRepr::DictStrRle {
                        row_ids: sorted_rows.to_vec(),
                        dict: vec![s.clone()],
                        run_ids: vec![0],
                        run_ends: vec![sorted_rows.len() as u32],
                    },
                },
                JsonValue::Int(i) => Self {
                    repr: DecodedAttrColRepr::Ints {
                        row_ids: sorted_rows.to_vec(),
                        vals: vec![*i; sorted_rows.len()],
                    },
                },
                JsonValue::Float(f) => Self {
                    repr: DecodedAttrColRepr::Floats {
                        row_ids: sorted_rows.to_vec(),
                        vals: vec![*f; sorted_rows.len()],
                    },
                },
                JsonValue::Bool(b) => Self {
                    repr: DecodedAttrColRepr::Bools {
                        row_ids: sorted_rows.to_vec(),
                        vals: vec![*b; sorted_rows.len()],
                    },
                },
                other => Self::from_map(
                    sorted_rows
                        .iter()
                        .map(|&r| (r, other.clone()))
                        .collect(),
                ),
            };
        }
        if matches!(default, JsonValue::Null) {
            let mut out_rids = Vec::with_capacity(sorted_rows.len());
            let mut out_vals = Vec::with_capacity(sorted_rows.len());
            for &rid in sorted_rows {
                if let Some(v) = self.get_row(rid)
                    && !matches!(v, JsonValue::Null)
                {
                    let cv = col_type.coerce_value(&v);
                    if !matches!(cv, JsonValue::Null) {
                        out_rids.push(rid);
                        out_vals.push(cv);
                    }
                }
            }
            return Self::from_dense_values(out_rids, out_vals);
        }
        let values: Vec<JsonValue> = sorted_rows
            .iter()
            .map(|&rid| match self.get_row(rid) {
                Some(v) if !matches!(v, JsonValue::Null) => col_type.coerce_value(&v),
                _ => default.clone(),
            })
            .collect();
        Self::from_dense_values(sorted_rows.to_vec(), values)
    }

    #[inline]
    pub fn len(&self) -> usize {
        match &self.repr {
            DecodedAttrColRepr::Empty => 0,
            DecodedAttrColRepr::DictStr { row_ids, .. }
            | DecodedAttrColRepr::DictStrRle { row_ids, .. }
            | DecodedAttrColRepr::FsstStr { row_ids, .. }
            | DecodedAttrColRepr::DirectStr { row_ids, .. }
            | DecodedAttrColRepr::Ints { row_ids, .. }
            | DecodedAttrColRepr::Floats { row_ids, .. }
            | DecodedAttrColRepr::Bools { row_ids, .. } => row_ids.len(),
            DecodedAttrColRepr::Map(m) => m.len(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// O(log N) lookup by `row_id` (since `row_ids` are strictly ascending in shredded subcolumns!).
    pub fn get_row(&self, row_id: u32) -> Option<JsonValue> {
        match &self.repr {
            DecodedAttrColRepr::Empty => None,
            DecodedAttrColRepr::DictStr {
                row_ids,
                dict,
                val_ids,
            } => row_ids
                .binary_search(&row_id)
                .ok()
                .and_then(|p| dict.get(val_ids[p] as usize))
                .map(|s| JsonValue::String(s.clone())),
            DecodedAttrColRepr::DictStrRle {
                row_ids,
                dict,
                run_ids,
                run_ends,
            } => row_ids.binary_search(&row_id).ok().and_then(|p| {
                let ridx = if run_ids.len() == 1 {
                    0
                } else {
                    run_ends.partition_point(|&e| (e as usize) <= p)
                };
                run_ids
                    .get(ridx)
                    .and_then(|&id| dict.get(id as usize))
                    .map(|s| JsonValue::String(s.clone()))
            }),
            DecodedAttrColRepr::FsstStr { row_ids, col } => row_ids
                .binary_search(&row_id)
                .ok()
                .map(|p| JsonValue::String(col.get_owned(p))),
            DecodedAttrColRepr::DirectStr { row_ids, vals } => row_ids
                .binary_search(&row_id)
                .ok()
                .map(|p| JsonValue::String(vals[p].clone())),
            DecodedAttrColRepr::Ints { row_ids, vals } => row_ids
                .binary_search(&row_id)
                .ok()
                .map(|p| JsonValue::Int(vals[p])),
            DecodedAttrColRepr::Floats { row_ids, vals } => row_ids
                .binary_search(&row_id)
                .ok()
                .map(|p| JsonValue::Float(vals[p])),
            DecodedAttrColRepr::Bools { row_ids, vals } => row_ids
                .binary_search(&row_id)
                .ok()
                .map(|p| JsonValue::Bool(vals[p])),
            DecodedAttrColRepr::Map(m) => m.get(&row_id).cloned(),
        }
    }

    /// Return `true` if any stored value in this column can resolve to `target_t` (already
    /// trimmed) under tenant attribute extraction (trimmed string equality, decimal integer
    /// formatting, or a FastCDC-offloaded string sentinel requiring full row inspection).
    pub fn may_contain_trimmed_tenant(&self, target_t: &str) -> bool {
        let is_cdc = |s: &str| {
            s.starts_with(crate::engine::ATTR_CDC_STR_PREFIX)
                || s.starts_with(crate::engine::ATTR_CDC_JSON_PREFIX)
        };
        let target_int = target_t
            .parse::<i64>()
            .ok()
            .filter(|i| i.to_string() == target_t);
        match &self.repr {
            DecodedAttrColRepr::Empty
            | DecodedAttrColRepr::Floats { .. }
            | DecodedAttrColRepr::Bools { .. } => false,
            DecodedAttrColRepr::DictStr { dict, .. }
            | DecodedAttrColRepr::DictStrRle { dict, .. } => {
                dict.iter().any(|s| s.trim() == target_t || is_cdc(s))
            }
            DecodedAttrColRepr::DirectStr { vals, .. } => {
                vals.iter().any(|s| s.trim() == target_t || is_cdc(s))
            }
            DecodedAttrColRepr::FsstStr { col, .. } => (0..col.len()).any(|i| {
                let s = col.get_owned(i);
                s.trim() == target_t || is_cdc(&s)
            }),
            DecodedAttrColRepr::Ints { vals, .. } => {
                target_int.is_some_and(|ti| vals.contains(&ti))
            }
            DecodedAttrColRepr::Map(m) => m.values().any(|v| match v {
                JsonValue::String(s) => s.trim() == target_t || is_cdc(s),
                JsonValue::Int(i) => target_int == Some(*i),
                _ => false,
            }),
        }
    }

    /// Append every physical `row_id` in this column whose stored value can resolve to `target_t`
    /// (already trimmed) under tenant attribute extraction (trimmed string equality, decimal
    /// integer formatting, or a FastCDC-offloaded string sentinel requiring full row inspection).
    pub fn collect_trimmed_tenant_rows(&self, target_t: &str, out: &mut Vec<u32>) {
        let is_cdc = |s: &str| {
            s.starts_with(crate::engine::ATTR_CDC_STR_PREFIX)
                || s.starts_with(crate::engine::ATTR_CDC_JSON_PREFIX)
        };
        let target_int = target_t
            .parse::<i64>()
            .ok()
            .filter(|i| i.to_string() == target_t);
        match &self.repr {
            DecodedAttrColRepr::Empty
            | DecodedAttrColRepr::Floats { .. }
            | DecodedAttrColRepr::Bools { .. } => {}
            DecodedAttrColRepr::DictStr {
                row_ids,
                dict,
                val_ids,
            } => {
                let matches: Vec<bool> = dict
                    .iter()
                    .map(|s| s.trim() == target_t || is_cdc(s))
                    .collect();
                if !matches.iter().any(|&m| m) {
                    return;
                }
                for (&r, &vid) in row_ids.iter().zip(val_ids.iter()) {
                    if matches.get(vid as usize).copied().unwrap_or(false) {
                        out.push(r);
                    }
                }
            }
            DecodedAttrColRepr::DictStrRle {
                row_ids,
                dict,
                run_ids,
                run_ends,
            } => {
                let matches: Vec<bool> = dict
                    .iter()
                    .map(|s| s.trim() == target_t || is_cdc(s))
                    .collect();
                if !matches.iter().any(|&m| m) {
                    return;
                }
                let mut start = 0usize;
                for (&rid, &end_u32) in run_ids.iter().zip(run_ends.iter()) {
                    let end = (end_u32 as usize).min(row_ids.len());
                    if matches.get(rid as usize).copied().unwrap_or(false) && start < end {
                        out.extend_from_slice(&row_ids[start..end]);
                    }
                    start = end;
                }
            }
            DecodedAttrColRepr::DirectStr { row_ids, vals } => {
                for (&r, s) in row_ids.iter().zip(vals.iter()) {
                    if s.trim() == target_t || is_cdc(s) {
                        out.push(r);
                    }
                }
            }
            DecodedAttrColRepr::FsstStr { row_ids, col } => {
                for (i, &r) in row_ids.iter().enumerate() {
                    let s = col.get_owned(i);
                    if s.trim() == target_t || is_cdc(&s) {
                        out.push(r);
                    }
                }
            }
            DecodedAttrColRepr::Ints { row_ids, vals } => {
                if let Some(ti) = target_int {
                    for (&r, &v) in row_ids.iter().zip(vals.iter()) {
                        if v == ti {
                            out.push(r);
                        }
                    }
                }
            }
            DecodedAttrColRepr::Map(m) => {
                for (&r, v) in m {
                    let hit = match v {
                        JsonValue::String(s) => s.trim() == target_t || is_cdc(s),
                        JsonValue::Int(i) => target_int == Some(*i),
                        _ => false,
                    };
                    if hit {
                        out.push(r);
                    }
                }
            }
        }
    }

    /// Zero-allocation string equality filter into a 64-row packed bitmask!
    /// For dictionary-encoded shredded attributes (`project_id`, `customer.tier`, etc.),
    /// resolves `val` ONCE against the dictionary and runs a tight `u32` scan!
    pub fn eval_str_cmp_mask(&self, target: &str, eq: bool, n: usize, mask: &mut [u64]) {
        match &self.repr {
            DecodedAttrColRepr::Empty => {}
            DecodedAttrColRepr::DictStr {
                row_ids,
                dict,
                val_ids,
            } => {
                let target_pfx = crate::codec::columnar::umbra_prefix_u32(target);
                let target_len = target.len();
                let tid_opt = dict
                    .iter()
                    .position(|s| {
                        s.len() == target_len
                            && crate::codec::columnar::umbra_prefix_u32(s) == target_pfx
                            && s.as_str() == target
                    })
                    .map(|i| i as u32);
                match (tid_opt, eq) {
                    (Some(tid), true) => {
                        for (&r, &vid) in row_ids.iter().zip(val_ids.iter()) {
                            if vid == tid && (r as usize) < n {
                                let idx = r as usize;
                                mask[idx / 64] |= 1u64 << (idx & 63);
                            }
                        }
                    }
                    (Some(tid), false) => {
                        for (&r, &vid) in row_ids.iter().zip(val_ids.iter()) {
                            if vid != tid && (r as usize) < n {
                                let idx = r as usize;
                                mask[idx / 64] |= 1u64 << (idx & 63);
                            }
                        }
                    }
                    (None, true) => {}
                    (None, false) => {
                        for &r in row_ids {
                            if (r as usize) < n {
                                let idx = r as usize;
                                mask[idx / 64] |= 1u64 << (idx & 63);
                            }
                        }
                    }
                }
            }
            DecodedAttrColRepr::DictStrRle {
                row_ids,
                dict,
                run_ids,
                run_ends,
            } => {
                let target_pfx = crate::codec::columnar::umbra_prefix_u32(target);
                let target_len = target.len();
                let tid_opt = dict
                    .iter()
                    .position(|s| {
                        s.len() == target_len
                            && crate::codec::columnar::umbra_prefix_u32(s) == target_pfx
                            && s.as_str() == target
                    })
                    .map(|i| i as u32);
                match (tid_opt, eq) {
                    (Some(tid), _) => {
                        let dense_all =
                    row_ids.len() == n && (n == 0 || row_ids[n - 1] as usize == n - 1);
                        let mut start = 0usize;
                        for (&rid, &end_u32) in run_ids.iter().zip(run_ends.iter()) {
                            let end = end_u32 as usize;
                            if (rid == tid) == eq {
                                if dense_all {
                                    crate::codec::columnar::set_bitmask_range(mask, start, end);
                                } else {
                                    for &r in &row_ids[start..end.min(row_ids.len())] {
                                        let idx = r as usize;
                                        if idx < n {
                                            mask[idx / 64] |= 1u64 << (idx & 63);
                                        }
                                    }
                                }
                            }
                            start = end;
                        }
                    }
                    (None, true) => {}
                    (None, false) => {
                        if row_ids.len() == n {
                            crate::codec::columnar::set_bitmask_range(mask, 0, n);
                        } else {
                            for &r in row_ids {
                                let idx = r as usize;
                                if idx < n {
                                    mask[idx / 64] |= 1u64 << (idx & 63);
                                }
                            }
                        }
                    }
                }
            }
            DecodedAttrColRepr::FsstStr { row_ids, col } => {
                let needle = col.table.compress_str(target.as_bytes());
                let nlen = needle.len();
                let offs = &col.offsets;
                let data = &col.data;
                for (pos, &r) in row_ids.iter().enumerate() {
                    let idx = r as usize;
                    if idx < n {
                        let s = offs[pos] as usize;
                        let e = offs[pos + 1] as usize;
                        let is_eq = (e - s) == nlen && &data[s..e] == needle.as_slice();
                        if if eq { is_eq } else { !is_eq } {
                            mask[idx / 64] |= 1u64 << (idx & 63);
                        }
                    }
                }
            }
            DecodedAttrColRepr::DirectStr { row_ids, vals } => {
                let target_pfx = crate::codec::columnar::umbra_prefix_u32(target);
                let target_len = target.len();
                for (&r, v) in row_ids.iter().zip(vals.iter()) {
                    if (r as usize) < n {
                        let is_eq = v.len() == target_len
                            && crate::codec::columnar::umbra_prefix_u32(v) == target_pfx
                            && v.as_str() == target;
                        if if eq { is_eq } else { !is_eq } {
                            let idx = r as usize;
                            mask[idx / 64] |= 1u64 << (idx & 63);
                        }
                    }
                }
            }
            DecodedAttrColRepr::Ints { row_ids, vals } => {
                // This is the exact text mask (also used for policy values).
                // Validate the spelling once and compare integers in the loop.
                // Numeric SQL equality uses the separate typed value mask.
                let parsed = target.parse::<i64>().ok().filter(|i| i.to_string() == target);
                for (&r, &v) in row_ids.iter().zip(vals.iter()) {
                    if (r as usize) < n {
                        let is_eq = parsed == Some(v);
                        if if eq { is_eq } else { !is_eq } {
                            let idx = r as usize;
                            mask[idx / 64] |= 1u64 << (idx & 63);
                        }
                    }
                }
            }
            DecodedAttrColRepr::Floats { row_ids, vals } => {
                for (&r, &v) in row_ids.iter().zip(vals.iter()) {
                    if (r as usize) < n {
                        let is_eq = format!("{v}") == target;
                        if if eq { is_eq } else { !is_eq } {
                            let idx = r as usize;
                            mask[idx / 64] |= 1u64 << (idx & 63);
                        }
                    }
                }
            }
            DecodedAttrColRepr::Bools { row_ids, vals } => {
                let target_b = if target == "true" {
                    Some(true)
                } else if target == "false" {
                    Some(false)
                } else {
                    None
                };
                for (&r, &v) in row_ids.iter().zip(vals.iter()) {
                    if (r as usize) < n {
                        let is_eq = target_b == Some(v);
                        if if eq { is_eq } else { !is_eq } {
                            let idx = r as usize;
                            mask[idx / 64] |= 1u64 << (idx & 63);
                        }
                    }
                }
            }
            DecodedAttrColRepr::Map(m) => {
                for (&r, jv) in m {
                    if (r as usize) < n {
                        let s = match jv {
                            JsonValue::String(s) => s.as_str(),
                            _ => "",
                        };
                        let owned;
                        let cell = match jv {
                            JsonValue::String(_) => s,
                            JsonValue::Int(i) => {
                                owned = i.to_string();
                                &owned
                            }
                            JsonValue::Float(f) => {
                                owned = format!("{f}");
                                &owned
                            }
                            JsonValue::Bool(b) => if *b { "true" } else { "false" },
                            JsonValue::Null => "",
                            _ => {
                                owned = jv.to_canonical_string();
                                &owned
                            }
                        };
                        let hit = if eq { cell == target } else { cell != target };
                        if hit {
                            let idx = r as usize;
                            mask[idx / 64] |= 1u64 << (idx & 63);
                        }
                    }
                }
            }
        }
    }

    /// Dict-Once `LIKE`/`ILIKE`/`NOT LIKE`/`REGEXP` filter into a 64-row packed bitmask!
    /// Follows SQL 3-valued NULL semantics: missing/NULL attribute rows NEVER match, even when `negated = true`!
    /// Compressed-domain `IN` / `NOT IN` filter on shredded string attributes (zero decompression
    /// on `FsstStr` and O(runs) on `DictStrRle`!).
    pub fn eval_str_in_mask(
        &self,
        set: &HashSet<String>,
        negated: bool,
        n: usize,
        mask: &mut [u64],
    ) {
        if let DecodedAttrColRepr::FsstStr { row_ids, col } = &self.repr {
            if set.is_empty() {
                if negated {
                    for &r in row_ids {
                        let idx = r as usize;
                        if idx < n {
                            mask[idx / 64] |= 1u64 << (idx & 63);
                        }
                    }
                }
                return;
            }
            let needles: HashSet<Vec<u8>> = set
                .iter()
                .map(|s| col.table.compress_str(s.as_bytes()))
                .collect();
            let offs = &col.offsets;
            let data = &col.data;
            for (pos, &r) in row_ids.iter().enumerate() {
                let idx = r as usize;
                if idx < n {
                    let sl = &data[offs[pos] as usize..offs[pos + 1] as usize];
                    if needles.contains(sl) ^ negated {
                        mask[idx / 64] |= 1u64 << (idx & 63);
                    }
                }
            }
            return;
        }
        self.eval_str_like_mask_ex(&|s| set.contains(s), negated, n, mask);
    }

    /// Sound compressed-domain case-sensitive `STARTSWITH` filter on shredded string attributes!
    pub fn eval_str_starts_with_mask(
        &self,
        prefix: &str,
        negated: bool,
        n: usize,
        mask: &mut [u64],
    ) {
        if let DecodedAttrColRepr::FsstStr { row_ids, col } = &self.repr {
            let pb = prefix.as_bytes();
            let safe_pfx = col.table.compress_safe_prefix(pb);
            let offs = &col.offsets;
            let data = &col.data;
            for (pos, &r) in row_ids.iter().enumerate() {
                let idx = r as usize;
                if idx < n {
                    let sl = &data[offs[pos] as usize..offs[pos + 1] as usize];
                    let hit = (safe_pfx.is_empty() || sl.starts_with(&safe_pfx))
                        && col.table.decompress_prefix_matches(sl, pb);
                    if hit ^ negated {
                        mask[idx / 64] |= 1u64 << (idx & 63);
                    }
                }
            }
            return;
        }
        self.eval_str_like_mask_ex(&|s| s.starts_with(prefix), negated, n, mask);
    }

    pub fn eval_str_like_mask(
        &self,
        matcher: &dyn Fn(&str) -> bool,
        n: usize,
        mask: &mut [u64],
    ) {
        self.eval_str_like_mask_ex(matcher, false, n, mask);
    }

    /// Pattern-aware compressed-domain `LIKE`/`ILIKE`/`NOT LIKE`/`NOT ILIKE` bitmask filter:
    /// - Wires `DecodedAttrColRepr::FsstStr` directly to zero-decompression
    ///   [`FsstStringCol::eval_like_dfa_mask_ex`] (`FsstPatternDfa` with graceful fallback).
    /// - Preserves SQL 3-valued NULL semantics (missing/NULL rows NEVER match even when `negated`).
    /// - ORs matching row bits into `mask`, respecting optional `active_mask`.
    pub fn eval_str_like_pattern_mask(
        &self,
        pattern: &str,
        case_insensitive: bool,
        negated: bool,
        active_mask: Option<&[u64]>,
        n: usize,
        mask: &mut [u64],
    ) {
        self.eval_str_like_pattern_mask_with_escape(
            pattern,
            case_insensitive,
            negated,
            Some('\\'),
            active_mask,
            n,
            mask,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn eval_str_like_pattern_mask_with_escape(
        &self,
        pattern: &str,
        case_insensitive: bool,
        negated: bool,
        escape: Option<char>,
        active_mask: Option<&[u64]>,
        n: usize,
        mask: &mut [u64],
    ) {
        if n == 0 || mask.is_empty() {
            return;
        }
        if let DecodedAttrColRepr::FsstStr { row_ids, col } = &self.repr {
            let local_n = col.len();
            if local_n == 0 {
                return;
            }
            let dense_all = row_ids.len() == n && row_ids[n - 1] as usize == n - 1;
            if dense_all {
                let words = crate::query::simd::bitmask_words(n).min(mask.len());
                let mut tmp = vec![0u64; words];
                col.eval_like_dfa_mask_with_escape(
                    pattern,
                    case_insensitive,
                    negated,
                    escape,
                    active_mask,
                    &mut tmp,
                );
                crate::query::simd::simd_bitmask_or(&mut mask[..words], &tmp);
                return;
            }
            let local_words = crate::query::simd::bitmask_words(local_n);
            let mut local_mask = vec![0u64; local_words];
            if let Some(act) = active_mask {
                let mut local_active = vec![0u64; local_words];
                let mut any_active = false;
                for (pos, &r) in row_ids.iter().enumerate() {
                    let idx = r as usize;
                    if idx < n {
                        let aw = act.get(idx >> 6).copied().unwrap_or(0);
                        if ((aw >> (idx & 63)) & 1) != 0 {
                            local_active[pos >> 6] |= 1u64 << (pos & 63);
                            any_active = true;
                        }
                    }
                }
                if !any_active {
                    return;
                }
                col.eval_like_dfa_mask_with_escape(
                    pattern,
                    case_insensitive,
                    negated,
                    escape,
                    Some(&local_active),
                    &mut local_mask,
                );
            } else {
                col.eval_like_dfa_mask_with_escape(
                    pattern,
                    case_insensitive,
                    negated,
                    escape,
                    None,
                    &mut local_mask,
                );
            }
            for (lw_idx, &word) in local_mask.iter().enumerate() {
                let mut w = word;
                let base_pos = lw_idx * 64;
                while w != 0 {
                    let b = w.trailing_zeros() as usize;
                    w &= w - 1;
                    let pos = base_pos + b;
                    if pos < row_ids.len() {
                        let idx = row_ids[pos] as usize;
                        if idx < n && (idx >> 6) < mask.len() {
                            mask[idx >> 6] |= 1u64 << (idx & 63);
                        }
                    }
                }
            }
            return;
        }

        let matcher = |s: &str| {
            crate::codec::fsst::sql_like_match_with_escape(s, pattern, case_insensitive, escape)
        };
        if let Some(act) = active_mask {
            let words = crate::query::simd::bitmask_words(n).min(mask.len());
            let mut tmp = vec![0u64; words];
            self.eval_str_like_mask_ex(&matcher, negated, n, &mut tmp);
            crate::query::simd::simd_bitmask_and(&mut tmp, act);
            if tmp.len() > act.len() {
                tmp[act.len()..].fill(0);
            }
            crate::query::simd::simd_bitmask_or(&mut mask[..words], &tmp);
        } else {
            self.eval_str_like_mask_ex(&matcher, negated, n, mask);
        }
    }

    pub fn eval_str_like_mask_ex(
        &self,
        matcher: &dyn Fn(&str) -> bool,
        negated: bool,
        n: usize,
        mask: &mut [u64],
    ) {
        match &self.repr {
            DecodedAttrColRepr::Empty => {}
            DecodedAttrColRepr::DictStr {
                row_ids,
                dict,
                val_ids,
            } => {
                let mut hits = vec![false; dict.len()];
                let mut any = false;
                for (i, s) in dict.iter().enumerate() {
                    let h = matcher(s) ^ negated;
                    hits[i] = h;
                    any |= h;
                }
                if !any {
                    return;
                }
                for (&r, &vid) in row_ids.iter().zip(val_ids.iter()) {
                    if (r as usize) < n && hits[vid as usize] {
                        let idx = r as usize;
                        mask[idx / 64] |= 1u64 << (idx & 63);
                    }
                }
            }
            DecodedAttrColRepr::DictStrRle {
                row_ids,
                dict,
                run_ids,
                run_ends,
            } => {
                let mut hits = vec![false; dict.len()];
                let mut any = false;
                for (i, s) in dict.iter().enumerate() {
                    let h = matcher(s) ^ negated;
                    hits[i] = h;
                    any |= h;
                }
                if !any {
                    return;
                }
                let dense_all =
                    row_ids.len() == n && (n == 0 || row_ids[n - 1] as usize == n - 1);
                let mut start = 0usize;
                for (&rid, &end_u32) in run_ids.iter().zip(run_ends.iter()) {
                    let end = end_u32 as usize;
                    if hits[rid as usize] {
                        if dense_all {
                            crate::codec::columnar::set_bitmask_range(mask, start, end);
                        } else {
                            for &r in &row_ids[start..end.min(row_ids.len())] {
                                let idx = r as usize;
                                if idx < n {
                                    mask[idx / 64] |= 1u64 << (idx & 63);
                                }
                            }
                        }
                    }
                    start = end;
                }
            }
            DecodedAttrColRepr::FsstStr { row_ids, col } => {
                let offs = &col.offsets;
                let data = &col.data;
                let mut scratch = Vec::with_capacity(256);
                for (pos, &r) in row_ids.iter().enumerate() {
                    let idx = r as usize;
                    if idx < n {
                        let sl = &data[offs[pos] as usize..offs[pos + 1] as usize];
                        let matched = col
                            .table
                            .decompress_into(sl, &mut scratch, 256 * 1024 * 1024)
                            .is_ok()
                            && std::str::from_utf8(&scratch).is_ok_and(matcher);
                        if matched ^ negated {
                            mask[idx / 64] |= 1u64 << (idx & 63);
                        }
                    }
                }
            }
            DecodedAttrColRepr::DirectStr { row_ids, vals } => {
                for (&r, v) in row_ids.iter().zip(vals.iter()) {
                    if (r as usize) < n && (matcher(v) ^ negated) {
                        let idx = r as usize;
                        mask[idx / 64] |= 1u64 << (idx & 63);
                    }
                }
            }
            DecodedAttrColRepr::Ints { row_ids, vals } => {
                for (&r, &v) in row_ids.iter().zip(vals.iter()) {
                    if (r as usize) < n && (matcher(&v.to_string()) ^ negated) {
                        let idx = r as usize;
                        mask[idx / 64] |= 1u64 << (idx & 63);
                    }
                }
            }
            DecodedAttrColRepr::Floats { row_ids, vals } => {
                for (&r, &v) in row_ids.iter().zip(vals.iter()) {
                    if (r as usize) < n && (matcher(&json::format_f64_shortest(v)) ^ negated) {
                        let idx = r as usize;
                        mask[idx / 64] |= 1u64 << (idx & 63);
                    }
                }
            }
            DecodedAttrColRepr::Bools { row_ids, vals } => {
                for (&r, &v) in row_ids.iter().zip(vals.iter()) {
                    let s = if v { "true" } else { "false" };
                    if (r as usize) < n && (matcher(s) ^ negated) {
                        let idx = r as usize;
                        mask[idx / 64] |= 1u64 << (idx & 63);
                    }
                }
            }
            DecodedAttrColRepr::Map(m) => {
                for (&r, jv) in m {
                    if (r as usize) < n && !matches!(jv, JsonValue::Null) {
                        let s = match jv {
                            JsonValue::String(s) => s.clone(),
                            JsonValue::Int(i) => i.to_string(),
                            JsonValue::Float(f) => json::format_f64_shortest(*f),
                            JsonValue::Bool(b) => if *b { "true".into() } else { "false".into() },
                            JsonValue::Null => String::new(),
                            _ => jv.to_canonical_string(),
                        };
                        if matcher(&s) ^ negated {
                            let idx = r as usize;
                            mask[idx / 64] |= 1u64 << (idx & 63);
                        }
                    }
                }
            }
        }
    }

    /// Vectorized `IS NULL` / `IS NOT NULL` bitmask directly over sparse `row_ids`!
    pub fn eval_is_null_mask(&self, is_not_null: bool, n: usize, mask: &mut [u64]) {
        // First mark all present (non-null) rows into `mask`
        let mark_present = |rows: &[u32], mask: &mut [u64]| {
            for &r in rows {
                let idx = r as usize;
                if idx < n {
                    mask[idx / 64] |= 1u64 << (idx & 63);
                }
            }
        };
        match &self.repr {
            DecodedAttrColRepr::Empty => {}
            DecodedAttrColRepr::DictStr { row_ids, .. }
            | DecodedAttrColRepr::DictStrRle { row_ids, .. }
            | DecodedAttrColRepr::FsstStr { row_ids, .. }
            | DecodedAttrColRepr::DirectStr { row_ids, .. }
            | DecodedAttrColRepr::Ints { row_ids, .. }
            | DecodedAttrColRepr::Floats { row_ids, .. }
            | DecodedAttrColRepr::Bools { row_ids, .. } => mark_present(row_ids, mask),
            DecodedAttrColRepr::Map(m) => {
                for (&r, jv) in m {
                    if !matches!(jv, JsonValue::Null) && (r as usize) < n {
                        let idx = r as usize;
                        mask[idx / 64] |= 1u64 << (idx & 63);
                    }
                }
            }
        }
        if !is_not_null {
            crate::query::simd::simd_bitmask_not(mask, n);
        }
    }

    /// Vectorized boolean attribute equality/inequality (`attributes->'flag' = true/false`).
    pub fn eval_bool_cmp_mask(&self, target: bool, eq: bool, n: usize, mask: &mut [u64]) {
        match &self.repr {
            DecodedAttrColRepr::Bools { row_ids, vals } => {
                for (&r, &v) in row_ids.iter().zip(vals.iter()) {
                    if (r as usize) < n && ((v == target) == eq) {
                        let idx = r as usize;
                        mask[idx / 64] |= 1u64 << (idx & 63);
                    }
                }
            }
            // Dictionary and RLE readers evaluate this once per dictionary
            // entry. All other present values use the same ASCII comparison.
            _ => {
                let text = if target { "true" } else { "false" };
                self.eval_str_like_mask_ex(&|s| s.eq_ignore_ascii_case(text), !eq, n, mask);
            }
        }
    }

    /// Instant O(dict_len) distinct value collector for `GET /api/v1/attributes/values` autocomplete!
    pub fn collect_distinct_str_values(
        &self,
        prefix_low: &str,
        out: &mut BTreeSet<String>,
        max_values: usize,
    ) {
        let mut push_val = |s: &str| -> bool {
            if out.len() >= max_values {
                return true;
            }
            if !s.is_empty() && (prefix_low.is_empty() || s.to_ascii_lowercase().contains(prefix_low)) {
                out.insert(s.to_string());
            }
            out.len() >= max_values
        };
        match &self.repr {
            DecodedAttrColRepr::Empty => {}
            DecodedAttrColRepr::DictStr { dict, .. }
            | DecodedAttrColRepr::DictStrRle { dict, .. } => {
                for s in dict {
                    if push_val(s) {
                        break;
                    }
                }
            }
            DecodedAttrColRepr::FsstStr { col, .. } => {
                let mut scratch = Vec::with_capacity(256);
                for i in 0..col.len() {
                    if col
                        .table
                        .decompress_into(col.compressed_slice(i), &mut scratch, 256 * 1024 * 1024)
                        .is_ok()
                        && let Ok(s) = std::str::from_utf8(&scratch)
                        && push_val(s)
                    {
                        break;
                    }
                }
            }
            DecodedAttrColRepr::DirectStr { vals, .. } => {
                for s in vals {
                    if push_val(s) {
                        break;
                    }
                }
            }
            DecodedAttrColRepr::Ints { vals, .. } => {
                for &v in vals {
                    if push_val(&v.to_string()) {
                        break;
                    }
                }
            }
            DecodedAttrColRepr::Floats { vals, .. } => {
                for &v in vals {
                    if push_val(&json::format_f64_shortest(v)) {
                        break;
                    }
                }
            }
            DecodedAttrColRepr::Bools { vals, .. } => {
                for &v in vals {
                    if push_val(if v { "true" } else { "false" }) {
                        break;
                    }
                }
            }
            DecodedAttrColRepr::Map(m) => {
                for jv in m.values() {
                    let s = match jv {
                        JsonValue::String(s) => s.clone(),
                        JsonValue::Int(i) => i.to_string(),
                        JsonValue::Float(f) => format!("{f}"),
                        JsonValue::Bool(b) => if *b { "true".into() } else { "false".into() },
                        JsonValue::Null => continue,
                        _ => jv.to_canonical_string(),
                    };
                    if push_val(&s) {
                        break;
                    }
                }
            }
        }
    }

    /// Vectorizable numeric range/equality comparison directly over typed `Ints` / `Floats` arrays!
    pub fn eval_num_cmp_mask(
        &self,
        op: crate::query::simd::SimdCmpOp,
        target: f64,
        n: usize,
        mask: &mut [u64],
    ) {
        use crate::query::simd::SimdCmpOp;
        #[inline(always)]
        fn cmp_f64(num: f64, op: SimdCmpOp, target: f64) -> bool {
            match op {
                SimdCmpOp::Eq => num == target,
                SimdCmpOp::Neq => num != target,
                SimdCmpOp::Lt => num < target,
                SimdCmpOp::Le => num <= target,
                SimdCmpOp::Gt => num > target,
                SimdCmpOp::Ge => num >= target,
            }
        }
        match &self.repr {
            DecodedAttrColRepr::Floats { row_ids, vals } => {
                for (&r, &v) in row_ids.iter().zip(vals.iter()) {
                    if (r as usize) < n && cmp_f64(v, op, target) {
                        let idx = r as usize;
                        mask[idx / 64] |= 1u64 << (idx & 63);
                    }
                }
            }
            DecodedAttrColRepr::Ints { row_ids, vals } => {
                for (&r, &v) in row_ids.iter().zip(vals.iter()) {
                    if (r as usize) < n && cmp_f64(v as f64, op, target) {
                        let idx = r as usize;
                        mask[idx / 64] |= 1u64 << (idx & 63);
                    }
                }
            }
            DecodedAttrColRepr::Map(m) => {
                for (&r, jv) in m {
                    if (r as usize) < n
                        && let Some(num) = jv.as_f64()
                        && cmp_f64(num, op, target)
                    {
                        let idx = r as usize;
                        mask[idx / 64] |= 1u64 << (idx & 63);
                    }
                }
            }
            DecodedAttrColRepr::DictStr { .. }
            | DecodedAttrColRepr::DictStrRle { .. }
            | DecodedAttrColRepr::FsstStr { .. }
            | DecodedAttrColRepr::DirectStr { .. } => {
                self.eval_str_like_mask(
                    &|v| v.parse::<f64>().is_ok_and(|num| cmp_f64(num, op, target)),
                    n,
                    mask,
                );
            }
            _ => {}
        }
    }

    /// Accurate heap memory estimate for the bounded 128 MiB L1 column buffer pool.
    pub fn approx_heap_bytes(&self) -> usize {
        match &self.repr {
            DecodedAttrColRepr::Empty => 32,
            DecodedAttrColRepr::DictStr {
                row_ids,
                dict,
                val_ids,
            } => {
                let dbytes: usize = dict.iter().map(|s| s.len() + 24).sum();
                row_ids.len() * 4 + val_ids.len() * 4 + dbytes + 64
            }
            DecodedAttrColRepr::DictStrRle {
                row_ids,
                dict,
                run_ids,
                run_ends,
            } => {
                let dbytes: usize = dict.iter().map(|s| s.len() + 24).sum();
                row_ids.len() * 4 + run_ids.len() * 4 + run_ends.len() * 4 + dbytes + 80
            }
            DecodedAttrColRepr::FsstStr { row_ids, col } => {
                row_ids.len() * 4 + col.approx_heap_bytes() + 48
            }
            DecodedAttrColRepr::DirectStr { row_ids, vals } => {
                let sbytes: usize = vals.iter().map(|s| s.len() + 24).sum();
                row_ids.len() * 4 + sbytes + 64
            }
            DecodedAttrColRepr::Ints { row_ids, vals } => row_ids.len() * 4 + vals.len() * 8 + 48,
            DecodedAttrColRepr::Floats { row_ids, vals } => row_ids.len() * 4 + vals.len() * 8 + 48,
            DecodedAttrColRepr::Bools { row_ids, vals } => row_ids.len() * 4 + vals.len() + 48,
            DecodedAttrColRepr::Map(m) => m.len() * 64 + 64,
        }
    }
}

/// Cached `SA02` subcolumn byte-range directory for zero-amplification remote Cold-S3/GCS reads.
#[derive(Debug, Clone)]
pub struct Sa02RemoteDir {
    pub key_bloom: BloomFilter,
    /// `attr_key -> (offset_from_shredded_attrs_section_start, byte_len)`
    pub subcols: HashMap<String, (u64, u64)>,
    pub tail_section_off: u64,
    pub tail_section_len: u64,
    /// Optional per-subcolumn CRC32C table (`attr_key -> crc32c(subcol_bytes)`) serialized via
    /// backward-compatible `CR01` trailer inside `sa02_dir` (which is itself protected by
    /// `section_crcs["sa02_dir"]`) so cold remote partial SA02 reads enforce CRC32C.
    pub subcol_crcs: Option<HashMap<String, u32>>,
    /// Optional CRC32C of the `shared_tail` slice (`tail_section_off..tail_section_off+tail_section_len`).
    pub tail_crc: Option<u32>,
    /// Length of the `SA02` header + bloom + directory prefix (`0..payload_base`).
    pub prefix_len: u64,
    /// Optional CRC32C of the `SA02` prefix (`0..prefix_len`) for `read_attribute_catalog`.
    pub prefix_crc: Option<u32>,
}

const SA02_DIR_CRC_MAGIC: &[u8; 4] = b"CR01";

impl Sa02RemoteDir {
    pub fn approx_heap_bytes(&self) -> usize {
        let kb: usize = self.subcols.keys().map(|k| k.len() + 48).sum();
        let cb: usize = self
            .subcol_crcs
            .as_ref()
            .map_or(0, |m| m.keys().map(|k| k.len() + 36).sum());
        kb + cb + 1024
    }

    /// Compact binary encoding of `Sa02RemoteDir` (~1-3 KiB LZ4) for storage immediately after
    /// `zonemap` inside `.tseg` so Cold S3/GCS reads `zonemap + sa02_dir` in ONE single GET!
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256 + self.subcols.len() * 36);
        let bf = self.key_bloom.encode();
        varint::encode_u64(bf.len() as u64, &mut out);
        out.extend_from_slice(&bf);
        varint::encode_u64(self.tail_section_off, &mut out);
        varint::encode_u64(self.tail_section_len, &mut out);
        varint::encode_u64(self.subcols.len() as u64, &mut out);
        let mut sorted: Vec<(&String, &(u64, u64))> = self.subcols.iter().collect();
        sorted.sort_unstable_by(|a, b| a.0.cmp(b.0));
        for (k, (off, len)) in &sorted {
            varint::encode_u64(k.len() as u64, &mut out);
            out.extend_from_slice(k.as_bytes());
            varint::encode_u64(*off, &mut out);
            varint::encode_u64(*len, &mut out);
        }
        if let Some(ref scrcs) = self.subcol_crcs {
            out.extend_from_slice(SA02_DIR_CRC_MAGIC);
            varint::encode_u64(self.prefix_len, &mut out);
            out.extend_from_slice(&self.prefix_crc.unwrap_or(0).to_le_bytes());
            out.push(u8::from(self.prefix_crc.is_some()));
            out.extend_from_slice(&self.tail_crc.unwrap_or(0).to_le_bytes());
            out.push(u8::from(self.tail_crc.is_some()));
            for (k, _) in &sorted {
                let c = scrcs.get(*k).copied().unwrap_or(0);
                out.extend_from_slice(&c.to_le_bytes());
            }
        }
        out
    }

    /// Decode `Sa02RemoteDir` from bytes produced by [`Self::encode`].
    pub fn decode(buf: &[u8]) -> Result<Self> {
        let mut pos = 0usize;
        let bflen = varint::decode_u64(buf, &mut pos)? as usize;
        let bfend = pos
            .checked_add(bflen)
            .ok_or_else(|| DbError::Corruption("sa02_dir bloom len overflow".into()))?;
        if bfend > buf.len() {
            return Err(DbError::Corruption("truncated sa02_dir bloom".into()));
        }
        let key_bloom = BloomFilter::decode(&buf[pos..bfend])?;
        pos = bfend;
        let tail_section_off = varint::decode_u64(buf, &mut pos)?;
        let tail_section_len = varint::decode_u64(buf, &mut pos)?;
        let count = varint::decode_u64(buf, &mut pos)? as usize;
        let mut subcols = HashMap::with_capacity(count.min(16_384));
        let mut ordered_keys: Vec<String> = Vec::with_capacity(count.min(16_384));
        for _ in 0..count {
            let klen = varint::decode_u64(buf, &mut pos)? as usize;
            let kend = pos
                .checked_add(klen)
                .ok_or_else(|| DbError::Corruption("sa02_dir key len overflow".into()))?;
            if kend > buf.len() {
                return Err(DbError::Corruption("truncated sa02_dir key".into()));
            }
            let key = String::from_utf8(buf[pos..kend].to_vec())
                .map_err(|e| DbError::Corruption(e.to_string()))?;
            pos = kend;
            let off = varint::decode_u64(buf, &mut pos)?;
            let len = varint::decode_u64(buf, &mut pos)?;
            ordered_keys.push(key.clone());
            subcols.insert(key, (off, len));
        }
        let (subcol_crcs, tail_crc, prefix_len, prefix_crc) =
            if buf.len().saturating_sub(pos) >= 4 && &buf[pos..pos + 4] == SA02_DIR_CRC_MAGIC {
                pos += 4;
                let prefix_len = varint::decode_u64(buf, &mut pos)?;
                if pos.checked_add(10).is_none_or(|e| e > buf.len()) {
                    return Err(DbError::Corruption("truncated sa02_dir CRC header".into()));
                }
                let pfx_val = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap());
                pos += 4;
                let has_pfx = buf[pos] != 0;
                pos += 1;
                let tail_val = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap());
                pos += 4;
                let has_tail = buf[pos] != 0;
                pos += 1;
                let crc_bytes_needed = ordered_keys
                    .len()
                    .checked_mul(4)
                    .ok_or_else(|| DbError::Corruption("sa02_dir CRC count overflow".into()))?;
                if pos.checked_add(crc_bytes_needed).is_none_or(|e| e > buf.len()) {
                    return Err(DbError::Corruption("truncated sa02_dir subcol CRCs".into()));
                }
                let mut map = HashMap::with_capacity(ordered_keys.len());
                for k in ordered_keys {
                    let c = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap());
                    pos += 4;
                    map.insert(k, c);
                }
                (
                    Some(map),
                    has_tail.then_some(tail_val),
                    prefix_len,
                    has_pfx.then_some(pfx_val),
                )
            } else {
                (None, None, 0, None)
            };
        Ok(Self {
            key_bloom,
            subcols,
            tail_section_off,
            tail_section_len,
            subcol_crcs,
            tail_crc,
            prefix_len,
            prefix_crc,
        })
    }
}

/// Outcome of prefix-parsing an `SA02` remote directory.
pub enum Sa02DirParseResult {
    NotSa02,
    NeedMore(usize),
    Parsed(Sa02RemoteDir),
}

/// Persisted shredded attribute block stored inside each `.tseg` segment.
#[derive(Debug, Clone)]
pub struct ShreddedAttrBlock {
    pub key_bloom: BloomFilter,
    pub zonemaps: BTreeMap<String, AttrZoneMap>,
    /// key -> compressed subcolumn bytes (read lazily ONLY when queried!)
    subcolumns: BTreeMap<String, Vec<u8>>,
    /// Overflow paths beyond `max_dynamic_paths`, stored as LZ4-compressed row-indexed JSON pairs.
    shared_tail: Vec<u8>,
    pub total_unique_keys: u32,
    pub shredded_key_count: u32,
    /// The directory and key Bloom are incomplete. Read the original row payload.
    pub paths_truncated: bool,
}

#[derive(Debug, Clone)]
enum TypedVal {
    Int(i64),
    Float(f64),
    Bool(bool),
    Str(String),
    Json(JsonValue),
}

impl ShreddedAttrBlock {
    /// Shred attributes from `N` spans into typed sparse subcolumns + shared overflow tail.
    pub fn build(rows: &[&BTreeMap<String, JsonValue>], max_dynamic_paths: usize) -> Self {
        Self::build_with_skip_indexes(rows, max_dynamic_paths).0
    }

    /// Shred attributes AND build ClickHouse-style Split-Block skip indexes in a single pass:
    /// - `attr_val_bloom` (`mapValues` exact `key\0val` equality skip index, lowercased)
    /// - `attr_trigram_bloom` (`ngrambf_v1` lowercased 3-gram substring skip index over ALL string/array attrs)
    /// - `unindexed_val_keys` (per-key overflow set so ONE high-card/long/array key NEVER disables pruning for all other keys!)
    pub fn build_with_skip_indexes(
        rows: &[&BTreeMap<String, JsonValue>],
        max_dynamic_paths: usize,
    ) -> (Self, Option<BloomFilter>, Option<BloomFilter>, BTreeSet<String>) {
        let mut per_key: HashMap<String, Vec<(u32, TypedVal)>> = HashMap::new();
        let mut global_truncation = false;
        // Parent objects, arrays and FastCDC references need the original rows
        // even when the segment exceeds the optional Bloom budgets.
        let mut hydration_keys = BTreeSet::new();

        for (row_idx, attrs) in rows.iter().enumerate() {
            if attrs.is_empty() {
                continue;
            }
            let r = row_idx as u32;
            let mut emitted_for_span = 0usize;
            for (k, v) in *attrs {
                if emitted_for_span >= MAX_ATTR_KEYS_PER_SPAN {
                    global_truncation = true;
                    // Still record any offloaded FastCDC blob keys beyond the leaf cap so
                    // per-segment fast-path checks never skip FastCDC hydration.
                    if matches!(v, JsonValue::Object(m) if m.contains_key("__tdb_cdc__")) {
                        hydration_keys.insert(k.to_ascii_lowercase());
                    }
                    continue;
                }
                flatten_typed(
                    k,
                    v,
                    r,
                    0,
                    &mut emitted_for_span,
                    &mut global_truncation,
                    &mut hydration_keys,
                    &mut per_key,
                );
            }
        }

        // Single-pass deduplicated skip-index construction (ClickHouse 022 + 023 equivalent!)
        const MAX_UNIQUE_ATTR_VAL_PAIRS: usize = 65_536;
        const MAX_UNIQUE_VALS_PER_KEY: usize = 1_024;
        const MAX_UNINDEXED_KEY_EXCEPTIONS: usize = 256;
        const MAX_UNIQUE_ATTR_TRIGRAMS: usize = 196_608;
        const MAX_VAL_BLOOM_STR_LEN: usize = 512;

        let mut val_pairs: HashSet<String> = HashSet::new();
        let mut val_bloom_ok = !global_truncation && hydration_keys.len() <= MAX_UNINDEXED_KEY_EXCEPTIONS;
        let mut bloom_exceptions = BTreeSet::new();
        let mut unique_trigrams: HashSet<[u8; 3]> = HashSet::new();
        let mut trigram_ok = !global_truncation;

        for (key, entries) in &per_key {
            if !val_bloom_ok && !trigram_ok {
                break;
            }
            let k_low = key.to_ascii_lowercase();
            // Also index attribute key trigrams so `ANY_ATTR_CONTAINS` / `SEARCH_ALL_ATTRS` can
            // soundly prune 95%+ of segments via `attr_trigram_bloom` whether needle is in key or value!
            if trigram_ok {
                let k_uni;
                let k_tri_bytes: &[u8] = if key.is_ascii() {
                    k_low.as_bytes()
                } else {
                    k_uni = key.to_lowercase();
                    k_uni.as_bytes()
                };
                if k_tri_bytes.len() >= 3 {
                    for w in k_tri_bytes.windows(3) {
                        unique_trigrams.insert([w[0], w[1], w[2]]);
                        if unique_trigrams.len() > MAX_UNIQUE_ATTR_TRIGRAMS {
                            trigram_ok = false;
                            break;
                        }
                    }
                }
            }
            let mut key_val_ok = val_bloom_ok && !hydration_keys.contains(&k_low);
            let mut seen_vals: HashSet<String> = HashSet::new();
            let mut key_pairs_added = 0usize;

            for (_, tv) in entries {
                let mut forms: [Option<String>; 2] = [None, None];
                let mut unicode_trigram_form: Option<String> = None;
                let form_count: usize = match tv {
                    TypedVal::Str(s) => {
                        if s.starts_with(crate::engine::ATTR_CDC_STR_PREFIX)
                            || s.starts_with(crate::engine::ATTR_CDC_JSON_PREFIX)
                        {
                            // The sentinel is not the original text. flatten_typed
                            // already recorded this path for row hydration.
                            key_val_ok = false;
                            trigram_ok = false;
                            continue;
                        }
                        if !s.is_ascii() {
                            unicode_trigram_form = Some(s.to_lowercase());
                        }
                        forms[0] = Some(s.to_ascii_lowercase());
                        1
                    }
                    TypedVal::Int(i) => {
                        forms[0] = Some(i.to_string());
                        1
                    }
                    TypedVal::Float(f) => {
                        if !f.is_finite() {
                            key_val_ok = false;
                            if hydration_keys.len() + bloom_exceptions.len() < MAX_UNINDEXED_KEY_EXCEPTIONS {
                                bloom_exceptions.insert(k_low.clone());
                            } else {
                                val_bloom_ok = false;
                            }
                            // Index lowercased non-finite text into `attr_trigram_bloom` so
                            // `LIKE`/`ILIKE`/`CONTAINS`/regex pushdowns (both level-2 `'nan'`
                            // and level-1 legacy `'NaN'`, plus `'inf'`/`'-inf'`) never
                            // false-negative prune segments containing non-finite float attributes.
                            let nf_low = if f.is_nan() {
                                "nan"
                            } else if f.is_sign_negative() {
                                "-inf"
                            } else {
                                "inf"
                            };
                            forms[0] = Some(nf_low.to_string());
                            1
                        } else {
                            let s1 =
                                crate::codec::json::format_f64_shortest(*f).to_ascii_lowercase();
                            let f_norm = if *f == 0.0 { 0.0 } else { *f };
                            let s2 =
                                crate::codec::json::format_f64_shortest(f_norm).to_ascii_lowercase();
                            let same = s1 == s2;
                            forms[0] = Some(s1);
                            if same {
                                1
                            } else {
                                forms[1] = Some(s2);
                                2
                            }
                        }
                    }
                    TypedVal::Bool(b) => {
                        forms[0] = Some(if *b { "true".into() } else { "false".into() });
                        1
                    }
                    TypedVal::Json(_) => {
                        key_val_ok = false;
                        trigram_ok = false;
                        continue;
                    }
                };

                for v_low in forms.into_iter().take(form_count).flatten() {
                    // Index ALL trigrams even for >512B strings (up to 196,608 unique 3-grams)
                    // so long prompts/stacktraces and 131K–262K compacted segments keep
                    // attr_trigram_bloom active!
                    let tri_src: &str = unicode_trigram_form.as_deref().unwrap_or(v_low.as_str());
                    if trigram_ok && tri_src.len() >= 3 {
                        let b = tri_src.as_bytes();
                        for win in b.windows(3) {
                            unique_trigrams.insert([win[0], win[1], win[2]]);
                            if unique_trigrams.len() > MAX_UNIQUE_ATTR_TRIGRAMS {
                                trigram_ok = false;
                                break;
                            }
                        }
                    }

                    if !key_val_ok {
                        continue;
                    }
                    if v_low.len() > MAX_VAL_BLOOM_STR_LEN || key_pairs_added >= MAX_UNIQUE_VALS_PER_KEY {
                        key_val_ok = false;
                        if hydration_keys.len() + bloom_exceptions.len() < MAX_UNINDEXED_KEY_EXCEPTIONS {
                            bloom_exceptions.insert(k_low.clone());
                        } else {
                            val_bloom_ok = false;
                        }
                        continue;
                    }
                    if !seen_vals.insert(v_low.clone()) {
                        continue;
                    }
                    if val_pairs.len() < MAX_UNIQUE_ATTR_VAL_PAIRS {
                        let mut pair = String::with_capacity(k_low.len() + 1 + v_low.len());
                        pair.push_str(&k_low);
                        pair.push('\0');
                        pair.push_str(&v_low);
                        val_pairs.insert(pair);
                        key_pairs_added += 1;
                    } else {
                        val_bloom_ok = false;
                        key_val_ok = false;
                    }
                }
            }
        }

        let attr_val_bloom = if val_bloom_ok {
            let mut bf = BloomFilter::with_capacity(val_pairs.len().max(32), 12);
            for p in &val_pairs {
                bf.insert(p.as_bytes());
            }
            // The on-disk exception set includes both kinds of keys while
            // a value Bloom exists. Only the hydration set survives without it.
            hydration_keys.extend(bloom_exceptions);
            Some(bf)
        } else {
            None
        };

        let attr_trigram_bloom = if trigram_ok {
            let mut bf = BloomFilter::with_capacity(unique_trigrams.len().max(64), 12);
            for tri in &unique_trigrams {
                bf.insert(tri);
            }
            Some(bf)
        } else {
            None
        };

        let total_unique_keys = per_key.len() as u32;
        let mut key_bloom = BloomFilter::with_capacity(per_key.len().max(16), 10);
        for k in per_key.keys() {
            key_bloom.insert(k.as_bytes());
        }

        // Rank keys by frequency so hottest paths become dedicated typed subcolumns
        let mut ranked: Vec<(String, Vec<(u32, TypedVal)>)> = per_key.into_iter().collect();
        ranked.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));

        let mut zonemaps = BTreeMap::new();
        let mut subcolumns = BTreeMap::new();
        let mut tail_map: BTreeMap<String, Vec<(u32, String)>> = BTreeMap::new();

        for (idx, (key, entries)) in ranked.into_iter().enumerate() {
            // A dedicated column has a single type. Preserve mixed values
            // (including mixed Int64 > 2^53 + Float64) in
            // the row-indexed JSON tail instead of coercing or rounding them.
            if idx < max_dynamic_paths
                && let Some((zm, encoded)) = encode_subcolumn(&entries)
            {
                zonemaps.insert(key.clone(), zm);
                subcolumns.insert(key, encoded);
            } else {
                let tail_entries = entries
                    .into_iter()
                    .map(|(r, v)| (r, typed_to_json(&v).to_tagged_internal_string()))
                    .collect();
                tail_map.insert(key, tail_entries);
            }
        }

        let shredded_key_count = subcolumns.len() as u32;
        let shared_tail = encode_tail(&tail_map);

        (
            Self {
                key_bloom,
                zonemaps,
                subcolumns,
                shared_tail,
                total_unique_keys,
                shredded_key_count,
                paths_truncated: global_truncation,
            },
            attr_val_bloom,
            attr_trigram_bloom,
            hydration_keys,
        )
    }

    pub fn may_contain_key(&self, key: &str) -> bool {
        self.paths_truncated || self.key_bloom.may_contain(key.as_bytes())
    }

    fn partial(data: &[u8]) -> bool {
        data.starts_with(SHREDDED_MAGIC_V2) && data.get(11).is_some_and(|b| *b & 0x80 != 0)
    }

    fn incomplete_error() -> DbError {
        DbError::InvalidArgument("partial attribute index requires span row payload".into())
    }

    /// Read ONLY one attribute path across the segment without touching any other attribute!
    pub fn read_attribute(&self, key: &str) -> Result<DecodedAttrColumn> {
        if self.paths_truncated {
            return Err(Self::incomplete_error());
        }
        if !self.may_contain_key(key) {
            return Ok(DecodedAttrColumn::empty());
        }
        if let Some(enc) = self.subcolumns.get(key) {
            return decode_subcolumn(enc);
        }
        // Fallback to shared overflow tail
        decode_tail_key(&self.shared_tail, key)
    }

    /// Check per-attribute numeric zonemap to prune entire segments before decoding.
    pub fn may_match_num_gt(&self, key: &str, threshold: f64) -> bool {
        if self.paths_truncated {
            return true;
        }
        if !self.may_contain_key(key) {
            return false;
        }
        if let Some(zm) = self.zonemaps.get(key)
            && let Some(mx) = zm.max_num {
                return mx > threshold;
            }
        true
    }

    /// Direct-seek `SA02` format: compact header + key directory (`rel_offset`, `len`) followed by
    /// contiguous subcolumn payloads + `shared_tail`, so reading 1 key skips the other 2,047!
    pub fn encode(&self) -> Vec<u8> {
        let mut dir_buf = Vec::with_capacity(self.subcolumns.len() * 36);
        let mut payload_buf = Vec::new();
        varint::encode_u64(self.subcolumns.len() as u64, &mut dir_buf);
        for (k, bytes) in &self.subcolumns {
            let zm = &self.zonemaps[k];
            let rel_off = payload_buf.len() as u64;
            payload_buf.extend_from_slice(bytes);
            varint::encode_u64(k.len() as u64, &mut dir_buf);
            dir_buf.extend_from_slice(k.as_bytes());
            dir_buf.push(zm.col_type as u8);
            dir_buf.extend_from_slice(&zm.non_null_count.to_le_bytes());
            match (zm.min_num, zm.max_num) {
                (Some(lo), Some(hi)) => {
                    dir_buf.push(1);
                    dir_buf.extend_from_slice(&lo.to_le_bytes());
                    dir_buf.extend_from_slice(&hi.to_le_bytes());
                }
                _ => dir_buf.push(0),
            }
            varint::encode_u64(rel_off, &mut dir_buf);
            varint::encode_u64(bytes.len() as u64, &mut dir_buf);
        }

        let bf = self.key_bloom.encode();
        let mut out = Vec::with_capacity(
            32 + bf.len() + dir_buf.len() + payload_buf.len() + self.shared_tail.len(),
        );
        out.extend_from_slice(SHREDDED_MAGIC_V2);
        out.extend_from_slice(&self.total_unique_keys.to_le_bytes());
        let flags = if self.paths_truncated { PARTIAL_PATHS } else { 0 };
        out.extend_from_slice(&(self.shredded_key_count | flags).to_le_bytes());
        varint::encode_u64(bf.len() as u64, &mut out);
        out.extend_from_slice(&bf);
        varint::encode_u64(dir_buf.len() as u64, &mut out);
        out.extend_from_slice(&dir_buf);
        varint::encode_u64(payload_buf.len() as u64, &mut out);
        out.extend_from_slice(&payload_buf);
        varint::encode_u64(self.shared_tail.len() as u64, &mut out);
        out.extend_from_slice(&self.shared_tail);
        out
    }

    /// Zero-amplification direct read of ONLY `keys` from raw `shredded_attrs` section bytes!
    /// Never clones or allocates any of the other 2,047 subcolumns!
    /// Automatically decodes `>= 2` matched subcolumns in parallel (up to 4 threads) when the
    /// `SA02` payload is `>= 64 KiB`.
    pub fn read_attributes_from_bytes(
        data: &[u8],
        keys: &[&str],
    ) -> Result<HashMap<String, DecodedAttrColumn>> {
        Self::read_attributes_from_bytes_parallel(data, keys, false)
    }

    /// Parallel-capable zero-amplification `SA02` subcolumn reader: parses the tiny `SA02`
    /// directory once to collect `(key, subcol_slice)` pairs and decodes `>= 2` subcolumns in
    /// parallel via `std::thread::scope` (capped at 4 workers) whenever `force_parallel` is true
    /// (e.g. `row_count >= 32_768`) or `payload_slice.len() >= 64 KiB`.
    pub fn read_attributes_from_bytes_parallel(
        data: &[u8],
        keys: &[&str],
        force_parallel: bool,
    ) -> Result<HashMap<String, DecodedAttrColumn>> {
        if Self::partial(data) {
            return Err(Self::incomplete_error());
        }
        if keys.is_empty() {
            return Ok(HashMap::new());
        }
        if data.len() < 4 || &data[0..4] != SHREDDED_MAGIC_V2 {
            // Backward-compatible v1 fallback
            let block = Self::decode(data)?;
            let mut out = HashMap::with_capacity(keys.len());
            for &k in keys {
                if block.may_contain_key(k) {
                    out.insert(k.to_string(), block.read_attribute(k)?);
                }
            }
            return Ok(out);
        }
        let mut pos = 4usize;
        if pos + 8 > data.len() {
            return Err(DbError::Corruption("truncated SA02 header".into()));
        }
        pos += 8; // total_unique_keys + shredded_key_count
        let bflen = varint::decode_u64(data, &mut pos)? as usize;
        let bfend = pos
            .checked_add(bflen)
            .ok_or_else(|| DbError::Corruption("SA02 bloom len overflow".into()))?;
        if bfend > data.len() {
            return Err(DbError::Corruption("truncated SA02 bloom".into()));
        }
        let key_bloom = BloomFilter::decode(&data[pos..bfend])?;
        pos = bfend;

        let mut needed: HashSet<&str> = HashSet::with_capacity(keys.len());
        for &k in keys {
            if key_bloom.may_contain(k.as_bytes()) {
                needed.insert(k);
            }
        }
        if needed.is_empty() {
            return Ok(HashMap::new());
        }

        let dir_len = varint::decode_u64(data, &mut pos)? as usize;
        let dir_end = pos
            .checked_add(dir_len)
            .ok_or_else(|| DbError::Corruption("SA02 dir len overflow".into()))?;
        if dir_end > data.len() {
            return Err(DbError::Corruption("truncated SA02 directory".into()));
        }
        let dir_slice = &data[pos..dir_end];
        pos = dir_end;

        let payload_len = varint::decode_u64(data, &mut pos)? as usize;
        let payload_end = pos
            .checked_add(payload_len)
            .ok_or_else(|| DbError::Corruption("SA02 payload len overflow".into()))?;
        if payload_end > data.len() {
            return Err(DbError::Corruption("truncated SA02 payload".into()));
        }
        let payload_slice = &data[pos..payload_end];
        pos = payload_end;

        let tail_len = varint::decode_u64(data, &mut pos)? as usize;
        let tail_end = pos
            .checked_add(tail_len)
            .ok_or_else(|| DbError::Corruption("SA02 tail len overflow".into()))?;
        if tail_end > data.len() {
            return Err(DbError::Corruption("truncated SA02 tail".into()));
        }
        let tail_slice = &data[pos..tail_end];

        // Scan ONLY directory headers once to collect matched `(key, subcol_slice)` jobs!
        let mut out = HashMap::with_capacity(needed.len());
        let mut subcol_jobs: Vec<(&str, &[u8])> = Vec::with_capacity(needed.len());
        let mut dpos = 0usize;
        let sub_count = varint::decode_u64(dir_slice, &mut dpos)? as usize;
        for _ in 0..sub_count {
            let klen = varint::decode_u64(dir_slice, &mut dpos)? as usize;
            let kend = dpos
                .checked_add(klen)
                .ok_or_else(|| DbError::Corruption("SA02 key len overflow".into()))?;
            if kend.checked_add(6).is_none_or(|e| e > dir_slice.len()) {
                return Err(DbError::Corruption("truncated SA02 dir entry".into()));
            }
            let k_str = std::str::from_utf8(&dir_slice[dpos..kend])
                .map_err(|e| DbError::Corruption(e.to_string()))?;
            dpos = kend + 5; // skip col_type (1) + non_null_count (4)
            let has_mm = dir_slice[dpos];
            dpos += 1;
            if has_mm != 0 {
                if dpos.checked_add(16).is_none_or(|e| e > dir_slice.len()) {
                    return Err(DbError::Corruption("truncated SA02 minmax".into()));
                }
                dpos += 16;
            }
            let rel_off = varint::decode_u64(dir_slice, &mut dpos)? as usize;
            let blen = varint::decode_u64(dir_slice, &mut dpos)? as usize;
            if needed.remove(k_str) {
                let bend = rel_off
                    .checked_add(blen)
                    .ok_or_else(|| DbError::Corruption("SA02 subcol slice overflow".into()))?;
                if bend > payload_slice.len() {
                    return Err(DbError::Corruption("SA02 subcol out of bounds".into()));
                }
                subcol_jobs.push((k_str, &payload_slice[rel_off..bend]));
                if needed.is_empty() {
                    break;
                }
            }
        }

        if subcol_jobs.len() >= 2 && (force_parallel || payload_slice.len() >= 64 * 1024) {
            let workers = subcol_jobs.len().min(4);
            let chunk_size = subcol_jobs.len().div_ceil(workers);
            let mut decoded_slots: Vec<Option<Result<(String, DecodedAttrColumn)>>> =
                (0..subcol_jobs.len()).map(|_| None).collect();
            std::thread::scope(|s| {
                let jobs_ref = &subcol_jobs;
                for (ci, out_chunk) in decoded_slots.chunks_mut(chunk_size).enumerate() {
                    let start = ci * chunk_size;
                    s.spawn(move || {
                        for (off, slot) in out_chunk.iter_mut().enumerate() {
                            let (k_str, slice) = jobs_ref[start + off];
                            *slot =
                                Some(decode_subcolumn(slice).map(|col| (k_str.to_string(), col)));
                        }
                    });
                }
            });
            for slot in decoded_slots {
                let (k, col) = slot.expect("parallel SA02 worker populated slot")?;
                out.insert(k, col);
            }
        } else {
            for (k_str, slice) in subcol_jobs {
                out.insert(k_str.to_string(), decode_subcolumn(slice)?);
            }
        }

        for rem_k in needed {
            let col = decode_tail_key(tail_slice, rem_k)?;
            if !col.is_empty() {
                out.insert(rem_k.to_string(), col);
            }
        }
        Ok(out)
    }

    /// Parse ONLY the tiny `SA02` header + Bloom filter + subcolumn byte-range directory from a
    /// section prefix slice (typically `<= 64 KiB`) so Cold S3/GCS queries can Range-GET ONLY the
    /// requested attribute subcolumns (`~2–8 KiB`) instead of downloading the entire multi-MB
    /// `shredded_attrs` section!
    pub fn parse_sa02_remote_dir_from_prefix(
        prefix: &[u8],
        total_section_len: u64,
    ) -> Result<Sa02DirParseResult> {
        if prefix.len() < 12 || &prefix[0..4] != SHREDDED_MAGIC_V2 {
            return Ok(Sa02DirParseResult::NotSa02);
        }
        let mut pos = 12usize;
        let Ok(bflen_u64) = varint::decode_u64(prefix, &mut pos) else {
            return Ok(Sa02DirParseResult::NeedMore((total_section_len as usize).min(256 * 1024)));
        };
        let bflen = bflen_u64 as usize;
        let Some(bfend) = pos.checked_add(bflen) else {
            return Err(DbError::Corruption("SA02 bloom len overflow".into()));
        };
        if (bfend as u64) > total_section_len {
            return Err(DbError::Corruption("SA02 bloom exceeds section len".into()));
        }
        if bfend.saturating_add(10) > prefix.len() {
            let want = bfend
                .saturating_add(64 * 1024)
                .min(usize::try_from(total_section_len).unwrap_or(usize::MAX));
            return Ok(Sa02DirParseResult::NeedMore(want));
        }
        let key_bloom = BloomFilter::decode(&prefix[pos..bfend])?;
        pos = bfend;

        let dir_len = varint::decode_u64(prefix, &mut pos)? as usize;
        let Some(dir_end) = pos.checked_add(dir_len) else {
            return Err(DbError::Corruption("SA02 dir len overflow".into()));
        };
        if (dir_end as u64) > total_section_len {
            return Err(DbError::Corruption("SA02 dir exceeds section len".into()));
        }
        // Need up to 10 bytes past `dir_end` to decode `payload_len` varint!
        let min_needed = dir_end.saturating_add(10).min(total_section_len as usize);
        if prefix.len() < min_needed {
            return Ok(Sa02DirParseResult::NeedMore(min_needed));
        }
        let dir_slice = &prefix[pos..dir_end];
        pos = dir_end;

        let payload_len = varint::decode_u64(prefix, &mut pos)?;
        let payload_base = pos as u64;
        let payload_end = payload_base
            .checked_add(payload_len)
            .ok_or_else(|| DbError::Corruption("SA02 payload end overflow".into()))?;
        if payload_end > total_section_len {
            return Err(DbError::Corruption("SA02 payload exceeds section len".into()));
        }
        let tail_section_off = payload_end;
        let tail_section_len = total_section_len.saturating_sub(payload_end);

        let mut dpos = 0usize;
        let sub_count = varint::decode_u64(dir_slice, &mut dpos)? as usize;
        if sub_count > dir_slice.len() / 9 {
            return Err(DbError::Corruption(format!(
                "SA02 subcolumn count {sub_count} exceeds directory size ({} bytes)",
                dir_slice.len()
            )));
        }
        let mut subcols: HashMap<String, (u64, u64)> =
            HashMap::with_capacity(sub_count.min(16_384));
        for _ in 0..sub_count {
            let klen = varint::decode_u64(dir_slice, &mut dpos)? as usize;
            let kend = dpos
                .checked_add(klen)
                .ok_or_else(|| DbError::Corruption("SA02 key len overflow".into()))?;
            if kend.checked_add(6).is_none_or(|e| e > dir_slice.len()) {
                return Err(DbError::Corruption("truncated SA02 dir entry".into()));
            }
            let k_str = std::str::from_utf8(&dir_slice[dpos..kend])
                .map_err(|e| DbError::Corruption(e.to_string()))?;
            dpos = kend + 5; // col_type(1) + non_null_count(4)
            let has_mm = dir_slice[dpos];
            dpos += 1;
            if has_mm != 0 {
                if dpos.checked_add(16).is_none_or(|e| e > dir_slice.len()) {
                    return Err(DbError::Corruption("truncated SA02 minmax".into()));
                }
                dpos += 16;
            }
            let rel_off = varint::decode_u64(dir_slice, &mut dpos)?;
            let blen = varint::decode_u64(dir_slice, &mut dpos)?;
            let abs_off = payload_base
                .checked_add(rel_off)
                .ok_or_else(|| DbError::Corruption("SA02 subcol offset overflow".into()))?;
            let abs_end = abs_off
                .checked_add(blen)
                .ok_or_else(|| DbError::Corruption("SA02 subcol end overflow".into()))?;
            if abs_end > payload_end {
                return Err(DbError::Corruption("SA02 subcol out of bounds".into()));
            }
            subcols.insert(k_str.to_string(), (abs_off, blen));
        }

        let (subcol_crcs, tail_crc, prefix_crc) = if (prefix.len() as u64) == total_section_len {
            let mut crcs = HashMap::with_capacity(subcols.len());
            for (k, &(off, len)) in &subcols {
                let start = off as usize;
                let end = (off + len) as usize;
                crcs.insert(k.clone(), crc32c(&prefix[start..end]));
            }
            let tc = crc32c(
                &prefix[tail_section_off as usize..(tail_section_off + tail_section_len) as usize],
            );
            let pc = crc32c(&prefix[..payload_base as usize]);
            (Some(crcs), Some(tc), Some(pc))
        } else {
            (None, None, None)
        };

        Ok(Sa02DirParseResult::Parsed(Sa02RemoteDir {
            key_bloom,
            subcols,
            tail_section_off,
            tail_section_len,
            subcol_crcs,
            tail_crc,
            prefix_len: payload_base,
            prefix_crc,
        }))
    }

    /// Decode a single subcolumn byte slice fetched via `Sa02RemoteDir` Range-GET.
    pub fn decode_subcolumn_bytes(data: &[u8]) -> Result<DecodedAttrColumn> {
        decode_subcolumn(data)
    }

    /// Decode one overflow tail attribute key from the raw tail trailer (`[varint tail_len][tail]`).
    pub fn decode_tail_from_prefixed_bytes(tail_prefixed: &[u8], key: &str) -> Result<DecodedAttrColumn> {
        if tail_prefixed.is_empty() {
            return Ok(DecodedAttrColumn::empty());
        }
        let mut pos = 0usize;
        let tlen = varint::decode_u64(tail_prefixed, &mut pos)? as usize;
        let tend = pos
            .checked_add(tlen)
            .ok_or_else(|| DbError::Corruption("SA02 tail len overflow".into()))?;
        if tend > tail_prefixed.len() {
            return Err(DbError::Corruption("truncated SA02 tail section".into()));
        }
        decode_tail_key(&tail_prefixed[pos..tend], key)
    }

    /// Point-read ONLY the sorted `target_rows` for `keys` directly from `SA02` bytes:
    /// uses O(1) FSST `get_one` on high-cardinality string columns (e.g. UUID `__trajectdb_raw_*`)
    /// so `LIMIT 50` queries allocate 50 strings instead of 51,707!
    pub fn read_attributes_at_rows_from_bytes(
        data: &[u8],
        keys: &[&str],
        sorted_target_rows: &[u32],
    ) -> Result<HashMap<String, DecodedAttrColumn>> {
        if Self::partial(data) {
            return Err(Self::incomplete_error());
        }
        if keys.is_empty() || sorted_target_rows.is_empty() {
            return Ok(HashMap::new());
        }
        if data.len() < 4 || &data[0..4] != SHREDDED_MAGIC_V2 {
            return Self::read_attributes_from_bytes(data, keys);
        }
        let mut pos = 4usize;
        if pos + 8 > data.len() {
            return Err(DbError::Corruption("truncated SA02 header".into()));
        }
        pos += 8;
        let bflen = varint::decode_u64(data, &mut pos)? as usize;
        let bfend = pos
            .checked_add(bflen)
            .ok_or_else(|| DbError::Corruption("SA02 bloom len overflow".into()))?;
        if bfend > data.len() {
            return Err(DbError::Corruption("truncated SA02 bloom".into()));
        }
        let key_bloom = BloomFilter::decode(&data[pos..bfend])?;
        pos = bfend;

        let mut needed: HashSet<&str> = HashSet::with_capacity(keys.len());
        for &k in keys {
            if key_bloom.may_contain(k.as_bytes()) {
                needed.insert(k);
            }
        }
        if needed.is_empty() {
            return Ok(HashMap::new());
        }

        let dir_len = varint::decode_u64(data, &mut pos)? as usize;
        let dir_end = pos
            .checked_add(dir_len)
            .ok_or_else(|| DbError::Corruption("SA02 dir len overflow".into()))?;
        if dir_end > data.len() {
            return Err(DbError::Corruption("truncated SA02 directory".into()));
        }
        let dir_slice = &data[pos..dir_end];
        pos = dir_end;

        let payload_len = varint::decode_u64(data, &mut pos)? as usize;
        let payload_end = pos
            .checked_add(payload_len)
            .ok_or_else(|| DbError::Corruption("SA02 payload len overflow".into()))?;
        if payload_end > data.len() {
            return Err(DbError::Corruption("truncated SA02 payload".into()));
        }
        let payload_slice = &data[pos..payload_end];
        pos = payload_end;

        let tail_len = varint::decode_u64(data, &mut pos)? as usize;
        let tail_end = pos
            .checked_add(tail_len)
            .ok_or_else(|| DbError::Corruption("SA02 tail len overflow".into()))?;
        if tail_end > data.len() {
            return Err(DbError::Corruption("truncated SA02 tail".into()));
        }
        let tail_slice = &data[pos..tail_end];

        let mut out = HashMap::with_capacity(needed.len());
        let mut dpos = 0usize;
        let sub_count = varint::decode_u64(dir_slice, &mut dpos)? as usize;
        for _ in 0..sub_count {
            let klen = varint::decode_u64(dir_slice, &mut dpos)? as usize;
            let kend = dpos
                .checked_add(klen)
                .ok_or_else(|| DbError::Corruption("SA02 key len overflow".into()))?;
            if kend.checked_add(6).is_none_or(|e| e > dir_slice.len()) {
                return Err(DbError::Corruption("truncated SA02 dir entry".into()));
            }
            let k_str = std::str::from_utf8(&dir_slice[dpos..kend])
                .map_err(|e| DbError::Corruption(e.to_string()))?;
            dpos = kend + 5;
            let has_mm = dir_slice[dpos];
            dpos += 1;
            if has_mm != 0 {
                if dpos.checked_add(16).is_none_or(|e| e > dir_slice.len()) {
                    return Err(DbError::Corruption("truncated SA02 minmax".into()));
                }
                dpos += 16;
            }
            let rel_off = varint::decode_u64(dir_slice, &mut dpos)? as usize;
            let blen = varint::decode_u64(dir_slice, &mut dpos)? as usize;
            if needed.remove(k_str) {
                let bend = rel_off
                    .checked_add(blen)
                    .ok_or_else(|| DbError::Corruption("SA02 subcol slice overflow".into()))?;
                if bend > payload_slice.len() {
                    return Err(DbError::Corruption("SA02 subcol out of bounds".into()));
                }
                let col = decode_subcolumn_at_rows(&payload_slice[rel_off..bend], sorted_target_rows)?;
                if !col.is_empty() {
                    out.insert(k_str.to_string(), col);
                }
                if needed.is_empty() {
                    break;
                }
            }
        }
        for rem_k in needed {
            let col = decode_tail_key(tail_slice, rem_k)?;
            if !col.is_empty() {
                out.insert(rem_k.to_string(), col);
            }
        }
        Ok(out)
    }

    /// Zero-payload O(1) directory existence check: scans ONLY the `SA02` key directory header
    /// (ZERO string allocations, ZERO column decompression!) to test whether any key in `keys`
    /// exists with `non_null_count > 0`.
    /// - Returns `Ok(Some(true))` if a matching key is found in the shredded directory.
    /// - Returns `Ok(Some(false))` if no matching key is in the directory AND `shared_tail` is empty.
    /// - Returns `Ok(None)` if not found in the directory and a non-empty `shared_tail` must be checked.
    pub fn has_any_key_in_bytes(data: &[u8], keys: &[&str]) -> Result<Option<bool>> {
        if Self::partial(data) {
            return Ok(None);
        }
        if keys.is_empty() {
            return Ok(Some(false));
        }
        if data.len() < 4 || &data[0..4] != SHREDDED_MAGIC_V2 {
            return Ok(None);
        }
        let mut pos = 4usize;
        if pos + 8 > data.len() {
            return Err(DbError::Corruption("truncated SA02 header".into()));
        }
        pos += 8;
        let bflen = varint::decode_u64(data, &mut pos)? as usize;
        pos = pos
            .checked_add(bflen)
            .ok_or_else(|| DbError::Corruption("SA02 bloom overflow".into()))?;
        if pos > data.len() {
            return Err(DbError::Corruption("truncated SA02 bloom".into()));
        }
        let dir_len = varint::decode_u64(data, &mut pos)? as usize;
        let dir_end = pos
            .checked_add(dir_len)
            .ok_or_else(|| DbError::Corruption("SA02 dir overflow".into()))?;
        if dir_end > data.len() {
            return Err(DbError::Corruption("truncated SA02 dir".into()));
        }
        let dir_slice = &data[pos..dir_end];
        pos = dir_end;

        let mut dpos = 0usize;
        let sub_count = varint::decode_u64(dir_slice, &mut dpos)? as usize;
        for _ in 0..sub_count {
            let klen = varint::decode_u64(dir_slice, &mut dpos)? as usize;
            let kend = dpos
                .checked_add(klen)
                .ok_or_else(|| DbError::Corruption("SA02 key len overflow".into()))?;
            if kend.checked_add(6).is_none_or(|e| e > dir_slice.len()) {
                return Err(DbError::Corruption("truncated SA02 dir entry".into()));
            }
            let k_str = std::str::from_utf8(&dir_slice[dpos..kend])
                .map_err(|e| DbError::Corruption(e.to_string()))?;
            let non_null_count =
                u32::from_le_bytes(dir_slice[kend + 1..kend + 5].try_into().unwrap());
            dpos = kend + 5;
            let has_mm = dir_slice[dpos];
            dpos += 1;
            if has_mm != 0 {
                if dpos.checked_add(16).is_none_or(|e| e > dir_slice.len()) {
                    return Err(DbError::Corruption("truncated SA02 minmax".into()));
                }
                dpos += 16;
            }
            let _rel_off = varint::decode_u64(dir_slice, &mut dpos)?;
            let _blen = varint::decode_u64(dir_slice, &mut dpos)?;
            if non_null_count > 0 && keys.contains(&k_str) {
                return Ok(Some(true));
            }
        }

        // Check whether `shared_tail` is empty without decompressing any subcolumn payloads!
        let payload_len = varint::decode_u64(data, &mut pos)? as usize;
        pos = pos
            .checked_add(payload_len)
            .ok_or_else(|| DbError::Corruption("SA02 payload len overflow".into()))?;
        if pos > data.len() {
            return Err(DbError::Corruption("truncated SA02 payload".into()));
        }
        let tail_len = varint::decode_u64(data, &mut pos)? as usize;
        if tail_len == 0 {
            Ok(Some(false))
        } else {
            Ok(None)
        }
    }

    /// Full catalog read: extracts both shredded subcolumn zonemaps and any overflow or
    /// mixed-type keys stored in the shared tail. Returns `(catalog, paths_truncated)`.
    pub fn read_catalog_with_tail_from_bytes(
        data: &[u8],
    ) -> Result<(BTreeMap<String, AttrZoneMap>, bool)> {
        if data.len() < 4 || &data[0..4] != SHREDDED_MAGIC_V2 {
            let block = Self::decode(data)?;
            let mut zonemaps = block.zonemaps;
            if !block.shared_tail.is_empty() {
                merge_tail_catalog(&block.shared_tail, &mut zonemaps)?;
            }
            return Ok((zonemaps, block.paths_truncated));
        }
        let mut pos = 4usize;
        if pos + 8 > data.len() {
            return Err(DbError::Corruption("truncated SA02 header".into()));
        }
        let _total_unique = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        let raw_shredded = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap());
        let paths_truncated = (raw_shredded & PARTIAL_PATHS) != 0;
        pos += 8;
        let bflen = varint::decode_u64(data, &mut pos)? as usize;
        pos = pos
            .checked_add(bflen)
            .ok_or_else(|| DbError::Corruption("SA02 bloom overflow".into()))?;
        if pos > data.len() {
            return Err(DbError::Corruption("truncated SA02 bloom".into()));
        }
        let dir_len = varint::decode_u64(data, &mut pos)? as usize;
        let dir_end = pos
            .checked_add(dir_len)
            .ok_or_else(|| DbError::Corruption("SA02 dir overflow".into()))?;
        if dir_end > data.len() {
            return Err(DbError::Corruption("truncated SA02 dir".into()));
        }
        let mut zonemaps = parse_sa02_catalog_dir(&data[pos..dir_end])?;
        pos = dir_end;
        if pos < data.len() {
            let payload_len = varint::decode_u64(data, &mut pos)? as usize;
            pos = pos
                .checked_add(payload_len)
                .ok_or_else(|| DbError::Corruption("SA02 payload len overflow".into()))?;
            if pos > data.len() {
                return Err(DbError::Corruption("truncated SA02 payload".into()));
            }
            if pos < data.len() {
                let tail_len = varint::decode_u64(data, &mut pos)? as usize;
                let tail_end = pos
                    .checked_add(tail_len)
                    .ok_or_else(|| DbError::Corruption("SA02 tail len overflow".into()))?;
                if tail_end > data.len() {
                    return Err(DbError::Corruption("truncated SA02 tail".into()));
                }
                if tail_len > 0 {
                    merge_tail_catalog(&data[pos..tail_end], &mut zonemaps)?;
                }
            }
        }
        Ok((zonemaps, paths_truncated))
    }

    /// Zero-payload catalog read: extracts ONLY attribute key names + types + min/max zonemaps!
    pub fn read_catalog_from_bytes(data: &[u8]) -> Result<BTreeMap<String, AttrZoneMap>> {
        if data.len() < 4 || &data[0..4] != SHREDDED_MAGIC_V2 {
            return Ok(Self::decode(data)?.zonemaps);
        }
        let mut pos = 4usize;
        if pos + 8 > data.len() {
            return Err(DbError::Corruption("truncated SA02 header".into()));
        }
        pos += 8;
        let bflen = varint::decode_u64(data, &mut pos)? as usize;
        pos = pos
            .checked_add(bflen)
            .ok_or_else(|| DbError::Corruption("SA02 bloom overflow".into()))?;
        if pos > data.len() {
            return Err(DbError::Corruption("truncated SA02 bloom".into()));
        }
        let dir_len = varint::decode_u64(data, &mut pos)? as usize;
        let dir_end = pos
            .checked_add(dir_len)
            .ok_or_else(|| DbError::Corruption("SA02 dir overflow".into()))?;
        if dir_end > data.len() {
            return Err(DbError::Corruption("truncated SA02 dir".into()));
        }
        parse_sa02_catalog_dir(&data[pos..dir_end])
    }

    /// Global "Search ALL Attributes" bitmask evaluator: matches any row `r` where ANY attribute
    /// (key name OR shredded/tail value!) contains `needle_low` (case-insensitive substring!).
    /// Streams directly over `SA02` directory/payload slices one column at a time (zero upfront clone!).
    pub fn eval_any_attr_contains_from_bytes(
        data: &[u8],
        needle_low: &str,
        n: usize,
        mask: &mut [u64],
    ) -> Result<()> {
        if Self::partial(data) {
            return Err(Self::incomplete_error());
        }
        let is_ascii = needle_low.is_ascii();
        let fsst_like_pat: Option<String> =
            if is_ascii && !needle_low.bytes().any(|b| b.is_ascii_uppercase()) {
                Some(escape_like_contains_pattern(needle_low))
            } else {
                None
            };
        let matcher = |s: &str| {
            if is_ascii && s.is_ascii() {
                s.to_ascii_lowercase().contains(needle_low)
            } else {
                s.to_lowercase().contains(needle_low)
            }
        };

        if data.len() >= 4 && &data[0..4] == SHREDDED_MAGIC_V2 {
            let mut pos = 4usize;
            if pos + 8 > data.len() {
                return Err(DbError::Corruption("truncated SA02 header".into()));
            }
            pos += 8; // total_unique_keys + shredded_key_count
            let bflen = varint::decode_u64(data, &mut pos)? as usize;
            let bfend = pos
                .checked_add(bflen)
                .ok_or_else(|| DbError::Corruption("SA02 bloom len overflow".into()))?;
            if bfend > data.len() {
                return Err(DbError::Corruption("truncated SA02 bloom".into()));
            }
            pos = bfend;

            let dir_len = varint::decode_u64(data, &mut pos)? as usize;
            let dir_end = pos
                .checked_add(dir_len)
                .ok_or_else(|| DbError::Corruption("SA02 dir len overflow".into()))?;
            if dir_end > data.len() {
                return Err(DbError::Corruption("truncated SA02 directory".into()));
            }
            let dir_slice = &data[pos..dir_end];
            pos = dir_end;

            let payload_len = varint::decode_u64(data, &mut pos)? as usize;
            let payload_end = pos
                .checked_add(payload_len)
                .ok_or_else(|| DbError::Corruption("SA02 payload len overflow".into()))?;
            if payload_end > data.len() {
                return Err(DbError::Corruption("truncated SA02 payload".into()));
            }
            let payload_slice = &data[pos..payload_end];
            pos = payload_end;

            let tail_len = varint::decode_u64(data, &mut pos)? as usize;
            let tail_end = pos
                .checked_add(tail_len)
                .ok_or_else(|| DbError::Corruption("SA02 tail len overflow".into()))?;
            if tail_end > data.len() {
                return Err(DbError::Corruption("truncated SA02 tail".into()));
            }
            let tail_slice = &data[pos..tail_end];

            let mut dpos = 0usize;
            let sub_count = varint::decode_u64(dir_slice, &mut dpos)? as usize;
            let mut total_scanned = 0usize;
            for _ in 0..sub_count {
                let klen = varint::decode_u64(dir_slice, &mut dpos)? as usize;
                let kend = dpos
                    .checked_add(klen)
                    .ok_or_else(|| DbError::Corruption("SA02 key len overflow".into()))?;
                if kend.checked_add(6).is_none_or(|e| e > dir_slice.len()) {
                    return Err(DbError::Corruption("truncated SA02 dir entry".into()));
                }
                let k_str = std::str::from_utf8(&dir_slice[dpos..kend])
                    .map_err(|e| DbError::Corruption(e.to_string()))?;
                dpos = kend + 5; // skip col_type (1) + non_null_count (4)
                let has_mm = dir_slice[dpos];
                dpos += 1;
                if has_mm != 0 {
                    if dpos.checked_add(16).is_none_or(|e| e > dir_slice.len()) {
                        return Err(DbError::Corruption("truncated SA02 minmax".into()));
                    }
                    dpos += 16;
                }
                let rel_off = varint::decode_u64(dir_slice, &mut dpos)? as usize;
                let blen = varint::decode_u64(dir_slice, &mut dpos)? as usize;
                let bend = rel_off
                    .checked_add(blen)
                    .ok_or_else(|| DbError::Corruption("SA02 subcol slice overflow".into()))?;
                if bend > payload_slice.len() {
                    return Err(DbError::Corruption("SA02 subcol out of bounds".into()));
                }
                total_scanned = total_scanned
                    .checked_add(blen)
                    .ok_or_else(|| DbError::Corruption("SA02 cumulative subcol overflow".into()))?;
                if total_scanned > payload_slice.len() {
                    return Err(DbError::Corruption(
                        "SA02 overlapping subcolumn slices exceed payload size".into(),
                    ));
                }
                let col = decode_subcolumn(&payload_slice[rel_off..bend])?;
                if matcher(k_str) {
                    col.eval_is_null_mask(true, n, mask);
                } else if matches!(col.repr, DecodedAttrColRepr::FsstStr { .. })
                    && let Some(ref pat) = fsst_like_pat
                {
                    col.eval_str_like_pattern_mask(pat, true, false, None, n, mask);
                } else {
                    col.eval_str_like_mask(&matcher, n, mask);
                }
            }
            if !tail_slice.is_empty() {
                eval_tail_any_contains(tail_slice, needle_low, n, mask)?;
            }
            return Ok(());
        }

        // Legacy v1 format fallback
        let block = Self::decode(data)?;
        for (key, bytes) in &block.subcolumns {
            let col = decode_subcolumn(bytes)?;
            if matcher(key) {
                col.eval_is_null_mask(true, n, mask);
            } else if matches!(col.repr, DecodedAttrColRepr::FsstStr { .. })
                && let Some(ref pat) = fsst_like_pat
            {
                col.eval_str_like_pattern_mask(pat, true, false, None, n, mask);
            } else {
                col.eval_str_like_mask(&matcher, n, mask);
            }
        }
        if !block.shared_tail.is_empty() {
            eval_tail_any_contains(&block.shared_tail, needle_low, n, mask)?;
        }
        Ok(())
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.len() >= 4 && &data[0..4] == SHREDDED_MAGIC_V2 {
            let mut pos = 4usize;
            if pos + 8 > data.len() {
                return Err(DbError::Corruption("truncated SA02 header".into()));
            }
            let total_unique_keys = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
            pos += 4;
            let shredded_key_count = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
            pos += 4;
            let bflen = varint::decode_u64(data, &mut pos)? as usize;
            let bfend = pos
                .checked_add(bflen)
                .ok_or_else(|| DbError::Corruption("SA02 bloom overflow".into()))?;
            if bfend > data.len() {
                return Err(DbError::Corruption("truncated SA02 bloom".into()));
            }
            let key_bloom = BloomFilter::decode(&data[pos..bfend])?;
            pos = bfend;

            let dir_len = varint::decode_u64(data, &mut pos)? as usize;
            let dir_end = pos
                .checked_add(dir_len)
                .ok_or_else(|| DbError::Corruption("SA02 dir overflow".into()))?;
            if dir_end > data.len() {
                return Err(DbError::Corruption("truncated SA02 dir".into()));
            }
            let dir_slice = &data[pos..dir_end];
            pos = dir_end;

            let payload_len = varint::decode_u64(data, &mut pos)? as usize;
            let payload_end = pos
                .checked_add(payload_len)
                .ok_or_else(|| DbError::Corruption("SA02 payload overflow".into()))?;
            if payload_end > data.len() {
                return Err(DbError::Corruption("truncated SA02 payload".into()));
            }
            let payload_slice = &data[pos..payload_end];
            pos = payload_end;

            let tail_len = varint::decode_u64(data, &mut pos)? as usize;
            let tail_end = pos
                .checked_add(tail_len)
                .ok_or_else(|| DbError::Corruption("SA02 tail overflow".into()))?;
            if tail_end > data.len() {
                return Err(DbError::Corruption("truncated SA02 tail".into()));
            }
            let shared_tail = data[pos..tail_end].to_vec();

            let mut dpos = 0usize;
            let sub_count = varint::decode_u64(dir_slice, &mut dpos)? as usize;
            let mut zonemaps = BTreeMap::new();
            let mut subcolumns = BTreeMap::new();
            let mut total_cloned = 0usize;
            for _ in 0..sub_count {
                let klen = varint::decode_u64(dir_slice, &mut dpos)? as usize;
                let kend = dpos
                    .checked_add(klen)
                    .ok_or_else(|| DbError::Corruption("SA02 key overflow".into()))?;
                if kend.checked_add(6).is_none_or(|e| e > dir_slice.len()) {
                    return Err(DbError::Corruption("truncated SA02 dir entry".into()));
                }
                let key = String::from_utf8(dir_slice[dpos..kend].to_vec())
                    .map_err(|e| DbError::Corruption(e.to_string()))?;
                dpos = kend;
                let col_type = AttrColType::from_u8(dir_slice[dpos])?;
                dpos += 1;
                let non_null_count =
                    u32::from_le_bytes(dir_slice[dpos..dpos + 4].try_into().unwrap());
                dpos += 4;
                let has_mm = dir_slice[dpos];
                dpos += 1;
                let (min_num, max_num) = if has_mm != 0 {
                    if dpos.checked_add(16).is_none_or(|e| e > dir_slice.len()) {
                        return Err(DbError::Corruption("truncated SA02 minmax".into()));
                    }
                    let lo = f64::from_le_bytes(dir_slice[dpos..dpos + 8].try_into().unwrap());
                    dpos += 8;
                    let hi = f64::from_le_bytes(dir_slice[dpos..dpos + 8].try_into().unwrap());
                    dpos += 8;
                    (Some(lo), Some(hi))
                } else {
                    (None, None)
                };
                let rel_off = varint::decode_u64(dir_slice, &mut dpos)? as usize;
                let blen = varint::decode_u64(dir_slice, &mut dpos)? as usize;
                let bend = rel_off
                    .checked_add(blen)
                    .ok_or_else(|| DbError::Corruption("SA02 subcol overflow".into()))?;
                if bend > payload_slice.len() {
                    return Err(DbError::Corruption("SA02 subcol out of bounds".into()));
                }
                total_cloned = total_cloned
                    .checked_add(blen)
                    .ok_or_else(|| DbError::Corruption("SA02 cumulative subcol overflow".into()))?;
                if total_cloned > payload_slice.len() {
                    return Err(DbError::Corruption(
                        "SA02 overlapping subcolumn slices exceed payload size".into(),
                    ));
                }
                zonemaps.insert(
                    key.clone(),
                    AttrZoneMap {
                        col_type,
                        non_null_count,
                        min_num,
                        max_num,
                    },
                );
                subcolumns.insert(key, payload_slice[rel_off..bend].to_vec());
            }
            return Ok(Self {
                key_bloom,
                zonemaps,
                subcolumns,
                shared_tail,
                total_unique_keys,
                shredded_key_count: shredded_key_count & !PARTIAL_PATHS,
                paths_truncated: shredded_key_count & PARTIAL_PATHS != 0,
            });
        }

        // Legacy v1 format decode (100% backward compatible!)
        let mut pos = 0usize;
        if data.len() < 8 {
            return Err(DbError::Corruption("truncated ShreddedAttrBlock".into()));
        }
        let total_unique_keys = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let shredded_key_count = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let bflen = varint::decode_u64(data, &mut pos)? as usize;
        let bfend = pos
            .checked_add(bflen)
            .ok_or_else(|| DbError::Corruption("attr bloom len overflow".into()))?;
        if bfend > data.len() {
            return Err(DbError::Corruption("truncated attr bloom".into()));
        }
        let key_bloom = BloomFilter::decode(&data[pos..bfend])?;
        pos = bfend;

        let sub_count = varint::decode_u64(data, &mut pos)? as usize;
        let mut zonemaps = BTreeMap::new();
        let mut subcolumns = BTreeMap::new();
        for _ in 0..sub_count {
            let klen = varint::decode_u64(data, &mut pos)? as usize;
            let kend = pos
                .checked_add(klen)
                .ok_or_else(|| DbError::Corruption("attr subcolumn key len overflow".into()))?;
            if kend.checked_add(6).is_none_or(|e| e > data.len()) {
                return Err(DbError::Corruption("truncated attr subcolumn header".into()));
            }
            let key = String::from_utf8(data[pos..kend].to_vec())
                .map_err(|e| DbError::Corruption(e.to_string()))?;
            pos = kend;
            let col_type = AttrColType::from_u8(data[pos])?;
            pos += 1;
            let non_null_count = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
            pos += 4;
            let has_mm = data[pos];
            pos += 1;
            let (min_num, max_num) = if has_mm != 0 {
                if pos.checked_add(16).is_none_or(|e| e > data.len()) {
                    return Err(DbError::Corruption("truncated attr zonemap minmax".into()));
                }
                let lo = f64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
                pos += 8;
                let hi = f64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
                pos += 8;
                (Some(lo), Some(hi))
            } else {
                (None, None)
            };
            let blen = varint::decode_u64(data, &mut pos)? as usize;
            let bend = pos
                .checked_add(blen)
                .ok_or_else(|| DbError::Corruption("attr subcolumn body len overflow".into()))?;
            if bend > data.len() {
                return Err(DbError::Corruption("truncated attr subcolumn body".into()));
            }
            let bytes = data[pos..bend].to_vec();
            pos = bend;
            zonemaps.insert(
                key.clone(),
                AttrZoneMap {
                    col_type,
                    non_null_count,
                    min_num,
                    max_num,
                },
            );
            subcolumns.insert(key, bytes);
        }

        let tlen = varint::decode_u64(data, &mut pos)? as usize;
        let tend = pos
            .checked_add(tlen)
            .ok_or_else(|| DbError::Corruption("attr shared tail len overflow".into()))?;
        if tend > data.len() {
            return Err(DbError::Corruption("truncated attr shared tail".into()));
        }
        let shared_tail = data[pos..tend].to_vec();
        Ok(Self {
            key_bloom,
            zonemaps,
            subcolumns,
            shared_tail,
            total_unique_keys,
            shredded_key_count,
            paths_truncated: false,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn flatten_typed(
    prefix: &str,
    val: &JsonValue,
    row_id: u32,
    depth: usize,
    emitted: &mut usize,
    global_truncation: &mut bool,
    unindexed_val_keys: &mut BTreeSet<String>,
    out: &mut HashMap<String, Vec<(u32, TypedVal)>>,
) {
    if *emitted >= MAX_ATTR_KEYS_PER_SPAN {
        *global_truncation = true;
        return;
    }
    // BTreeMap visits the parent before its literal dotted sibling. Use
    // the last value at this path, including an explicit null.
    let scalar = match val {
        JsonValue::Null => None,
        JsonValue::Int(i) => Some(TypedVal::Int(*i)),
        JsonValue::UInt(u) => Some(TypedVal::Str(u.to_string())),
        JsonValue::Float(f) => Some(TypedVal::Float(*f)),
        JsonValue::Bool(b) => Some(TypedVal::Bool(*b)),
        JsonValue::String(s) => {
            if s.starts_with(crate::engine::ATTR_CDC_STR_PREFIX)
                || s.starts_with(crate::engine::ATTR_CDC_JSON_PREFIX)
            {
                unindexed_val_keys.insert(prefix.to_ascii_lowercase());
            }
            Some(TypedVal::Str(s.clone()))
        }
        JsonValue::Object(map) => {
            unindexed_val_keys.insert(prefix.to_ascii_lowercase());
            if depth >= MAX_ATTR_NESTING_DEPTH {
                if val.contains_non_finite_float() {
                    Some(TypedVal::Json(val.clone()))
                } else {
                    Some(TypedVal::Str(val.to_canonical_string()))
                }
            } else {
                for (k, v) in map {
                    if *emitted >= MAX_ATTR_KEYS_PER_SPAN {
                        *global_truncation = true;
                        break;
                    }
                    flatten_typed(
                        &format!("{prefix}.{k}"),
                        v,
                        row_id,
                        depth + 1,
                        emitted,
                        global_truncation,
                        unindexed_val_keys,
                        out,
                    );
                }
                None
            }
        }
        JsonValue::Array(_) => {
            unindexed_val_keys.insert(prefix.to_ascii_lowercase());
            if val.contains_non_finite_float() {
                Some(TypedVal::Json(val.clone()))
            } else {
                Some(TypedVal::Str(val.to_canonical_string()))
            }
        }
    };
    if let Some(value) = scalar {
        let entries = out.entry(prefix.to_string()).or_default();
        if let Some((id, previous)) = entries.last_mut() && *id == row_id {
            *previous = value;
        } else {
            entries.push((row_id, value));
            *emitted += 1;
        }
    } else if let Some(entries) = out.get_mut(prefix)
        && entries.last().is_some_and(|(id, _)| *id == row_id)
    {
        entries.pop();
        *emitted -= 1;
        if entries.is_empty() {
            out.remove(prefix);
        }
    }
}

fn escape_like_contains_pattern(needle: &str) -> String {
    if needle.is_empty() {
        return "%".to_string();
    }
    let mut out = String::with_capacity(needle.len() + 4);
    out.push('%');
    for ch in needle.chars() {
        if matches!(ch, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('%');
    out
}

fn typed_to_json(v: &TypedVal) -> JsonValue {
    match v {
        TypedVal::Int(i) => JsonValue::Int(*i),
        TypedVal::Float(f) => JsonValue::Float(*f),
        TypedVal::Bool(b) => JsonValue::Bool(*b),
        TypedVal::Str(s) => JsonValue::String(s.clone()),
        TypedVal::Json(j) => j.clone(),
    }
}

fn encode_subcolumn(entries: &[(u32, TypedVal)]) -> Option<(AttrZoneMap, Vec<u8>)> {
    let (_, first) = entries.first()?;
    let kind = std::mem::discriminant(first);
    if entries.iter().any(|(_, v)| std::mem::discriminant(v) != kind) {
        return None;
    }
    let col_type = match first {
        TypedVal::Int(_) => AttrColType::Int64,
        TypedVal::Float(_) => AttrColType::Float64,
        TypedVal::Bool(_) => AttrColType::Bool,
        TypedVal::Str(_) => AttrColType::String,
        TypedVal::Json(_) => return None,
    };

    let row_ids: Vec<u64> = entries.iter().map(|(r, _)| *r as u64).collect();
    let enc_rows = encode_u64_column_fast(&row_ids);

    let mut min_num: Option<f64> = None;
    let mut max_num: Option<f64> = None;

    let enc_vals = match col_type {
        AttrColType::Int64 => {
            let vals: Vec<i64> = entries
                .iter()
                .map(|(_, v)| match v {
                    TypedVal::Int(i) => {
                        let f = *i as f64;
                        min_num = Some(min_num.map_or(f, |m| m.min(f)));
                        max_num = Some(max_num.map_or(f, |m| m.max(f)));
                        *i
                    }
                    _ => unreachable!("single type checked above"),
                })
                .collect();
            encode_i64_column_with_profile(&vals, CompressionProfile::Fast)
        }
        AttrColType::Float64 => {
            let mut all_finite = true;
            let vals: Vec<f64> = entries
                .iter()
                .map(|(_, v)| {
                    let f = match v {
                        TypedVal::Float(f) => *f,
                        _ => unreachable!("single type checked above"),
                    };
                    if f.is_finite() {
                        min_num = Some(min_num.map_or(f, |m| m.min(f)));
                        max_num = Some(max_num.map_or(f, |m| m.max(f)));
                    } else {
                        all_finite = false;
                    }
                    f
                })
                .collect();
            if !all_finite {
                min_num = None;
                max_num = None;
            }
            encode_f64_column_with_profile(&vals, CompressionProfile::Fast)
        }
        AttrColType::Bool => {
            let vals: Vec<i64> = entries
                .iter()
                .map(|(_, v)| match v {
                    TypedVal::Bool(b) => i64::from(*b),
                    _ => unreachable!("single type checked above"),
                })
                .collect();
            encode_i64_column_with_profile(&vals, CompressionProfile::Fast)
        }
        AttrColType::String => {
            let vals: Vec<String> = entries
                .iter()
                .map(|(_, v)| match v {
                    TypedVal::Str(s) => s.clone(),
                    _ => unreachable!("single type checked above"),
                })
                .collect();
            encode_string_column_fast_fsst(&vals)
        }
    };

    let mut out = Vec::with_capacity(1 + 8 + enc_rows.len() + enc_vals.len());
    out.push(col_type as u8);
    varint::encode_u64(enc_rows.len() as u64, &mut out);
    out.extend_from_slice(&enc_rows);
    varint::encode_u64(enc_vals.len() as u64, &mut out);
    out.extend_from_slice(&enc_vals);

    Some((
        AttrZoneMap {
            col_type,
            non_null_count: entries.len() as u32,
            min_num,
            max_num,
        },
        out,
    ))
}

fn decode_subcolumn(data: &[u8]) -> Result<DecodedAttrColumn> {
    if data.is_empty() {
        return Ok(DecodedAttrColumn::empty());
    }
    let col_type = AttrColType::from_u8(data[0])?;
    let mut pos = 1usize;
    let rlen = varint::decode_u64(data, &mut pos)? as usize;
    let rend = pos
        .checked_add(rlen)
        .ok_or_else(|| DbError::Corruption("subcol rows length overflow".into()))?;
    if rend > data.len() {
        return Err(DbError::Corruption("truncated subcol rows".into()));
    }
    let row_ids: Vec<u32> = decode_u64_column(&data[pos..rend])?
        .into_iter()
        .map(|r| r as u32)
        .collect();
    pos = rend;
    let vlen = varint::decode_u64(data, &mut pos)? as usize;
    let vend = pos
        .checked_add(vlen)
        .ok_or_else(|| DbError::Corruption("subcol vals length overflow".into()))?;
    if vend > data.len() {
        return Err(DbError::Corruption("truncated subcol vals".into()));
    }
    let vbytes = &data[pos..vend];
    if row_ids.is_empty() {
        return Ok(DecodedAttrColumn::empty());
    }
    if !row_ids.windows(2).all(|w| w[0] < w[1]) {
        if !row_ids.is_sorted() {
            return Err(DbError::Corruption("descending subcol row_ids".into()));
        }
        // Earlier writers emitted both nested and literal dotted keys.
        // Reconstruct the sparse map in storage order so the literal wins.
        let values: Vec<JsonValue> = match col_type {
            AttrColType::Int64 => decode_i64_column(vbytes)?.into_iter().map(JsonValue::Int).collect(),
            AttrColType::Float64 => decode_f64_column(vbytes)?.into_iter().map(JsonValue::Float).collect(),
            AttrColType::Bool => decode_i64_column(vbytes)?.into_iter().map(|v| JsonValue::Bool(v != 0)).collect(),
            AttrColType::String => crate::codec::columnar::decode_string_column(vbytes)?
                .into_iter().map(JsonValue::String).collect(),
        };
        if values.len() != row_ids.len() {
            return Err(DbError::Corruption("subcol value count mismatch".into()));
        }
        return Ok(DecodedAttrColumn::from_map(row_ids.into_iter().zip(values).collect()));
    }

    let repr = match col_type {
        AttrColType::Int64 => {
            let vals = decode_i64_column(vbytes)?;
            if vals.len() != row_ids.len() {
                return Err(DbError::Corruption("subcol i64 length mismatch".into()));
            }
            DecodedAttrColRepr::Ints { row_ids, vals }
        }
        AttrColType::Float64 => {
            let vals = decode_f64_column(vbytes)?;
            if vals.len() != row_ids.len() {
                return Err(DbError::Corruption("subcol f64 length mismatch".into()));
            }
            DecodedAttrColRepr::Floats { row_ids, vals }
        }
        AttrColType::Bool => {
            let vals: Vec<bool> = decode_i64_column(vbytes)?
                .into_iter()
                .map(|v| v != 0)
                .collect();
            if vals.len() != row_ids.len() {
                return Err(DbError::Corruption("subcol bool length mismatch".into()));
            }
            DecodedAttrColRepr::Bools { row_ids, vals }
        }
        AttrColType::String => match decode_string_column_dict(vbytes)? {
            DecodedStringCol::Dict { dict, ids } => {
                if ids.len() != row_ids.len() {
                    return Err(DbError::Corruption("subcol dict str length mismatch".into()));
                }
                DecodedAttrColRepr::DictStr {
                    row_ids,
                    dict,
                    val_ids: ids,
                }
            }
            DecodedStringCol::DictRle {
                dict,
                run_ids,
                run_ends,
                len,
            } => {
                if len != row_ids.len() {
                    return Err(DbError::Corruption("subcol rle dict str length mismatch".into()));
                }
                DecodedAttrColRepr::DictStrRle {
                    row_ids,
                    dict,
                    run_ids,
                    run_ends,
                }
            }
            DecodedStringCol::Fsst(col) => {
                if col.len() != row_ids.len() {
                    return Err(DbError::Corruption("subcol fsst str length mismatch".into()));
                }
                DecodedAttrColRepr::FsstStr { row_ids, col }
            }
            DecodedStringCol::Direct(vals) => {
                if vals.len() != row_ids.len() {
                    return Err(DbError::Corruption("subcol direct str length mismatch".into()));
                }
                DecodedAttrColRepr::DirectStr { row_ids, vals }
            }
        },
    };
    Ok(DecodedAttrColumn { repr })
}

fn decode_subcolumn_at_rows(data: &[u8], sorted_target_rows: &[u32]) -> Result<DecodedAttrColumn> {
    if data.is_empty() || sorted_target_rows.is_empty() {
        return Ok(DecodedAttrColumn::empty());
    }
    let col_type = AttrColType::from_u8(data[0])?;
    if !matches!(col_type, AttrColType::String) {
        return decode_subcolumn(data);
    }
    let mut pos = 1usize;
    let rlen = varint::decode_u64(data, &mut pos)? as usize;
    let rend = pos
        .checked_add(rlen)
        .ok_or_else(|| DbError::Corruption("subcol rows length overflow".into()))?;
    if rend > data.len() {
        return Err(DbError::Corruption("truncated subcol rows".into()));
    }
    let row_ids: Vec<u32> = decode_u64_column(&data[pos..rend])?
        .into_iter()
        .map(|r| r as u32)
        .collect();
    pos = rend;
    let vlen = varint::decode_u64(data, &mut pos)? as usize;
    let vend = pos
        .checked_add(vlen)
        .ok_or_else(|| DbError::Corruption("subcol vals length overflow".into()))?;
    if vend > data.len() {
        return Err(DbError::Corruption("truncated subcol vals".into()));
    }
    let vbytes = &data[pos..vend];
    if row_ids.is_empty() {
        return Ok(DecodedAttrColumn::empty());
    }
    if !row_ids.is_sorted() {
        return Err(DbError::Corruption("descending subcol row_ids".into()));
    }

    // Intersect sorted `row_ids` with sorted `sorted_target_rows` to find exact local indices.
    let mut matched_rows: Vec<u32> = Vec::with_capacity(sorted_target_rows.len());
    let mut local_indices: Vec<usize> = Vec::with_capacity(sorted_target_rows.len());
    let mut lo = 0usize;
    for &tr in sorted_target_rows {
        if lo >= row_ids.len() {
            break;
        }
        // Select the last equal id on pre segments.
        let end = lo + row_ids[lo..].partition_point(|&id| id <= tr);
        if end > lo && row_ids[end - 1] == tr {
            matched_rows.push(tr);
            local_indices.push(end - 1);
        }
        lo = end;
    }
    if matched_rows.is_empty() {
        return Ok(DecodedAttrColumn::empty());
    }
    let vals = decode_string_column_at_indices(vbytes, &local_indices)?;
    Ok(DecodedAttrColumn {
        repr: DecodedAttrColRepr::DirectStr {
            row_ids: matched_rows,
            vals,
        },
    })
}

#[inline]
fn tail_bucket_for_key(key: &str) -> usize {
    let h = crate::crypto::blake3::hash(key.as_bytes());
    (h[0] as usize) & (TAIL_BUCKETS_V2 - 1)
}

fn encode_tail_bucket_raw(entries: &[(&str, &Vec<(u32, String)>)]) -> Vec<u8> {
    let mut raw = Vec::new();
    varint::encode_u64(entries.len() as u64, &mut raw);
    for (k, rows) in entries {
        varint::encode_u64(k.len() as u64, &mut raw);
        raw.extend_from_slice(k.as_bytes());
        varint::encode_u64(rows.len() as u64, &mut raw);
        for (r, js) in *rows {
            varint::encode_u64(*r as u64, &mut raw);
            varint::encode_u64(js.len() as u64, &mut raw);
            raw.extend_from_slice(js.as_bytes());
        }
    }
    lz4::compress(&raw)
}

/// 64-Way BLAKE3-Hashed Striped Overflow Store (`TB64`):
/// Even when 100,000+ unique customer attribute keys overflow `max_dynamic_paths` inside a mixed
/// segment, querying ONE key jumps in O(1) to `blake3(key) & 63` and decompresses ONLY 1/64th!
type TailBucketEntries<'a> = Vec<(&'a str, &'a Vec<(u32, String)>)>;

fn encode_tail(tail: &BTreeMap<String, Vec<(u32, String)>>) -> Vec<u8> {
    if tail.is_empty() {
        return Vec::new();
    }
    let mut buckets: Vec<TailBucketEntries<'_>> = vec![Vec::new(); TAIL_BUCKETS_V2];
    for (k, rows) in tail {
        buckets[tail_bucket_for_key(k)].push((k.as_str(), rows));
    }
    let mut comp_buckets: Vec<Vec<u8>> = Vec::with_capacity(TAIL_BUCKETS_V2);
    for b in &buckets {
        if b.is_empty() {
            comp_buckets.push(Vec::new());
        } else {
            comp_buckets.push(encode_tail_bucket_raw(b));
        }
    }
    // Header: magic(4) + 64 * (off: u32, len: u32) = 516 bytes, followed by compressed micro-buckets
    let header_len = 4 + TAIL_BUCKETS_V2 * 8;
    let total_payload: usize = comp_buckets.iter().map(|b| b.len()).sum();
    let mut out = Vec::with_capacity(header_len + total_payload);
    out.extend_from_slice(TAIL_MAGIC_V2);
    let mut cur_off = header_len as u32;
    for b in &comp_buckets {
        let len = b.len() as u32;
        if len == 0 {
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
        } else {
            out.extend_from_slice(&cur_off.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            cur_off = cur_off.saturating_add(len);
        }
    }
    for b in comp_buckets {
        out.extend_from_slice(&b);
    }
    out
}

fn decode_tail_bucket_slice(comp: &[u8], target_key: &str) -> Result<DecodedAttrColumn> {
    if comp.is_empty() {
        return Ok(DecodedAttrColumn::empty());
    }
    let raw = lz4::decompress(comp)?;
    let mut pos = 0usize;
    let n = varint::decode_u64(&raw, &mut pos)? as usize;
    let mut map = HashMap::new();
    for _ in 0..n {
        let klen = varint::decode_u64(&raw, &mut pos)? as usize;
        let kend = pos
            .checked_add(klen)
            .ok_or_else(|| DbError::Corruption("overflow key length wrap".into()))?;
        if kend > raw.len() {
            return Err(DbError::Corruption("truncated overflow key".into()));
        }
        let k = std::str::from_utf8(&raw[pos..kend])
            .map_err(|e| DbError::Corruption(e.to_string()))?;
        pos = kend;
        let rcnt = varint::decode_u64(&raw, &mut pos)? as usize;
        if k == target_key {
            for _ in 0..rcnt {
                let r = varint::decode_u64(&raw, &mut pos)? as u32;
                let vlen = varint::decode_u64(&raw, &mut pos)? as usize;
                let vend = pos
                    .checked_add(vlen)
                    .ok_or_else(|| DbError::Corruption("overflow value length wrap".into()))?;
                if vend > raw.len() {
                    return Err(DbError::Corruption("truncated overflow value".into()));
                }
                let s = std::str::from_utf8(&raw[pos..vend])
                    .map_err(|e| DbError::Corruption(e.to_string()))?;
                pos = vend;
                let jv = json::parse_tagged_internal(s).unwrap_or_else(|_| JsonValue::String(s.to_string()));
                map.insert(r, jv);
            }
            break;
        } else {
            for _ in 0..rcnt {
                let _ = varint::decode_u64(&raw, &mut pos)?;
                let vlen = varint::decode_u64(&raw, &mut pos)? as usize;
                let vend = pos
                    .checked_add(vlen)
                    .ok_or_else(|| DbError::Corruption("overflow skip length wrap".into()))?;
                if vend > raw.len() {
                    return Err(DbError::Corruption("truncated overflow skip value".into()));
                }
                pos = vend;
            }
        }
    }
    Ok(DecodedAttrColumn::from_map(map))
}

fn parse_sa02_catalog_dir(dir_slice: &[u8]) -> Result<BTreeMap<String, AttrZoneMap>> {
    let mut dpos = 0usize;
    let sub_count = varint::decode_u64(dir_slice, &mut dpos)? as usize;
    let mut zonemaps = BTreeMap::new();
    for _ in 0..sub_count {
        let klen = varint::decode_u64(dir_slice, &mut dpos)? as usize;
        let kend = dpos
            .checked_add(klen)
            .ok_or_else(|| DbError::Corruption("SA02 key len overflow".into()))?;
        if kend.checked_add(6).is_none_or(|e| e > dir_slice.len()) {
            return Err(DbError::Corruption("truncated SA02 dir entry".into()));
        }
        let key = String::from_utf8(dir_slice[dpos..kend].to_vec())
            .map_err(|e| DbError::Corruption(e.to_string()))?;
        dpos = kend;
        let col_type = AttrColType::from_u8(dir_slice[dpos])?;
        dpos += 1;
        let non_null_count = u32::from_le_bytes(dir_slice[dpos..dpos + 4].try_into().unwrap());
        dpos += 4;
        let has_mm = dir_slice[dpos];
        dpos += 1;
        let (min_num, max_num) = if has_mm != 0 {
            if dpos.checked_add(16).is_none_or(|e| e > dir_slice.len()) {
                return Err(DbError::Corruption("truncated SA02 minmax".into()));
            }
            let lo = f64::from_le_bytes(dir_slice[dpos..dpos + 8].try_into().unwrap());
            dpos += 8;
            let hi = f64::from_le_bytes(dir_slice[dpos..dpos + 8].try_into().unwrap());
            dpos += 8;
            (Some(lo), Some(hi))
        } else {
            (None, None)
        };
        let _rel_off = varint::decode_u64(dir_slice, &mut dpos)?;
        let _blen = varint::decode_u64(dir_slice, &mut dpos)?;
        zonemaps.insert(
            key,
            AttrZoneMap {
                col_type,
                non_null_count,
                min_num,
                max_num,
            },
        );
    }
    Ok(zonemaps)
}

fn merge_tail_catalog_bucket(
    comp: &[u8],
    out: &mut BTreeMap<String, AttrZoneMap>,
) -> Result<()> {
    if comp.is_empty() {
        return Ok(());
    }
    let raw = lz4::decompress(comp)?;
    let mut pos = 0usize;
    let n = varint::decode_u64(&raw, &mut pos)? as usize;
    for _ in 0..n {
        let klen = varint::decode_u64(&raw, &mut pos)? as usize;
        let kend = pos
            .checked_add(klen)
            .ok_or_else(|| DbError::Corruption("overflow key length wrap".into()))?;
        if kend > raw.len() {
            return Err(DbError::Corruption("truncated overflow key".into()));
        }
        let key = std::str::from_utf8(&raw[pos..kend])
            .map_err(|e| DbError::Corruption(e.to_string()))?
            .to_string();
        pos = kend;
        let rcnt = varint::decode_u64(&raw, &mut pos)? as usize;
        let mut col_type: Option<AttrColType> = None;
        let mut non_null_count = 0u32;
        let mut min_num: Option<f64> = None;
        let mut max_num: Option<f64> = None;
        for _ in 0..rcnt {
            let _row_id = varint::decode_u64(&raw, &mut pos)?;
            let vlen = varint::decode_u64(&raw, &mut pos)? as usize;
            let vend = pos
                .checked_add(vlen)
                .ok_or_else(|| DbError::Corruption("overflow value length wrap".into()))?;
            if vend > raw.len() {
                return Err(DbError::Corruption("truncated overflow value".into()));
            }
            let s = std::str::from_utf8(&raw[pos..vend])
                .map_err(|e| DbError::Corruption(e.to_string()))?;
            pos = vend;
            let jv = json::parse(s).unwrap_or_else(|_| JsonValue::String(s.to_string()));
            if matches!(jv, JsonValue::Null) {
                continue;
            }
            let (ty, num) = match jv {
                JsonValue::Int(i) => (AttrColType::Int64, Some(i as f64)),
                JsonValue::Float(f) => (AttrColType::Float64, Some(f)),
                JsonValue::Bool(_) => (AttrColType::Bool, None),
                _ => (AttrColType::String, None),
            };
            col_type = Some(match col_type {
                Some(prev) => prev.merge(ty),
                None => ty,
            });
            non_null_count = non_null_count.saturating_add(1);
            if let Some(v) = num
                && !v.is_nan()
            {
                min_num = Some(min_num.map_or(v, |c| c.min(v)));
                max_num = Some(max_num.map_or(v, |c| c.max(v)));
            }
        }
        if non_null_count > 0
            && let Some(ty) = col_type
        {
            out.entry(key)
                .and_modify(|e| {
                    e.col_type = e.col_type.merge(ty);
                    e.non_null_count = e.non_null_count.saturating_add(non_null_count);
                    if let Some(mn) = min_num {
                        e.min_num = Some(e.min_num.map_or(mn, |c| c.min(mn)));
                    }
                    if let Some(mx) = max_num {
                        e.max_num = Some(e.max_num.map_or(mx, |c| c.max(mx)));
                    }
                })
                .or_insert(AttrZoneMap {
                    col_type: ty,
                    non_null_count,
                    min_num,
                    max_num,
                });
        }
    }
    Ok(())
}

fn merge_tail_catalog(comp: &[u8], out: &mut BTreeMap<String, AttrZoneMap>) -> Result<()> {
    if comp.is_empty() {
        return Ok(());
    }
    let header_len = 4 + TAIL_BUCKETS_V2 * 8;
    if comp.len() >= header_len && &comp[0..4] == TAIL_MAGIC_V2 {
        for bidx in 0..TAIL_BUCKETS_V2 {
            let dir_pos = 4 + bidx * 8;
            let off = u32::from_le_bytes(comp[dir_pos..dir_pos + 4].try_into().unwrap()) as usize;
            let len =
                u32::from_le_bytes(comp[dir_pos + 4..dir_pos + 8].try_into().unwrap()) as usize;
            if len == 0 {
                continue;
            }
            let end = off
                .checked_add(len)
                .ok_or_else(|| DbError::Corruption("overflow bucket offset overflow".into()))?;
            if end > comp.len() {
                return Err(DbError::Corruption("overflow bucket out of bounds".into()));
            }
            merge_tail_catalog_bucket(&comp[off..end], out)?;
        }
        return Ok(());
    }
    merge_tail_catalog_bucket(comp, out)
}

fn decode_tail_key(comp: &[u8], target_key: &str) -> Result<DecodedAttrColumn> {
    if comp.is_empty() {
        return Ok(DecodedAttrColumn::empty());
    }
    // v2 64-way BLAKE3-striped overflow buckets (O(1) bucket jump!)
    let header_len = 4 + TAIL_BUCKETS_V2 * 8;
    if comp.len() >= header_len && &comp[0..4] == TAIL_MAGIC_V2 {
        let bidx = tail_bucket_for_key(target_key);
        let dir_pos = 4 + bidx * 8;
        let off = u32::from_le_bytes(comp[dir_pos..dir_pos + 4].try_into().unwrap()) as usize;
        let len = u32::from_le_bytes(comp[dir_pos + 4..dir_pos + 8].try_into().unwrap()) as usize;
        if len == 0 {
            return Ok(DecodedAttrColumn::empty());
        }
        let end = off
            .checked_add(len)
            .ok_or_else(|| DbError::Corruption("overflow bucket offset overflow".into()))?;
        if end > comp.len() {
            return Err(DbError::Corruption("overflow bucket out of bounds".into()));
        }
        return decode_tail_bucket_slice(&comp[off..end], target_key);
    }
    // Legacy v1 single-blob overflow fallback (100% backward compatible!)
    decode_tail_bucket_slice(comp, target_key)
}

fn eval_tail_bucket_any_contains(
    comp_slice: &[u8],
    needle_low: &str,
    n: usize,
    mask: &mut [u64],
) -> Result<()> {
    let raw = lz4::decompress(comp_slice)?;
    let is_ascii = needle_low.is_ascii();
    let contains_ci = |s: &str| {
        if is_ascii && s.is_ascii() {
            s.to_ascii_lowercase().contains(needle_low)
        } else {
            s.to_lowercase().contains(needle_low)
        }
    };
    let mut pos = 0usize;
    let num_keys = varint::decode_u64(&raw, &mut pos)? as usize;
    for _ in 0..num_keys {
        let klen = varint::decode_u64(&raw, &mut pos)? as usize;
        let kend = pos
            .checked_add(klen)
            .ok_or_else(|| DbError::Corruption("overflow key len wrap".into()))?;
        if kend > raw.len() {
            return Err(DbError::Corruption("truncated overflow key".into()));
        }
        let k = std::str::from_utf8(&raw[pos..kend]).unwrap_or("");
        let key_hit = contains_ci(k);
        pos = kend;
        let num_rows = varint::decode_u64(&raw, &mut pos)? as usize;
        for _ in 0..num_rows {
            let r = varint::decode_u64(&raw, &mut pos)? as usize;
            let vlen = varint::decode_u64(&raw, &mut pos)? as usize;
            let vend = pos
                .checked_add(vlen)
                .ok_or_else(|| DbError::Corruption("overflow val len wrap".into()))?;
            if vend > raw.len() {
                return Err(DbError::Corruption("truncated overflow val".into()));
            }
            if r < n {
                let hit = key_hit || contains_ci(std::str::from_utf8(&raw[pos..vend]).unwrap_or(""));
                if hit {
                    mask[r / 64] |= 1u64 << (r & 63);
                }
            }
            pos = vend;
        }
    }
    Ok(())
}

fn eval_tail_any_contains(
    comp: &[u8],
    needle_low: &str,
    n: usize,
    mask: &mut [u64],
) -> Result<()> {
    if comp.is_empty() {
        return Ok(());
    }
    let header_len = 4 + TAIL_BUCKETS_V2 * 8;
    if comp.len() >= header_len && &comp[0..4] == TAIL_MAGIC_V2 {
        let mut total_bucket_bytes = 0usize;
        for bidx in 0..TAIL_BUCKETS_V2 {
            let dir_pos = 4 + bidx * 8;
            let off = u32::from_le_bytes(comp[dir_pos..dir_pos + 4].try_into().unwrap()) as usize;
            let len =
                u32::from_le_bytes(comp[dir_pos + 4..dir_pos + 8].try_into().unwrap()) as usize;
            if len == 0 {
                continue;
            }
            let end = off
                .checked_add(len)
                .ok_or_else(|| DbError::Corruption("overflow bucket offset wrap".into()))?;
            if end > comp.len() {
                return Err(DbError::Corruption("overflow bucket out of bounds".into()));
            }
            total_bucket_bytes = total_bucket_bytes
                .checked_add(len)
                .ok_or_else(|| DbError::Corruption("overflow bucket budget wrap".into()))?;
            if total_bucket_bytes > comp.len() {
                return Err(DbError::Corruption(
                    "overlapping TB64 overflow buckets exceed payload size".into(),
                ));
            }
            eval_tail_bucket_any_contains(&comp[off..end], needle_low, n, mask)?;
        }
        return Ok(());
    }
    eval_tail_bucket_any_contains(comp, needle_low, n, mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shredded_2500_attributes_per_row() {
        let mut owned_rows = Vec::new();
        for r in 0..20usize {
            let mut m = BTreeMap::new();
            for a in 0..2500usize {
                if a % 3 == 0 {
                    m.insert(format!("metric.k{a}"), JsonValue::Float((r * 10 + a) as f64 * 0.1));
                } else if a % 3 == 1 {
                    m.insert(format!("tag.k{a}"), JsonValue::String(format!("region_{}", r % 4)));
                } else {
                    m.insert(format!("flag.k{a}"), JsonValue::Bool(r % 2 == 0));
                }
            }
            owned_rows.push(m);
        }
        let refs: Vec<&BTreeMap<String, JsonValue>> = owned_rows.iter().collect();
        let block = ShreddedAttrBlock::build(&refs, 1024);
        assert_eq!(block.total_unique_keys, 2500);
        assert_eq!(block.shredded_key_count, 1024);

        let encoded = block.encode();
        let decoded = ShreddedAttrBlock::decode(&encoded).unwrap();

        // Query a shredded subcolumn directly
        let col = decoded.read_attribute("metric.k0").unwrap();
        assert_eq!(col.len(), 20);
        assert_eq!(col.get_row(5), Some(JsonValue::Float(5.0)));

        // Query a tail-overflow key seamlessly
        let tail_col = decoded.read_attribute("tag.k2497").unwrap();
        assert_eq!(tail_col.len(), 20);
        assert_eq!(tail_col.get_row(3), Some(JsonValue::String("region_3".into())));

        // Negative key pruned by Bloom filter
        assert!(!decoded.may_contain_key("nonexistent.attr.99999"));
    }

    #[test]
    fn test_multitenant_10000_unique_sparse_attributes_64_bucket_tail() {
        // Simulates 100 distinct customers × 100 unique custom attributes = 10,000 unique keys
        // landing in a single mixed segment (far above DEFAULT_MAX_DYNAMIC_PATHS = 2048!).
        let mut owned_rows = Vec::with_capacity(200);
        for cust in 0..100usize {
            for rep in 0..2usize {
                let mut m = BTreeMap::new();
                m.insert("project_id".into(), JsonValue::String(format!("cust_{cust:05}")));
                for a in 0..100usize {
                    m.insert(
                        format!("cust_{cust:05}.attr_{a:03}"),
                        JsonValue::Float((cust * 100 + a + rep) as f64),
                    );
                }
                owned_rows.push(m);
            }
        }
        let refs: Vec<&BTreeMap<String, JsonValue>> = owned_rows.iter().collect();
        let block = ShreddedAttrBlock::build(&refs, 1024);
        assert_eq!(block.total_unique_keys, 10_001);
        assert_eq!(block.shredded_key_count, 1024);

        let encoded = block.encode();
        let decoded = ShreddedAttrBlock::decode(&encoded).unwrap();
        // Look up a deep overflow customer key -> jumps straight to 1 of 64 BLAKE3 micro-buckets!
        let col = decoded.read_attribute("cust_00099.attr_099").unwrap();
        assert_eq!(col.len(), 2);
        assert_eq!(col.get_row(198), Some(JsonValue::Float(9999.0)));
        assert_eq!(col.get_row(199), Some(JsonValue::Float(10000.0)));
        assert!(!decoded.may_contain_key("cust_99999.attr_000"));
    }

    fn craft_sa02(dir_buf: &[u8], payload_buf: &[u8], tail_buf: &[u8], bloom_keys: &[&str]) -> Vec<u8> {
        let mut bf = BloomFilter::with_capacity(bloom_keys.len().max(8), 10);
        for k in bloom_keys {
            bf.insert(k.as_bytes());
        }
        let bf_bytes = bf.encode();
        let mut out = Vec::new();
        out.extend_from_slice(SHREDDED_MAGIC_V2);
        out.extend_from_slice(&1u32.to_le_bytes()); // total_unique_keys
        out.extend_from_slice(&1u32.to_le_bytes()); // shredded_key_count
        varint::encode_u64(bf_bytes.len() as u64, &mut out);
        out.extend_from_slice(&bf_bytes);
        varint::encode_u64(dir_buf.len() as u64, &mut out);
        out.extend_from_slice(dir_buf);
        varint::encode_u64(payload_buf.len() as u64, &mut out);
        out.extend_from_slice(payload_buf);
        varint::encode_u64(tail_buf.len() as u64, &mut out);
        out.extend_from_slice(tail_buf);
        out
    }

    #[test]
    fn test_sa02_rejects_key_len_overflow_without_panic() {
        // Craft a directory entry where `dpos.checked_add(klen)` lands near `usize::MAX`
        // so an unchecked `kend + 6` would overflow/panic!
        let mut dir = Vec::new();
        varint::encode_u64(1, &mut dir); // sub_count = 1
        // After decoding sub_count=1 and klen (10 bytes varint), dpos == 11; choose klen = u64::MAX - 12
        // so kend = u64::MAX - 1, and kend + 6 would wrap/panic if unchecked!
        let malicious_klen = u64::MAX - 12;
        varint::encode_u64(malicious_klen, &mut dir);
        dir.extend_from_slice(&[0u8; 8]);
        let bad = craft_sa02(&dir, &[], &[], &["victim"]);

        assert!(ShreddedAttrBlock::decode(&bad).is_err());
        assert!(ShreddedAttrBlock::read_attributes_from_bytes(&bad, &["victim"]).is_err());
        assert!(ShreddedAttrBlock::read_catalog_from_bytes(&bad).is_err());
        let mut mask = vec![0u64; 1];
        assert!(ShreddedAttrBlock::eval_any_attr_contains_from_bytes(&bad, "vic", 64, &mut mask).is_err());
    }

    #[test]
    fn legacy_dotted_paths_keep_last_value_but_reject_descending_row_ids() {
        // Pre emitted a nested leaf immediately before its dotted override.
        let (_, bytes) = encode_subcolumn(&[
            (0, TypedVal::Str("GET".into())),
            (0, TypedVal::Str("PUT".into())),
            (1, TypedVal::Str("POST".into())),
        ]).unwrap();
        let expected = Some(JsonValue::String("PUT".into()));
        let col = decode_subcolumn(&bytes).unwrap();
        assert_eq!(col.len(), 2);
        assert_eq!(col.get_row(0), expected);
        let point = decode_subcolumn_at_rows(&bytes, &[0]).unwrap();
        assert_eq!(point.get_row(0), expected);
        assert_eq!(point.get_row(1), None);
        let (_, bad) = encode_subcolumn(&[
            (1, TypedVal::Str("GET".into())),
            (0, TypedVal::Str("PUT".into())),
        ]).unwrap();
        assert!(decode_subcolumn(&bad).is_err());
        assert!(decode_subcolumn_at_rows(&bad, &[0]).is_err());
    }

    #[test]
    fn test_sa02_rejects_overlapping_slice_amplification() {
        // Encode one real subcolumn (small payload) and point 4 directory entries at the same slice
        // so cumulative cloned bytes (4 * payload_len) exceeds `payload_slice.len()`!
        let (_zm, sub_bytes) = encode_subcolumn(&[(0, TypedVal::Str("hello_world".into()))]).unwrap();
        let mut dir = Vec::new();
        varint::encode_u64(4, &mut dir); // 4 overlapping keys pointing to the same payload
        for i in 0..4usize {
            let k = format!("dup_key_{i}");
            varint::encode_u64(k.len() as u64, &mut dir);
            dir.extend_from_slice(k.as_bytes());
            dir.push(AttrColType::String as u8);
            dir.extend_from_slice(&1u32.to_le_bytes());
            dir.push(0); // has_mm = 0
            varint::encode_u64(0, &mut dir); // rel_off = 0 (overlapping!)
            varint::encode_u64(sub_bytes.len() as u64, &mut dir);
        }
        let bad = craft_sa02(&dir, &sub_bytes, &[], &["dup_key_0"]);

        assert!(ShreddedAttrBlock::decode(&bad).is_err());
        let mut mask = vec![0u64; 1];
        assert!(
            ShreddedAttrBlock::eval_any_attr_contains_from_bytes(&bad, "hello", 64, &mut mask)
                .is_err()
        );
    }

    #[test]
    fn test_sa02_eval_any_attr_contains_streams_shredded_tail_and_unicode() {
        let mut rows = Vec::new();
        let mut r0 = BTreeMap::new();
        r0.insert("env".into(), JsonValue::String("production".into()));
        r0.insert("city".into(), JsonValue::String("ÜBER_MÜNCHEN".into()));
        rows.push(r0);

        let mut r1 = BTreeMap::new();
        r1.insert("env".into(), JsonValue::String("staging".into()));
        r1.insert("rare_overflow_key".into(), JsonValue::String("quantum-tail-77".into()));
        rows.push(r1);

        let refs: Vec<&BTreeMap<String, JsonValue>> = rows.iter().collect();
        // Force `rare_overflow_key` into the 64-bucket tail by capping dynamic paths at 2
        let block = ShreddedAttrBlock::build(&refs, 2);
        let enc = block.encode();

        let mut m_shred = vec![0u64; 1];
        ShreddedAttrBlock::eval_any_attr_contains_from_bytes(&enc, "prod", 2, &mut m_shred).unwrap();
        assert_eq!(m_shred[0], 0b01);

        let mut m_tail = vec![0u64; 1];
        ShreddedAttrBlock::eval_any_attr_contains_from_bytes(&enc, "quantum-tail", 2, &mut m_tail)
            .unwrap();
        assert_eq!(m_tail[0], 0b10);

        let mut m_uni = vec![0u64; 1];
        ShreddedAttrBlock::eval_any_attr_contains_from_bytes(&enc, "über", 2, &mut m_uni).unwrap();
        assert_eq!(m_uni[0], 0b01);
    }

    #[test]
    fn test_nested_object_records_parent_prefix_in_unindexed_val_keys() {
        let mut inner = BTreeMap::new();
        inner.insert("name".into(), JsonValue::String("alice".into()));
        inner.insert("tier".into(), JsonValue::String("pro".into()));
        let mut row = BTreeMap::new();
        row.insert("user".into(), JsonValue::Object(inner));
        row.insert("region".into(), JsonValue::String("us-east".into()));

        let refs = vec![&row];
        let (_block, attr_val_bloom, _trigram_bloom, unindexed_val_keys) =
            ShreddedAttrBlock::build_with_skip_indexes(&refs, DEFAULT_MAX_DYNAMIC_PATHS);

        assert!(
            unindexed_val_keys.contains("user"),
            "non-empty nested object parent prefix must be marked unindexed to avoid false pruning"
        );
        assert!(!unindexed_val_keys.contains("user.name"));
        assert!(!unindexed_val_keys.contains("region"));
        let bf = attr_val_bloom.expect("attr_val_bloom must remain active for scalar leaves");
        assert!(bf.may_contain(b"user.name\0alice"));
        assert!(bf.may_contain(b"region\0us-east"));
        assert!(!bf.may_contain(b"user.name\0bob_absent_xyz"));
    }

    #[test]
    fn test_fsst_attr_like_dfa_and_raised_trigram_cap() {
        use crate::query::simd::bitmask_words;

        // 1. High-cardinality FsstStr attribute with NULLs (3VL), escapes, UTF-8, and active_mask!
        let n = 1_037usize;
        let mut owned_rows = Vec::with_capacity(n);
        let mut expected_vals: Vec<Option<String>> = Vec::with_capacity(n);
        for i in 0..n {
            let mut m = BTreeMap::new();
            let h1 = (i as u64)
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .rotate_left(17);
            let h2 = h1
                .wrapping_mul(0xBF58_476D_1CE4_E5B9)
                .rotate_right(23);
            if i % 3 != 0 {
                let s = match i % 5 {
                    0 => format!("https://api.example.com/v2/tr_{h1:016x}?tag=100%_ok"),
                    1 => format!("https://api.example.com/v1/tr_{h2:016x}?tag=path\\sub"),
                    2 => format!("unicode_café_日本語_🚀_{h1:012x}"),
                    3 => format!("ALPHA_beta_GAMMA_{h2:012x}"),
                    _ => format!("sess_{h1:016x}-{h2:08x}"),
                };
                m.insert("endpoint".to_string(), JsonValue::String(s.clone()));
                expected_vals.push(Some(s));
            } else {
                expected_vals.push(None);
            }
            owned_rows.push(m);
        }
        let refs: Vec<&BTreeMap<String, JsonValue>> = owned_rows.iter().collect();
        let sa02 = ShreddedAttrBlock::build(&refs, 32).encode();
        let dec_map = ShreddedAttrBlock::read_attributes_from_bytes(&sa02, &["endpoint"]).unwrap();
        let ep_col = dec_map.get("endpoint").unwrap();
        assert!(
            matches!(ep_col.repr, DecodedAttrColRepr::FsstStr { .. }),
            "expected FsstStr subcolumn"
        );

        let words = bitmask_words(n);
        let mut active = vec![0u64; words];
        for i in 0..n {
            if i % 2 == 0 {
                active[i / 64] |= 1u64 << (i & 63);
            }
        }

        for &(pat, ci) in &[
            ("https://api.example.com/v2/%", false),
            ("%100\\%\\_ok", false),
            ("%PATH\\\\SUB%", true),
            ("%alpha%gamma%", true),
            ("%日%", false),
            ("%café%", true),
        ] {
            for negated in [false, true] {
                let mut m = vec![0u64; words];
                ep_col.eval_str_like_pattern_mask(pat, ci, negated, None, n, &mut m);
                for (i, ev) in expected_vals.iter().enumerate() {
                    let got = ((m[i / 64] >> (i & 63)) & 1) != 0;
                    let exp = ev
                        .as_deref()
                        .is_some_and(|s| crate::codec::fsst::sql_like_match(s, pat, ci) ^ negated);
                    assert_eq!(got, exp, "FsstStr attr mismatch pat={pat:?} ci={ci} neg={negated} row={i}");
                }

                let mut m_act = vec![0u64; words];
                ep_col.eval_str_like_pattern_mask(pat, ci, negated, Some(&active), n, &mut m_act);
                for (i, ev) in expected_vals.iter().enumerate() {
                    let got = ((m_act[i / 64] >> (i & 63)) & 1) != 0;
                    let exp = (i % 2 == 0)
                        && ev.as_deref().is_some_and(|s| {
                            crate::codec::fsst::sql_like_match(s, pat, ci) ^ negated
                        });
                    assert_eq!(
                        got, exp,
                        "FsstStr attr active_mask mismatch pat={pat:?} ci={ci} neg={negated} row={i}"
                    );
                }
            }
        }

        // Verify `eval_any_attr_contains_from_bytes` hits FsstStr DFA with literal LIKE metachars!
        for needle in ["100%_ok", "path\\sub", "alpha_beta"] {
            let mut m = vec![0u64; words];
            ShreddedAttrBlock::eval_any_attr_contains_from_bytes(&sa02, needle, n, &mut m).unwrap();
            for (i, ev) in expected_vals.iter().enumerate() {
                let got = ((m[i / 64] >> (i & 63)) & 1) != 0;
                let exp = ev
                    .as_deref()
                    .is_some_and(|s| s.to_ascii_lowercase().contains(needle));
                assert_eq!(got, exp, "any_attr_contains FsstStr mismatch needle={needle:?} row={i}");
            }
        }

        // 2. Verify raised MAX_UNIQUE_ATTR_TRIGRAMS (196,608) keeps `attr_trigram_bloom` ACTIVE
        //    even past the old 65,536 ceiling (~75,000 unique trigrams)!
        let mut tri_rows: Vec<BTreeMap<String, JsonValue>> = Vec::with_capacity(4_000);
        let sym: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_-.:/+=@#"; // 45^3 = 91,125 unique 3-grams
        let mut idx_tri = 0usize;
        let target_unique = 75_000usize;
        while idx_tri < target_unique {
            let mut s = String::with_capacity(96);
            for _ in 0..24 {
                if idx_tri >= target_unique {
                    break;
                }
                let a = sym[idx_tri % sym.len()] as char;
                let b = sym[(idx_tri / sym.len()) % sym.len()] as char;
                let c = sym[(idx_tri / (sym.len() * sym.len())) % sym.len()] as char;
                s.push(a);
                s.push(b);
                s.push(c);
                s.push(' ');
                idx_tri += 1;
            }
            let mut m = BTreeMap::new();
            m.insert("payload".into(), JsonValue::String(s));
            tri_rows.push(m);
        }
        let tri_refs: Vec<&BTreeMap<String, JsonValue>> = tri_rows.iter().collect();
        let (_blk, _val_bf, tri_bf, _unidx) =
            ShreddedAttrBlock::build_with_skip_indexes(&tri_refs, DEFAULT_MAX_DYNAMIC_PATHS);
        assert!(
            tri_bf.is_some(),
            "attr_trigram_bloom must remain Some(...) above 65,536 unique trigrams (cap raised to 196,608!)"
        );
    }

    #[test]
    fn test_sa02_parallel_multi_subcolumn_decode_parity() {
        let n = 4_096usize;
        let mut owned_rows = Vec::with_capacity(n);
        for i in 0..n {
            let mut m = BTreeMap::new();
            m.insert("k_int".into(), JsonValue::Int((i as i64) * 7 - 500));
            m.insert("k_float".into(), JsonValue::Float((i as f64) * 0.0125));
            m.insert("k_bool".into(), JsonValue::Bool(i % 3 == 0));
            m.insert(
                "k_dict".into(),
                JsonValue::String(format!("region_{}", i % 5)),
            );
            m.insert(
                "k_rle".into(),
                JsonValue::String(format!("tenant_{:02}", i / 512)),
            );
            m.insert(
                "k_fsst".into(),
                JsonValue::String(format!(
                    "https://api.example.com/v2/tr_{:016x}_{:08x}",
                    (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15),
                    i
                )),
            );
            if i % 64 == 0 {
                m.insert("k_tail".into(), JsonValue::String(format!("tail_val_{i}")));
            }
            owned_rows.push(m);
        }
        let refs: Vec<&BTreeMap<String, JsonValue>> = owned_rows.iter().collect();
        // Put the 6 hot keys in shredded subcolumns and `k_tail` in the overflow tail
        let sa02 = ShreddedAttrBlock::build(&refs, 6).encode();
        assert!(sa02.len() >= 64 * 1024, "test SA02 payload should exceed 64 KiB");

        let all_keys = [
            "k_int", "k_float", "k_bool", "k_dict", "k_rle", "k_fsst", "k_tail", "k_absent",
        ];
        let par_map = ShreddedAttrBlock::read_attributes_from_bytes_parallel(&sa02, &all_keys, true)
            .unwrap();
        assert!(!par_map.contains_key("k_absent"));
        for k in &all_keys[..7] {
            let single = ShreddedAttrBlock::read_attributes_from_bytes(&sa02, &[k]).unwrap();
            let got = par_map.get(*k).unwrap();
            let exp = single.get(*k).unwrap();
            assert_eq!(got.len(), exp.len(), "length mismatch on {k}");
            for row in [0u32, 1, 64, 511, 512, 2048, (n - 1) as u32] {
                assert_eq!(got.get_row(row), exp.get_row(row), "row mismatch on {k}@{row}");
            }
        }
    }

    #[test]
    fn test_non_finite_float_attr_trigram_bloom_no_false_negatives() {
        let mut r0 = BTreeMap::new();
        r0.insert("nf_nan".into(), JsonValue::Float(f64::NAN));
        r0.insert("nf_pos_inf".into(), JsonValue::Float(f64::INFINITY));
        r0.insert("nf_neg_inf".into(), JsonValue::Float(f64::NEG_INFINITY));
        r0.insert("nf_mixed".into(), JsonValue::Float(f64::NAN));
        let mut r1 = BTreeMap::new();
        r1.insert("nf_nan".into(), JsonValue::Float(1.5));
        r1.insert("nf_mixed".into(), JsonValue::String("other".into()));

        let refs = vec![&r0, &r1];
        let (block, _val_bf, tri_bf, unindexed) =
            ShreddedAttrBlock::build_with_skip_indexes(&refs, DEFAULT_MAX_DYNAMIC_PATHS);

        assert!(unindexed.contains("nf_nan"));
        assert!(unindexed.contains("nf_pos_inf"));
        assert!(unindexed.contains("nf_neg_inf"));
        assert!(unindexed.contains("nf_mixed"));

        let tri = tri_bf.expect("attr_trigram_bloom must remain active for non-finite float attrs");
        for needle in ["nan", "NaN", "NAN", "inf", "INF", "-inf", "-INF"] {
            assert!(
                tri.may_contain_trigrams(needle),
                "attr_trigram_bloom must not false-negative prune needle={needle:?}"
            );
        }

        let sa02 = block.encode();
        let cols =
            ShreddedAttrBlock::read_attributes_from_bytes(&sa02, &["nf_nan", "nf_mixed"]).unwrap();
        assert!(matches!(
            cols["nf_nan"].repr,
            DecodedAttrColRepr::Floats { .. }
        ));
        assert!(matches!(cols["nf_mixed"].repr, DecodedAttrColRepr::Map(_)));

        for key in ["nf_nan", "nf_mixed"] {
            let mut m_lower = [0u64; 1];
            cols[key].eval_str_like_pattern_mask("nan", false, false, None, 2, &mut m_lower);
            assert_eq!(m_lower[0], 0b01, "direct LIKE 'nan' must match row 0 for {key}");

            let mut m_legacy = [0u64; 1];
            cols[key].eval_str_like_pattern_mask("NaN", false, false, None, 2, &mut m_legacy);
            assert_eq!(m_legacy[0], 0, "direct LIKE 'NaN' must not match row 0 for {key}");

            crate::cluster::apply_level::with_non_finite_float_legacy(true, || {
                let mut m_leg_hit = [0u64; 1];
                cols[key].eval_str_like_pattern_mask(
                    "NaN",
                    false,
                    false,
                    None,
                    2,
                    &mut m_leg_hit,
                );
                assert_eq!(
                    m_leg_hit[0], 0b01,
                    "legacy LIKE 'NaN' must match row 0 for {key}"
                );

                let mut m_leg_miss = [0u64; 1];
                cols[key].eval_str_like_pattern_mask(
                    "nan",
                    false,
                    false,
                    None,
                    2,
                    &mut m_leg_miss,
                );
                assert_eq!(
                    m_leg_miss[0], 0,
                    "legacy LIKE 'nan' must not match row 0 for {key}"
                );
            });
        }
    }

    #[test]
    fn decoded_attr_column_with_default_one_run_reuse_dict_and_coercion() {
        use crate::storage::custom_tables::CustomColType;

        // 1. Absent attribute (Empty) with String default -> single-run DictStrRle.
        let filled_empty = DecodedAttrColumn::empty().with_default(
            5,
            &CustomColType::String,
            &JsonValue::String("a".into()),
        );
        match &filled_empty.repr {
            DecodedAttrColRepr::DictStrRle {
                row_ids,
                dict,
                run_ids,
                run_ends,
            } => {
                assert_eq!(row_ids, &vec![0, 1, 2, 3, 4]);
                assert_eq!(dict, &vec!["a".to_string()]);
                assert_eq!(run_ids, &vec![0]);
                assert_eq!(run_ends, &vec![5]);
            }
            other => panic!("expected single-run DictStrRle, got {other:?}"),
        }
        for r in 0..5u32 {
            assert_eq!(filled_empty.get_row(r), Some(JsonValue::String("a".into())));
        }

        // Absent attribute with Int/Float/Bool defaults -> compact typed arrays.
        let filled_int = DecodedAttrColumn::empty().with_default(
            3,
            &CustomColType::UInt8,
            &JsonValue::Int(0),
        );
        assert!(matches!(
            filled_int.repr,
            DecodedAttrColRepr::Ints { ref vals, .. } if vals == &[0, 0, 0]
        ));
        let filled_flt = DecodedAttrColumn::empty().with_default(
            2,
            &CustomColType::Float64,
            &JsonValue::Float(1.5),
        );
        assert!(matches!(
            filled_flt.repr,
            DecodedAttrColRepr::Floats { ref vals, .. } if vals == &[1.5, 1.5]
        ));
        let filled_bool = DecodedAttrColumn::empty().with_default(
            2,
            &CustomColType::Bool,
            &JsonValue::Bool(true),
        );
        assert!(matches!(
            filled_bool.repr,
            DecodedAttrColRepr::Bools { ref vals, .. } if vals == &[true, true]
        ));

        // 2. DictStr where default already exists in dict -> reuses existing dict entry!
        let dict_col = DecodedAttrColumn {
            repr: DecodedAttrColRepr::DictStr {
                row_ids: vec![1, 3],
                dict: vec!["staging".into(), "a".into()],
                val_ids: vec![0, 1],
            },
        };
        let filled_dict = dict_col.with_default(
            4,
            &CustomColType::String,
            &JsonValue::String("a".into()),
        );
        match &filled_dict.repr {
            DecodedAttrColRepr::DictStr {
                row_ids,
                dict,
                val_ids,
            } => {
                assert_eq!(row_ids, &vec![0, 1, 2, 3]);
                assert_eq!(dict.len(), 2, "must reuse existing dict entry: {dict:?}");
                assert_eq!(val_ids, &vec![1, 0, 1, 1]);
            }
            other => panic!("expected DictStr, got {other:?}"),
        }

        // 3. DictStrRle where default already exists -> reuses dict entry and coalesces runs.
        let rle_col = DecodedAttrColumn {
            repr: DecodedAttrColRepr::DictStrRle {
                row_ids: vec![0, 2, 3],
                dict: vec!["a".into(), "staging".into()],
                run_ids: vec![0, 1],
                run_ends: vec![1, 3],
            },
        };
        let filled_rle = rle_col.with_default(
            5,
            &CustomColType::String,
            &JsonValue::String("a".into()),
        );
        match &filled_rle.repr {
            DecodedAttrColRepr::DictStrRle {
                row_ids,
                dict,
                run_ids,
                run_ends,
            } => {
                assert_eq!(row_ids, &vec![0, 1, 2, 3, 4]);
                assert_eq!(dict.len(), 2, "must reuse existing dict entry: {dict:?}");
                // Rows 0..2 are both 'a' (coalesced!), 2..4 are 'staging', 4..5 is 'a'.
                assert_eq!(run_ids, &vec![0, 1, 0]);
                assert_eq!(run_ends, &vec![2, 4, 5]);
            }
            other => panic!("expected DictStrRle, got {other:?}"),
        }

        // 4. Stored values pass through `coerce_value`:
        //    - DictStr with " 1.2.3.4 " under IPv4 coerces to "1.2.3.4" and reuses dict slot.
        let ipv4_col = DecodedAttrColumn {
            repr: DecodedAttrColRepr::DictStr {
                row_ids: vec![0, 2],
                dict: vec![" 1.2.3.4 ".into(), "10.0.0.1".into()],
                val_ids: vec![0, 1],
            },
        };
        let filled_ip = ipv4_col.with_default(
            3,
            &CustomColType::IPv4,
            &JsonValue::String("1.2.3.4".into()),
        );
        match &filled_ip.repr {
            DecodedAttrColRepr::DictStr { dict, .. } => {
                assert_eq!(dict, &vec!["1.2.3.4".to_string(), "10.0.0.1".to_string()]);
            }
            other => panic!("expected coerced DictStr, got {other:?}"),
        }
        assert_eq!(filled_ip.get_row(0), Some(JsonValue::String("1.2.3.4".into())));
        assert_eq!(filled_ip.get_row(1), Some(JsonValue::String("1.2.3.4".into())));
        assert_eq!(filled_ip.get_row(2), Some(JsonValue::String("10.0.0.1".into())));

        //    - DictStr with numeric string "42" under Int64 DEFAULT 0 coerces into Ints.
        let str_num = DecodedAttrColumn {
            repr: DecodedAttrColRepr::DictStr {
                row_ids: vec![1],
                dict: vec!["42".into()],
                val_ids: vec![0],
            },
        };
        let filled_num = str_num.with_default(3, &CustomColType::Int64, &JsonValue::Int(0));
        assert!(matches!(
            filled_num.repr,
            DecodedAttrColRepr::Ints { ref vals, .. } if vals == &[0, 42, 0]
        ));

        //    - Ints under String DEFAULT "a" coerces ints to strings.
        let int_col = DecodedAttrColumn {
            repr: DecodedAttrColRepr::Ints {
                row_ids: vec![1],
                vals: vec![7],
            },
        };
        let filled_str = int_col.with_default(
            3,
            &CustomColType::String,
            &JsonValue::String("a".into()),
        );
        assert_eq!(filled_str.get_row(0), Some(JsonValue::String("a".into())));
        assert_eq!(filled_str.get_row(1), Some(JsonValue::String("7".into())));
        assert_eq!(filled_str.get_row(2), Some(JsonValue::String("a".into())));

        //    - Map with explicit Null treats Null as missing and coerces stored values.
        let mut m = HashMap::new();
        m.insert(0, JsonValue::Null);
        m.insert(2, JsonValue::Int(9));
        let filled_map = DecodedAttrColumn::from_map(m).with_default(
            3,
            &CustomColType::String,
            &JsonValue::String("d".into()),
        );
        assert_eq!(filled_map.get_row(0), Some(JsonValue::String("d".into())));
        assert_eq!(filled_map.get_row(1), Some(JsonValue::String("d".into())));
        assert_eq!(filled_map.get_row(2), Some(JsonValue::String("9".into())));

        // 5. Point-read `with_default_at_rows` fills only target rows (one run on Empty).
        let at_empty = DecodedAttrColumn::empty().with_default_at_rows(
            &[2, 7],
            &CustomColType::String,
            &JsonValue::String("p1".into()),
        );
        match &at_empty.repr {
            DecodedAttrColRepr::DictStrRle {
                row_ids,
                dict,
                run_ids,
                run_ends,
            } => {
                assert_eq!(row_ids, &vec![2, 7]);
                assert_eq!(dict, &vec!["p1".to_string()]);
                assert_eq!(run_ids, &vec![0]);
                assert_eq!(run_ends, &vec![2]);
            }
            other => panic!("expected one-run DictStrRle for at_rows Empty, got {other:?}"),
        }
        assert_eq!(at_empty.get_row(2), Some(JsonValue::String("p1".into())));
        assert_eq!(at_empty.get_row(7), Some(JsonValue::String("p1".into())));
        assert_eq!(at_empty.get_row(0), None);

        let at_dict = dict_col.with_default_at_rows(
            &[0, 1],
            &CustomColType::String,
            &JsonValue::String("a".into()),
        );
        assert_eq!(at_dict.len(), 2);
        assert_eq!(at_dict.get_row(0), Some(JsonValue::String("a".into())));
        assert_eq!(at_dict.get_row(1), Some(JsonValue::String("staging".into())));
    }

    #[test]
    fn decoded_attr_column_with_default_null_sparse_and_coercion() {
        use crate::storage::custom_tables::CustomColType;

        // 1. Empty stays Empty under Null default.
        let empty = DecodedAttrColumn::empty().with_default(4, &CustomColType::String, &JsonValue::Null);
        assert!(matches!(empty.repr, DecodedAttrColRepr::Empty));
        assert_eq!(empty.get_row(0), None);
        assert_eq!(empty.get_row(3), None);

        // 2. Sparse DictStr stays compact DictStr, trims rows >= row_count, keeps missing as None.
        let dict_col = DecodedAttrColumn {
            repr: DecodedAttrColRepr::DictStr {
                row_ids: vec![1, 3, 5],
                dict: vec!["org_a".into(), "org_b".into()],
                val_ids: vec![0, 1, 0],
            },
        };
        let sparse_str = dict_col.with_default(4, &CustomColType::String, &JsonValue::Null);
        match &sparse_str.repr {
            DecodedAttrColRepr::DictStr { row_ids, dict, val_ids } => {
                assert_eq!(row_ids, &vec![1, 3]);
                assert_eq!(dict, &vec!["org_a".to_string(), "org_b".to_string()]);
                assert_eq!(val_ids, &vec![0, 1]);
            }
            other => panic!("expected compact DictStr under Null default, got {other:?}"),
        }
        assert_eq!(sparse_str.get_row(0), None);
        assert_eq!(sparse_str.get_row(1), Some(JsonValue::String("org_a".into())));
        assert_eq!(sparse_str.get_row(2), None);
        assert_eq!(sparse_str.get_row(3), Some(JsonValue::String("org_b".into())));
        assert_eq!(sparse_str.get_row(5), None);

        // 3. DictStr coerced to Int64 under Null default parses numeric strings and omits missing.
        let num_dict = DecodedAttrColumn {
            repr: DecodedAttrColRepr::DictStr {
                row_ids: vec![0, 2],
                dict: vec!["42".into(), "7".into()],
                val_ids: vec![0, 1],
            },
        };
        let coerced_ints = num_dict.with_default(4, &CustomColType::Int64, &JsonValue::Null);
        assert_eq!(coerced_ints.get_row(0), Some(JsonValue::Int(42)));
        assert_eq!(coerced_ints.get_row(1), None);
        assert_eq!(coerced_ints.get_row(2), Some(JsonValue::Int(7)));
        assert_eq!(coerced_ints.get_row(3), None);

        // 4. DictStrRle stays compact DictStrRle under Null default and respects row_count limit.
        let rle_col = DecodedAttrColumn {
            repr: DecodedAttrColRepr::DictStrRle {
                row_ids: vec![0, 1, 3, 4],
                dict: vec!["p1".into(), "p2".into()],
                run_ids: vec![0, 1],
                run_ends: vec![2, 4],
            },
        };
        let sparse_rle = rle_col.with_default(4, &CustomColType::String, &JsonValue::Null);
        match &sparse_rle.repr {
            DecodedAttrColRepr::DictStrRle { row_ids, dict, run_ids, run_ends } => {
                assert_eq!(row_ids, &vec![0, 1, 3]);
                assert_eq!(dict, &vec!["p1".to_string(), "p2".to_string()]);
                assert_eq!(run_ids, &vec![0, 1]);
                assert_eq!(run_ends, &vec![2, 3]);
            }
            other => panic!("expected compact DictStrRle under Null default, got {other:?}"),
        }
        assert_eq!(sparse_rle.get_row(2), None);
        assert_eq!(sparse_rle.get_row(3), Some(JsonValue::String("p2".into())));
        assert_eq!(sparse_rle.get_row(4), None);

        // 5. DirectStr, Ints, Floats, Bools, and Map coerce stored entries and omit Null/missing.
        let direct = DecodedAttrColumn {
            repr: DecodedAttrColRepr::DirectStr {
                row_ids: vec![1, 3],
                vals: vec!["10".into(), "20".into()],
            },
        }
        .with_default(4, &CustomColType::Int64, &JsonValue::Null);
        assert_eq!(direct.get_row(0), None);
        assert_eq!(direct.get_row(1), Some(JsonValue::Int(10)));
        assert_eq!(direct.get_row(3), Some(JsonValue::Int(20)));

        let ints = DecodedAttrColumn {
            repr: DecodedAttrColRepr::Ints {
                row_ids: vec![2],
                vals: vec![99],
            },
        }
        .with_default(3, &CustomColType::String, &JsonValue::Null);
        assert_eq!(ints.get_row(0), None);
        assert_eq!(ints.get_row(2), Some(JsonValue::String("99".into())));

        let floats = DecodedAttrColumn {
            repr: DecodedAttrColRepr::Floats {
                row_ids: vec![1],
                vals: vec![1.5],
            },
        }
        .with_default(3, &CustomColType::String, &JsonValue::Null);
        assert_eq!(floats.get_row(0), None);
        assert_eq!(floats.get_row(1), Some(JsonValue::String("1.5".into())));

        let bools = DecodedAttrColumn {
            repr: DecodedAttrColRepr::Bools {
                row_ids: vec![0],
                vals: vec![true],
            },
        }
        .with_default(2, &CustomColType::String, &JsonValue::Null);
        assert_eq!(bools.get_row(0), Some(JsonValue::String("true".into())));
        assert_eq!(bools.get_row(1), None);

        let mut map = HashMap::new();
        map.insert(0, JsonValue::Null);
        map.insert(3, JsonValue::Int(7));
        map.insert(1, JsonValue::String("ok".into()));
        let from_map = DecodedAttrColumn::from_map(map).with_default(
            4,
            &CustomColType::String,
            &JsonValue::Null,
        );
        assert_eq!(from_map.get_row(0), None);
        assert_eq!(from_map.get_row(1), Some(JsonValue::String("ok".into())));
        assert_eq!(from_map.get_row(2), None);
        assert_eq!(from_map.get_row(3), Some(JsonValue::String("7".into())));

        // 6. Point-read `with_default_at_rows` with Null default returns only present target rows.
        let at_empty = DecodedAttrColumn::empty().with_default_at_rows(
            &[0, 2],
            &CustomColType::String,
            &JsonValue::Null,
        );
        assert!(matches!(at_empty.repr, DecodedAttrColRepr::Empty));
        assert_eq!(at_empty.get_row(0), None);

        let at_dict = dict_col.with_default_at_rows(
            &[0, 1, 2, 3],
            &CustomColType::String,
            &JsonValue::Null,
        );
        assert_eq!(at_dict.get_row(0), None);
        assert_eq!(at_dict.get_row(1), Some(JsonValue::String("org_a".into())));
        assert_eq!(at_dict.get_row(2), None);
        assert_eq!(at_dict.get_row(3), Some(JsonValue::String("org_b".into())));
    }
}
