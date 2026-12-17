//! Exact sample storage and order statistics for the spans aggregate executor.
use super::{JsonValue, Ordering, QueryExecutionContext, Result};
use crate::codec::columnar::DecodedU64Col;
use crate::eval::stats::quantile_exact_ch_rank;

/// Repartition only the sub-slices containing outstanding ranks. Equal ranks
/// share the same pivot. `ranks` is sorted; the caller keeps the level order.
fn partition_ranks<T>(
    values: &mut [T],
    base: usize,
    ranks: &[usize],
    cmp: impl Fn(&T, &T) -> Ordering + Copy,
) {
    if ranks.is_empty() {
        return;
    }
    let rank = ranks[ranks.len() / 2];
    let (left, _, right) = values.select_nth_unstable_by(rank - base, cmp);
    partition_ranks(
        left,
        base,
        &ranks[..ranks.partition_point(|&i| i < rank)],
        cmp,
    );
    partition_ranks(
        right,
        rank + 1,
        &ranks[ranks.partition_point(|&i| i <= rank)..],
        cmp,
    );
}

/// ClickHouse `quantileExact` / `quantilesExact` element selection for every
/// level in `pcts` (`[0.0, 100.0]`), at the rank `crate::eval::stats::quantile_exact_ch`
/// picks. Works in the caller's typed buffer instead of copying it once per level:
/// one linear selection for a single level, one partition per distinct rank for a
/// few levels, one sort otherwise. The buffer is permuted; its multiset is unchanged.
pub(super) fn select_exact_elements<T>(
    values: &mut [T],
    pcts: &[f64],
    multi: bool,
    cmp: impl Fn(&T, &T) -> Ordering + Copy,
    to_json: impl Fn(&T) -> JsonValue,
) -> JsonValue {
    let n = values.len();
    let index = |p: f64| quantile_exact_ch_rank(n, p);
    if n > 1 {
        if let [p] = pcts {
            values.select_nth_unstable_by(index(*p), cmp);
        } else if pcts.len() <= 16 && n > 32 {
            // Dashboards usually ask for 3 to 5 levels. Bound the rank scratch
            // space, and sort once for tiny groups or long lists of levels.
            let mut ranks = [0usize; 16];
            let ranks = &mut ranks[..pcts.len()];
            for (rank, pct) in ranks.iter_mut().zip(pcts) {
                *rank = index(*pct);
            }
            ranks.sort_unstable();
            partition_ranks(values, 0, ranks, cmp);
        } else {
            values.sort_unstable_by(cmp);
        }
    }
    let at = |p: &f64| values.get(index(*p)).map_or(JsonValue::Null, &to_json);
    if multi {
        JsonValue::Array(pcts.iter().map(at).collect())
    } else {
        pcts.first().map_or(JsonValue::Null, at)
    }
}

/// Both source capacities are already charged to the query budget. Reuse the
/// larger buffer and prevent geometric growth beyond their combined allocation.
pub(super) fn merge_samples<T>(mut dst: Vec<T>, mut src: Vec<T>) -> Vec<T> {
    if dst.capacity() < src.capacity() {
        std::mem::swap(&mut dst, &mut src);
    }
    dst.reserve_exact(src.len());
    dst.append(&mut src);
    dst
}

/// Unfiltered, ungrouped integer ranks need every sample. Charge the capacity
/// growth before extending, then unpack BP128 directly into the final typed buffer.
pub(super) fn append_integer_column(
    samples: &mut Vec<i64>,
    column: &DecodedU64Col,
    ctx: &QueryExecutionContext,
) -> Result<()> {
    let start = samples.len();
    let end = start.saturating_add(column.len());
    let growth = end.saturating_sub(samples.capacity());
    ctx.reserve_memory(growth.saturating_mul(std::mem::size_of::<i64>()))?;
    samples.reserve_exact(column.len());
    const TILE: usize = 4096;
    match column {
        DecodedU64Col::Dense(values) => {
            for chunk in values.chunks(TILE) {
                ctx.check()?;
                samples.extend(chunk.iter().map(|&x| x as i64));
            }
        }
        DecodedU64Col::Bp128(packed) => {
            for offset in (0..column.len()).step_by(TILE) {
                ctx.check()?;
                let count = TILE.min(column.len() - offset);
                samples.resize(start + offset + count, 0);
                let read = packed.unpack_range_i64(offset, count, &mut samples[start + offset..]);
                debug_assert_eq!(read, count);
            }
        }
        DecodedU64Col::Rle { vals, run_ends, .. } => {
            for (&value, &run_end) in vals.iter().zip(run_ends) {
                let limit = start + run_end as usize;
                while samples.len() < limit {
                    ctx.check()?;
                    samples.resize(limit.min(samples.len() + TILE), value as i64);
                }
            }
        }
    }
    debug_assert_eq!(samples.len(), end);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eval::stats::quantile_exact_ch;

    #[test]
    fn in_place_ranks_match_the_copying_selection() {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let pcts = [0.0, 1.0, 25.0, 50.0, 50.0, 90.0, 99.0, 99.9, 100.0];
        // Sizes cover the single-rank, partitioned and sorted branches.
        for n in [0usize, 1, 2, 31, 32, 33, 100, 1000] {
            let ints: Vec<i64> = (0..n).map(|_| (next() % 97) as i64 - 40).collect();
            let floats: Vec<f64> = ints.iter().map(|&x| x as f64 * 0.5).collect();
            for levels in [&pcts[3..4], &pcts[3..6], &pcts[..]] {
                let expect = |values: &[f64]| -> Vec<JsonValue> {
                    levels
                        .iter()
                        .map(|&p| {
                            if values.is_empty() {
                                JsonValue::Null
                            } else {
                                JsonValue::Float(quantile_exact_ch(values, p))
                            }
                        })
                        .collect()
                };
                let mut buf = floats.clone();
                let got = select_exact_elements(&mut buf, levels, true, f64::total_cmp, |&x| {
                    JsonValue::Float(x)
                });
                assert_eq!(got, JsonValue::Array(expect(&floats)), "f64 n={n} {levels:?}");
                // The buffer is permuted, never changed: a second pass agrees.
                let again = select_exact_elements(&mut buf, levels, true, f64::total_cmp, |&x| {
                    JsonValue::Float(x)
                });
                assert_eq!(again, got, "repeat n={n} {levels:?}");

                let as_f64: Vec<f64> = ints.iter().map(|&x| x as f64).collect();
                let mut ibuf = ints.clone();
                let got = select_exact_elements(&mut ibuf, levels, false, i64::cmp, |&x| {
                    JsonValue::Float(x as f64)
                });
                let first = expect(&as_f64).into_iter().next().unwrap_or(JsonValue::Null);
                assert_eq!(got, first, "i64 n={n} {levels:?}");
            }
        }
    }

    #[test]
    fn merged_samples_stay_within_both_charged_capacities() {
        let mut small = Vec::with_capacity(8);
        small.extend([3i64, 1]);
        let mut large = Vec::with_capacity(32);
        large.extend([2i64; 20]);
        let charged = small.capacity() + large.capacity();
        let mut merged = merge_samples(small, large);
        assert_eq!(merged.len(), 22);
        assert!(merged.capacity() <= charged);
        merged.sort_unstable();
        assert_eq!(merged[..2], [1, 2]);
        assert_eq!(merged[21], 3);
    }
}
