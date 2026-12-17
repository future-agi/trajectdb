//! Resolve span versions in source order without keeping span payloads in RAM.
//! Large scans partition only keys and row locations, never re-reading a segment
//! for each partition. The second pass can stream winners in the original order.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::hash::{BuildHasher, RandomState};
use std::path::Path;

use crate::crypto::aead::KeyRing;
use crate::error::{DbError, Result};
use crate::model::span::Span;
use crate::query::spill::{SpillDir, read_spill_frame, write_spill_frame};
use crate::storage::deletion_vec::RoaringBitmap32;
use crate::storage::materialized_views::encode_span_lww_key;

/// Input rows per key partition. A partition also stops at twice this many distinct keys.
const PARTITION_ROWS: u64 = 512 * 1024;
/// Upper bound on the number of key partitions of one scan.
const MAX_PARTITIONS: u64 = 4096;
/// Fixed header of one spilled record: key length, version, delete flag, source and row.
const RECORD_HEADER: usize = 4 + 8 + 1 + 4 + 4;

#[derive(Default)]
struct Partition {
    buf: Vec<u8>,
    frames: usize,
}

// Source and row are increasing, so a tuple comparison breaks ties exactly
// like the base scan: version, delete flag, then the later physical row.
type Rank = (u64, bool, u32, u32);

/// Per-source masks of the rows that lose LWW resolution. Callers add every
/// tracked row in source order, then [`SpanWinnerMasks::finish`] returns one
/// bitmap of losing row positions per source.
pub(crate) struct SpanWinnerMasks {
    losers: Vec<RoaringBitmap32>,
    winners: HashMap<Vec<u8>, Rank>,
    hash: RandomState,
    parts: Vec<Partition>,
    spill: SpillDir,
    frame_bytes: usize,
}

impl SpanWinnerMasks {
    pub(crate) fn new(
        root: &Path,
        kr: Option<&KeyRing>,
        sources: usize,
        rows: u64,
    ) -> Result<Self> {
        let count = rows.div_ceil(PARTITION_ROWS).max(1);
        if count > MAX_PARTITIONS || u32::try_from(sources).is_err() {
            return Err(DbError::ResourceExhausted(
                "span winner scan exceeds partition budget".into(),
            ));
        }
        let count = count as usize;
        Ok(Self {
            losers: vec![RoaringBitmap32::new(); sources],
            winners: HashMap::new(),
            hash: RandomState::new(),
            parts: (0..count).map(|_| Partition::default()).collect(),
            spill: SpillDir::new(root).with_key_ring(kr.cloned()),
            frame_bytes: (32 * 1024 * 1024 / count).min(256 * 1024),
        })
    }

    pub(crate) fn add(&mut self, source: usize, row: usize, span: &Span) -> Result<()> {
        let row = u32::try_from(row)
            .map_err(|_| DbError::ResourceExhausted("span winner row exceeds u32".into()))?;
        let source = u32::try_from(source)
            .map_err(|_| DbError::ResourceExhausted("span winner source exceeds u32".into()))?;
        let key = encode_span_lww_key(span);
        let rank = (span.lww_version(), span.is_lww_deleted(), source, row);
        if self.parts.len() == 1 {
            return self.resolve(key, rank);
        }
        let index = (self.hash.hash_one(&key) % self.parts.len() as u64) as usize;
        let part = &mut self.parts[index];
        let len = u32::try_from(key.len())
            .map_err(|_| DbError::ResourceExhausted("span winner key exceeds u32".into()))?;
        part.buf.extend_from_slice(&len.to_le_bytes());
        part.buf.extend_from_slice(&rank.0.to_le_bytes());
        part.buf.push(u8::from(rank.1));
        part.buf.extend_from_slice(&rank.2.to_le_bytes());
        part.buf.extend_from_slice(&rank.3.to_le_bytes());
        part.buf.extend_from_slice(&key);
        if part.buf.len() >= self.frame_bytes {
            let path = self.spill.ensure_created()?.join(index.to_string());
            let mut file = OpenOptions::new().create(true).append(true).open(path)?;
            let aad = format!("span-winners/{index}/{}", part.frames);
            write_spill_frame(&mut file, &part.buf, self.spill.key_ring(), aad.as_bytes())?;
            part.frames += 1;
            part.buf.clear();
        }
        Ok(())
    }

    fn resolve(&mut self, key: Vec<u8>, rank: Rank) -> Result<()> {
        if let Some(prev) = self.winners.get_mut(&key) {
            let (_, _, source, row) = if rank > *prev {
                std::mem::replace(prev, rank)
            } else {
                rank
            };
            self.losers[source as usize].insert(row);
        } else {
            if self.winners.len() >= 2 * PARTITION_ROWS as usize {
                return Err(DbError::ResourceExhausted(
                    "span LWW partition exceeded key budget".into(),
                ));
            }
            self.winners.insert(key, rank);
        }
        Ok(())
    }

    fn resolve_frame(&mut self, mut bytes: &[u8]) -> Result<()> {
        let invalid = || DbError::Corruption("invalid span winner spill".into());
        while !bytes.is_empty() {
            let (header, rest) = bytes.split_at_checked(RECORD_HEADER).ok_or_else(invalid)?;
            let len = u32::from_le_bytes(header[..4].try_into().map_err(|_| invalid())?) as usize;
            let version = u64::from_le_bytes(header[4..12].try_into().map_err(|_| invalid())?);
            let source = u32::from_le_bytes(header[13..17].try_into().map_err(|_| invalid())?);
            let row = u32::from_le_bytes(header[17..21].try_into().map_err(|_| invalid())?);
            if source as usize >= self.losers.len() {
                return Err(invalid());
            }
            let (key, tail) = rest.split_at_checked(len).ok_or_else(invalid)?;
            self.resolve(key.to_vec(), (version, header[12] != 0, source, row))?;
            bytes = tail;
        }
        Ok(())
    }

    /// Resolve each partition in turn and return the losing rows of every source.
    pub(crate) fn finish(mut self) -> Result<Vec<RoaringBitmap32>> {
        for (index, part) in std::mem::take(&mut self.parts).into_iter().enumerate() {
            self.winners.clear();
            if part.frames > 0 {
                let mut file = File::open(self.spill.path().join(index.to_string()))?;
                for frame in 0..part.frames {
                    let aad = format!("span-winners/{index}/{frame}");
                    let bytes = read_spill_frame(&mut file, self.spill.key_ring(), aad.as_bytes())?
                        .ok_or_else(|| DbError::Corruption("missing span winner frame".into()))?;
                    self.resolve_frame(&bytes)?;
                }
            }
            self.resolve_frame(&part.buf)?;
        }
        Ok(self.losers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::json::JsonValue;
    use crate::model::ids::SpanId;

    #[test]
    fn spilled_versions_match_in_memory_masks() -> Result<()> {
        let root = std::env::temp_dir();
        let kr = KeyRing::new(1, [0x31; 32]);
        for rows in [3, PARTITION_ROWS + 1] {
            let mut masks = SpanWinnerMasks::new(&root, Some(&kr), 2, rows)?;
            masks.frame_bytes = 1;
            let mut span = Span {
                span_id: SpanId::new_random(),
                ..Span::default()
            };
            masks.add(0, 0, &span)?;
            masks.add(1, 0, &span)?;
            span.attributes
                .insert("is_deleted".into(), JsonValue::Bool(true));
            masks.add(1, 1, &span)?;
            span.attributes.clear();
            masks.add(1, 2, &span)?;
            let losers = masks.finish()?;
            assert!(losers[0].contains(0) && losers[1].contains(0));
            assert!(!losers[1].contains(1) && losers[1].contains(2));
        }
        Ok(())
    }

    #[test]
    fn partition_budget_is_enforced_before_scanning() {
        let root = std::env::temp_dir();
        let too_many = PARTITION_ROWS * MAX_PARTITIONS + 1;
        assert!(matches!(
            SpanWinnerMasks::new(&root, None, 1, too_many),
            Err(DbError::ResourceExhausted(_))
        ));
        assert!(SpanWinnerMasks::new(&root, None, 1, PARTITION_ROWS * MAX_PARTITIONS).is_ok());
    }
}
