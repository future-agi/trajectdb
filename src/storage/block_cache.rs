//! Byte-Budgeted Thread-Safe LRU Block Cache & `CachedObjectStore` Wrapper.
//!
//! Eliminates repeated S3 / GCS byte-range GETs for hot columnar segment footers, zonemaps,
//! and frequently scanned subcolumns while enforcing a strict upper bound on RAM usage!

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::error::Result;
use crate::storage::object_store::ObjectStore;

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct CacheKey {
    object_key: String,
    start: u64,
    end_inclusive: u64,
}

struct CacheEntry {
    bytes: Arc<Vec<u8>>,
    seq: u64,
}

struct LruInner {
    map: HashMap<CacheKey, CacheEntry>,
    order: VecDeque<(CacheKey, u64)>,
    object_gen: HashMap<String, u64>,
    current_bytes: usize,
    next_seq: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct BlockCacheStats {
    pub current_bytes: usize,
    pub max_bytes: usize,
    pub entries: usize,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
}

/// Strictly byte-budgeted thread-safe LRU cache for immutable object-store byte ranges.
pub struct LruBlockCache {
    max_bytes: usize,
    inner: Mutex<LruInner>,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
}

impl LruBlockCache {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            inner: Mutex::new(LruInner {
                map: HashMap::new(),
                order: VecDeque::new(),
                object_gen: HashMap::new(),
                current_bytes: 0,
                next_seq: 1,
            }),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        }
    }

    /// Snapshot current invalidation generation for `object_key` before performing an uncached read.
    pub fn object_generation(&self, object_key: &str) -> u64 {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.object_gen.get(object_key).copied())
            .unwrap_or(0)
    }

    pub fn get(&self, object_key: &str, start: u64, end_inclusive: u64) -> Option<Vec<u8>> {
        if self.max_bytes == 0 {
            return None;
        }
        let k = CacheKey {
            object_key: object_key.to_string(),
            start,
            end_inclusive,
        };
        let mut g = self.inner.lock().ok()?;
        let seq = g.next_seq;
        let bytes = if let Some(entry) = g.map.get_mut(&k) {
            entry.seq = seq;
            entry.bytes.clone()
        } else {
            drop(g);
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        g.next_seq = seq.wrapping_add(1);
        g.order.push_back((k, seq));
        // Periodically compact stale queue nodes to keep order queue bounded
        if g.order.len() > g.map.len().saturating_mul(4).max(256) {
            Self::compact_queue(&mut g);
        }
        self.hits.fetch_add(1, Ordering::Relaxed);
        Some((*bytes).clone())
    }

    pub fn put(&self, object_key: &str, start: u64, end_inclusive: u64, data: Vec<u8>) {
        self.put_if_generation(object_key, start, end_inclusive, data, None);
    }

    /// Insert fetched bytes ONLY if no concurrent `invalidate_object` advanced `expected_gen` while
    /// the remote read was in flight (prevents stale cache fill races!).
    pub fn put_if_generation(
        &self,
        object_key: &str,
        start: u64,
        end_inclusive: u64,
        data: Vec<u8>,
        expected_gen: Option<u64>,
    ) {
        if self.max_bytes == 0 || data.len() > self.max_bytes {
            return;
        }
        let Ok(mut g) = self.inner.lock() else {
            return;
        };
        if let Some(exp) = expected_gen {
            let cur = g.object_gen.get(object_key).copied().unwrap_or(0);
            if cur != exp {
                return;
            }
        }
        let k = CacheKey {
            object_key: object_key.to_string(),
            start,
            end_inclusive,
        };
        let new_len = data.len();
        if let Some(old) = g.map.remove(&k) {
            g.current_bytes = g.current_bytes.saturating_sub(old.bytes.len());
        }
        while g.current_bytes.saturating_add(new_len) > self.max_bytes {
            let Some((cand_key, cand_seq)) = g.order.pop_front() else {
                break;
            };
            let is_live = g
                .map
                .get(&cand_key)
                .is_some_and(|e| e.seq == cand_seq);
            if is_live
                && let Some(evicted) = g.map.remove(&cand_key)
            {
                g.current_bytes = g.current_bytes.saturating_sub(evicted.bytes.len());
                self.evictions.fetch_add(1, Ordering::Relaxed);
            }
        }
        let seq = g.next_seq;
        g.next_seq = seq.wrapping_add(1);
        g.current_bytes = g.current_bytes.saturating_add(new_len);
        g.map.insert(
            k.clone(),
            CacheEntry {
                bytes: Arc::new(data),
                seq,
            },
        );
        g.order.push_back((k, seq));
    }

    /// Invalidate all cached byte ranges for `object_key` and advance its generation fence.
    pub fn invalidate_object(&self, object_key: &str) {
        let Ok(mut g) = self.inner.lock() else {
            return;
        };
        let e = g.object_gen.entry(object_key.to_string()).or_insert(0);
        *e = e.wrapping_add(1);
        let doomed: Vec<CacheKey> = g
            .map
            .keys()
            .filter(|k| k.object_key == object_key)
            .cloned()
            .collect();
        for k in doomed {
            if let Some(removed) = g.map.remove(&k) {
                g.current_bytes = g.current_bytes.saturating_sub(removed.bytes.len());
            }
        }
    }

    pub fn stats(&self) -> BlockCacheStats {
        let (current_bytes, entries) = self
            .inner
            .lock()
            .map(|g| (g.current_bytes, g.map.len()))
            .unwrap_or((0, 0));
        BlockCacheStats {
            current_bytes,
            max_bytes: self.max_bytes,
            entries,
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
        }
    }

    fn compact_queue(g: &mut LruInner) {
        let mut live: Vec<(CacheKey, u64)> = g
            .map
            .iter()
            .map(|(k, e)| (k.clone(), e.seq))
            .collect();
        live.sort_by_key(|(_, seq)| *seq);
        g.order = live.into_iter().collect();
    }
}

/// Transparent caching decorator implementing `ObjectStore` over any remote S3/GCS/LocalFS store.
pub struct CachedObjectStore {
    inner: Arc<dyn ObjectStore>,
    cache: Arc<LruBlockCache>,
}

impl CachedObjectStore {
    pub fn new(inner: Arc<dyn ObjectStore>, cache: Arc<LruBlockCache>) -> Self {
        Self { inner, cache }
    }

    pub fn cache(&self) -> &Arc<LruBlockCache> {
        &self.cache
    }

    pub fn inner_store(&self) -> &Arc<dyn ObjectStore> {
        &self.inner
    }
}

impl ObjectStore for CachedObjectStore {
    fn uri_root(&self) -> Result<Option<String>> {
        self.inner.uri_root()
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        let clean = key.trim_start_matches('/');
        self.inner.put(key, data)?;
        self.cache.invalidate_object(clean);
        Ok(())
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        let clean = key.trim_start_matches('/');
        let created = self.inner.put_if_none_match(key, data)?;
        if created {
            self.cache.invalidate_object(clean);
        }
        Ok(created)
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        let clean = key.trim_start_matches('/');
        if let Some(hit) = self.cache.get(clean, 0, u64::MAX) {
            return Ok(hit);
        }
        let gen_before = self.cache.object_generation(clean);
        let data = self.inner.get(key)?;
        if data.len() <= self.cache.max_bytes / 2 {
            self.cache
                .put_if_generation(clean, 0, u64::MAX, data.clone(), Some(gen_before));
        }
        Ok(data)
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        let clean = key.trim_start_matches('/');
        if let Some(hit) = self.cache.get(clean, start, end_inclusive) {
            return Ok(hit);
        }
        let gen_before = self.cache.object_generation(clean);
        let data = self.inner.get_range(key, start, end_inclusive)?;
        self.cache
            .put_if_generation(clean, start, end_inclusive, data.clone(), Some(gen_before));
        Ok(data)
    }

    fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key)
    }

    fn head_size(&self, key: &str) -> Result<Option<u64>> {
        self.inner.head_size(key)
    }

    fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
        self.inner.last_modified_secs(key)
    }

    fn delete(&self, key: &str) -> Result<()> {
        let clean = key.trim_start_matches('/');
        self.inner.delete(key)?;
        self.cache.invalidate_object(clean);
        Ok(())
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
    }

    fn invalidate_cached(&self, key: &str) {
        self.cache.invalidate_object(key.trim_start_matches('/'));
        self.inner.invalidate_cached(key);
    }

    fn retain_cached_objects(&self, live: &std::collections::HashSet<String>) {
        // The block cache lives in RAM and starts empty on every open; forward to the
        // persistent layers underneath.
        self.inner.retain_cached_objects(live);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::object_store::InMemoryObjectStore;

    #[test]
    fn test_lru_block_cache_bounds_and_invalidation() {
        let mem = Arc::new(InMemoryObjectStore::new());
        mem.put("seg/a.tseg", &[1u8; 64]).unwrap();
        mem.put("seg/b.tseg", &[2u8; 64]).unwrap();
        let cache = Arc::new(LruBlockCache::new(80));
        let cached = CachedObjectStore::new(mem.clone(), cache.clone());

        let r1 = cached.get_range("seg/a.tseg", 0, 49).unwrap();
        assert_eq!(r1.len(), 50);
        assert_eq!(cache.stats().misses, 1);
        assert_eq!(cache.stats().hits, 0);

        // Second read hits cache!
        let r2 = cached.get_range("seg/a.tseg", 0, 49).unwrap();
        assert_eq!(r2, r1);
        assert_eq!(cache.stats().hits, 1);

        // Reading 50 bytes from b.tseg evicts a.tseg (50 + 50 > 80)
        let _ = cached.get_range("seg/b.tseg", 0, 49).unwrap();
        assert!(cache.stats().current_bytes <= 80);
        assert_eq!(cache.stats().evictions, 1);

        // Overwrite invalidates cached entry!
        cached.put("seg/b.tseg", &[9u8; 64]).unwrap();
        let r3 = cached.get_range("seg/b.tseg", 0, 49).unwrap();
        assert_eq!(r3[0], 9);
    }
}
