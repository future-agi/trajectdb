//! Persistent live OIDC verifier overrides. Keeps the startup configuration separate
//! so an explicit reset can restore it without merging two generations.
use super::*;
use crate::codec::json;
use crate::storage::stateless_ingest::stateless_state_key;
use crate::streaming::{
    decode_sealed_envelope, encode_sealed_envelope, read_bounded_file, write_atomic_0600,
};

const FILE: &str = "oidc_settings.bin";
const MAGIC: &[u8; 6] = b"TOIDC1";
const AAD: &[u8] = b"trajectdb:oidc-settings:v1";
const MAX_SIZE: usize = 8 * 1024 * 1024;

#[derive(Clone)]
enum Location {
    Local(PathBuf),
    Object(Arc<dyn ObjectStore>, String),
}

impl Location {
    fn read(&self) -> Result<Option<Vec<u8>>> {
        match self {
            Self::Object(store, key) => match store.get_bounded(key, MAX_SIZE as u64) {
                Err(DbError::NotFound(_)) => Ok(None),
                result => result.map(Some),
            },
            Self::Local(path) => match read_bounded_file(path, MAX_SIZE) {
                Err(DbError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                result => result.map(Some),
            },
        }
    }

    fn write(&self, bytes: &[u8]) -> Result<()> {
        match self {
            Self::Local(path) => {
                write_atomic_0600(path, bytes)?;
                crate::storage::kernel_io::sync_dir(path.parent().unwrap_or(Path::new(".")))?;
                Ok(())
            }
            Self::Object(store, key) => store.put(key, bytes),
        }
    }
}

pub(super) struct Settings {
    location: Location,
    saved: bool,
    poll: ReloadState,
}

impl Settings {
    /// Settings at `location`. `digest` is the BLAKE3 digest of the record bytes just loaded,
    /// `None` when there was no record.
    fn at(location: Location, saved: bool, digest: Option<[u8; 32]>) -> Self {
        Self {
            location,
            saved,
            poll: ReloadState {
                applied_digest: digest,
                ..ReloadState::default()
            },
        }
    }
}

/// Consecutive failed reloads after which a read-only node may report `/readyz` not ready.
pub(crate) const OIDC_RELOAD_FAILURES_NOT_READY: u32 = 3;

/// How long reloads must keep failing before a read-only node reports `/readyz` not ready, so a
/// brief object-store error does not take every reader out of service.
pub(crate) const OIDC_RELOAD_NOT_READY_AFTER: std::time::Duration =
    std::time::Duration::from_secs(30);

/// Minimum time between two reloads of the saved OIDC settings by the manifest tailer of a
/// read-only node. The manifest poll can be much shorter; the settings object is read on the
/// first manifest poll after this interval has passed.
pub(crate) const OIDC_RELOAD_MIN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

/// Whether the manifest tailer reloads the saved OIDC settings at `now`, given its last reload.
pub(super) fn reload_due(last: Option<std::time::Instant>, now: std::time::Instant) -> bool {
    last.is_none_or(|t| now.saturating_duration_since(t) >= OIDC_RELOAD_MIN_INTERVAL)
}

/// State of the periodic reload of the saved record on a read-only node.
#[derive(Default)]
struct ReloadState {
    /// BLAKE3 digest of the record bytes this process last loaded or applied, `None` when there
    /// was no record. A reload compares the stored bytes with it to detect a change.
    applied_digest: Option<[u8; 32]>,
    consecutive_failures: u32,
    /// Reloads that failed and kept the settings in force.
    failures_total: u64,
    /// When the current run of consecutive failures started.
    failing_since: Option<std::time::Instant>,
    /// Unix seconds when a reload check last finished without an error; 0 before the first.
    last_reload_unix_secs: u64,
    /// Overrides [`OIDC_RELOAD_NOT_READY_AFTER`].
    not_ready_after: Option<std::time::Duration>,
}

fn invalid_settings() -> DbError {
    DbError::Corruption(
        "cannot load saved OIDC settings; check storage and encryption configuration".into(),
    )
}

// The public summary deliberately omits symmetric fields. Only this private
// serializer adds them, and the serialized object is never an API response.
fn serialize(cfg: &OidcConfig) -> Vec<u8> {
    let mut record = cfg.to_public_json();
    if let JsonValue::Object(ref mut fields) = record {
        fields.remove("jwks_count");
        fields.remove("has_hs256_secret");
        if cfg.clock_skew_secs > i64::MAX as u64 {
            fields.insert(
                "clock_skew_secs".into(),
                JsonValue::String(cfg.clock_skew_secs.to_string()),
            );
        }
        if let Some(value) = &cfg.hs256_secret {
            fields.insert("hs256_secret".into(), JsonValue::String(value.clone()));
        }
        if let Some(JsonValue::Array(keys)) = fields.get_mut("jwks") {
            for (json, key) in keys.iter_mut().zip(&cfg.jwks) {
                if let (JsonValue::Object(values), Some(material)) = (json, &key.k) {
                    values.insert("k".into(), JsonValue::String(material.clone()));
                }
            }
        }
    }
    record.to_canonical_string().into_bytes()
}

fn has_symmetric_material(cfg: &OidcConfig) -> bool {
    cfg.hs256_secret.is_some() || cfg.jwks.iter().any(|j| j.k.is_some())
}

pub(crate) fn encode_record(
    cfg: Option<&OidcConfig>,
    ring: Option<&KeyRing>,
    require_ring_for_secrets: bool,
) -> Result<Vec<u8>> {
    let ring = ring.filter(|r| r.has_master_key());
    if let Some(c) = cfg {
        c.validate()?;
    }
    let sensitive = cfg.is_some_and(has_symmetric_material);
    if sensitive && ring.is_none() && require_ring_for_secrets {
        return Err(DbError::InvalidArgument(
            "symmetric OIDC settings require an encryption key ring on this storage backend"
                .into(),
        ));
    }
    // A null record is an atomic reset. It erases the saved payload
    // without introducing a remove-before-rename window.
    let mut raw = cfg.map(serialize).unwrap_or_else(|| b"null".to_vec());
    let encoded = encode_sealed_envelope(MAGIC, AAD, &raw, ring, false);
    crate::crypto::aead::zeroize_bytes(&mut raw);
    let mut bytes = encoded?;
    if bytes.len() > MAX_SIZE {
        crate::crypto::aead::zeroize_bytes(&mut bytes);
        return Err(DbError::PayloadTooLarge(
            "OIDC settings exceed 8 MiB".into(),
        ));
    }
    Ok(bytes)
}

pub(crate) fn decode_record(
    bytes: &[u8],
    ring: Option<&KeyRing>,
    require_ring_for_secrets: bool,
) -> Result<Option<OidcConfig>> {
    let ring = ring.filter(|r| r.has_master_key());
    let decoded = decode(bytes, ring)?;
    if require_ring_for_secrets
        && ring.is_none()
        && decoded.as_ref().is_some_and(has_symmetric_material)
    {
        return Err(invalid_settings());
    }
    Ok(decoded)
}

pub(crate) fn read_local_raw(directory: &Path) -> Result<Option<Vec<u8>>> {
    Location::Local(directory.join(FILE)).read()
}

fn decode(bytes: &[u8], ring: Option<&KeyRing>) -> Result<Option<OidcConfig>> {
    let mut raw =
        decode_sealed_envelope(bytes, MAGIC, AAD, ring).map_err(|_| invalid_settings())?;
    let parsed = std::str::from_utf8(&raw)
        .ok()
        .and_then(|text| json::parse(text).ok());
    crate::crypto::aead::zeroize_bytes(&mut raw);
    match parsed {
        Some(JsonValue::Null) => Ok(None),
        Some(value) => OidcConfig::from_json(&value)
            .map(Some)
            .map_err(|_| invalid_settings()),
        None => Err(invalid_settings()),
    }
}

impl Settings {
    pub(super) fn open(config: &DbConfig, ring: Option<&KeyRing>) -> Result<(Self, OidcVerifier)> {
        let location = if let Some((store, cfg)) = &config.stateless_s3 {
            Location::Object(store.clone(), stateless_state_key(&cfg.prefix, FILE)?)
        } else if let Some(store) = &config.cold_store
            && (config.object_store_primary || config.read_only)
        {
            Location::Object(
                store.clone(),
                stateless_state_key(&config.object_store_prefix, FILE)?,
            )
        } else {
            Location::Local(config.data_dir.join(FILE))
        };
        let ring = ring.filter(|r| r.has_master_key());
        let data = location.read()?;
        let saved = data
            .as_deref()
            .map(|bytes| decode(bytes, ring))
            .transpose()?
            .flatten();
        let digest = data.as_deref().map(crate::crypto::blake3::hash);
        let state = Self::at(location, saved.is_some(), digest);
        Ok((
            state,
            OidcVerifier::new(saved.or_else(|| config.oidc_config.clone())),
        ))
    }

    fn save(&self, cfg: Option<&OidcConfig>, ring: Option<&KeyRing>) -> Result<()> {
        // A local POSIX file can be owner-only. A generic object store
        // cannot provide that guarantee, so require encryption for secrets.
        let require_ring_for_secrets = !cfg!(unix) || matches!(self.location, Location::Object(..));
        let mut bytes = encode_record(cfg, ring, require_ring_for_secrets)?;
        let result = self
            .location
            .write(&bytes)
            .map_err(|_| DbError::Storage("could not persist OIDC settings".into()));
        crate::crypto::aead::zeroize_bytes(&mut bytes);
        result
    }

    pub(super) fn rewrap(&self, ring: &KeyRing, upgrade: bool) -> Result<()> {
        if let Some(bytes) = self.location.read()? {
            let cfg = decode(&bytes, (!upgrade).then_some(ring))?;
            self.save(cfg.as_ref(), Some(ring))?;
        }
        Ok(())
    }
}

impl TrajectDb {
    /// Resolve a coordinator's local state directory using the same precedence
    /// as a storage node. A missing override leaves its startup flags in force.
    pub fn coordinator_oidc_settings(
        directory: &Path,
        startup: Option<OidcConfig>,
        ring: Option<&KeyRing>,
    ) -> Result<Option<OidcConfig>> {
        let ring = ring.filter(|r| r.has_master_key());
        let bytes = Location::Local(directory.join(FILE)).read()?;
        let saved = bytes
            .as_deref()
            .map(|data| decode(data, ring))
            .transpose()?
            .flatten();
        Ok(saved.or(startup))
    }

    /// Apply settings that every shard accepted through a coordinator to the coordinator's
    /// own verifier. `None` restores `startup`. With a state directory the record that
    /// [`Self::coordinator_oidc_settings`] reads is saved first, under the verifier's write
    /// lock, so a failed save leaves the previous settings in force. Pass the same `ring`
    /// to both functions. Without a directory the change lasts until the process exits.
    pub fn apply_coordinator_oidc_settings(
        directory: Option<&Path>,
        verifier: &OidcVerifier,
        startup: Option<&OidcConfig>,
        cfg: Option<OidcConfig>,
        ring: Option<&KeyRing>,
    ) -> Result<()> {
        let next = cfg.clone().or_else(|| startup.cloned());
        let Some(directory) = directory else {
            return verifier.replace_after_save(next, || Ok(()));
        };
        let settings = Settings::at(Location::Local(directory.join(FILE)), false, None);
        verifier.replace_after_save(next, || settings.save(cfg.as_ref(), ring))
    }

    /// On a read-only node, re-read the saved OIDC settings record (from the writer's object
    /// store, or from the data directory when the node has none) and apply it when its bytes
    /// differ from the record this process last loaded or applied, so a rotation POSTed to the
    /// writer reaches a running reader without a restart. Returns `Ok(true)` when new settings
    /// were applied and `Ok(false)` when nothing changed; a writable node returns `Ok(false)`
    /// without reading, because it applies its own POSTs.
    ///
    /// - A saved configuration replaces the verifier's settings.
    /// - A saved reset (the null record) restores this node's startup settings.
    /// - A record that cannot be read, decrypted, decoded or validated, or that was present and
    ///   is now missing, leaves the settings in force, counts a failure toward
    ///   `trajectdb_oidc_reload_failures_total` and returns the error. A missing record never
    ///   falls back to the startup settings, which could trust a key that was rotated out. Once
    ///   at least [`OIDC_RELOAD_FAILURES_NOT_READY`] consecutive failures have spanned
    ///   [`OIDC_RELOAD_NOT_READY_AFTER`], `/readyz` reports the node not ready.
    ///
    /// The manifest tailer calls this at most once per [`OIDC_RELOAD_MIN_INTERVAL`].
    pub fn reload_oidc_settings(&self) -> Result<bool> {
        if !self.read_only {
            return Ok(false);
        }
        // Read the record and the open-time context without holding the settings lock: a slow
        // object store must never block `/readyz`, `/metrics` or the settings summary, which
        // take that lock, and key rotation takes the database lock before the settings lock.
        let location = self
            .oidc_settings
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .location
            .clone();
        let fetched = location.read();
        // A failure here is counted like any other failed reload, once the record has changed.
        let context = self.require_unlocked_tde_keyring().and_then(|ring| {
            let startup = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?
                .config
                .oidc_config
                .clone();
            Ok((startup, ring))
        });
        let mut settings = self
            .oidc_settings
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let outcome = (|| -> Result<bool> {
            let bytes = fetched?;
            let digest = bytes.as_deref().map(crate::crypto::blake3::hash);
            if digest == settings.poll.applied_digest {
                return Ok(false);
            }
            // A hard storage error, not `NotFound`, so no caller can mistake it for "no record".
            let Some(bytes) = bytes else {
                return Err(DbError::Storage(
                    "the saved OIDC settings record is missing; the settings in force are kept"
                        .into(),
                ));
            };
            let (startup, ring) = context?;
            let saved = decode(&bytes, ring.as_ref())?;
            let applied_saved = saved.is_some();
            self.oidc.replace_after_save(saved.or(startup), || Ok(()))?;
            settings.saved = applied_saved;
            settings.poll.applied_digest = digest;
            Ok(true)
        })();
        match &outcome {
            Ok(_) => {
                settings.poll.consecutive_failures = 0;
                settings.poll.failing_since = None;
                settings.poll.last_reload_unix_secs = now_unix_nanos() / 1_000_000_000;
            }
            Err(e) => {
                if settings.poll.consecutive_failures == 0 {
                    settings.poll.failing_since = Some(std::time::Instant::now());
                }
                settings.poll.consecutive_failures =
                    settings.poll.consecutive_failures.saturating_add(1);
                settings.poll.failures_total = settings.poll.failures_total.saturating_add(1);
                // Logged on the first failure of a run, then after 2, 4, 8, ... in a row.
                if settings.poll.consecutive_failures.is_power_of_two() {
                    eprintln!(
                        "[trajectdb] warning: could not reload the saved OIDC settings ({} in a row); the settings in force are kept: {e}",
                        settings.poll.consecutive_failures
                    );
                }
            }
        }
        drop(settings);
        if matches!(outcome, Ok(true)) {
            if let Ok(db) = self.inner.read() {
                self.rebuild_auth_cache_locked(&db);
            } else if let Ok(mut cache) = self.auth_cache.write() {
                // Fail closed when the cache cannot be rebuilt against the new settings.
                cache.requires_auth = true;
            }
        }
        outcome
    }

    /// The same reload as [`Self::reload_oidc_settings`]. Both names share one state, so their
    /// failure counts, `/readyz` state and last successful check agree.
    pub fn poll_saved_oidc_settings(&self) -> Result<bool> {
        self.reload_oidc_settings()
    }

    /// `(failed reloads, Unix seconds of the last reload check without an error)` for
    /// `/metrics`. Takes only the settings lock.
    pub(crate) fn oidc_reload_stats(&self) -> (u64, u64) {
        self.oidc_settings
            .lock()
            .map(|s| (s.poll.failures_total, s.poll.last_reload_unix_secs))
            .unwrap_or((0, 0))
    }

    /// `(consecutive, total)` failed reloads of the saved OIDC settings on this read-only node.
    pub fn oidc_settings_reload_failures(&self) -> (u32, u64) {
        self.oidc_settings
            .lock()
            .map(|s| (s.poll.consecutive_failures, s.poll.failures_total))
            .unwrap_or((0, 0))
    }

    /// `true` once the saved OIDC settings failed to reload on at least
    /// [`OIDC_RELOAD_FAILURES_NOT_READY`] consecutive polls spanning at least
    /// [`OIDC_RELOAD_NOT_READY_AFTER`], so `/readyz` reports this node not ready.
    pub fn oidc_settings_reload_degraded(&self) -> bool {
        self.oidc_settings.lock().is_ok_and(|s| {
            let window = s.poll.not_ready_after.unwrap_or(OIDC_RELOAD_NOT_READY_AFTER);
            s.poll.consecutive_failures >= OIDC_RELOAD_FAILURES_NOT_READY
                && s.poll.failing_since.is_some_and(|t| t.elapsed() >= window)
        })
    }

    /// Change how long reloads must keep failing before `/readyz` reports this node not ready
    /// (default [`OIDC_RELOAD_NOT_READY_AFTER`]). For tests.
    #[doc(hidden)]
    pub fn set_oidc_settings_reload_not_ready_after(&self, window: std::time::Duration) {
        if let Ok(mut s) = self.oidc_settings.lock() {
            s.poll.not_ready_after = Some(window);
        }
    }

    pub(crate) fn oidc_settings_summary(&self) -> Result<BTreeMap<String, JsonValue>> {
        let settings = self
            .oidc_settings
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let summary = self.oidc.config_summary();
        let source = if settings.saved {
            "saved"
        } else if summary.is_some() {
            "startup"
        } else {
            "none"
        };
        let mut response = BTreeMap::from([
            ("source".into(), JsonValue::String(source.into())),
            ("configured".into(), JsonValue::Bool(summary.is_some())),
        ]);
        if let Some(summary) = summary {
            response.insert("oidc".into(), summary);
        }
        Ok(response)
    }

    pub(crate) fn update_oidc_settings(&self, cfg: Option<OidcConfig>, actor: &str) -> Result<()> {
        self.ensure_writable()?;
        let _tde = self
            .tde_transition_lock
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut settings = self
            .oidc_settings
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let ring = self.require_unlocked_tde_keyring()?;
        let next = if let Some(config) = &cfg {
            config.validate()?;
            Some(config.clone())
        } else {
            let startup = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?
                .config
                .oidc_config
                .clone();
            if startup.is_none() && !self.with_auth_cache(|c| c.has_key_auth)? {
                return Err(DbError::InvalidArgument(
                    "configure a startup authentication method before resetting OIDC".into(),
                ));
            }
            startup
        };
        let action = if cfg.is_some() {
            "oidc.configure"
        } else {
            "oidc.reset"
        };
        self.require_audit_intent(Some(actor), action)?;
        self.oidc
            .replace_after_save(next, || settings.save(cfg.as_ref(), ring.as_ref()))?;
        settings.saved = cfg.is_some();
        if let Ok(db) = self.inner.read() {
            self.rebuild_auth_cache_locked(&db);
        } else if let Ok(mut cache) = self.auth_cache.write() {
            cache.requires_auth = true;
        }
        // No issuer, endpoint, JWK, allowlist, or request body in the ledger.
        audit::AuditLabels::current(Some(actor), None).record(
            self,
            action,
            "OIDC settings",
            "success",
            false,
        );
        Ok(())
    }
}

#[cfg(test)]
mod reload_tests {
    use super::*;

    /// The manifest tailer reads the settings object on its first tick, then at most once per
    /// `OIDC_RELOAD_MIN_INTERVAL` however short the manifest poll is.
    #[test]
    fn tailer_reload_is_rate_limited() {
        let start = std::time::Instant::now();
        assert!(reload_due(None, start));
        assert!(!reload_due(Some(start), start));
        assert!(!reload_due(
            Some(start),
            start + std::time::Duration::from_millis(500)
        ));
        assert!(!reload_due(
            Some(start),
            start + OIDC_RELOAD_MIN_INTERVAL - std::time::Duration::from_millis(1)
        ));
        assert!(reload_due(Some(start), start + OIDC_RELOAD_MIN_INTERVAL));
    }
}
