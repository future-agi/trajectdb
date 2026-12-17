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
        let state = Self {
            location,
            saved: saved.is_some(),
        };
        Ok((
            state,
            OidcVerifier::new(saved.or_else(|| config.oidc_config.clone())),
        ))
    }

    fn save(&self, cfg: Option<&OidcConfig>, ring: Option<&KeyRing>) -> Result<()> {
        let sensitive =
            cfg.is_some_and(|c| c.hs256_secret.is_some() || c.jwks.iter().any(|j| j.k.is_some()));
        // A local POSIX file can be owner-only. A generic object store
        // cannot provide that guarantee, so require encryption for secrets.
        if sensitive
            && ring.is_none()
            && (!cfg!(unix) || matches!(self.location, Location::Object(..)))
        {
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
        let result = if bytes.len() > MAX_SIZE {
            Err(DbError::PayloadTooLarge(
                "OIDC settings exceed 8 MiB".into(),
            ))
        } else {
            self.location
                .write(&bytes)
                .map_err(|_| DbError::Storage("could not persist OIDC settings".into()))
        };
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
        let settings = Settings {
            location: Location::Local(directory.join(FILE)),
            saved: false,
        };
        verifier.replace_after_save(next, || settings.save(cfg.as_ref(), ring))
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
