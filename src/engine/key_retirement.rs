//! Local named-key retirement. The existing sealed metadata file doubles as
//! the journal. A pending record reserves a name but cannot issue a receipt.
use super::*;

impl ShreddedKeyRecord {
    pub(super) fn matches_receipt(&self, proof: &CryptoErasureProof) -> bool {
        !self.pending
            && self.key_name == proof.key_name
            && self.key_version == proof.key_version
            && self.cipher_suite == proof.cipher_suite
            && self.destroyed_key_fingerprint_blake3 == proof.destroyed_key_fingerprint_blake3
            && self.shredded_at_ns == proof.shredded_at_ns
            && self.affected_tables == proof.affected_tables
            && self.audit_chain_tip == proof.audit_chain_tip
    }
}

impl TrajectDb {
    /// Retire a name in this catalog. A retry completes an interrupted
    /// retirement, including one where the active slot has already gone.
    /// Pre-shred backups and independently held inputs remain outside scope.
    pub fn shred_named_encryption_key(&self, name: &str) -> Result<bool> {
        self.invalidate_proof_index_all();
        self.ensure_writable()?;
        self.require_audit_intent(None, "kms.shred_key")?;
        let guard = self
            .kms_vault_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let name = crate::crypto::aead::validate_named_key_name(name)?;
        let (ring, _) = self.ensure_named_key_ring()?;
        let Some(mut record) = self.reserve_and_remove(&guard, &ring, &name)? else {
            return Ok(false);
        };

        // A durable pending reservation survives failures in any of these
        // steps. Repeating the two cleanup operations is safe on retry.
        self.custom_tables.try_purge_memtables_for_key(&name)?;
        {
            let db = self
                .inner
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            db.data_generation.fetch_add(1, Ordering::SeqCst);
            db.query_cache
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?
                .clear();
        }
        record.memtables_zeroized = true;
        record.query_cache_invalidated = true;
        record.shredded_at_ns = now_unix_nanos();
        let actor = current_audit_actor();
        let audit = self.audit_logger.log_event(
            &actor,
            &actor,
            "*",
            "kms.crypto_erasure",
            format!(
                "key={name},version={},cipher={},tables={}",
                record.key_version,
                record.cipher_suite,
                record.affected_tables.len()
            ),
            "shredded",
        )?;
        record.audit_chain_tip = decode_hex_32(&audit.entry_hash)
            .ok_or_else(|| DbError::Storage("invalid audit receipt for erasure".into()))?;
        record.pending = false;
        self.save_retirement(&guard, &ring, record)?;
        Ok(true)
    }

    fn reserve_and_remove(
        &self,
        guard: &std::sync::MutexGuard<'_, ()>,
        ring: &KeyRing,
        name: &str,
    ) -> Result<Option<ShreddedKeyRecord>> {
        if !ring.has_named_key(name)? {
            let map = self
                .shredded_keys
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            return Ok(map.get(name).filter(|record| record.pending).cloned());
        }
        let info = ring
            .list_named_keys()?
            .into_iter()
            .find(|key| key.name == name)
            .ok_or_else(|| DbError::NotFound(format!("encryption key '{name}' not found")))?;
        let affected_tables = self
            .custom_tables
            .list_tables()?
            .into_iter()
            .filter(|schema| {
                schema.columns.iter().any(|col| {
                    matches!(
                        &col.encryption,
                        Some(crate::storage::custom_tables::ColumnEncryption::NamedKey(k)) if k == name
                    )
                })
            })
            .map(|schema| schema.name)
            .collect();
        let record = ShreddedKeyRecord {
            pending: true,
            key_name: name.to_owned(),
            key_version: info.active_kid,
            cipher_suite: info.cipher_suite.as_str().to_owned(),
            destroyed_key_fingerprint_blake3: ring.named_key_public_fingerprint(name)?,
            affected_tables,
            affected_shard_ids: vec![0],
            shredded_at_ns: 0,
            memtables_zeroized: false,
            query_cache_invalidated: false,
            audit_chain_tip: [0; 32],
        };
        self.save_retirement(guard, ring, record.clone())?;
        // Commit the smaller vault before changing the live ring. If this
        // fails, both still have the old slot and SHRED can be retried.
        ring.commit_named_key_change(
            |staged| {
                if !staged.shred_named_key(name)? {
                    return Err(DbError::NotFound(format!(
                        "encryption key '{name}' not found"
                    )));
                }
                Ok(record.key_version)
            },
            |staged| self.persist_named_keys_if_master(guard, staged, &self.storage_root),
        )?;
        Ok(Some(record))
    }

    fn save_retirement(
        &self,
        _guard: &std::sync::MutexGuard<'_, ()>,
        ring: &KeyRing,
        record: ShreddedKeyRecord,
    ) -> Result<()> {
        let mut records = self
            .shredded_keys
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut staged = records.clone();
        staged.insert(record.key_name.clone(), record);
        persist_shredded_keys_file(&self.storage_root, Some(ring), true, &staged)?;
        // A directory sync failure must stop retirement before removing the
        // active slot. Completed receipts are only published after sync.
        crate::storage::kernel_io::sync_dir(self.storage_root.join("kms"))?;
        *records = staged;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tra99_signed_receipts_match_only_their_local_event() {
        // Two independent catalogs can retire the same display name. Use
        // their real, unmodified receipts to exercise the metadata comparison.
        let retire = || {
            let dir = std::env::temp_dir().join(SpanId::new_random().to_hex());
            let mut cfg = DbConfig::new(&dir);
            cfg.key_ring = Some(KeyRing::new(1, [0x31; 32]));
            let db = TrajectDb::open(cfg).unwrap();
            db.query("CREATE ENCRYPTION KEY 'sample'").unwrap();
            db.query("SHRED ENCRYPTION KEY 'sample'").unwrap();
            let proof = db.prove_erasure("sample").unwrap();
            let record = db.shredded_keys.read().unwrap()["sample"].clone();
            drop(db);
            fs::remove_dir_all(dir).unwrap();
            (record, proof)
        };
        let (first, a) = retire();
        let (second, b) = retire();
        assert!(first.matches_receipt(&a));
        assert!(second.matches_receipt(&b));
        assert!(!second.matches_receipt(&a));
        assert!(!first.matches_receipt(&b));
    }

    #[test]
    fn tra99_retry_after_vault_commit_without_completed_receipt() {
        let dir = std::env::temp_dir().join(SpanId::new_random().to_hex());
        let open = || {
            let mut config = DbConfig::new(&dir);
            config.key_ring = Some(KeyRing::new(1, [0x18; 32]));
            TrajectDb::open(config).unwrap()
        };
        {
            let db = open();
            db.query("CREATE ENCRYPTION KEY 'sample'").unwrap();
            let guard = db.kms_vault_lock.lock().unwrap();
            let (ring, _) = db.ensure_named_key_ring().unwrap();
            let pending = db
                .reserve_and_remove(&guard, &ring, "sample")
                .unwrap()
                .unwrap();
            assert!(pending.pending);
            // End the process-lifetime scope before finalization.
        }
        {
            let db = open();
            assert!(db.list_named_encryption_keys().unwrap().is_empty());
            assert!(matches!(
                db.query("CREATE ENCRYPTION KEY 'sample'"),
                Err(DbError::InvalidArgument(m)) if m.contains("retired")
            ));
            assert!(matches!(
                db.prove_erasure("sample"),
                Err(DbError::InvalidArgument(m)) if m.contains("pending")
            ));
            db.query("SHRED ENCRYPTION KEY 'sample'").unwrap();
        }
        {
            let db = open();
            let receipt = db.prove_erasure("sample").unwrap();
            assert_eq!(receipt.key_version, 1);
            assert!(!db.shred_named_encryption_key("sample").unwrap());
            assert_eq!(
                db.prove_erasure("sample").unwrap().audit_chain_tip,
                receipt.audit_chain_tip
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
