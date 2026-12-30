//! Restart reconciliation for the append-only audit stream. Only the
//! authenticated checkpoint establishes the durable prefix. Complete records
//! beyond it must authenticate independently before the checkpoint can move.
use super::*;

pub(super) fn follows(event: &AuditEvent, key: &[u8; 32], sequence: u64, prev: &str) -> bool {
    event.seq == sequence
        && ct_str_eq(&event.prev_hash, prev)
        && ct_str_eq(
            &event.entry_hash,
            &compute_audit_entry_hash_keyed(
                key,
                event.seq,
                event.ts_ns,
                &event.prev_hash,
                &event.actor,
                &event.role,
                &event.tenant,
                &event.action,
                &event.resource,
                &event.outcome,
            ),
        )
}

pub(super) fn recover(
    path: &Path,
    anchor: &Path,
    key: &[u8; 32],
    anchored_count: u64,
    anchored_head: &str,
) -> Result<(u64, String)> {
    let missing = || DbError::Corruption("audit checkpoint ahead of ledger".into());
    let mismatch = || DbError::Corruption("audit checkpoint head differs from ledger".into());
    if anchored_count == 0 && anchored_head != AUDIT_GENESIS_HASH {
        return Err(mismatch());
    }
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(missing()),
        Err(e) => return Err(e.into()),
    };
    let mut reader = BufReader::new(file);
    let mut head = AUDIT_GENESIS_HASH.to_owned();
    let mut count = 0u64;
    let mut complete_bytes = 0u64;
    let mut line = Vec::new();
    loop {
        line.clear();
        if reader.read_until(b'\n', &mut line)? == 0 || line.last() != Some(&b'\n') {
            break;
        }
        let invalid =
            || DbError::Corruption(format!("invalid audit entry at sequence {}", count + 1));
        let body = std::str::from_utf8(&line[..line.len() - 1]).map_err(|_| invalid())?;
        let value = json::parse(body).map_err(|_| invalid())?;
        let event = AuditEvent::from_json(&value).map_err(|_| invalid())?;
        if !follows(&event, key, count + 1, &head) || event.to_json().to_canonical_string() != body
        {
            return Err(invalid());
        }
        if count == 0 && event.action == audit_upgrade::MARKER {
            audit_upgrade::check_marker(path, &event, None).map_err(|_| invalid())?;
        }
        count += 1;
        head = event.entry_hash;
        complete_bytes += line.len() as u64;
        if count == anchored_count && !ct_str_eq(&head, anchored_head) {
            return Err(mismatch());
        }
    }
    drop(reader);
    if count < anchored_count {
        return Err(missing());
    }
    if !line.is_empty() {
        // A final incomplete write cannot be acknowledged as a record.
        // Preserve it before removing it from the active stream. Neither
        // complete malformed lines nor a short anchored prefix reach here.
        let mut name = path.as_os_str().to_os_string();
        name.push(format!(".partial.{}", now_unix_nanos()));
        let quarantine = PathBuf::from(name);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut saved = options.open(&quarantine)?;
        saved.write_all(&line)?;
        saved.sync_all()?;
        sync_parent(path)?;
        let file = OpenOptions::new().write(true).open(path)?;
        file.set_len(complete_bytes)?;
        file.sync_all()?;
        eprintln!(
            "[trajectdb] incomplete audit tail archived at {}",
            quarantine.display()
        );
    }
    if count > anchored_count {
        OpenOptions::new().write(true).open(path)?.sync_data()?;
        sync_parent(path)?;
        write_audit_checkpoint(anchor, key, count, &head, true)?;
        eprintln!(
            "[trajectdb] reconciled {} complete audit records",
            count - anchored_count
        );
    }
    Ok((count, head))
}

pub(super) fn sync_parent(path: &Path) -> Result<()> {
    // A no-op on Windows; see `kernel_io::sync_dir`.
    if let Some(parent) = path.parent() {
        crate::storage::kernel_io::sync_dir(parent)?;
    }
    Ok(())
}

/// Verify that the previously committed audit prefix `[0..committed_bytes]` on disk is
/// cryptographically intact before recovering from a transient I/O error (`EMFILE`, `ENOSPC`).
/// Any uncommitted partial tail past `committed_bytes` is truncated only after the committed
/// prefix and authenticated checkpoint pass full verification.
#[allow(clippy::too_many_arguments)]
pub(super) fn verify_committed_prefix(
    path: &Path,
    anchor: &Path,
    key: &[u8; 32],
    committed_bytes: u64,
    expected_entries: u64,
    expected_head: &str,
    anchored_count: u64,
    anchored_head: &str,
) -> Result<()> {
    if expected_entries == 0 {
        if committed_bytes != 0 || expected_head != AUDIT_GENESIS_HASH {
            return Err(DbError::Corruption(
                "audit ledger state inconsistent with empty prefix".into(),
            ));
        }
        if path.try_exists()? {
            let file = OpenOptions::new().write(true).open(path)?;
            if file.metadata()?.len() > 0 {
                file.set_len(0)?;
                file.sync_data()?;
            }
        }
        return Ok(());
    }

    if anchor.try_exists()? {
        match read_verified_audit_checkpoint(anchor, key) {
            Ok((ck_count, ck_head)) => {
                if ck_count != anchored_count || !ct_str_eq(&ck_head, anchored_head) {
                    return Err(DbError::Corruption(
                        "audit checkpoint changed externally during transient failure".into(),
                    ));
                }
            }
            Err(DbError::Io(err)) => return Err(DbError::Io(err)),
            Err(_) => {
                return Err(DbError::Corruption(
                    "audit checkpoint unreadable or invalid during recovery".into(),
                ));
            }
        }
    }

    let file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        // A directory or device in place of the ledger is an I/O fault, not
        // a shorter ledger. Stay transient until the original file returns;
        // its full committed prefix is still verified below before recovery.
        return Err(DbError::Io(std::io::Error::other(
            "audit ledger path is not a regular file",
        )));
    }
    let actual_len = metadata.len();
    if actual_len < committed_bytes {
        return Err(DbError::Corruption(
            "audit ledger truncated below committed offset".into(),
        ));
    }

    let mut reader = BufReader::new(file.take(committed_bytes));
    let mut head = AUDIT_GENESIS_HASH.to_owned();
    let mut count = 0u64;
    let mut bytes_read = 0u64;
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = reader.read_until(b'\n', &mut line)?;
        if n == 0 {
            break;
        }
        if line.last() != Some(&b'\n') {
            return Err(DbError::Corruption(
                "audit committed prefix ends mid-record".into(),
            ));
        }
        let invalid = || {
            DbError::Corruption(format!(
                "corrupt audit entry at sequence {} during recovery",
                count + 1
            ))
        };
        let body = std::str::from_utf8(&line[..line.len() - 1]).map_err(|_| invalid())?;
        let value = json::parse(body).map_err(|_| invalid())?;
        let event = AuditEvent::from_json(&value).map_err(|_| invalid())?;
        if !follows(&event, key, count + 1, &head)
            || event.to_json().to_canonical_string() != body
        {
            return Err(invalid());
        }
        if count == 0 && event.action == audit_upgrade::MARKER {
            // A missing or damaged archive is permanent, like a changed ledger entry.
            match audit_upgrade::check_marker(path, &event, None) {
                Ok(_) => {}
                Err(DbError::Io(err)) if !audit_io_error_is_permanent(&err) => {
                    return Err(DbError::Io(err));
                }
                Err(_) => return Err(invalid()),
            }
        }
        count += 1;
        head = event.entry_hash;
        bytes_read += n as u64;
    }
    drop(reader);

    if bytes_read != committed_bytes
        || count != expected_entries
        || !ct_str_eq(&head, expected_head)
    {
        return Err(DbError::Corruption(
            "audit committed prefix hash or count mismatch during recovery".into(),
        ));
    }

    if actual_len > committed_bytes {
        let wfile = OpenOptions::new().write(true).open(path)?;
        wfile.set_len(committed_bytes)?;
        wfile.sync_data()?;
    }
    Ok(())
}

impl AuditLoggerInner {
    pub(super) fn checkpoint(&mut self, file: &File) -> Result<()> {
        if file.metadata()?.len() != self.committed_bytes {
            return Err(DbError::Corruption("audit stream length changed".into()));
        }
        file.sync_data()?;
        self.checkpoints_synced
            .fetch_add(1, AtomicOrdering::Release);
        write_audit_checkpoint(
            &self.anchor_path,
            &self.mac_key,
            self.next_seq - 1,
            &self.head_hash,
            true,
        )?;
        self.anchored_count = self.next_seq - 1;
        self.anchored_head.clone_from(&self.head_hash);
        Ok(())
    }
}

impl Drop for AuditLoggerInner {
    fn drop(&mut self) {
        if self.checkpoint_problem.is_none() && self.anchored_count < self.next_seq - 1 {
            let result = OpenOptions::new()
                .write(true)
                .open(&self.path)
                .map_err(DbError::from)
                .and_then(|file| self.checkpoint(&file));
            if let Err(err) = result {
                eprintln!("[trajectdb] audit close checkpoint failed: {err}");
            }
        }
    }
}
