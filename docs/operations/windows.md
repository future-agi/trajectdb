# Windows

The Windows target is `x86_64-pc-windows-msvc`, shipped as the `windows-amd64` release archive.
On every push and pull request to `main`, the Windows CI job on `windows-latest` runs
`cargo clippy --all-targets -- -D warnings` with the default features and again with
`--no-default-features --features edge` (the feature set of the `trajectdb-edge` release
binary), `cargo test --lib`, a release build of `trajectdb.exe`, a smoke test that starts
`trajectdb serve` and checks `/readyz`, `/healthz` and `SELECT 1` over HTTP, and a restart test.
The restart test starts `trajectdb serve` on a new data directory, ingests one span with
`POST /api/v1/spans/batch`, calls `POST /api/v1/admin/flush`, ingests a second span, stops the
process, starts it again on the same data directory and reads both spans back with `SELECT`.
Install with `scripts/install.ps1` as described in
[Installation](../getting-started/installation.md#windows-powershell).

Most of the server code is shared with Linux and macOS. This page lists what to do differently
when you run TrajectDB on Windows, then every place where the Windows build is known to behave
differently from the Unix build.

## Running on Windows

- **Install the Visual C++ Redistributable (x64).** `trajectdb.exe` links the Microsoft Visual
  C++ runtime dynamically and needs `VCRUNTIME140.dll`. Without it the process exits with code
  `-1073741515` (`0xC0000135`) before it prints anything.
- **A power loss can undo the most recent renames.** The Windows build does not flush a
  directory after a rename, create or remove (entry 1 below). NTFS keeps the directory
  consistent through its metadata journal, but a call that returned can still be lost if the
  machine loses power before NTFS writes that journal record.
- **Restrict the data directory yourself.** On Unix, key material, checkpoints and spill
  directories are created owner-only (`0600` files, `0700` directories). On Windows they inherit
  the ACL of the parent directory. Put the data directory, the spill directory and any
  `--kms-key-file` under a directory that only the service account can read, for example:
  `icacls D:\trajectdb /inheritance:r /grant:r "<account>:(OI)(CI)F" "SYSTEM:(OI)(CI)F"`.
- **Saving an OIDC HS256 secret needs a key ring.** Live OIDC settings that contain
  `hs256_secret` or `oct` keys are saved in `<data_dir>\oidc_settings.bin`. Unix writes that
  file owner-only; Windows cannot, so without an encryption key ring the save is refused with
  "symmetric OIDC settings require an encryption key ring on this storage backend" (entry 14).
  Configure a key ring (`--kms-key-file`, `--kms-key-env` or a KMS provider), or pass the
  secret at startup instead.
- **One process per data directory.** The writer holds `<data_dir>\.trajectdb.lock` open without
  write or delete sharing for as long as it runs. A second `serve`, or an offline `migrate`,
  `backup` or `restore` against the same directory, fails with "data directory ... is locked".
  Use `--url` against the running server instead.
- **Outbound TLS trusts the Windows certificate store.** When no CA file is given, outbound TLS
  connections (HTTPS to S3, GCS and KMS endpoints, PostgreSQL CDC over TLS, client commands
  against an `https://` URL, and the others listed in entry 12 below) trust the certificates in
  the Windows Trusted Root Certification Authorities store, as seen by the account the server
  runs as. That view includes the local machine's trusted roots. Only roots that Windows allows
  for TLS server authentication are used: expired roots, roots restricted to other purposes and
  roots in the Untrusted Certificates (`Disallowed`) store are left out. To trust a private CA,
  add it to that store, or save it as a PEM file and pass it with `--s3-ca-cert`,
  `--gcs-ca-cert`, `--kms-ca-cert`, `--pg-ca-cert`, `--target-ca-cert` or `--ca-cert`. A CA
  file is used instead of the store for that connection. Keys fetched from an `https://`
  `--oidc-jwks-uri`, HTTPS alert webhooks, and Kafka and NATS sources over TLS have no CA option
  yet, so for them a private CA must be in the store. Windows adds some public roots to the
  store only when its own certificate checks first need them, so on a new machine a public
  root can still be missing; add it to the store or pass a CA file.
- **Stopping the server.** The graceful drain that `SIGTERM` and `SIGINT` start on Unix has no
  Windows trigger yet: Ctrl+C or stopping the process ends it without the drain and the final
  memtable flush. The next start recovers from the WAL as it does after any crash.
- **Table and dictionary names differing only in letter case.** Custom tables are stored under
  `<data_dir>\custom_tables\<name>` and dictionaries under `<data_dir>\dictionaries\<name>.json`,
  so table names or dictionary names that differ only in letter case cannot coexist on
  case-insensitive filesystems (Windows and default macOS APFS), and a direct case-only
  `RENAME TABLE` is rejected (rename through an intermediate name with a different spelling
  instead).
- **Commands that are Unix-only:** `embedded-open`, `embedded-pack`, and `embedded-retire` (they take the bundle lock
  over an inherited descriptor).

## Known differences on Windows

Each entry gives the location, what the Unix build does, what the Windows build does today, and
the recommended Windows equivalent. Line numbers refer to this revision.

### Directory fsync (durability)

1. **Directory flush: `sync_dir` and `DirSync` do nothing on Windows.**
   - Where: `storage/kernel_io.rs:527` (`sync_dir`) and `storage/kernel_io.rs:537` (`DirSync`,
     for a directory that is opened before a rename and flushed after it). Every directory flush
     under `src/` goes through them, except the edge build's own one (below). Each caller keeps
     its error handling: callers that need the flush propagate its error with `?`, best-effort
     callers ignore it.
   - Unix: `sync_dir` is exactly `File::open(dir)?.sync_all()`, and `DirSync` is `File::open`
     followed later by `sync_all`. This makes a rename, create or remove in that directory
     durable.
   - Windows: both return `Ok(())` without opening or flushing the directory. Windows has no
     directory flush that the Rust standard library can call: `std::fs::File::open` does not
     pass `FILE_FLAG_BACKUP_SEMANTICS`, so opening a directory fails with
     `ERROR_ACCESS_DENIED` (os error 5). On NTFS, creates, renames and removes are recorded in
     the volume's metadata journal, so after a crash each entry is in either its old or its new
     state. The established practice is to flush the file's own data and rely on the journal for
     the directory entry. PostgreSQL does the same (`fsync_fname` ignores the error when opening
     a directory fails with `EACCES`, which is what Windows returns), and so does RocksDB
     (`WinDirectory::Fsync` returns success without flushing anything). A power loss right after
     a call returns can still lose the most recent rename, create or remove if NTFS has not yet
     written that journal record.
   - Recommended where the most recent rename must survive a power loss: replace the rename with
     `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`, which does not return
     until the move has been written to disk.
   - Edge build: `edge.rs:10553` (`sync_snapshot_parent`, called at `:5575`, `:5854`, `:5867`,
     `:5879`, `:7263`) cannot use `sync_dir`, because `storage` is not compiled into the edge
     build. The function and its calls are compiled only on Unix, so on Windows it does the same
     as `sync_dir`: nothing.
   - Read-only handles that are flushed: `storage/wal.rs:592` (WAL archive copy),
     `cluster/multi_raft.rs:12041` (snapshot chunk files) and `storage/merkle_dag/reclaim.rs:615`
     (files copied into a repack) open the file through `storage/kernel_io.rs:574`
     (`open_file_for_sync`) before calling `sync_data` or `sync_all`. This is `File::open`
     (read-only) on Unix, and write access on Windows, because `FlushFileBuffers` fails with
     `ERROR_ACCESS_DENIED` on a read-only handle. The file is flushed on both.

### File permissions and ownership

2. **Owner-only modes are not applied.**
   - Where (files, `0600`): `cluster/geo_replication.rs:172`, `:178`, `:198`;
     `cluster/rebalancer.rs:1592`, `:1598`, `:1617`; `engine.rs:29393`, `:29395`, `:29407` (KMS key
     files); `security/enterprise.rs:9784` (audit checkpoint);
     `security/enterprise/audit_recovery.rs:88`; `storage/branching.rs:618`, `:624`;
     `storage/dlpack_feeder.rs:1754`, `:1762`, `:5306`; `storage/external_lake.rs:7299`, `:7305`;
     `streaming/mod.rs:450`, `:456`; `streaming/pg_cdc.rs:4624`, `:5222`.
     Where (directories, `0700`): `cluster/coordinator.rs:1567`, `:28910`;
     `cluster/shuffle.rs:3853`; `engine.rs:29380` (KMS directory); `query/spill.rs:343`, `:345`,
     `:3001`, `:3003`.
   - Unix: creates the file or directory owner-only, or sets that mode right after creation.
   - Windows today: the file or directory inherits the parent directory's ACL.
   - Recommended: create with an explicit owner-only DACL, for example a `SECURITY_ATTRIBUTES`
     built from the SDDL `D:P(A;;FA;;;OW)(A;;FA;;;SY)` and passed to `CreateFileW` or
     `CreateDirectoryW` (`windows-sys` is already in `Cargo.lock`). Until then, restrict the data
     directory as described in [Running on Windows](#running-on-windows).

3. **Ownership and mode checks are skipped.**
   - Where: `storage/dlpack_feeder.rs:1769` and `:1907` reject a shared-memory ring file whose mode
     has group or other bits; `cluster/coordinator.rs:28891` rejects a temporary-fallback state
     directory not owned by the effective user or writable by group or others.
   - Windows today: no check.
   - Recommended: read the owner SID and DACL with `GetSecurityInfo`, require the owner to be the
     process token's user and no write access for other principals.

### Symlinks

4. **Opens that refuse a symlink (`O_NOFOLLOW`).**
   - Fixed in this revision: the Windows branches now pass `FILE_FLAG_OPEN_REPARSE_POINT`, so a
     symlink is opened itself instead of its target and the existing regular-file check rejects
     it. Sites: the `.tdb` lock sidecar (`storage/bundle.rs:162`), `read_file_bounded_nofollow` in
     `cluster/geo_replication.rs:224` and `storage/branching.rs:671`, `open_read_nofollow` in
     `storage/iceberg_catalog.rs:412`, `COPY ... TO` and `COPY ... FROM` in
     `security/mod.rs:1131` and `:1150`, and the leaf of `open_regular_file_under_root` in
     `storage/external_lake.rs:1234`.
   - Still different, `storage/external_lake.rs:1020` (`unix_openat`): Unix opens every path
     component with `openat(O_NOFOLLOW | O_DIRECTORY)`, so a directory swapped for a symlink after
     validation is refused. Windows validates with `symlink_metadata` and `canonicalize`, then
     opens by path, so an intermediate directory replaced after the check is followed.
     Recommended: after opening, compare `GetFinalPathNameByHandleW` of the handle with the
     canonical root and reject on mismatch.
   - Still different, `storage/dlpack_feeder.rs:1840` and `:1916`: on Unix the ring file is created
     as a private temporary file (`O_NOFOLLOW`, `0600`) and renamed into place, and opening
     refuses a symlink. On Windows `create` opens the final path with create and truncate, and
     `open` follows a symlink with no regular-file check; only the earlier `validate_ring_path`
     check stands in between. Recommended: create with `create_new` and rename as on Unix, and
     open with `FILE_FLAG_OPEN_REPARSE_POINT` followed by a regular-file check.

### Other storage checks

5. **Same-file test for backup pins.** Fixed in this revision.
   - Where: `storage/backup.rs:1044` (`same_file`, Unix) and `storage/backup.rs:1059` (Windows).
   - Unix: compares device and inode, so a hard-link pin that was created before the link call
     reported an error is kept.
   - Windows before: always `false`, so when the pin was already a hard link of the source
     (`CreateHardLinkW` fails with `ERROR_ALREADY_EXISTS`, os error 183) the backup failed
     instead of keeping the link.
   - Windows now: opens both files and, holding both open while comparing, compares the volume
     serial number and the 128-bit file ID from `GetFileInformationByHandleEx` with
     `FileIdInfo`. Only when either file does not report that ID (for example on FAT or exFAT)
     are the volume serial number and the 64-bit file index from `GetFileInformationByHandle`
     compared instead. The 128-bit ID matters on ReFS, where the 64-bit index is not
     guaranteed to be unique. A pin that is not the same file is still never overwritten: the
     fallback copy uses `create_new` and fails with `ERROR_FILE_EXISTS` (os error 80, "The file
     exists.").

6. **PITR mount-point check.**
   - Where: `engine.rs:25021`.
   - Unix: refuses a PITR target directory that is a mount point.
   - Windows today: no check.
   - Recommended: compare `GetVolumePathNameW` of the target and its parent.

7. **Spill directory lease and sweep.**
   - Where: `query/spill.rs:335` (lease), `query/spill.rs:301` (`sweep_inactive_dirs`), called from
     `storage/stateless_ingest.rs:5167`.
   - Unix: each spill directory holds an `flock` lease, and a stateless reader removes spill
     directories under its local cache directory whose lease is free.
   - Windows today: no lease, and that sweep does not run, so spill directories left by a killed
     reader stay on disk.
   - Recommended: hold `LockFileEx` on a lease file inside each spill directory and sweep
     directories whose lease file can be locked.

8. **Data directory lock.** Fixed in this revision.
   - Where: `storage/backup.rs:105` (`DataDirLock::acquire_existing_dir`).
   - Unix: `flock(LOCK_EX | LOCK_NB)` on `.trajectdb.lock`.
   - Windows before: no cross-process lock, only the in-process set, so two processes could open
     the same data directory for writing.
   - Windows now: the lock file is opened with `share_mode(FILE_SHARE_READ)`. A second open for
     writing fails with `ERROR_SHARING_VIOLATION`, which is reported with the same messages as on
     Unix. Other processes can still read the PID line.

### Network listeners

9. **`--health-bind` probe listeners.**
    - Where: `server/http.rs:3338` (`run_custom_health_probe_listener`, used by the coordinator and
      the stateless reader) and `server/http.rs:3474` (`run_health_probe_listener`).
    - Unix: one `poll(2)` reactor serves up to `HEALTH_MAX_TOTAL_CONNS` (1024) connections at once,
      at most 64 per address (512 for loopback). It closes a connection that sends no byte within
      750 ms or has incomplete headers after 1500 ms, and hands `/metrics` to a pool of 2 workers
      with a queue of 16.
    - Windows now: the same deadlines measured from accept (`read_health_probe_headers`,
      `server/http.rs:3286`), the same `/metrics` pool, `431` and `503` responses, and `HEAD`
      handling. Connections are counted per address and in total from accept
      (`try_acquire_health_slot`, `server/http.rs:3244`).
    - Still different: Windows reads 8 connections at a time with up to 64 more queued
      (`HEALTH_NON_UNIX_WORKERS` and `HEALTH_NON_UNIX_QUEUE`, `server/http.rs:3183`, `:3187`), so
      at most 72 connections are open at once and the total cap of 1024 is never reached. A
      connection that arrives while the queue is full is closed. With the Unix caps, one address
      could hold all 64 queue places and every other peer's probes, including the kubelet's,
      would be closed. Windows therefore caps one address at a quarter of the queue (16), or half
      of it for loopback (32) (`non_unix_health_ip_cap`, `server/http.rs:3195`). Five
      non-loopback addresses at their cap together can still fill the queue. At a cap, Unix first
      evicts the oldest idle connection that has sent no bytes, while Windows closes the new
      connection. A queued connection whose deadline passed is still served if its request has
      already arrived, and gets at least 750 ms to finish its headers. The Unix
      `run_health_probe_listener` also evicts idle connections when `accept` fails (for example
      with `EMFILE`); Windows has no such step.
    - Recommended: run the Unix reactor on `WSAPoll` (`ws2_32`), which takes the same `pollfd`
      layout.

10. **Main HTTP and coordinator listeners.**
    - Where: `server/http.rs:1781` (`let _ = max_connections;`), `server/http.rs:1682` (listen
      backlog), `server/http.rs:629` (open-file limit), `server/http.rs:4206`
      (`non_unix_first_line_timeout`), `cluster/coordinator.rs:3834`.
    - Unix: idle sockets wait in a readiness reactor (`KeepAliveMux`) capped at
      `--http-max-connections`, and idle keep-alive connections are closed after
      `KEEPALIVE_IDLE_TIMEOUT` (30 s). The listen backlog is raised to 8192 and the soft
      `RLIMIT_NOFILE` is raised.
    - Windows today: new sockets go straight to the admission queue, which `--http-max-queue`
      bounds, and `--http-max-connections` is ignored. Between keep-alive requests a worker waits
      at most 500 ms (25 ms when other connections are queued) and then closes the connection.
      `KEEPALIVE_IDLE_TIMEOUT` bounds the total idle time since the last response, including time
      spent queued (added in this revision). The backlog stays at Rust's default of 128, and the
      admission sizing assumes 16384 handles.
    - Recommended: the same `WSAPoll` reactor for `KeepAliveMux`, which also restores the
      connection cap.

### Process control

11. **Shutdown signals.**
    - Where: `bin/trajectdb.rs:83` (`install_signal_handlers`).
    - Unix: `SIGINT` and `SIGTERM` set the stop flag, which starts the drain and the final flush.
    - Windows today: no handler. Ctrl+C and process termination end the process at once.
    - Recommended: `SetConsoleCtrlHandler` for `CTRL_C_EVENT`, `CTRL_BREAK_EVENT` and
      `CTRL_SHUTDOWN_EVENT` that sets the same flag, and a `SERVICE_CONTROL_STOP` handler when
      running as a Windows service.

### Outbound TLS

12. **System root CA fallback.** Changed in this revision.
    - Where: `crypto/tls.rs:619` (`TlsClientConfig::from_pem_files`) and `crypto/tls.rs:558`
      (`from_pem_files_tls12_plus`), used when no CA file is given. The Windows store is read
      by `windows_roots` (`crypto/tls.rs:802`).
    - Unix: uses the first non-empty file of `/etc/ssl/certs/ca-certificates.crt`,
      `/etc/ssl/cert.pem`, `/etc/pki/tls/certs/ca-bundle.crt` and
      `/opt/homebrew/etc/ca-certificates/cert.pem`.
    - Windows before: tried the same four paths, which resolve against the root of the current
      drive (for example `C:\etc\ssl\cert.pem`). On a default install they do not exist, so
      connections without a CA file failed with "no system root CA bundle found"; but any local
      user able to create one of those files could make the server trust it.
    - Windows now: those paths are not read. The roots come from the `ROOT` system certificate
      store opened with `CertOpenSystemStoreW(0, "ROOT")`, which is the current user's view of
      the trusted roots and includes the local machine's trusted roots. A root is used only
      when Windows allows it for TLS server authentication at the time the config is built:
        - The current time is within its validity period (`CertVerifyTimeValidity`).
        - Its purposes (`CertGetEnhancedKeyUsage`) include server authentication or are
          unrestricted. These combine the certificate's own extended key usage with any
          purposes set on it in the store, which is how Windows often withdraws a root from
          server authentication without deleting it. Roots kept only for code signing, email or
          timestamping are left out the same way.
        - The same certificate is not in the `Disallowed` store.
    - Loading: the DER encoding of each root that passes is added to the same `RootCertStore`
      that the PEM path fills. A certificate that rustls cannot use as a trust anchor is
      skipped; when that happens, one line per process reports how many were skipped, how many
      roots were loaded and how many the Windows checks left out. The call fails with "no system
      root CA bundle found" when the `ROOT` or `Disallowed` store cannot be opened or read to
      the end, or when no usable root is left. A CA file, when given, is read exactly as on Unix
      and used instead of the store. No platform reads `SSL_CERT_FILE`.
    - Still different from Windows' own certificate checks:
        - Windows downloads some public roots into the store only when its own chain building
          first needs one (automatic root certificate update). A root that has not been
          downloaded on the machine yet is not trusted; add it to the store or pass a CA file.
        - A root counts as distrusted only when the same certificate is in the `Disallowed`
          store. Distrust that Windows applies only while building a chain itself, such as a
          date after which it stops trusting new certificates from a root, is not applied here.
    - CA file options, each used instead of the store when given:
        - S3 object store and S3 lake mounts with an `https://` endpoint
          (`bin/trajectdb.rs:1139`, `storage/external_lake.rs:428`, and STS web identity at
          `storage/object_store.rs:1183`): `--s3-ca-cert`.
        - GCS (`storage/gcs_store.rs:538`, `:981`): `--gcs-ca-cert`. For a `gs://` object store,
          `--s3-ca-cert` is used when `--gcs-ca-cert` is not set.
        - The `vault`, `aws` and `gcp` KMS providers (`security/enterprise.rs:3018`):
          `--kms-ca-cert`.
        - PostgreSQL CDC: the source over TLS (`streaming/pg_cdc.rs:1486`) takes
          `--pg-ca-cert`, and the HTTPS TrajectDB sink (`streaming/pg_cdc.rs:3938`, through
          `streaming/mod.rs:400`) takes `--target-ca-cert`.
        - Client commands against an `https://` `--url` (`bin/trajectdb.rs:6262`): `--ca-cert`.
    - No CA option today, so these always use the store, and a private CA must be added to it:
        - OIDC keys from an `https://` `--oidc-jwks-uri` (`security/enterprise.rs:1745`):
          nothing sets the JWKS TLS config (`set_jwks_tls_config`,
          `security/enterprise.rs:1095`). If the store cannot be loaded, the startup fetch
          ignores the error, so tokens signed by keys that are only published at that URI are
          rejected; `--oidc-jwks-file` or `--oidc-jwks-json` supply the keys without TLS.
        - HTTPS alert webhooks (`query/streaming_alerts.rs:3832`). If the store cannot be
          loaded, the webhook worker drops the error when it starts, and every HTTPS delivery
          then fails with "TLS client root CAs unavailable for HTTPS webhook".
        - Kafka and NATS JetStream stream sources with TLS turned on: the poller passes no TLS
          config (`engine.rs:35252`, `:35264`), so the connection always uses the fallback
          (`streaming/mod.rs:400`).
        - GCS metadata token fetch from an `https://` `TRAJECTDB_GCS_METADATA_ENDPOINT`
          (`storage/gcs_store.rs:2275`); `--gcs-ca-cert` is not used there. The default
          metadata endpoint is plain `http://` and does not use TLS.
        - Library API only, when the caller passes no TLS config: the KMIP provider
          (`security/enterprise.rs:8235`) and CDC sinks (`streaming/cdc_sink.rs:1156`).
    - Recommended: give the OIDC JWKS fetch, alert webhooks, Kafka and NATS sources and the GCS
      metadata fetch a CA option.

### Storage files and paths

13. **Merkle payload reclaim (`VACUUM`): the `chunks` directory swap.** Fixed in this revision.
    - Where: `storage/merkle_dag/reclaim.rs:900` (`publish_repack`) and
      `storage/merkle_dag/reclaim.rs:953` (`rename_dir_with_handles_closed`).
    - Unix: renames `chunks` to `.chunks-repack/old` while the store keeps its active pack,
      `dag_nodes.log` and `compaction_edges.log` open, then renames the rebuilt generation into
      place and reopens it.
    - Windows before: the first rename failed with `ERROR_ACCESS_DENIED` (os error 5), because
      Windows refuses to rename a directory while any file below it is open, whatever share mode
      the file was opened with. `VACUUM` reclaims and the reclaim unit tests failed.
    - Windows now: those three files are already flushed at that point, so the store closes
      them first by replacing each with a read-only handle on the null device (any write through
      it fails), then renames. If the rename fails the files are reopened in place, and if that
      also fails the database is latched read-only. After a successful swap the store is
      replaced by the reopened generation, as on Unix.

14. **OIDC settings with symmetric secrets.**
    - Where: `engine/oidc_settings.rs:131` (`Settings::save`).
    - Unix: without a key ring, settings that contain `hs256_secret` or `oct` keys are saved in
      plaintext in an owner-only (`0600`) `oidc_settings.bin`.
    - Windows: the file would inherit the parent directory's ACL (entry 2), so the same save is
      refused unless an encryption key ring with a master key is configured; with one, the
      record is encrypted as on Unix. This is deliberate.
    - Recommended: once files can be created with an owner-only DACL (entry 2), allow the
      plaintext save on Windows too.

15. **Memory-mapped segment reads.**
    - Where: `storage/kernel_io.rs:205` (`MmapRegion::map_file_readonly`, non-Unix).
    - Unix: `.tseg` segments and `.tidx` sidecars are read through a read-only `mmap`.
    - Windows: `map_file_readonly` returns `Unsupported`, every caller falls back to positioned
      reads (`pread`), and `/api/v1/stats` reports `mmap_zero_copy: false`. Results are the
      same. A mapped view would also stop compaction from deleting or replacing a segment that a
      query still has mapped, which the Unix design relies on.
    - Recommended: a read-only `CreateFileMappingW` / `MapViewOfFile` mapping only together with
      a deferred delete for files that still have a view.

16. **Stand-in path for object-store segments.**
    - Where: `storage/stateless_ingest.rs:1671` (`remote_segment_placeholder`).
    - A segment read straight from the object store (stateless mode) gets a local stand-in path
      that is never written. Its file name `seg_<id>.tseg` carries the segment ID that the
      encryption AAD is bound to. The path is relative, so on every target section reads, and
      the load of its `.tdv` deletion-vector sidecar, first look for it under the process's
      current directory; a file found there is used in place of the object-store bytes. Keep
      the server's working directory free of an `s3-remote:` (Unix) or `s3-remote` (Windows)
      entry.
    - Unix: `s3-remote://seg_<id>.tseg`, unchanged.
    - Windows: `s3-remote/seg_<id>.tseg`. The Unix spelling has a `:` in a path component,
      which Windows rejects with os error 123 instead of reporting the `.tdv` sidecar as missing,
      so stateless queries failed.
    - Recommended, on every target: mark segments opened from the object store so that reads
      skip the local path and the sidecar.

17. **DLPack `ring_path`.**
    - Where: `server/routes.rs:16497` (`check_windows_ring_path_form`), called from
      `server/routes.rs:16540` (`validate_dlpack_ring_path`).
    - Unix: a backslash anywhere in `ring_path` is rejected.
    - Windows: backslashes are path separators. A relative path or an absolute drive path
      (`C:\rings\ring.shm`, `C:/rings/ring.shm`) is accepted. Rejected: UNC shares, `\\?\` and
      `\\.\` paths, `C:ring.shm` (drive without a root), `\rings\ring.shm` (root without a
      drive), a `:` after the drive (an NTFS alternate data stream), components that end in `.`
      or a space, and reserved device names (`CON`, `NUL`, `COM1`, ...). `..` is still rejected,
      and the canonical path must still be inside the DLPack directory or `--copy-allowed-dir`.

18. **Iceberg `file://` locations.** Changed in this revision.
    - Where: `storage/iceberg.rs:1467` (`local_file_uri`), `storage/iceberg.rs:1495`
      (`file_uri_local_path`), the local artifact reader at `storage/iceberg.rs:1559`, and
      `storage/iceberg_catalog.rs:2153` (`validate_local_external_path`) and `:2252`
      (`validate_external_location`).
    - Unix: a table location, manifest, manifest list and data file are written as `file://`
      followed by the absolute path (`file:///data/t/metadata/v1.metadata.json`), unchanged.
    - Windows before: the same format gave `file://C:\data\t...`, which every reader rejected
      as a URI with a host, and local artifact paths with backslashes were rejected, so a local
      Iceberg table could be created but not appended to, registered or read back.
    - Windows now: locations are written as RFC 8089 URIs, `file:///C:/data/t/...` (also the
      Iceberg REST catalog warehouse, the default table location and the `uri_root` of a local
      object store), and readers turn `/C:/...` back into the drive path. Native drive paths
      with backslashes are accepted for a table location and by the local writer's artifact
      reader. File references inside Iceberg metadata (manifest lists, manifests, data and
      delete files) must not contain backslashes: use `file:///C:/...` URIs, drive paths with
      forward slashes (`C:/t/data/f.parquet`) or relative paths with forward slashes
      (`storage/iceberg_catalog.rs:4148`). Network shares and device paths
      (`\\server\share`, `file:////server/share`, `\\.\`, `\\?\UNC\`) are refused before they
      are opened, unless the allowed directory is itself on a share. The file paths in
      position-delete rows are compared without opening a share or device path, unless the
      table is on a share (`storage/iceberg_catalog.rs:4086`). Drive-relative paths, rooted
      paths without a drive, and a `:` after the drive are refused in artifact paths. `..` and
      the confinement of the canonical path to the table and allowed directories are
      unchanged.
    - Still different: paths are not percent-encoded on any target, so a location with a space
      or `%` is not a strict RFC 8089 URI. Tables written on Unix with `file:///...` locations
      are not readable on Windows, because those paths have no drive.

19. **Stateless catalog bundle restore.** Changed in this revision.
    - Where: `engine.rs:28035` (catalog files) and `engine.rs:28066` (seen-run files), in
      `restore_stateless_catalog_bundle`.
    - Unix: an entry of `catalog_bundle.json` is skipped when its path is empty, contains `..`
      or starts with `/`, and a seen-run name when it is empty or contains `..` or `/`.
    - Windows: the same, and also an entry that contains `:` or is not made only of plain
      relative components (a drive such as `C:\` or `C:`, a share, or a path rooted at `\`),
      and a seen-run name that contains `\` or `:`. Windows reads those as separators, drives
      or NTFS streams, so they would not stay inside the storage directory. The bundle writer
      only produces `/`-separated relative names of files it read from that directory, so
      nothing a Windows server publishes is skipped. Entries of a bundle published by a Unix
      server whose names contain `:` or `\` are skipped on Windows.
