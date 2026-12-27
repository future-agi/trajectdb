use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::storage::compactor::{ManifestCatalog, StatelessCompactor};
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::{DbConfig, Span, SpanId, SpanKind, SpanStatus, TraceId, TrajectDb};

struct DirGuard(PathBuf);
impl DirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("tdb_{tag}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_span(idx: u64) -> Span {
    let start_ns = 1_745_000_000_000_000_000u64 + idx * 1_000_000;
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: format!("span_{idx}"),
        kind: SpanKind::Llm,
        provider: "openai".to_string(),
        model: "gpt-4o".to_string(),
        start_ns,
        end_ns: start_ns + 500_000,
        status: SpanStatus::Ok,
        input_tokens: 10,
        output_tokens: 5,
        ..Default::default()
    }
}

fn seed_prefix_with_retired_and_manifests(store_dir: &Path, data_dir: &Path, prefix: &str) {
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(store_dir).unwrap());
    let mut cfg = DbConfig::new(data_dir);
    cfg.cold_store = Some(Arc::clone(&store));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    let db = TrajectDb::open(cfg).unwrap();
    for i in 0..4 {
        db.ingest_spans(vec![make_span(i)]).unwrap();
        db.flush().unwrap();
    }
    drop(db);

    // Compact once to produce a retired segment set and an additional manifest epoch.
    let scratch = data_dir.join("compact_scratch");
    fs::create_dir_all(&scratch).unwrap();
    let compactor = StatelessCompactor::new("w1", Arc::clone(&store), prefix, &scratch, None).unwrap();
    let _ = compactor.compact_once(16, 250_000).unwrap();

    fn backdate_numeric_field(input: &str, field: &str, new_val: &str) -> String {
        let needle = format!("\"{field}\":");
        let mut out = String::with_capacity(input.len());
        let mut rest = input;
        while let Some(pos) = rest.find(&needle) {
            out.push_str(&rest[..pos + needle.len()]);
            let after = &rest[pos + needle.len()..];
            let ws_len = after.len() - after.trim_start().len();
            out.push_str(&after[..ws_len]);
            let num_part = &after[ws_len..];
            let dig_len = num_part
                .bytes()
                .take_while(|b| b.is_ascii_digit())
                .count();
            if dig_len > 0 {
                out.push_str(new_val);
                rest = &num_part[dig_len..];
            } else {
                rest = num_part;
            }
        }
        out.push_str(rest);
        out
    }

    // Backdate manifest JSON timestamps and file mtimes so gc_grace_secs=60 sees them as old.
    let old_time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_000);
    let manifest_dir = store_dir.join(prefix).join("manifests");
    if let Ok(entries) = fs::read_dir(&manifest_dir) {
        for ent in entries.flatten() {
            let p = ent.path();
            if p.extension().and_then(|s| s.to_str()) == Some("json")
                && let Ok(text) = fs::read_to_string(&p)
            {
                let out = backdate_numeric_field(&text, "created_at_ns", "1600000000000000000");
                let out = backdate_numeric_field(&out, "retired_at_ns", "1600000000000000000");
                let _ = fs::write(&p, out);
                if let Ok(f) = fs::File::options().write(true).open(&p) {
                    let _ = f.set_modified(old_time);
                }
            }
        }
    }
}

fn snapshot_prefix_bytes(store_dir: &Path, prefix: &str) -> BTreeMap<String, Vec<u8>> {
    let mut map = BTreeMap::new();
    let root = store_dir.join(prefix);
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let Ok(rd) = fs::read_dir(dir) else { return };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                walk(base, &p, out);
            } else if let Ok(bytes) = fs::read(&p) {
                let rel = p.strip_prefix(base).unwrap().to_string_lossy().to_string();
                out.insert(rel, bytes);
            }
        }
    }
    walk(&root, &root, &mut map);
    map
}

#[test]
fn gc_and_compactor_respect_cli_prefix_over_env_list() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let tmp = DirGuard::new("cli_prec");
    let store_dir = tmp.path().join("objs");
    let scratch_dir = tmp.path().join("scratch");
    fs::create_dir_all(&store_dir).unwrap();
    fs::create_dir_all(&scratch_dir).unwrap();

    // 1. gc with env TRAJECTDB_OBJECT_STORE_PREFIXES=a,b,c + CLI --object-store-prefix a
    let out = Command::new(bin)
        .env("TRAJECTDB_OBJECT_STORE_PREFIXES", "a,b,c")
        .args([
            "gc",
            "--object-store-dir",
            store_dir.to_str().unwrap(),
            "--object-store-prefix",
            "a",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(stdout.matches("TrajectDB GC prefix=").count(), 1, "stdout: {stdout}");
    assert!(stdout.contains("prefix='a'"), "stdout: {stdout}");
    assert!(stdout.contains("TrajectDB GC complete (1 prefixes)"), "stdout: {stdout}");

    // 2. Data-level isolation: seed both a and b with retired segments & old manifests
    seed_prefix_with_retired_and_manifests(&store_dir, &tmp.path().join("data-a"), "a");
    seed_prefix_with_retired_and_manifests(&store_dir, &tmp.path().join("data-b"), "b");

    let a_before = snapshot_prefix_bytes(&store_dir, "a");
    let b_before = snapshot_prefix_bytes(&store_dir, "b");
    assert!(a_before.len() > 2 && b_before.len() > 2);

    let out_gc = Command::new(bin)
        .env("TRAJECTDB_OBJECT_STORE_PREFIXES", "a,b")
        .args([
            "gc",
            "--object-store-dir",
            store_dir.to_str().unwrap(),
            "--object-store-prefix",
            "a",
            "--gc-grace-secs",
            "60",
            "--keep-manifests",
            "1",
        ])
        .output()
        .unwrap();
    assert!(out_gc.status.success(), "stderr: {}", String::from_utf8_lossy(&out_gc.stderr));
    let a_after = snapshot_prefix_bytes(&store_dir, "a");
    let b_after = snapshot_prefix_bytes(&store_dir, "b");
    assert!(
        a_after.len() < a_before.len(),
        "prefix a should have retired segments/old manifests pruned ({} -> {})",
        a_before.len(),
        a_after.len()
    );
    assert_eq!(
        b_before, b_after,
        "prefix b must be byte-identical when CLI targets prefix a"
    );

    // 3. compactor --once with env TRAJECTDB_OBJECT_STORE_PREFIXES=a,b + CLI --object-store-prefix a
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
    let epoch_a_before = ManifestCatalog::new(Arc::clone(&store), "a")
        .load_latest()
        .unwrap()
        .map(|m| m.epoch);
    let epoch_b_before = ManifestCatalog::new(Arc::clone(&store), "b")
        .load_latest()
        .unwrap()
        .map(|m| m.epoch);
    let out_comp = Command::new(bin)
        .env("TRAJECTDB_OBJECT_STORE_PREFIXES", "a,b")
        .args([
            "compactor",
            "--once",
            "--object-store",
            &format!("file://{}", store_dir.display()),
            "--object-store-prefix",
            "a",
            "--scratch-dir",
            scratch_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out_comp.status.success(), "stderr: {}", String::from_utf8_lossy(&out_comp.stderr));
    let comp_stdout = String::from_utf8_lossy(&out_comp.stdout);
    assert_eq!(
        comp_stdout.matches("cycle complete").count(),
        1,
        "stdout: {comp_stdout}"
    );
    let epoch_b_after = ManifestCatalog::new(Arc::clone(&store), "b")
        .load_latest()
        .unwrap()
        .map(|m| m.epoch);
    assert_eq!(epoch_b_before, epoch_b_after, "prefix b epoch must not change");
    let _ = epoch_a_before;

    // 4. Positive controls: env list with no CLI prefix covers all prefixes; CLI --object-store-prefixes a,b covers a and b
    let out_env = Command::new(bin)
        .env("TRAJECTDB_OBJECT_STORE_PREFIXES", "a,b,c")
        .args([
            "gc",
            "--object-store-dir",
            store_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out_env.status.success());
    let env_stdout = String::from_utf8_lossy(&out_env.stdout);
    assert!(env_stdout.contains("TrajectDB GC complete (3 prefixes)"), "stdout: {env_stdout}");

    let out_multi = Command::new(bin)
        .env("TRAJECTDB_OBJECT_STORE_PREFIXES", "a,b,c")
        .args([
            "gc",
            "--object-store-dir",
            store_dir.to_str().unwrap(),
            "--object-store-prefixes",
            "a,b",
        ])
        .output()
        .unwrap();
    assert!(out_multi.status.success());
    let multi_stdout = String::from_utf8_lossy(&out_multi.stdout);
    assert!(multi_stdout.contains("TrajectDB GC complete (2 prefixes)"), "stdout: {multi_stdout}");
}


fn run_drop_missing_segment_case(encrypted: bool, total_listed: usize) {
    use trajectdb::crypto::aead::KeyRing;
    use trajectdb::storage::columnar_seg::ColumnarSegment;
    use trajectdb::storage::compactor::ManifestSegmentEntry;

    assert!(total_listed >= 1);
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let tag = format!(
        "gc_drop_{}_{}",
        if encrypted { "enc" } else { "plain" },
        total_listed
    );
    let tmp = DirGuard::new(&tag);
    let store_dir = tmp.path().join("objs");
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&store_dir).unwrap();

    let key_ring = if encrypted {
        Some(KeyRing::new(1, [0x5au8; 32]))
    } else {
        None
    };
    let kms_key_file = tmp.path().join("kms.json");
    if encrypted {
        let hex_key = "5a".repeat(32);
        fs::write(
            &kms_key_file,
            format!("{{\"active_kid\":1,\"keys\":{{\"1\":\"{hex_key}\"}}}}"),
        )
        .unwrap();
    }

    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
    let prefix = "p";
    let mut cfg = DbConfig::new(&data_dir);
    cfg.cold_store = Some(Arc::clone(&store));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    cfg.node_id = "owner-node-1".to_string();
    cfg.key_ring = key_ring.clone();

    let db = TrajectDb::open(cfg.clone()).unwrap();
    db.ingest_spans(vec![make_span(0)]).unwrap();
    db.flush().unwrap();
    drop(db);

    let catalog = ManifestCatalog::new(Arc::clone(&store), prefix).with_key_ring(key_ring.clone());
    let base_manifest = catalog.load_latest().unwrap().unwrap();
    assert_eq!(base_manifest.segments.len(), 1);
    let template_seg = base_manifest.segments[0].clone();

    if total_listed > 1 {
        let staging_dir = tmp.path().join("bulk_stage");
        fs::create_dir_all(&staging_dir).unwrap();
        let mut extra_entries = Vec::with_capacity(total_listed - 1);
        for i in 1..total_listed {
            let sid = template_seg.segment_id + i as u64;
            let seg = ColumnarSegment::write_with_keyring(
                &staging_dir,
                sid,
                template_seg.max_lsn,
                template_seg.max_lsn,
                &[make_span(i as u64)],
                key_ring.clone(),
            )
            .unwrap();
            let raw_bytes = fs::read(&seg.path).unwrap();
            let key = format!("{prefix}/segments/seg_{sid:08}_bulk{i:04}.tseg");
            store.put(&key, &raw_bytes).unwrap();
            extra_entries.push(ManifestSegmentEntry {
                segment_id: sid,
                filename: format!("seg_{sid:08}.tseg"),
                object_key: key,
                file_size_bytes: raw_bytes.len() as u64,
                row_count: u64::from(seg.zonemap.row_count),
                min_start_ns: seg.zonemap.min_start_ns,
                max_start_ns: seg.zonemap.max_start_ns,
                min_lsn: template_seg.max_lsn,
                max_lsn: template_seg.max_lsn,
            });
        }
        catalog
            .append_segments_cas("owner-node-1", &extra_entries, base_manifest.flushed_lsn, 16)
            .unwrap();
    }

    let manifest_before = catalog.load_latest().unwrap().unwrap();
    let all_before = manifest_before.all_segments(store.as_ref()).unwrap();
    assert_eq!(all_before.len(), total_listed);
    if total_listed > 256 {
        assert!(
            !manifest_before.segment_list_refs.is_empty(),
            "300 listed files must exercise partitioned segment_list_refs"
        );
    }

    // Backdate every manifest JSON file so --gc-grace-secs 0 --keep-manifests 1 would prune if
    // normal GC ran, proving --drop-missing-segment cleans nothing else.
    let old_time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_000);
    let manifest_dir = store_dir.join(prefix).join("manifests");
    let manifests_before: Vec<String> = fs::read_dir(&manifest_dir)
        .unwrap()
        .flatten()
        .filter_map(|ent| {
            let p = ent.path();
            if p.extension().and_then(|s| s.to_str()) == Some("json") {
                if let Ok(f) = fs::File::options().write(true).open(&p) {
                    let _ = f.set_modified(old_time);
                }
                Some(ent.file_name().to_string_lossy().to_string())
            } else {
                None
            }
        })
        .collect();

    let run_gc_with_stateless = |extra_args: &[&str],
                                 env_prefixes: Option<&str>,
                                 stateless_prefix: Option<&str>,
                                 include_kms: bool| {
        let mut cmd = Command::new(bin);
        cmd.env_remove("TRAJECTDB_OBJECT_STORE_PREFIXES");
        cmd.env_remove("TRAJECTDB_STATELESS_PREFIX");
        cmd.env_remove("TRAJECTDB_KMS_KEY_FILE");
        cmd.env_remove("TRAJECTDB_KMS_KEYS");
        cmd.env_remove("TRAJECTDB_KMS_KEY_HEX");
        cmd.env_remove("TRAJECTDB_KMS_PROVIDER");
        cmd.env_remove("TRAJECTDB_KMS_LOCAL_SECRET");
        cmd.env_remove("TRAJECTDB_DATA_DIR");
        if let Some(ep) = env_prefixes {
            cmd.env("TRAJECTDB_OBJECT_STORE_PREFIXES", ep);
        }
        if let Some(sp) = stateless_prefix {
            cmd.env("TRAJECTDB_STATELESS_PREFIX", sp);
        }
        cmd.args([
            "gc",
            "--object-store-dir",
            store_dir.to_str().unwrap(),
            "--gc-grace-secs",
            "0",
            "--keep-manifests",
            "1",
        ]);
        if include_kms && encrypted {
            cmd.args(["--kms-key-file", kms_key_file.to_str().unwrap()]);
        }
        cmd.args(extra_args);
        cmd.output().unwrap()
    };
    let run_gc = |extra_args: &[&str], env_prefixes: Option<&str>, include_kms: bool| {
        run_gc_with_stateless(extra_args, env_prefixes, None, include_kms)
    };

    let target_first = all_before[0].clone();
    let epoch_before = manifest_before.epoch;

    // 1. Object present -> error, same epoch.
    let out_present = run_gc(
        &[
            "--object-store-prefix",
            prefix,
            "--drop-missing-segment",
            &target_first.object_key,
        ],
        None,
        true,
    );
    assert!(
        !out_present.status.success(),
        "dropping a present object must fail; stdout={}",
        String::from_utf8_lossy(&out_present.stdout)
    );
    assert_eq!(catalog.load_latest().unwrap().unwrap().epoch, epoch_before);

    // 2. Unknown key -> error, same epoch.
    let unknown_key = format!("{prefix}/segments/seg_99999999_unknown.tseg");
    let out_unknown = run_gc(
        &[
            "--object-store-prefix",
            prefix,
            "--drop-missing-segment",
            &unknown_key,
        ],
        None,
        true,
    );
    assert!(
        !out_unknown.status.success(),
        "dropping an unknown key must fail; stdout={}",
        String::from_utf8_lossy(&out_unknown.stdout)
    );
    assert_eq!(catalog.load_latest().unwrap().unwrap().epoch, epoch_before);

    // Delete target_first (and for 300-file case also delete the last two entries so we verify
    // printing ALL missing listed files while dropping ONLY the named one, then comma-dropping two).
    store.delete(&target_first.object_key).unwrap();
    let extra_missing: Vec<ManifestSegmentEntry> = if total_listed > 3 {
        let m2 = all_before[total_listed - 2].clone();
        let m3 = all_before[total_listed - 1].clone();
        store.delete(&m2.object_key).unwrap();
        store.delete(&m3.object_key).unwrap();
        vec![m2, m3]
    } else {
        Vec::new()
    };

    // 3. Two prefixes (CLI --object-store-prefixes and env TRAJECTDB_OBJECT_STORE_PREFIXES) -> error, same epoch.
    let out_two_cli = run_gc(
        &[
            "--object-store-prefixes",
            "p,other",
            "--drop-missing-segment",
            &target_first.object_key,
        ],
        None,
        true,
    );
    assert!(
        !out_two_cli.status.success(),
        "two CLI prefixes must fail; stdout={}",
        String::from_utf8_lossy(&out_two_cli.stdout)
    );
    assert_eq!(catalog.load_latest().unwrap().unwrap().epoch, epoch_before);

    let out_two_env = run_gc(
        &["--drop-missing-segment", &target_first.object_key],
        Some("p,other"),
        true,
    );
    assert!(
        !out_two_env.status.success(),
        "two env prefixes must fail; stdout={}",
        String::from_utf8_lossy(&out_two_env.stdout)
    );
    assert_eq!(catalog.load_latest().unwrap().unwrap().epoch, epoch_before);

    // 4. Encrypted without KMS key -> error, same epoch.
    if encrypted {
        let out_no_kms = run_gc(
            &[
                "--object-store-prefix",
                prefix,
                "--drop-missing-segment",
                &target_first.object_key,
            ],
            None,
            false,
        );
        assert!(
            !out_no_kms.status.success(),
            "encrypted prefix without KMS key must refuse commit; stdout={}",
            String::from_utf8_lossy(&out_no_kms.stdout)
        );
        assert_eq!(catalog.load_latest().unwrap().unwrap().epoch, epoch_before);
    }

    // 5. Mixed missing + unknown or missing + present -> error, same epoch (atomic validation).
    let mixed_unknown = format!("{},{unknown_key}", target_first.object_key);
    let out_mixed_unknown = run_gc(
        &[
            "--object-store-prefix",
            prefix,
            "--drop-missing-segment",
            &mixed_unknown,
        ],
        None,
        true,
    );
    assert!(!out_mixed_unknown.status.success());
    assert_eq!(catalog.load_latest().unwrap().unwrap().epoch, epoch_before);

    if total_listed > 2 {
        let present_key = &all_before[1].object_key;
        let mixed_present = format!("{},{present_key}", target_first.object_key);
        let out_mixed_present = run_gc(
            &[
                "--object-store-prefix",
                prefix,
                "--drop-missing-segment",
                &mixed_present,
            ],
            None,
            true,
        );
        assert!(!out_mixed_present.status.success());
        assert_eq!(catalog.load_latest().unwrap().unwrap().epoch, epoch_before);
    }

    let expected_first_line = format!(
        "key={} rows={} first_start_ns={} last_start_ns={}",
        target_first.object_key,
        target_first.row_count,
        target_first.min_start_ns,
        target_first.max_start_ns
    );

    // 5b. --list-missing-segments: prints key, rows, and both times, changes nothing, exits 0,
    //     and ignores TRAJECTDB_STATELESS_PREFIX so an explicit single prefix works cleanly.
    let out_list = run_gc_with_stateless(
        &["--object-store-prefix", prefix, "--list-missing-segments"],
        None,
        Some("stateless_other"),
        true,
    );
    assert!(
        out_list.status.success(),
        "list-missing-segments failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out_list.stdout),
        String::from_utf8_lossy(&out_list.stderr)
    );
    let list_stdout = String::from_utf8_lossy(&out_list.stdout);
    assert!(
        list_stdout.contains(&expected_first_line),
        "list stdout missing first file details ({expected_first_line}):\n{list_stdout}"
    );
    for extra in &extra_missing {
        let expected_extra_line = format!(
            "key={} rows={} first_start_ns={} last_start_ns={}",
            extra.object_key, extra.row_count, extra.min_start_ns, extra.max_start_ns
        );
        assert!(
            list_stdout.contains(&expected_extra_line),
            "list stdout missing extra file details ({expected_extra_line}):\n{list_stdout}"
        );
    }
    assert_eq!(catalog.load_latest().unwrap().unwrap().epoch, epoch_before);
    for fname in &manifests_before {
        assert!(
            manifest_dir.join(fname).exists(),
            "old manifest {fname} must not be pruned by --list-missing-segments"
        );
    }

    // Combining --list-missing-segments with --drop-missing-segment or --finalize-stateless-manifest must fail.
    let out_list_and_drop = run_gc(
        &[
            "--object-store-prefix",
            prefix,
            "--list-missing-segments",
            "--drop-missing-segment",
            &target_first.object_key,
        ],
        None,
        true,
    );
    assert!(!out_list_and_drop.status.success());
    assert_eq!(catalog.load_latest().unwrap().unwrap().epoch, epoch_before);

    let out_list_and_finalize = run_gc(
        &[
            "--object-store-prefix",
            prefix,
            "--list-missing-segments",
            "--finalize-stateless-manifest",
        ],
        None,
        true,
    );
    assert!(!out_list_and_finalize.status.success());
    assert_eq!(catalog.load_latest().unwrap().unwrap().epoch, epoch_before);

    // 6. Drop ONLY target_first (also with TRAJECTDB_STATELESS_PREFIX set): prints every missing
    //    listed file (rows, first & last start), prints the irreversibility warning, drops only
    //    target_first, preserves owner & flushed_lsn, and cleans nothing else.
    let out_drop_one = run_gc_with_stateless(
        &[
            "--object-store-prefix",
            prefix,
            "--drop-missing-segment",
            &target_first.object_key,
        ],
        None,
        Some("stateless_other"),
        true,
    );
    assert!(
        out_drop_one.status.success(),
        "drop-missing-segment failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out_drop_one.stdout),
        String::from_utf8_lossy(&out_drop_one.stderr)
    );
    let stdout = String::from_utf8_lossy(&out_drop_one.stdout);
    assert!(
        stdout.contains(&expected_first_line),
        "stdout missing first file details ({expected_first_line}):\n{stdout}"
    );
    assert!(
        stdout.contains(
            "this cannot be undone; an object that is restored under this key later is deleted by the next gc"
        ),
        "stdout missing irreversibility notice:\n{stdout}"
    );
    for extra in &extra_missing {
        let expected_extra_line = format!(
            "key={} rows={} first_start_ns={} last_start_ns={}",
            extra.object_key, extra.row_count, extra.min_start_ns, extra.max_start_ns
        );
        assert!(
            stdout.contains(&expected_extra_line),
            "stdout must print every missing listed file including un-named ones ({expected_extra_line}):\n{stdout}"
        );
    }

    let manifest_after_one = catalog.load_latest().unwrap().unwrap();
    assert_eq!(manifest_after_one.epoch, epoch_before + 1);
    assert_eq!(
        manifest_after_one.storage_owner(),
        manifest_before.storage_owner()
    );
    assert_eq!(manifest_after_one.flushed_lsn, manifest_before.flushed_lsn);
    let segs_after_one = manifest_after_one.all_segments(store.as_ref()).unwrap();
    assert_eq!(segs_after_one.len(), total_listed - 1);
    assert!(
        !segs_after_one
            .iter()
            .any(|s| s.object_key == target_first.object_key)
    );
    for extra in &extra_missing {
        assert!(
            segs_after_one
                .iter()
                .any(|s| s.object_key == extra.object_key),
            "un-named missing segment must stay listed until explicitly named"
        );
    }

    // Verify no pre-existing manifest files were pruned despite --gc-grace-secs 0 --keep-manifests 1.
    for fname in &manifests_before {
        assert!(
            manifest_dir.join(fname).exists(),
            "old manifest {fname} must not be pruned by --drop-missing-segment"
        );
    }

    // Drop the remaining missing files together via comma-separated KEY1,KEY2 in one manifest commit.
    if !extra_missing.is_empty() {
        let csv_keys = extra_missing
            .iter()
            .map(|e| e.object_key.as_str())
            .collect::<Vec<_>>()
            .join(",");
        let out_drop_rest = run_gc(
            &[
                "--object-store-prefix",
                prefix,
                "--drop-missing-segment",
                &csv_keys,
            ],
            None,
            true,
        );
        assert!(
            out_drop_rest.status.success(),
            "comma-separated drop failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out_drop_rest.stdout),
            String::from_utf8_lossy(&out_drop_rest.stderr)
        );
        let manifest_after_two = catalog.load_latest().unwrap().unwrap();
        assert_eq!(manifest_after_two.epoch, epoch_before + 2);
        assert_eq!(
            manifest_after_two.all_segments(store.as_ref()).unwrap().len(),
            total_listed - 1 - extra_missing.len()
        );
    }

    // Reopen must now succeed cleanly in both plain and encrypted modes with exact surviving rows.
    let reopened = TrajectDb::open(cfg).unwrap();
    let expected_rows = (total_listed - 1 - extra_missing.len()) as i64;
    let actual_rows = reopened
        .query("SELECT COUNT(*) FROM spans")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(actual_rows, expected_rows);
    drop(reopened);
}

#[test]
fn gc_drop_missing_segment_plain_and_encrypted_single_and_partitioned() {
    run_drop_missing_segment_case(false, 1);
    run_drop_missing_segment_case(true, 1);
    run_drop_missing_segment_case(false, 300);
    run_drop_missing_segment_case(true, 300);
}

#[test]
fn gc_missing_segments_kms_provider_local_end_to_end_and_missing_envelopes() {
    use trajectdb::security::LocalKmsProvider;

    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let tmp = DirGuard::new("gc_kms_provider_local");
    let store_dir = tmp.path().join("objs");
    let data_dir = tmp.path().join("data");
    let empty_data_dir = tmp.path().join("no_envelopes_data");
    fs::create_dir_all(&store_dir).unwrap();
    fs::create_dir_all(&empty_data_dir).unwrap();

    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
    let prefix = "p";
    let secret = "test-local-kms-provider-secret";

    let mut cfg = DbConfig::new(&data_dir);
    cfg.cold_store = Some(Arc::clone(&store));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    cfg.node_id = "kms-provider-node-1".to_string();
    cfg.kms_provider = Some(Arc::new(LocalKmsProvider::from_secret(secret)));
    cfg.kms_key_id = Some("trajectdb-master".to_string());

    let db = TrajectDb::open(cfg.clone()).unwrap();
    db.ingest_spans(vec![make_span(0)]).unwrap();
    db.flush().unwrap();
    db.ingest_spans(vec![make_span(1)]).unwrap();
    db.flush().unwrap();
    drop(db);

    assert!(
        data_dir.join("kms").join("envelopes.json").is_file(),
        "server open with --kms-provider local must persist kms/envelopes.json"
    );

    let catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
    let manifest_before = catalog.load_latest().unwrap().unwrap();
    let segs_before = manifest_before.all_segments(store.as_ref()).unwrap();
    assert_eq!(segs_before.len(), 2);
    let epoch_before = manifest_before.epoch;
    let missing_entry = segs_before[0].clone();
    store.delete(&missing_entry.object_key).unwrap();

    let run_gc = |extra_args: &[&str]| {
        let mut cmd = Command::new(bin);
        cmd.env_remove("TRAJECTDB_OBJECT_STORE_PREFIXES");
        cmd.env_remove("TRAJECTDB_STATELESS_PREFIX");
        cmd.env_remove("TRAJECTDB_KMS_KEY_FILE");
        cmd.env_remove("TRAJECTDB_KMS_KEYS");
        cmd.env_remove("TRAJECTDB_KMS_KEY_HEX");
        cmd.env_remove("TRAJECTDB_KMS_PROVIDER");
        cmd.env_remove("TRAJECTDB_KMS_KEY_ID");
        cmd.env_remove("TRAJECTDB_KMS_LOCAL_SECRET");
        cmd.env_remove("TRAJECTDB_DATA_DIR");
        cmd.args([
            "gc",
            "--object-store-dir",
            store_dir.to_str().unwrap(),
            "--object-store-prefix",
            prefix,
        ]);
        cmd.args(extra_args);
        cmd.output().unwrap()
    };

    // 1. Without envelopes.json: error, and NEVER create kms/ or envelopes.json (both list & drop).
    let out_missing_env_list = run_gc(&[
        "--kms-provider",
        "local",
        "--kms-local-secret",
        secret,
        "--data",
        empty_data_dir.to_str().unwrap(),
        "--list-missing-segments",
    ]);
    assert!(
        !out_missing_env_list.status.success(),
        "list with missing envelopes.json must fail"
    );
    assert!(
        !empty_data_dir.join("kms").exists(),
        "missing envelopes.json must never create kms/ dir or envelopes.json"
    );

    let out_missing_env_drop = run_gc(&[
        "--kms-provider",
        "local",
        "--kms-local-secret",
        secret,
        "--data",
        empty_data_dir.to_str().unwrap(),
        "--drop-missing-segment",
        &missing_entry.object_key,
    ]);
    assert!(
        !out_missing_env_drop.status.success(),
        "drop with missing envelopes.json must fail"
    );
    assert!(
        !empty_data_dir.join("kms").exists(),
        "missing envelopes.json must never create kms/ dir or envelopes.json"
    );
    assert_eq!(catalog.load_latest().unwrap().unwrap().epoch, epoch_before);

    // 2. Without --kms-provider or --kms-key-file: drop fails with KeyRing required and leaves epoch unchanged.
    let out_no_key = run_gc(&["--drop-missing-segment", &missing_entry.object_key]);
    assert!(!out_no_key.status.success());
    assert_eq!(catalog.load_latest().unwrap().unwrap().epoch, epoch_before);

    // 3. Regular gc (without --list-missing-segments / --drop-missing-segment) refuses --kms-provider.
    let out_regular_gc = run_gc(&[
        "--kms-provider",
        "local",
        "--kms-local-secret",
        secret,
        "--data",
        data_dir.to_str().unwrap(),
    ]);
    assert!(!out_regular_gc.status.success());
    assert_eq!(catalog.load_latest().unwrap().unwrap().epoch, epoch_before);

    // 4. End-to-end --list-missing-segments with --kms-provider local --data DIR.
    let out_list = run_gc(&[
        "--kms-provider",
        "local",
        "--kms-local-secret",
        secret,
        "--data",
        data_dir.to_str().unwrap(),
        "--list-missing-segments",
    ]);
    assert!(
        out_list.status.success(),
        "list with --kms-provider local failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out_list.stdout),
        String::from_utf8_lossy(&out_list.stderr)
    );
    let list_stdout = String::from_utf8_lossy(&out_list.stdout);
    let expected_line = format!(
        "key={} rows={} first_start_ns={} last_start_ns={}",
        missing_entry.object_key,
        missing_entry.row_count,
        missing_entry.min_start_ns,
        missing_entry.max_start_ns
    );
    assert!(
        list_stdout.contains(&expected_line),
        "list stdout missing expected segment line ({expected_line}):\n{list_stdout}"
    );
    assert_eq!(catalog.load_latest().unwrap().unwrap().epoch, epoch_before);

    // 5. End-to-end --drop-missing-segment with --kms-provider local --data DIR.
    let out_drop = run_gc(&[
        "--kms-provider",
        "local",
        "--kms-local-secret",
        secret,
        "--data",
        data_dir.to_str().unwrap(),
        "--drop-missing-segment",
        &missing_entry.object_key,
    ]);
    assert!(
        out_drop.status.success(),
        "drop with --kms-provider local failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out_drop.stdout),
        String::from_utf8_lossy(&out_drop.stderr)
    );
    let drop_stdout = String::from_utf8_lossy(&out_drop.stdout);
    assert!(
        drop_stdout.contains(
            "this cannot be undone; an object that is restored under this key later is deleted by the next gc"
        ),
        "drop stdout missing irreversibility notice:\n{drop_stdout}"
    );

    let manifest_after = catalog.load_latest().unwrap().unwrap();
    assert_eq!(manifest_after.epoch, epoch_before + 1);
    assert_eq!(
        manifest_after.storage_owner(),
        manifest_before.storage_owner()
    );
    assert_eq!(manifest_after.flushed_lsn, manifest_before.flushed_lsn);
    let segs_after = manifest_after.all_segments(store.as_ref()).unwrap();
    assert_eq!(segs_after.len(), 1);
    assert_eq!(segs_after[0].object_key, segs_before[1].object_key);

    // 6. Server reopens cleanly with --kms-provider local and serves the surviving row.
    let reopened = TrajectDb::open(cfg).unwrap();
    let count = reopened
        .query("SELECT COUNT(*) FROM spans")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(count, 1);
    drop(reopened);
}

#[cfg(unix)]
#[test]
fn gc_list_missing_segments_errors_when_file_blocks_segment_directory() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let tmp = DirGuard::new("gc_list_missing_file_as_dir");
    let store_dir = tmp.path().join("objs");
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&store_dir).unwrap();

    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
    let prefix = "p";
    let mut cfg = DbConfig::new(&data_dir);
    cfg.cold_store = Some(Arc::clone(&store));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    cfg.node_id = "file-dir-node-1".to_string();

    let db = TrajectDb::open(cfg).unwrap();
    db.ingest_spans(vec![make_span(0)]).unwrap();
    db.flush().unwrap();
    drop(db);

    let catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
    let manifest_before = catalog.load_latest().unwrap().unwrap();
    let segs = manifest_before.all_segments(store.as_ref()).unwrap();
    assert_eq!(segs.len(), 1);
    let seg_key = segs[0].object_key.clone();

    // Replace the segments directory with a regular file so probing p/segments/<file>
    // hits ENOTDIR rather than ENOENT.
    let segments_path = store_dir.join(prefix).join("segments");
    fs::remove_dir_all(&segments_path).unwrap();
    fs::write(&segments_path, b"not a directory").unwrap();

    let mut cmd = Command::new(bin);
    cmd.env_remove("TRAJECTDB_OBJECT_STORE_PREFIXES");
    cmd.env_remove("TRAJECTDB_STATELESS_PREFIX");
    cmd.args([
        "gc",
        "--object-store-dir",
        store_dir.to_str().unwrap(),
        "--object-store-prefix",
        prefix,
        "--list-missing-segments",
    ]);
    let out = cmd.output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "listing missing segments with a file in place of a directory must fail:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        !stdout.contains("missing listed segments") && !stdout.contains(&seg_key),
        "listing must not report the segment as missing on a directory error:\nstdout: {stdout}\nstderr: {stderr}"
    );

    // Direct drop_missing_segments must also error and leave the manifest epoch untouched.
    let err = catalog
        .drop_missing_segments(std::slice::from_ref(&seg_key))
        .expect_err("drop_missing_segments must error when a file sits where a directory should be");
    assert!(
        matches!(err, trajectdb::error::DbError::Io(_)),
        "expected DbError::Io on ENOTDIR probe, got {err:?}"
    );
    assert_eq!(
        catalog.load_latest().unwrap().unwrap().epoch,
        manifest_before.epoch
    );
}
