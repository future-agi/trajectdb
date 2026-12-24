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
        let p = std::env::temp_dir().join(format!("tra345_{tag}_{}_{nanos}", std::process::id()));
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
