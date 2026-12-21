//! End-to-end regression tests for:
//! 1. Embedded `:memory:` exclusive private random work directory isolation.
//! 2. `.tdb` bundle symlink & relative alias lock canonicalization and symlink preservation.
//! 3. CLI `ingest` structural JSONL-vs-OTLP classification and `query --sql-stdin` / `-`
//!    handling for leading `--` comments and large (170+ KiB) SQL statements.

use std::collections::HashSet;
use std::ffi::{CStr, CString};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[cfg(windows)]
use trajectdb::ffi::trajectdb_last_error;
use trajectdb::ffi::{
    trajectdb_close, trajectdb_free_string, trajectdb_ingest_spans_json, trajectdb_open,
    trajectdb_query_json,
};
#[cfg(any(unix, windows))]
use trajectdb::storage::bundle::LockedBundle;
#[cfg(unix)]
use trajectdb::{pack_dir_to_tdb, unpack_tdb_to_dir};
use trajectdb::{Span, SpanId, TraceId, TrajectDb};

const BIN: &str = env!("CARGO_BIN_EXE_trajectdb");

fn unique_root(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "trajectdb_embedded_cli_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    root
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_span(name: &str, output: &str) -> Span {
    let tid = TraceId::new_random().to_hex();
    let raw = format!(
        r#"{{"trace_id":"{tid}","name":"{name}","kind":"TOOL","output_text":"{output}"}}"#
    );
    Span::from_json(&trajectdb::codec::json::parse(&raw).unwrap()).unwrap()
}

fn list_mem_dirs(base: &Path) -> HashSet<PathBuf> {
    let mut out = HashSet::new();
    if let Ok(entries) = fs::read_dir(base) {
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("trajectdb_mem_"))
            {
                out.insert(entry.path());
            }
        }
    }
    out
}

#[test]
fn embedded_memory_dir_is_exclusive_private_and_never_adopts_predictable_dirs() {
    let tmp = std::env::temp_dir();
    let pid = std::process::id();

    // Plant predictable `trajectdb_mem_{pid}_{seq}` directories with permissive permissions
    // and sentinel files to prove `:memory:` never adopts pre-created or stale directories.
    let mut planted = Vec::new();
    for seq in 0..16u64 {
        let dir = tmp.join(format!("trajectdb_mem_{pid}_{seq}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o777));
        }
        fs::write(dir.join("sentinel.txt"), b"attacker-planted").unwrap();
        planted.push(TempDirGuard(dir));
    }

    let before = list_mem_dirs(&tmp);

    let mem_c = CString::new(":memory:").unwrap();
    let handle = unsafe { trajectdb_open(mem_c.as_ptr()) };
    assert!(!handle.is_null(), "trajectdb_open(:memory:) must succeed");

    let after_open = list_mem_dirs(&tmp);
    let created: Vec<PathBuf> = after_open.difference(&before).cloned().collect();
    assert!(
        !created.is_empty(),
        "expected a newly created random :memory: work directory"
    );

    // Every newly created :memory: directory must use a 32-hex CSPRNG suffix and 0o700 on Unix.
    let mut matched_random = Vec::new();
    for dir in &created {
        let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if let Some(suffix) = name.strip_prefix("trajectdb_mem_")
            && suffix.len() == 32
            && suffix.bytes().all(|b| b.is_ascii_hexdigit())
        {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let meta = fs::symlink_metadata(dir).unwrap();
                assert!(meta.file_type().is_dir(), "work dir must be a real directory");
                assert_eq!(
                    meta.mode() & 0o077,
                    0,
                    ":memory: work dir {} must not be group/world accessible (mode {:o})",
                    dir.display(),
                    meta.mode() & 0o777
                );
            }
            matched_random.push(dir.clone());
        }
    }
    assert!(
        !matched_random.is_empty(),
        "expected 32-hex CSPRNG :memory: dir, saw: {created:?}"
    );

    // Exercise ingest and query on the :memory: handle.
    let trace_id = TraceId::new_random().to_hex();
    let span_json = CString::new(format!(
        r#"[{{"trace_id":"{trace_id}","name":"mem_isolated","kind":"TOOL"}}]"#
    ))
    .unwrap();
    let ingest_ptr = unsafe { trajectdb_ingest_spans_json(handle, span_json.as_ptr()) };
    assert!(!ingest_ptr.is_null(), "ingest on :memory: must succeed");
    unsafe { trajectdb_free_string(ingest_ptr) };

    let sql = CString::new("SELECT count() AS n FROM spans").unwrap();
    let query_ptr = unsafe { trajectdb_query_json(handle, sql.as_ptr()) };
    assert!(!query_ptr.is_null(), "query on :memory: must succeed");
    let query_out = unsafe { CStr::from_ptr(query_ptr) }.to_string_lossy().into_owned();
    unsafe { trajectdb_free_string(query_ptr) };
    assert!(query_out.contains('1'), "expected 1 span, got: {query_out}");

    // None of the planted predictable directories may have been adopted or written to.
    for guard in &planted {
        let entries: Vec<String> = fs::read_dir(&guard.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            entries,
            vec!["sentinel.txt".to_string()],
            "planted dir {} must remain untouched",
            guard.0.display()
        );
    }

    assert_eq!(unsafe { trajectdb_close(handle) }, 0);
    for dir in &matched_random {
        assert!(
            !dir.exists(),
            ":memory: dir {} should be removed on close",
            dir.display()
        );
    }
}

#[cfg(unix)]
#[test]
fn tdb_symlink_aliases_share_single_lock_and_pack_preserves_symlink() {
    use std::os::unix::fs::symlink;

    let root = TempDirGuard(unique_root("symlink_lock"));
    let runs_dir = root.0.join("runs");
    fs::create_dir_all(&runs_dir).unwrap();
    let real_tdb = runs_dir.join("agent.tdb");
    let link_tdb = root.0.join("current.tdb");
    let alias_dir = root.0.join("alias_runs");
    symlink(&real_tdb, &link_tdb).unwrap();
    symlink(&runs_dir, &alias_dir).unwrap();
    let rel_alias_tdb = root.0.join("runs").join("..").join("runs").join("agent.tdb");

    // Seed a source TrajectDB directory to pack.
    let src_dir = root.0.join("src_db");
    {
        let db = TrajectDb::open_path(&src_dir).unwrap();
        db.ingest_spans(vec![make_span("from_seed", "seed_v1")])
            .unwrap();
        db.flush().unwrap();
    }

    // 1. Dangling symlink (target does not exist yet): acquiring through `current.tdb`
    //    must lock the canonical `runs/agent.tdb` sidecar and block all other aliases.
    {
        let lock = LockedBundle::acquire(&link_tdb, None).unwrap();
        for alias in [&real_tdb, &alias_dir.join("agent.tdb"), &rel_alias_tdb] {
            match LockedBundle::acquire(alias, None) {
                Ok(_) => panic!("alias {} must contend with symlink lock", alias.display()),
                Err(e) => {
                    let msg = e.to_string();
                    assert!(
                        msg.contains("already locked"),
                        "unexpected error for {}: {msg}",
                        alias.display()
                    );
                    assert!(
                        msg.contains(&alias.display().to_string()),
                        "error for {} must include caller-supplied path: {msg}",
                        alias.display()
                    );
                }
            }
        }
        lock.pack(&src_dir).unwrap();
    }

    assert!(
        fs::symlink_metadata(&link_tdb).unwrap().file_type().is_symlink(),
        "packing through dangling symlink must preserve symlink"
    );
    assert!(real_tdb.is_file(), "canonical target must now exist");

    // 2. Existing target: acquiring through `runs/agent.tdb` must block `current.tdb`
    //    and `pack_dir_to_tdb` targeting `current.tdb`.
    {
        let _lock = LockedBundle::acquire(&real_tdb, None).unwrap();
        match LockedBundle::acquire(&link_tdb, None) {
            Ok(_) => panic!("symlink must contend with canonical lock"),
            Err(e) => {
                let msg = e.to_string();
                assert!(msg.contains("already locked"), "{msg}");
                assert!(
                    msg.contains(&link_tdb.display().to_string()),
                    "error must include caller-supplied path '{}': {msg}",
                    link_tdb.display()
                );
            }
        }
        match pack_dir_to_tdb(&src_dir, &link_tdb) {
            Ok(_) => panic!("pack_dir_to_tdb via symlink must contend with canonical lock"),
            Err(e) => {
                let msg = e.to_string();
                assert!(msg.contains("already locked"), "{msg}");
                assert!(
                    msg.contains(&link_tdb.display().to_string()),
                    "error must include caller-supplied path '{}': {msg}",
                    link_tdb.display()
                );
            }
        }
    }

    // 3. Standalone CLI `trajectdb pack <src> <current.tdb>` must write atomically to
    //    the canonical target and NEVER replace `current.tdb` with a regular file.
    let src_dir_v2 = root.0.join("src_db_v2");
    {
        let db = TrajectDb::open_path(&src_dir_v2).unwrap();
        db.ingest_spans(vec![make_span("from_cli_pack", "seed_v2")])
            .unwrap();
        db.flush().unwrap();
    }
    let out = Command::new(BIN)
        .args(["pack"])
        .arg(&src_dir_v2)
        .arg(&link_tdb)
        .output()
        .expect("run trajectdb pack");
    assert!(
        out.status.success(),
        "trajectdb pack via symlink failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        fs::symlink_metadata(&link_tdb).unwrap().file_type().is_symlink(),
        "trajectdb pack must preserve symlink rather than replacing it with a regular file"
    );
    let unpack_dir = root.0.join("unpacked");
    unpack_tdb_to_dir(&real_tdb, &unpack_dir).unwrap();
    let reopened = TrajectDb::open_path(&unpack_dir).unwrap();
    let res = reopened.query("SELECT name FROM spans").unwrap();
    assert_eq!(res.rows.len(), 1);
    assert_eq!(res.rows[0][0].as_str(), Some("from_cli_pack"));
}

#[cfg(windows)]
#[test]
fn tdb_windows_symlink_alias_shares_lock_and_reports_given_path() {
    use std::os::windows::fs::symlink_file;

    let root = TempDirGuard(unique_root("win_symlink_lock"));
    let runs_dir = root.0.join("runs");
    fs::create_dir_all(&runs_dir).unwrap();
    let real_tdb = runs_dir.join("agent.tdb");
    let link_tdb = root.0.join("current.tdb");
    if let Err(e) = symlink_file(&real_tdb, &link_tdb) {
        // ERROR_PRIVILEGE_NOT_HELD (1314) when Developer Mode / SeCreateSymbolicLinkPrivilege is absent.
        if e.raw_os_error() == Some(1314) {
            eprintln!("skipping Windows symlink test: privilege not held ({e})");
            return;
        }
        panic!("symlink_file failed: {e}");
    }

    // 1. Lock contention reports caller-supplied path without a verbatim `\\?\` prefix.
    {
        let _lock = LockedBundle::acquire(&real_tdb, None).unwrap();
        let err = LockedBundle::acquire(&link_tdb, None)
            .err()
            .expect("symlink must contend with canonical lock")
            .to_string();
        assert!(err.contains("already locked"), "{err}");
        assert!(
            err.contains(&link_tdb.display().to_string()),
            "expected caller-supplied path '{}' in error: {err}",
            link_tdb.display()
        );
        assert!(
            !err.contains(r"\\?\"),
            "unexpected verbatim prefix in error: {err}"
        );
    }

    // 2. Unverified legacy workspace beside the canonical target reports the caller-supplied
    //    path without a verbatim `\\?\` prefix.
    let legacy = runs_dir.join(".agent.tdb.work.123.0");
    fs::create_dir_all(&legacy).unwrap();
    fs::write(legacy.join("partial"), b"first file").unwrap();
    let link_c = CString::new(link_tdb.to_str().expect("utf-8 temp path")).unwrap();
    let handle = unsafe { trajectdb_open(link_c.as_ptr()) };
    assert!(
        handle.is_null(),
        "trajectdb_open through symlink with legacy workspace must fail"
    );
    let err_ptr = trajectdb_last_error();
    assert!(!err_ptr.is_null(), "expected last error message");
    let err = unsafe { CStr::from_ptr(err_ptr) }.to_string_lossy().into_owned();
    assert!(err.contains("unverified .tdb workspace"), "{err}");
    assert!(
        err.contains(&link_tdb.display().to_string()),
        "expected caller-supplied path '{}' in error: {err}",
        link_tdb.display()
    );
    assert!(
        !err.contains(r"\\?\"),
        "unexpected verbatim prefix in error: {err}"
    );
    fs::remove_dir_all(&legacy).unwrap();

    // 3. Packing through the symlink preserves the symlink itself.
    let src_dir = root.0.join("src_db");
    {
        let db = TrajectDb::open_path(&src_dir).unwrap();
        db.ingest_spans(vec![make_span("win_symlink_seed", "ok")])
            .unwrap();
        db.flush().unwrap();
    }
    {
        let lock = LockedBundle::acquire(&link_tdb, None).unwrap();
        lock.pack(&src_dir).unwrap();
    }
    assert!(
        fs::symlink_metadata(&link_tdb).unwrap().file_type().is_symlink(),
        "packing through Windows symlink must preserve symlink"
    );
    assert!(real_tdb.is_file(), "canonical target must exist after pack");
}

#[test]
fn cli_ingest_classifies_jsonl_vs_otlp_by_structure_not_substring() {
    let root = TempDirGuard(unique_root("cli_ingest"));
    let data_dir = root.0.join("db");

    // 1. Single-line JSONL span whose output_text and attributes mention `resourceSpans`.
    let t1 = TraceId::new_random().to_hex();
    let single_jsonl = root.0.join("single.jsonl");
    fs::write(
        &single_jsonl,
        format!(
            "{{\"trace_id\":\"{t1}\",\"name\":\"mentions_otlp\",\"kind\":\"TOOL\",\"output_text\":\"saw resourceSpans in payload\",\"attributes\":{{\"note\":\"resourceSpans\"}}}}\n"
        ),
    )
    .unwrap();
    let out = Command::new(BIN)
        .args(["ingest", "--data"])
        .arg(&data_dir)
        .arg("--file")
        .arg(&single_jsonl)
        .output()
        .expect("run ingest single jsonl");
    assert!(
        out.status.success(),
        "single-line JSONL containing resourceSpans must succeed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("Ingested 1 JSONL span(s)"),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    // 2. Multi-line JSONL batch where one line contains `resourceSpans`.
    let t2 = TraceId::new_random().to_hex();
    let t3 = TraceId::new_random().to_hex();
    let multi_jsonl = root.0.join("multi.jsonl");
    fs::write(
        &multi_jsonl,
        format!(
            "{{\"trace_id\":\"{t2}\",\"name\":\"batch_a\",\"output_text\":\"contains resourceSpans\"}}\n\
             {{\"trace_id\":\"{t3}\",\"name\":\"batch_b\",\"output_text\":\"normal\"}}\n"
        ),
    )
    .unwrap();
    let out = Command::new(BIN)
        .args(["ingest", "--data"])
        .arg(&data_dir)
        .arg("--file")
        .arg(&multi_jsonl)
        .output()
        .expect("run ingest multi jsonl");
    assert!(
        out.status.success(),
        "multi-line JSONL containing resourceSpans must succeed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("Ingested 2 JSONL span(s)"),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    // 3. Valid pretty-printed OTLP JSON document.
    let t4 = TraceId::new_random().to_hex();
    let s4 = SpanId::new_random().to_hex();
    let valid_otlp = root.0.join("valid_otlp.json");
    fs::write(
        &valid_otlp,
        format!(
            r#"{{
  "resourceSpans": [
    {{
      "scopeSpans": [
        {{
          "spans": [
            {{
              "traceId": "{t4}",
              "spanId": "{s4}",
              "name": "otlp_span",
              "startTimeUnixNano": "1700000000000000000",
              "endTimeUnixNano": "1700000001000000000"
            }}
          ]
        }}
      ]
    }}
  ]
}}"#
        ),
    )
    .unwrap();
    let out = Command::new(BIN)
        .args(["ingest", "--data"])
        .arg(&data_dir)
        .arg("--file")
        .arg(&valid_otlp)
        .output()
        .expect("run ingest valid otlp");
    assert!(
        out.status.success(),
        "valid OTLP JSON must succeed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("Ingested 1 OTLP span(s)"),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    // 4. Malformed OTLP payloads must fail loudly (valid empty {"resourceSpans": []} exits 0
    //    and is covered in cli_ingest_handles_ndjson_otlp_empty_otlp_and_span_with_resource_spans_key).
    for (idx, payload) in [
        r#"{"resourceSpans": "not-an-array"}"#,
        r#"{"resourceSpans": ["garbage"]}"#,
    ]
    .iter()
    .enumerate()
    {
        let bad_file = root.0.join(format!("bad_otlp_{idx}.json"));
        fs::write(&bad_file, payload).unwrap();
        let out = Command::new(BIN)
            .args(["ingest", "--data"])
            .arg(&data_dir)
            .arg("--file")
            .arg(&bad_file)
            .output()
            .expect("run ingest malformed otlp");
        assert!(
            !out.status.success(),
            "malformed/empty OTLP payload {payload} must fail, stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    // Verify all 4 valid spans (3 JSONL + 1 OTLP) are present.
    let db = TrajectDb::open_path(&data_dir).unwrap();
    let res = db.query("SELECT count() AS n FROM spans").unwrap();
    assert_eq!(res.rows[0][0].as_u64(), Some(4));
}

#[test]
fn cli_query_sql_stdin_handles_leading_comments_and_large_sql() {
    let root = TempDirGuard(unique_root("cli_query_stdin"));
    let data_dir = root.0.join("db");
    {
        let db = TrajectDb::open_path(&data_dir).unwrap();
        db.ingest_spans(vec![make_span("stdin_target", "ok")])
            .unwrap();
        db.flush().unwrap();
    }

    let run_query_stdin = |flag: &str, sql: &str| -> String {
        let mut child = Command::new(BIN)
            .args(["query", "--data"])
            .arg(&data_dir)
            .args(["--format", "json", flag])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn trajectdb query");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(sql.as_bytes())
            .unwrap();
        let out = child.wait_with_output().expect("wait trajectdb query");
        assert!(
            out.status.success(),
            "query {flag} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };

    // 1. Leading `--` SQL comments must not be rejected as unknown CLI flags.
    let commented_sql = "-- leading SQL comment\n-- another comment\nSELECT count() AS n FROM spans";
    let out1 = run_query_stdin("--sql-stdin", commented_sql);
    assert!(out1.contains('1'), "expected count 1, got: {out1}");

    // 2. Large (>180 KiB) SQL statement must execute cleanly via stdin without E2BIG.
    let large_comment = "x".repeat(185 * 1024);
    let large_sql = format!("-- {large_comment}\nSELECT count() AS n FROM spans");
    assert!(large_sql.len() > 180 * 1024);
    let out2 = run_query_stdin("--sql-stdin", &large_sql);
    assert!(out2.contains('1'), "expected count 1 for large SQL, got: {out2}");

    // 3. Bare `-` shorthand also reads SQL from stdin.
    let out3 = run_query_stdin("-", commented_sql);
    assert!(out3.contains('1'), "expected count 1 for `-` stdin, got: {out3}");
}

#[test]
fn cli_ingest_handles_ndjson_otlp_empty_otlp_and_span_with_resource_spans_key() {
    let root = TempDirGuard(unique_root("cli_ingest_otlp_edges"));

    // 1. Valid empty OTLP export exits 0 with 0 spans.
    let db_empty = root.0.join("db_empty");
    let empty_file = root.0.join("empty_otlp.json");
    fs::write(&empty_file, r#"{"resourceSpans":[]}"#).unwrap();
    let out = Command::new(BIN)
        .args(["ingest", "--data"])
        .arg(&db_empty)
        .arg("--file")
        .arg(&empty_file)
        .output()
        .expect("run ingest empty otlp");
    assert!(
        out.status.success(),
        "empty OTLP export must exit 0: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let db = TrajectDb::open_path(&db_empty).unwrap();
    let c = db.query("SELECT count() FROM spans").unwrap();
    assert_eq!(c.rows[0][0].as_i64(), Some(0));
    drop(db);

    // 2. Newline-delimited OTLP JSON (file-exporter format) ingests real spans, never junk rows.
    let db_nd = root.0.join("db_nd");
    let nd_file = root.0.join("nd_otlp.jsonl");
    let env1 = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"00000000000000000000000000000001","spanId":"0000000000000001","name":"nd_span_1","startTimeUnixNano":"1745000000000000000","endTimeUnixNano":"1745000000001000000"}]}]}]}"#;
    let env2 = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"00000000000000000000000000000002","spanId":"0000000000000002","name":"nd_span_2","startTimeUnixNano":"1745000000002000000","endTimeUnixNano":"1745000000003000000"}]}]}]}"#;
    fs::write(&nd_file, format!("{env1}\n{env2}\n")).unwrap();
    let out_nd = Command::new(BIN)
        .args(["ingest", "--data"])
        .arg(&db_nd)
        .arg("--file")
        .arg(&nd_file)
        .output()
        .expect("run ingest nd otlp");
    assert!(
        out_nd.status.success(),
        "nd OTLP ingest failed: {}",
        String::from_utf8_lossy(&out_nd.stderr)
    );
    let db = TrajectDb::open_path(&db_nd).unwrap();
    let names: Vec<String> = db
        .query("SELECT name FROM spans ORDER BY name")
        .unwrap()
        .rows
        .into_iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(names, vec!["nd_span_1", "nd_span_2"], "expected real OTLP spans, got {names:?}");
    drop(db);

    // 3. JSONL span with a top-level `resourceSpans` key and `name` (no `trace_id`/`span_id`) routes to JSONL.
    let db_key = root.0.join("db_key");
    let key_file = root.0.join("jsonl_with_rs.jsonl");
    fs::write(
        &key_file,
        r#"{"name":"rs_key_span","resourceSpans":"not_otlp"}"#,
    )
    .unwrap();
    let out_k = Command::new(BIN)
        .args(["ingest", "--data"])
        .arg(&db_key)
        .arg("--file")
        .arg(&key_file)
        .output()
        .expect("run ingest jsonl with resourceSpans key");
    assert!(
        out_k.status.success(),
        "JSONL span with resourceSpans key failed: {}",
        String::from_utf8_lossy(&out_k.stderr)
    );
    let db = TrajectDb::open_path(&db_key).unwrap();
    let k_names: Vec<String> = db
        .query("SELECT name FROM spans")
        .unwrap()
        .rows
        .into_iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(k_names, vec!["rs_key_span"]);
}

#[test]
fn cli_ingest_routes_alias_only_jsonl_spans_with_resource_spans_key_as_jsonl() {
    let root = TempDirGuard(unique_root("cli_ingest_alias_rs"));

    // (a) Whole file containing only alias span fields plus `"resourceSpans": []`
    //     must be ingested as 1 JSONL span, never misclassified as 0 OTLP spans.
    let db_a = root.0.join("db_a");
    let file_a = root.0.join("alias_empty_array.jsonl");
    let span_empty_rs =
        r#"{"kind":"TOOL","start_time":"2026-06-06T12:00:00Z","output_text":"x","resourceSpans":[]}"#;
    fs::write(&file_a, span_empty_rs).unwrap();
    let out_a = Command::new(BIN)
        .args(["ingest", "--data"])
        .arg(&db_a)
        .arg("--file")
        .arg(&file_a)
        .output()
        .expect("run ingest case a");
    assert!(
        out_a.status.success(),
        "case (a) alias-only JSONL span with resourceSpans=[] failed: {}",
        String::from_utf8_lossy(&out_a.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out_a.stdout).contains("Ingested 1 JSONL span(s)"),
        "case (a) stdout: {}",
        String::from_utf8_lossy(&out_a.stdout)
    );
    let db = TrajectDb::open_path(&db_a).unwrap();
    let out_texts: Vec<String> = db
        .query("SELECT output_text FROM spans")
        .unwrap()
        .rows
        .into_iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(out_texts, vec!["x"]);
    drop(db);

    // (b) Two-line JSONL batches where line 2 carries alias fields with `"resourceSpans": []`
    //     or alias fields with `"resourceSpans": [{}]` must ingest both lines as 2 JSONL spans
    //     with zero silent drop.
    let line1 = r#"{"name":"first_span","output_text":"ok"}"#;
    for (idx, line2) in [
        span_empty_rs,
        r#"{"kind":"TOOL","start_time":"2026-06-06T12:00:00Z","output_text":"obj_rs","resourceSpans":[{}]}"#,
    ]
    .iter()
    .enumerate()
    {
        let db_b = root.0.join(format!("db_b_{idx}"));
        let file_b = root.0.join(format!("two_line_{idx}.jsonl"));
        fs::write(&file_b, format!("{line1}\n{line2}\n")).unwrap();
        let out_b = Command::new(BIN)
            .args(["ingest", "--data"])
            .arg(&db_b)
            .arg("--file")
            .arg(&file_b)
            .output()
            .expect("run ingest case b");
        assert!(
            out_b.status.success(),
            "case (b.{idx}) two-line JSONL failed: {}",
            String::from_utf8_lossy(&out_b.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out_b.stdout).contains("Ingested 2 JSONL span(s)"),
            "case (b.{idx}) stdout: {}",
            String::from_utf8_lossy(&out_b.stdout)
        );
        let db = TrajectDb::open_path(&db_b).unwrap();
        let c = db.query("SELECT count() FROM spans").unwrap();
        assert_eq!(
            c.rows[0][0].as_i64(),
            Some(2),
            "case (b.{idx}) must ingest both JSONL lines"
        );
        drop(db);
    }

    // (c) Alias-only JSONL span with string-valued `"resourceSpans"` must be ingested as JSONL
    //     rather than refused as malformed OTLP.
    let db_c = root.0.join("db_c");
    let file_c = root.0.join("alias_string_rs.jsonl");
    fs::write(
        &file_c,
        r#"{"kind":"TOOL","start_time":"2026-06-06T12:00:00Z","output_text":"str_rs","resourceSpans":"not_otlp"}"#,
    )
    .unwrap();
    let out_c = Command::new(BIN)
        .args(["ingest", "--data"])
        .arg(&db_c)
        .arg("--file")
        .arg(&file_c)
        .output()
        .expect("run ingest case c");
    assert!(
        out_c.status.success(),
        "case (c) alias-only JSONL span with string resourceSpans failed: {}",
        String::from_utf8_lossy(&out_c.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out_c.stdout).contains("Ingested 1 JSONL span(s)"),
        "case (c) stdout: {}",
        String::from_utf8_lossy(&out_c.stdout)
    );
    let db = TrajectDb::open_path(&db_c).unwrap();
    let c_texts: Vec<String> = db
        .query("SELECT output_text FROM spans")
        .unwrap()
        .rows
        .into_iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(c_texts, vec!["str_rs"]);
    drop(db);

    // (d) Valid OTLP envelopes whose ResourceSpans items omit `scopeSpans` must route to OTLP,
    //     ingest 0 spans, exit 0, and store no junk row — both as a whole file and in a batch.
    for (idx, empty_otlp) in [
        r#"{"resourceSpans":[{"resource":{"attributes":[]}}]}"#,
        r#"{"resourceSpans":[{}]}"#,
    ]
    .iter()
    .enumerate()
    {
        let db_d_whole = root.0.join(format!("db_d_whole_{idx}"));
        let file_d_whole = root.0.join(format!("empty_rs_whole_{idx}.json"));
        fs::write(&file_d_whole, empty_otlp).unwrap();
        let out_dw = Command::new(BIN)
            .args(["ingest", "--data"])
            .arg(&db_d_whole)
            .arg("--file")
            .arg(&file_d_whole)
            .output()
            .expect("run ingest empty ResourceSpans whole file");
        assert!(
            out_dw.status.success(),
            "case (d.whole.{idx}) failed: {}",
            String::from_utf8_lossy(&out_dw.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out_dw.stdout).contains("Ingested 0 OTLP span(s)"),
            "case (d.whole.{idx}) stdout: {}",
            String::from_utf8_lossy(&out_dw.stdout)
        );
        let db = TrajectDb::open_path(&db_d_whole).unwrap();
        let c = db.query("SELECT count() FROM spans").unwrap();
        assert_eq!(
            c.rows[0][0].as_i64(),
            Some(0),
            "case (d.whole.{idx}) must store no junk row"
        );
        drop(db);

        let db_d_batch = root.0.join(format!("db_d_batch_{idx}"));
        let file_d_batch = root.0.join(format!("empty_rs_batch_{idx}.jsonl"));
        fs::write(&file_d_batch, format!("{line1}\n{empty_otlp}\n")).unwrap();
        let out_db = Command::new(BIN)
            .args(["ingest", "--data"])
            .arg(&db_d_batch)
            .arg("--file")
            .arg(&file_d_batch)
            .output()
            .expect("run ingest empty ResourceSpans batch");
        assert!(
            out_db.status.success(),
            "case (d.batch.{idx}) failed: {}",
            String::from_utf8_lossy(&out_db.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out_db.stdout).contains("Ingested 1 JSONL span(s)"),
            "case (d.batch.{idx}) stdout: {}",
            String::from_utf8_lossy(&out_db.stdout)
        );
        let db = TrajectDb::open_path(&db_d_batch).unwrap();
        let names: Vec<String> = db
            .query("SELECT name FROM spans")
            .unwrap()
            .rows
            .into_iter()
            .map(|r| r[0].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            names,
            vec!["first_span"],
            "case (d.batch.{idx}) must store only first_span and no junk row"
        );
        drop(db);
    }
}
