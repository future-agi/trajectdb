use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json;

struct DirGuard(PathBuf);
impl DirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("tra348_{tag}_{}_{nanos}", std::process::id()));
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

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn http_req(addr: &str, method: &str, path: &str, body: Option<&str>) -> std::io::Result<(u16, String)> {
    let mut stream = TcpStream::connect_timeout(
        &addr.parse().unwrap(),
        Duration::from_secs(3),
    )?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\n");
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
            b.len()
        ));
    } else {
        req.push_str("Connection: close\r\n\r\n");
    }
    stream.write_all(req.as_bytes())?;
    let mut raw = String::new();
    let _ = stream.read_to_string(&mut raw);
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let resp_body = raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    Ok((status, resp_body))
}

fn wait_ready(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok((200, _)) = http_req(addr, "GET", "/readyz", None) {
            return;
        }
        assert!(Instant::now() < deadline, "server {addr} not ready in time");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn parse_metric(prom: &str, name: &str) -> u64 {
    for line in prom.lines() {
        if let Some(rest) = line.strip_prefix(name)
            && (rest.starts_with(' ') || rest.starts_with('{'))
            && let Some(val_str) = rest.split_whitespace().last()
            && let Ok(v) = val_str.parse::<u64>()
        {
            return v;
        }
    }
    0
}

fn find_files_with_ext(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    fn walk(d: &Path, ext: &str, out: &mut Vec<PathBuf>) {
        let Ok(rd) = fs::read_dir(d) else { return };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                walk(&p, ext, out);
            } else if p.extension().and_then(|s| s.to_str()) == Some(ext) {
                out.push(p);
            }
        }
    }
    walk(dir, ext, &mut out);
    out.sort();
    out
}

#[test]
fn stateless_s3_scrub_checks_active_segments_and_detects_bitrot_and_missing() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let tmp = DirGuard::new("stateless_scrub");
    let data_dir = tmp.path().join("fresh-data");
    let bucket_dir = tmp.path().join("fresh-bucket");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&bucket_dir).unwrap();

    let port = free_port();
    let hport = free_port();
    let addr = format!("127.0.0.1:{port}");
    let haddr = format!("127.0.0.1:{hport}");

    let srv = ChildGuard(
        Command::new(bin)
            .args([
                "serve",
                "--data",
                data_dir.to_str().unwrap(),
                "--object-store-dir",
                bucket_dir.to_str().unwrap(),
                "--stateless-s3",
                "--stateless-s3-durability",
                "sync",
                "--bind",
                &addr,
                "--health-bind",
                &haddr,
                "--scrub-interval-secs",
                "5",
                "--drain-secs",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_ready(&haddr);

    // 1. Ingest 3 separate span batches
    for i in 1..=3 {
        let body = format!(
            r#"{{"spans":[{{"trace_id":"0102030405060708090a0b0c0d0e0f{i:02}","span_id":"11121314151617{i:02}","name":"op_{i}","start_ns":{},"end_ns":{}}}]}}"#,
            1_700_000_000_000_000_000u64 + i * 1_000_000,
            1_700_000_000_000_500_000u64 + i * 1_000_000,
        );
        let (c, b) = http_req(&addr, "POST", "/api/v1/spans", Some(&body)).unwrap();
        assert!(matches!(c, 200 | 201), "ingest {i}: {c} {b}");
    }

    let (qc, qb) = http_req(&addr, "POST", "/api/v1/query", Some(r#"{"query":"SELECT count() AS c FROM spans"}"#)).unwrap();
    assert_eq!(qc, 200, "qb: {qb}");
    assert!(qb.contains('3'), "expected 3 spans: {qb}");

    // HTTP scrub reports healthy:true and segments_checked >= 3
    let (sc, sb) = http_req(&addr, "POST", "/api/v1/admin/scrub", Some("{}")).unwrap();
    assert_eq!(sc, 200, "scrub: {sb}");
    let sj = json::parse(&sb).unwrap();
    assert_eq!(sj.get("healthy").and_then(|v| v.as_bool()), Some(true), "sb: {sb}");
    let checked = sj.get("segments_checked").and_then(|v| v.as_u64()).unwrap_or(0);
    assert!(checked >= 3, "expected >= 3 segments checked, got {checked} ({sb})");

    // VERIFY INTEGRITY via SQL also reports >= 3 segments checked
    let (vc, vb) = http_req(&addr, "POST", "/api/v1/query", Some(r#"{"query":"VERIFY INTEGRITY"}"#)).unwrap();
    assert_eq!(vc, 200, "verify: {vb}");
    assert!(vb.contains("HEALTHY") || vb.contains("true"), "vb: {vb}");

    // 2. Flip one payload byte in the middle of one committed stateless_segments/*.tseg
    let tsegs = find_files_with_ext(&bucket_dir, "tseg");
    assert!(tsegs.len() >= 3, "expected >= 3 .tseg files, found {:?}", tsegs);
    let victim = &tsegs[0];
    let mut bytes = fs::read(victim).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xFF;
    fs::write(victim, &bytes).unwrap();

    let (sc2, sb2) = http_req(&addr, "POST", "/api/v1/admin/scrub", Some("{}")).unwrap();
    assert_eq!(sc2, 200, "scrub2: {sb2}");
    let sj2 = json::parse(&sb2).unwrap();
    assert_eq!(sj2.get("healthy").and_then(|v| v.as_bool()), Some(false), "bitrot must fail scrub: {sb2}");
    let victim_name = victim.file_name().unwrap().to_str().unwrap();
    assert!(sb2.contains(victim_name), "corruption must name {victim_name}: {sb2}");

    let (mc, mb) = http_req(&haddr, "GET", "/metrics", None).unwrap();
    assert_eq!(mc, 200);
    assert!(
        parse_metric(&mb, "trajectdb_scrub_corrupted_objects") >= 1,
        "gauge must be >= 1"
    );

    // 3. Delete one active segment object -> scrub reports missing (healthy:false, gauge >= 1)
    let deleted_seg = &tsegs[1];
    fs::remove_file(deleted_seg).unwrap();
    let (sc3, sb3) = http_req(&addr, "POST", "/api/v1/admin/scrub", Some("{}")).unwrap();
    assert_eq!(sc3, 200);
    let sj3 = json::parse(&sb3).unwrap();
    assert_eq!(sj3.get("healthy").and_then(|v| v.as_bool()), Some(false), "missing segment must fail scrub: {sb3}");
    let del_name = deleted_seg.file_name().unwrap().to_str().unwrap();
    assert!(sb3.contains(del_name), "missing segment must be named {del_name}: {sb3}");

    // Stop the live server before running offline `trajectdb scrub` on the same data dir.
    drop(srv);

    // 4. Offline `trajectdb scrub`:
    // 4a. Without --stateless-s3 on stateless data dir: must NOT print HEALTHY
    let off_plain = Command::new(bin)
        .args(["scrub", "--data", data_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(off_plain.status.success(), "stderr: {}", String::from_utf8_lossy(&off_plain.stderr));
    let out_plain = String::from_utf8_lossy(&off_plain.stdout);
    assert!(!out_plain.contains("HEALTHY"), "must not print HEALTHY with 0 segments: {out_plain}");
    assert!(out_plain.contains("NOT_COVERED"), "must indicate not covered: {out_plain}");

    // 4b. With --stateless-s3 --object-store-dir: scrubs the stateless segments and reports corruption
    let off_s3 = Command::new(bin)
        .args([
            "scrub",
            "--data",
            data_dir.to_str().unwrap(),
            "--object-store-dir",
            bucket_dir.to_str().unwrap(),
            "--stateless-s3",
        ])
        .output()
        .unwrap();
    assert!(off_s3.status.success(), "stderr: {}", String::from_utf8_lossy(&off_s3.stderr));
    let out_s3 = String::from_utf8_lossy(&off_s3.stdout);
    assert!(out_s3.contains("CORRUPTED") || out_s3.contains(victim_name), "out_s3: {out_s3}");
}

#[test]
fn local_mode_scrub_positive_control() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let tmp = DirGuard::new("local_scrub");
    let data_dir = tmp.path().join("local-data");
    fs::create_dir_all(&data_dir).unwrap();

    let port = free_port();
    let hport = free_port();
    let addr = format!("127.0.0.1:{port}");
    let haddr = format!("127.0.0.1:{hport}");

    let _srv = ChildGuard(
        Command::new(bin)
            .args([
                "serve",
                "--data",
                data_dir.to_str().unwrap(),
                "--bind",
                &addr,
                "--health-bind",
                &haddr,
                "--scrub-interval-secs",
                "0",
                "--drain-secs",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_ready(&haddr);

    let body = r#"{"spans":[{"trace_id":"0102030405060708090a0b0c0d0e0f10","span_id":"1112131415161718","name":"op","start_ns":1700000000000000000,"end_ns":1700000001000000000}]}"#;
    assert!(matches!(http_req(&addr, "POST", "/api/v1/spans", Some(body)).unwrap().0, 200 | 201));
    assert_eq!(http_req(&addr, "POST", "/api/v1/admin/flush", Some("{}")).unwrap().0, 200);

    let (sc, sb) = http_req(&addr, "POST", "/api/v1/admin/scrub", Some("{}")).unwrap();
    assert_eq!(sc, 200);
    let sj = json::parse(&sb).unwrap();
    assert_eq!(sj.get("healthy").and_then(|v| v.as_bool()), Some(true), "sb: {sb}");
    assert!(sj.get("segments_checked").and_then(|v| v.as_u64()).unwrap_or(0) >= 1);

    let tsegs = find_files_with_ext(&data_dir.join("segments"), "tseg");
    assert!(!tsegs.is_empty());
    let mut bytes = fs::read(&tsegs[0]).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xFF;
    fs::write(&tsegs[0], &bytes).unwrap();

    let (sc2, sb2) = http_req(&addr, "POST", "/api/v1/admin/scrub", Some("{}")).unwrap();
    assert_eq!(sc2, 200);
    let sj2 = json::parse(&sb2).unwrap();
    assert_eq!(sj2.get("healthy").and_then(|v| v.as_bool()), Some(false), "sb2: {sb2}");
    let (_, mb) = http_req(&haddr, "GET", "/metrics", None).unwrap();
    assert!(parse_metric(&mb, "trajectdb_scrub_corrupted_objects") >= 1);
}
