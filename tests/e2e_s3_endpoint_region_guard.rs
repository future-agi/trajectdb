//! `trajectdb serve` must refuse to start when the S3 endpoint host names an AWS region that
//! conflicts with the configured signing region, before any credentials or S3 client are built.

use std::fs;
use std::io::Read;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct DirGuard(PathBuf);
impl DirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("tra372_{tag}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn serve_refuses_aws_endpoint_region_that_conflicts_with_signing_region() {
    let tmp = DirGuard::new("endpoint_region");
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut child = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args([
            "serve",
            "--data",
            tmp.0.join("data").to_str().unwrap(),
            "--bind",
            &format!("127.0.0.1:{port}"),
            "--object-store",
            "s3://my-eu-bucket",
        ])
        .env("TRAJECTDB_S3_ENDPOINT", "https://s3.us-east-1.amazonaws.com")
        .env("TRAJECTDB_S3_REGION", "eu-west-1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // A regressed guard would start serving; never let that hang the run.
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("serve kept running with a conflicting S3 endpoint region: the startup guard regressed");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }

    assert!(!status.success(), "serve must exit non-zero; stderr: {stderr}");
    assert!(
        stderr.contains("targets AWS region 'us-east-1'"),
        "stderr must carry the endpoint-region validator text: {stderr}"
    );
    assert!(
        stderr.contains("signing region 'eu-west-1'"),
        "stderr must name the configured signing region: {stderr}"
    );
}
