//! E2E regression test for the Multi-Raft RPC listener: a request body with `Content-Encoding`
//! must be decompressed only after the `X-TrajectDB-Raft-Peer-Token` check, so an
//! unauthenticated peer gets 401, not a decode error.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftNodeConfig, RAFT_PEER_TOKEN_HEADER,
};
use trajectdb::SpanId;

fn temp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "trajectdb_tra100_mr_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn send_post_gzip(
    addr: &str,
    path: &str,
    peer_token: Option<&str>,
    body: &[u8],
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    let token_hdr = match peer_token {
        Some(t) => format!("{RAFT_PEER_TOKEN_HEADER}: {t}\r\n"),
        None => String::new(),
    };
    let head = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Content-Type: application/json\r\n\
         Content-Encoding: gzip\r\n\
         {token_hdr}\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).expect("write head");
    s.write_all(body).expect("write body");
    s.flush().unwrap();

    let mut resp = Vec::new();
    let _ = s.read_to_end(&mut resp);
    let text = String::from_utf8_lossy(&resp).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, text)
}

#[test]
fn test_multiraft_peer_token_checked_before_decompression() {
    let dir = temp_dir("append");
    let node = MultiRaftClusterNode::spawn(
        MultiRaftNodeConfig::new(1, "127.0.0.1:0", dir.clone())
            .with_peer_auth_token("tra100-raft-tok"),
    )
    .expect("spawn multi-raft node");

    // (a) No peer token: the token check must answer before the body is decoded.
    let (st_unauth, body_unauth) =
        send_post_gzip(node.addr(), "/raft/group/0/append_entries", None, b"notgzip");
    assert_eq!(
        st_unauth, 401,
        "unauthenticated gzip append_entries must return 401, got {st_unauth}: {body_unauth}"
    );

    // (b) Correct peer token: decoding still runs after auth and rejects the invalid gzip body.
    let (st_auth, body_auth) = send_post_gzip(
        node.addr(),
        "/raft/group/0/append_entries",
        Some("tra100-raft-tok"),
        b"notgzip",
    );
    assert_eq!(
        st_auth, 400,
        "authenticated invalid gzip append_entries must return 400, got {st_auth}: {body_auth}"
    );

    node.stop();
    let _ = std::fs::remove_dir_all(&dir);
}
