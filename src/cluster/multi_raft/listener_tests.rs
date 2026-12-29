//! The shard listener with many, slow, idle and refused connections.

use super::tests::temp_dir;
use super::*;
use crate::engine::DbConfig;

const TOKEN: &str = "test-raft-peer";

/// Server and client configurations that share one CA and one certificate for `localhost`.
fn mtls_pair() -> (TlsServerConfig, TlsClientConfig) {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca = ca.self_signed(&ca_key).unwrap();
    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .signed_by(&key, &ca, &ca_key)
        .unwrap();
    let (ca, cert, key) = (ca.pem(), leaf.pem(), key.serialize_pem());
    let (ca, cert, key) = (ca.as_bytes(), cert.as_bytes(), key.as_bytes());
    (
        TlsServerConfig::from_pem_bytes(cert, key, Some(ca)).unwrap(),
        TlsClientConfig::from_pem_bytes(ca, Some((cert, key))).unwrap(),
    )
}

/// One node without a peer token, whatever the environment sets.
fn node_cfg(dir: &Path) -> MultiRaftNodeConfig {
    let mut cfg = MultiRaftNodeConfig::new(1, "127.0.0.1:0", dir.join("node"));
    cfg.peer_auth_token = None;
    cfg
}

/// A one-replica shard that leads, with an empty table `writes`.
fn leading_node(
    dir: &Path,
    cfg: MultiRaftNodeConfig,
) -> (Arc<MultiRaftClusterNode>, Arc<TrajectDb>) {
    let mut db_cfg = DbConfig::new(dir.join("db"));
    db_cfg.auto_sketch_embeddings = false;
    db_cfg.async_secondary_indexing = false;
    let db = Arc::new(TrajectDb::open(db_cfg).unwrap());
    db.query("CREATE TABLE writes (id INT PRIMARY KEY, v INT)").unwrap();
    let node = MultiRaftClusterNode::spawn(cfg).unwrap();
    node.add_shard(0, HashMap::new(), db.clone(), None).unwrap();
    wait_until("the shard leads", || {
        node.shard_status(0).is_ok_and(|status| {
            status.role == RaftRole::Leader
                && status.apply_level == crate::cluster::apply_level::APPLY_LEVEL_MAX
        })
    });
    (node, db)
}

fn wait_until(what: &str, reached: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !reached() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

fn insert(id: usize) -> MultiRaftCmd {
    MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 0,
        method: "POST".into(),
        path: "/api/v1/query".into(),
        query: String::new(),
        body_b64: base64_encode(
            format!(r#"{{"query":"INSERT INTO writes VALUES ({id}, {id})"}}"#).as_bytes(),
        ),
        headers: BTreeMap::new(),
        auth_token: None,
        principal: Some(ReplicatedPrincipal {
            actor: "admin".into(),
            resolved_role: None,
            is_admin: true,
            is_superuser: true,
            can_write: true,
            tenant_scopes: Vec::new(),
            unscoped_single_tenant: false,
            auth_method: "api_key".into(),
        }),
    }
}

fn stored_writes(db: &TrajectDb) -> Option<i64> {
    db.query("SELECT count(*) FROM writes").unwrap().rows[0][0].as_i64()
}

fn connect(node: &MultiRaftClusterNode, first: &[u8]) -> TcpStream {
    let mut socket = TcpStream::connect(node.addr()).unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    socket.write_all(first).unwrap();
    socket
}

fn read_reply(socket: &mut TcpStream) -> String {
    let mut reply = String::new();
    socket.read_to_string(&mut reply).unwrap();
    reply
}

/// 64 writes at once, each over a probe connection and a connection of its own, for the smallest
/// and the default worker count.
fn commit_64_writes_at_once(label: &str, tls: Option<(TlsServerConfig, TlsClientConfig)>) {
    for workers in [2, MultiRaftNodeConfig::new(1, "", "").workers] {
        let dir = temp_dir(&format!("listener_64_{label}_{workers}"));
        let mut cfg = node_cfg(&dir);
        cfg.workers = workers;
        cfg.tls_server = tls.as_ref().map(|(server, _)| server.clone());
        cfg.allowed_peer_identities = vec!["localhost".into()];
        let (node, db) = leading_node(&dir, cfg);
        let replica = ShardReplicaEndpoint::new(1, 0, node.addr(), node.addr());
        let router = ShardLeaderRouter::with_replicas(
            HashMap::from([(0, vec![replica])]),
            tls.as_ref().map(|(_, client)| client.clone()),
            "localhost",
        );
        let start = std::sync::Barrier::new(64);
        let failed: Vec<String> = thread::scope(|scope| {
            let writers: Vec<_> = (0..64)
                .map(|id| {
                    let (router, start) = (&router, &start);
                    scope.spawn(move || {
                        start.wait();
                        router
                            .propose_cmd_with_failover(0, &insert(id), None, Duration::from_secs(30))
                            .err()
                            .map(|e| format!("write {id}: {e:?}"))
                    })
                })
                .collect();
            writers.into_iter().filter_map(|writer| writer.join().unwrap()).collect()
        });
        assert!(failed.is_empty(), "{label}, {workers} workers: {failed:?}");
        assert_eq!(stored_writes(&db), Some(64));
        assert_eq!(node.admission_counts().refused, 0);
        node.stop();
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn concurrent_writes_from_one_address_all_commit_over_plain_connections() {
    commit_64_writes_at_once("plain", None);
}

#[test]
fn concurrent_writes_from_one_address_all_commit_over_mutual_tls() {
    commit_64_writes_at_once("mtls", Some(mtls_pair()));
}

/// All 64 requests are unfinished at the same time, so this does not depend on how fast the
/// listener reads them.
#[test]
fn unfinished_writes_wait_for_a_reader_and_all_commit() {
    let dir = temp_dir("listener_unfinished");
    let mut cfg = node_cfg(&dir);
    cfg.workers = 2;
    let (node, db) = leading_node(&dir, cfg);
    let mut writers: Vec<_> = (0..64)
        .map(|id| {
            let body = JsonValue::Object(BTreeMap::from([
                ("cmd".to_string(), insert(id).to_json()),
                ("timeout_ms".to_string(), JsonValue::Int(15_000)),
            ]))
            .to_canonical_string();
            let request = format!(
                "POST /raft/group/0/propose HTTP/1.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            connect(&node, &request.as_bytes()[..request.len() - 1])
        })
        .collect();
    wait_until("all writes are accepted", || {
        let counts = node.admission_counts();
        counts.reading == 8 && counts.waiting == 56
    });
    for writer in &mut writers {
        writer.write_all(b"}").unwrap();
    }
    for writer in &mut writers {
        let reply = read_reply(writer);
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    }
    assert_eq!(stored_writes(&db), Some(64));
    let counts = node.admission_counts();
    assert_eq!((counts.refused, counts.timed_out), (0, 0), "{counts:?}");
    node.stop();
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_peer_is_served_while_unfinished_connections_fill_the_listener() {
    let dir = temp_dir("listener_peer_service");
    let mut cfg = node_cfg(&dir).with_peer_auth_token(TOKEN);
    cfg.workers = 2;
    let node = MultiRaftClusterNode::spawn(cfg).unwrap();
    let status = |rest: &str| {
        format!("GET /raft/status HTTP/1.1\r\n{RAFT_PEER_TOKEN_HEADER}: {TOKEN}\r\nConnection: close\r\n{rest}")
    };
    let mut peer = connect(&node, status("Content-Length: 4\r\n\r\n{}").as_bytes());
    wait_until("the peer is read", || node.admission_counts().reading == 1);
    let strangers: Vec<_> = (0..60)
        .map(|n| connect(&node, if n % 2 == 0 { b"GET /raft/status HTTP/1.1\r\nX: " } else { b"" }))
        .collect();
    // Every stranger that held a reader at first was stopped for another one.
    wait_until("readers were taken back", || node.admission_counts().reclaimed >= 6);

    let reply = read_reply(&mut connect(&node, status("\r\n").as_bytes()));
    assert!(reply.starts_with("HTTP/1.1 200"), "a new request: {reply}");
    peer.write_all(b"  ").unwrap();
    let reply = read_reply(&mut peer);
    assert!(reply.starts_with("HTTP/1.1 200"), "the unfinished request: {reply}");
    drop(strangers);
    node.stop();
    let _ = fs::remove_dir_all(&dir);
}

/// The time for the headers is scaled down, the time for the body is not.
#[test]
fn a_slow_append_is_read_to_its_end_after_the_access_check() {
    let dir = temp_dir("listener_slow_append");
    let mut cfg = node_cfg(&dir).with_peer_auth_token(TOKEN);
    cfg.election_timeout_ms = 60_000;
    cfg.admission_budget = Duration::from_millis(500);
    let budget = cfg.admission_budget;
    let node = MultiRaftClusterNode::spawn(cfg).unwrap();
    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db"))).unwrap());
    let peers = HashMap::from([(2, "127.0.0.1:1".to_string())]);
    node.add_shard(0, peers, db.clone(), None).unwrap();

    let append = AppendEntriesReq {
        term: 1,
        leader_id: 2,
        prev_log_index: 0,
        prev_log_term: 0,
        entries: Vec::new(),
        leader_commit: 0,
    };
    let mut body = encode_append_entries_req_json(&append).to_canonical_string().into_bytes();
    body.resize(1024 * 1024, b' ');
    let head = format!(
        "POST /raft/group/0/append_entries HTTP/1.1\r\n{RAFT_PEER_TOKEN_HEADER}: {TOKEN}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let start = Instant::now();
    let mut peer = connect(&node, head.as_bytes());
    for piece in body.chunks(body.len() / 8) {
        thread::sleep(Duration::from_millis(150));
        peer.write_all(piece).unwrap();
    }
    assert!(start.elapsed() > budget * 2);
    let reply = read_reply(&mut peer);
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert!(reply.contains(r#""success":true"#), "{reply}");
    assert_eq!(node.admission_counts().timed_out, 0);

    // Headers that arrive as slowly do not get that time.
    let stranger = connect(&node, b"POST /raft/group/0/append_entries HTTP/1.1\r\nX: ");
    wait_until("the headers are late", || {
        let _ = (&stranger).write_all(b"x");
        node.admission_counts().timed_out == 1
    });
    node.stop();
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

/// The reply to a proposal that is larger than the socket buffers, so its sender still writes
/// when the listener answers.
fn reply_to_large_proposal(node: &MultiRaftClusterNode, client: &MultiRaftTransport) -> (u16, String) {
    let (status, reply) = client
        .send_http_request(
            node.addr(),
            "POST",
            "/raft/group/0/propose",
            &vec![b' '; 32 * 1024 * 1024],
            Duration::from_secs(20),
        )
        .expect("the reply is readable");
    (status, String::from_utf8(reply).unwrap())
}

#[test]
fn a_denied_sender_can_read_the_reply_while_it_still_writes() {
    let dir = temp_dir("listener_denied_plain");
    let node = MultiRaftClusterNode::spawn(node_cfg(&dir).with_peer_auth_token(TOKEN)).unwrap();
    let client = MultiRaftTransport::plain().with_peer_auth_token(Some("other".into()));
    let (status, reply) = reply_to_large_proposal(&node, &client);
    assert_eq!(status, 401, "{reply}");
    node.stop();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_denied_sender_can_read_the_reply_over_mutual_tls() {
    let (server, client) = mtls_pair();
    let client = MultiRaftTransport::new(Some(client), "localhost")
        .with_peer_auth_token(Some("other".into()));
    for (allowed, denied) in [("another-peer", 403), ("localhost", 401)] {
        let dir = temp_dir(&format!("listener_denied_tls_{denied}"));
        let mut cfg = node_cfg(&dir).with_peer_auth_token(TOKEN);
        cfg.tls_server = Some(server.clone());
        cfg.allowed_peer_identities = vec![allowed.into()];
        let node = MultiRaftClusterNode::spawn(cfg).unwrap();
        let (status, reply) = reply_to_large_proposal(&node, &client);
        assert_eq!(status, 503, "no shard is attached: {reply}");
        assert!(reply.contains(r#""processed":false"#), "{reply}");

        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db"))).unwrap());
        node.add_shard(0, HashMap::new(), db.clone(), None).unwrap();
        let (status, reply) = reply_to_large_proposal(&node, &client);
        assert_eq!(status, denied, "{reply}");
        node.stop();
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn a_connection_over_the_address_cap_gets_a_retryable_refusal() {
    let dir = temp_dir("listener_address_cap");
    let mut cfg = node_cfg(&dir);
    cfg.max_connections_per_address = 2;
    let node = MultiRaftClusterNode::spawn(cfg).unwrap();
    let held = [connect(&node, b"GET "), connect(&node, b"GET ")];
    wait_until("the address is at its cap", || node.admission_counts().reading == 2);
    let (status, reply) = reply_to_large_proposal(&node, &MultiRaftTransport::plain());
    let reply = parse_json_bytes(reply.as_bytes()).unwrap();
    assert_eq!(status, 503, "{reply:?}");
    assert!(
        matches!(
            classify_propose_503(&reply, ""),
            Propose503::Rejected(ProposeRejection::Overloaded { .. })
        ),
        "{reply:?}"
    );
    let counts = node.admission_counts();
    assert_eq!((counts.refused, counts.reading), (1, 2), "{counts:?}");
    drop(held);
    node.stop();
    let _ = fs::remove_dir_all(&dir);
}

/// A TLS replica that commits every write. It closes the connections for which `accept` returns
/// `false`, by their number, before the handshake.
fn committing_tls_replica(
    tls: TlsServerConfig,
    accept: impl Fn(usize) -> bool + Send + 'static,
) -> (String, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = stop.clone();
    let server = thread::spawn(move || {
        for number in 0.. {
            let (socket, _) = listener.accept().unwrap();
            if stopped.load(Ordering::Acquire) {
                return;
            }
            if !accept(number) {
                continue;
            }
            let Ok(stream) = tls.accept(socket) else {
                continue;
            };
            let mut reader = BufReader::new(stream);
            if let Ok(Some(_)) =
                read_http_request_checked(&mut reader, Duration::from_secs(5), false, |_| Ok(()))
            {
                let reply = r#"{"committed":true,"shard_id":0,"index":7,"term":1,"leader_id":2}"#;
                let _ = write_http_response(
                    reader.get_mut(),
                    HttpResponse::json(200, reply.to_string()),
                    false,
                    None,
                );
            }
        }
    });
    (addr, stop, server)
}

/// The probe connection of a write that is never resent succeeds, and the listener closes the
/// next connection during its handshake. The write was not sent, so another replica may take it.
#[test]
fn a_write_whose_tls_connection_was_refused_goes_to_the_next_replica() {
    let (server, client) = mtls_pair();
    let (a, stop_a, serve_a) = committing_tls_replica(server.clone(), |number| number == 0);
    let (b, stop_b, serve_b) = committing_tls_replica(server, |_| true);
    let replicas = vec![
        ShardReplicaEndpoint::new(1, 0, a.as_str(), a.as_str()),
        ShardReplicaEndpoint::new(2, 0, b.as_str(), b.as_str()),
    ];
    let router =
        ShardLeaderRouter::with_replicas(HashMap::from([(0, replicas)]), Some(client), "localhost");
    router.tracker().update_leader(0, 1, &a, 1);
    for addr in [&a, &b] {
        let ops = MULTI_RAFT_SUPPORTED_OPS.iter().map(|op| (*op).to_string()).collect();
        router.tracker().update_replica_supported_ops(0, addr, ops);
    }
    let receipt = router
        .propose_cmd_with_failover(0, &insert(1), None, Duration::from_secs(10))
        .expect("the other replica commits");
    assert_eq!((receipt.leader_id, receipt.index), (2, 7));
    for (addr, stop, server) in [(a, stop_a, serve_a), (b, stop_b, serve_b)] {
        stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(addr);
        server.join().unwrap();
    }
}

/// A reader gets free when less than the time for a handshake is left. The proposal is not read
/// then, and its sender knows that nothing was sent.
#[test]
fn a_proposal_that_waited_too_long_for_its_handshake_was_not_sent() {
    let dir = temp_dir("listener_late_handshake");
    let (server, client) = mtls_pair();
    let mut cfg = node_cfg(&dir);
    cfg.workers = 2;
    cfg.tls_server = Some(server);
    cfg.allowed_peer_identities = vec!["localhost".into()];
    let budget = cfg.admission_budget;
    let node = MultiRaftClusterNode::spawn(cfg).unwrap();
    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db"))).unwrap());
    let group = node.add_shard(0, HashMap::new(), db.clone(), None).unwrap();
    let client = MultiRaftTransport::new(Some(client), "localhost");
    let send = |method, action| {
        let path = format!("/raft/group/0/{action}");
        client.send_http_request(node.addr(), method, &path, b"", Duration::from_secs(10))
    };
    thread::scope(|scope| {
        // The two workers stop at this lock, and every reader waits for one of them.
        let held = group.runtime.lock().unwrap();
        let busy: Vec<_> = (0..8).map(|_| scope.spawn(|| send("GET", "status"))).collect();
        wait_until("every reader is busy", || node.admission_counts().reading == 8);
        let proposal = scope.spawn(|| send("POST", "propose"));
        wait_until("the proposal waits", || node.admission_counts().waiting == 1);
        node.admission.age_waiting(budget - budget / 12);
        drop(held);
        let sent = proposal.join().unwrap();
        assert!(
            matches!(&sent, Err(DbError::Io(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused),
            "{sent:?}"
        );
        for request in busy {
            assert_eq!(request.join().unwrap().unwrap().0, 200);
        }
    });
    assert_eq!(node.admission_counts().timed_out, 1);
    node.stop();
    drop((group, db));
    let _ = fs::remove_dir_all(&dir);
}

/// The reply to `request` when no consensus worker can take it, and how many were refused.
fn reply_without_workers(label: &str, request: &[u8]) -> (String, u64) {
    let dir = temp_dir(label);
    let node = MultiRaftClusterNode::spawn(node_cfg(&dir)).unwrap();
    // Nobody receives from these queues.
    let (consensus_tx, _consensus) = std::sync::mpsc::sync_channel(0);
    let (propose_tx, _propose) = std::sync::mpsc::sync_channel(0);
    let limits = admission::Limits {
        listener: admission::Listener::Shard,
        node_id: 1,
        readers: 1,
        waiting: 1,
        per_address: 1,
        budget: Duration::from_secs(5),
        min_left: Duration::ZERO,
        min_age: Duration::from_secs(1),
        ready: admission::http_head_complete,
        refusal: Vec::new(),
    };
    let admission = Arc::new(admission::Admission::default());
    let mut joins = Vec::new();
    let served = node.clone();
    let readers = admission.readers(limits, &mut joins, move |socket, permit| {
        served.handle_connection(socket, permit, None, &consensus_tx, &propose_tx);
    });
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    peer.write_all(request).unwrap();
    let (socket, remote) = listener.accept().unwrap();
    readers.submit(socket, remote.ip());

    let reply = read_reply(&mut peer);
    let refused = admission.counts().refused;
    drop(readers);
    for join in joins {
        join.join().unwrap();
    }
    node.stop();
    let _ = fs::remove_dir_all(&dir);
    (reply, refused)
}

/// A request found the queue of the consensus workers without room.
#[test]
fn a_full_consensus_queue_answers_that_nothing_was_processed() {
    let (reply, refused) =
        reply_without_workers("listener_full_queue", b"GET /raft/status HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.1 503"), "{reply}");
    assert!(reply.contains(r#""processed":false"#), "{reply}");
    assert_eq!(refused, 1);
}

/// Its reader serves a snapshot chunk, so the chunks of a connection stay on one thread. The node
/// has no shard, and only the handler of the request can say so.
#[test]
fn a_snapshot_chunk_does_not_need_a_consensus_worker() {
    for action in ["install_snapshot", "install_snapshot_v2"] {
        let request = format!(
            "POST /raft/group/0/{action} HTTP/1.1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        let (reply, refused) = reply_without_workers("listener_snapshot", request.as_bytes());
        assert!(reply.starts_with("HTTP/1.1 404"), "{action}: {reply}");
        assert!(reply.contains("not hosted on node"), "{action}: {reply}");
        assert_eq!(refused, 0);
    }
}

#[test]
fn every_reader_can_queue_a_request_while_all_consensus_workers_are_busy() {
    let dir = temp_dir("listener_busy_workers");
    let mut cfg = node_cfg(&dir);
    cfg.workers = 2;
    let node = MultiRaftClusterNode::spawn(cfg).unwrap();
    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db"))).unwrap());
    let group = node.add_shard(0, HashMap::new(), db.clone(), None).unwrap();
    // The two workers stop at this lock.
    let held = group.runtime.lock().unwrap();
    let request = b"GET /raft/group/0/status HTTP/1.1\r\nConnection: close\r\n\r\n";
    let mut peers: Vec<_> = (0..8).map(|_| connect(&node, request)).collect();
    wait_until("every reader holds a request", || node.admission_counts().reading == 8);
    // Give the last reader time to hand its request over.
    thread::sleep(Duration::from_millis(300));
    drop(held);
    for peer in &mut peers {
        let reply = read_reply(peer);
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    }
    assert_eq!(node.admission_counts().refused, 0);
    node.stop();
    drop((group, db));
    let _ = fs::remove_dir_all(&dir);
}
