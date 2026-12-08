//! TrajectDB v0.3 Production CLI — Storage Node (`serve`), Distributed Coordinator (`coordinator`),
//! Raft Control Plane (`raft`), Stateless S3 Compactor (`compactor`), Deferred S3 GC (`gc`),
//! Native Probes (`healthcheck`, `flush`), Interactive SQL/ATQL Shell, Demo & Benchmarks.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::coordinator::{
    parse_api_keys_file_for_coordinator, parse_shard_spec, spawn_coordinator_with_config,
    CoordinatorConfig,
};
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftNodeConfig, ShardLeaderRouter, ShardReplicaEndpoint,
};
use trajectdb::cluster::raft_net::{NetworkedRaftNode, RaftNetConfig};
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::base64::hex_encode;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::aead::KeyRing;
use trajectdb::crypto::proofs::HybridPqVerifyingKey;
use trajectdb::crypto::tls::{MaybeTlsStream, TlsClientConfig, TlsServerConfig};
use trajectdb::memory::{MemoryEdge, MemoryRecord, MemoryTier};
use trajectdb::model::eval::{EvalScore, Experiment, ScoreSource};
use trajectdb::model::ids::{now_unix_nanos, Hash256, SpanId, TraceId};
use trajectdb::model::rl::{PolicyGeneration, RlSignal};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::robotics::{PlanGraph, PlanStep, SensorFrame};
use trajectdb::security::compliance::{verify_compliance_bundle_strict, ComplianceEvidenceBundle};
use trajectdb::security::{
    AwsKmsProvider, GcpKmsProvider, JwkKey, KmsProvider, LocalKmsProvider, OidcConfig, RoleDef,
    VaultTransitKmsProvider,
};
use trajectdb::server::clickhouse_tcp::{
    spawn_clickhouse_tcp_server_with_config, spawn_clickhouse_tcp_server_with_handler,
    ClickHouseTcpConfig,
};
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::server::pgwire::{spawn_pgwire_server_with_config, PgAuthMode, PgWireConfig};
use trajectdb::storage::bulk_convert::{
    bulk_convert, discover_export_files, publish_existing_shards, BulkConvertConfig,
    CompanionTableInput,
};
use trajectdb::storage::compactor::{ManifestCatalog, StatelessCompactor};
use trajectdb::storage::gcs_store::{
    parse_gcs_uri, GcsAuthSource, GcsHttpConfig, GcsHttpObjectStore,
};
use trajectdb::storage::object_store::{
    LocalFsObjectStore, ObjectStore, S3CredentialSource, S3HttpConfig, S3HttpObjectStore,
};
use trajectdb::storage::stateless_ingest::{StatelessDurability, StatelessS3Config};
use trajectdb::storage::wal::SyncMode;
use trajectdb::{DbConfig, DbError, Result, TrajectDb};

// ── POSIX SIGTERM / SIGINT Graceful Shutdown Signal Handler (Zero External Crates) ───────────────

static SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_posix_signal(_sig: i32) {
    SIGNAL_STOP.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
unsafe extern "C" {
    fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
}

fn install_signal_handlers() {
    SIGNAL_STOP.store(false, Ordering::SeqCst);
    #[cfg(unix)]
    unsafe {
        // SIGINT = 2, SIGTERM = 15 on POSIX (Linux & macOS)
        signal(2, handle_posix_signal);
        signal(15, handle_posix_signal);
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        return;
    }

    let res = match args[1].as_str() {
        "-V" | "--version" | "version" => {
            println!("trajectdb {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "serve" => cmd_serve(&args[2..]),
        "coordinator" => cmd_coordinator(&args[2..]),
        "raft" => cmd_raft(&args[2..]),
        "compactor" => cmd_compactor(&args[2..]),
        "gc" => cmd_gc(&args[2..]),
        "healthcheck" => cmd_healthcheck(&args[2..]),
        "flush" => cmd_flush(&args[2..]),
        "migrate" => cmd_migrate(&args[2..]),
        "backup" => cmd_backup(&args[2..]),
        "restore" => cmd_restore(&args[2..]),
        "verify-backup" => cmd_verify_backup(&args[2..]),
        "verify-compliance" | "verify_compliance" => cmd_verify_compliance(&args[2..]),
        "doctor" => cmd_doctor(&args[2..]),
        "check-table" => cmd_check_table(&args[2..]),
        "shell" | "repl" => cmd_shell(&args[2..]),
        "query" => cmd_query(&args[2..]),
        "ingest" => cmd_ingest(&args[2..]),
        "bulk-convert" | "bulk_convert" => cmd_bulk_convert(&args[2..]),
        "demo" => cmd_demo(&args[2..]),
        "quickstart" => cmd_quickstart(&args[2..]),
        "bench" => cmd_bench(&args[2..]),
        "stats" => cmd_stats(&args[2..]),
        "compact" => cmd_compact(&args[2..]),
        "rebuild-fst" | "rebuild_fst" => cmd_rebuild_fst(&args[2..]),
        "pack" => cmd_pack(&args[2..]),
        "unpack" => cmd_unpack(&args[2..]),
        "scrub" | "verify" => cmd_scrub(&args[2..]),
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
        other => {
            eprintln!("Unknown command: {other}");
            print_usage();
            std::process::exit(1);
        }
    };

    if let Err(e) = res {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}

fn print_usage() {
    println!(
        "TrajectDB v{} — Specialized Petabyte-Scale AI Agent Telemetry, Voice, Robotics & RL Database\n\n\
         USAGE:\n\
           trajectdb --version\n\
           trajectdb serve       [--data DIR] [--node-id ID] [--bind ADDR] [--health-bind ADDR]\n\
                                 [--pg-bind ADDR] [--pg-max-conns N] [--workers N]\n\
                                 [--tls-cert PEM --tls-key PEM [--tls-client-ca PEM]]\n\
                                 [--api-keys-file PATH] [--kms-key-file PATH | --kms-key-env VAR]\n\
                                 [--kms-provider local|vault|aws|gcp --kms-key-id ID [--kms-endpoint URL]]\n\
                                 [--oidc-issuer URL --oidc-audience AUD [--oidc-jwks-file PATH]]\n\
                                 [--audit-log-path PATH]\n\
                                 [--object-store URI | --object-store-dir DIR] [--object-store-primary] [--object-store-prefix P]\n\
                                 [--stateless-s3 [--stateless-s3-durability sync|async] [--stateless-s3-snapshot-every N]]\n\
                                 [--clickhouse-tcp-port PORT] [--wal-fsync-every N]\n\
                                 [--multi-raft-shard-id N --multi-raft-node-id N --multi-raft-bind ADDR --multi-raft-peers SPEC]\n\
                                 [--s3-endpoint URL] [--s3-bucket B] [--s3-region R] [--s3-ca-cert PEM]\n\
                                 [--block-cache-mb N] [--max-query-ms N] [--max-query-memory-mb N]\n\
                                 [--region-id REGION] [--run-crypto-post]\n\
                                 [--rate-limit-rps N] [--drain-secs N] [--pii-redact] [--allow-insecure-bind]\n\
           trajectdb coordinator [--bind ADDR] [--health-bind ADDR] [--shards SPEC] [--multi-raft-shards SPEC] [--workers N]\n\
                                 [--tls-cert PEM --tls-key PEM [--tls-client-ca PEM]]\n\
                                 [--shard-ca PEM [--shard-client-cert PEM --shard-client-key PEM]]\n\
                                 [--api-keys-file PATH] [--kms-key-file PATH | --kms-key-env VAR]\n\
                                 [--raft-id N --raft-bind ADDR --raft-peers SPEC --raft-dir DIR]\n\
                                 [--coordinator-memory-limit-mb N] [--broadcast-join-threshold-mb N]\n\
                                 [--drain-secs N] [--allow-insecure-bind]\n\
           trajectdb raft        --id N --bind ADDR --peers SPEC --data DIR [--health-bind ADDR]\n\
                                 [--tls-cert PEM --tls-key PEM [--tls-client-ca PEM]]\n\
                                 [--peer-ca PEM [--peer-client-cert PEM --peer-client-key PEM]]\n\
           trajectdb compactor   --object-store URI [--worker-id ID] [--object-store-prefix P]\n\
                                 [--scratch-dir DIR] [--kms-key-file PATH | --kms-key-env VAR]\n\
                                 [--interval-secs N] [--gc-grace-secs N] [--keep-manifests N]\n\
                                 [--max-segments N] [--max-rows N] [--health-bind ADDR] [--once]\n\
           trajectdb gc          --object-store URI [--object-store-prefix P] [--gc-grace-secs N] [--keep-manifests N]\n\
           trajectdb healthcheck --url URL [--ca-cert PEM] [--client-cert PEM --client-key PEM] [--timeout-secs N]\n\
           trajectdb flush       --url URL [--ca-cert PEM] [--client-cert PEM --client-key PEM] [--api-key-file PATH] [--timeout-secs N]\n\
           trajectdb migrate     <plan|up|status|validate> --dir DIR [--url URL | --data-dir DIR] [--api-key KEY]\n\
           trajectdb backup      [--data-dir SRC | --url URL] --out DST [--api-key KEY]\n\
           trajectdb restore     --backup SRC --data-dir DST\n\
           trajectdb verify-backup --backup DIR\n\
           trajectdb verify-compliance --url URL [--api-key KEY] [--public-key FILE|JSON] [--fetch-attestation-key] [--json]\n\
           trajectdb doctor      [--url URL | --data-dir DIR] [--api-key KEY] [--json]\n\
           trajectdb shell       [--url URL | --data-dir DIR] [--api-key KEY]\n\
                                 Interactive SQL + ATQL REPL (supports \\dt, \\d <table>, \\q)\n\
           trajectdb query       [--url URL | --data-dir DIR] [--api-key KEY] [--format table|json|tsv|csv]\n\
                                 [\"<SQL>\" | -f FILE]\n\
           trajectdb compact     [--url URL | --data-dir DIR] [--table NAME] [--api-key KEY]\n\
           trajectdb rebuild-fst --data DIR [--workers N] [--kms-key-file PATH | --kms-key-env VAR] [--json]\n\
           trajectdb check-table [--url URL | --data-dir DIR] --table NAME [--api-key KEY]\n\
           trajectdb ingest      [--data DIR] --file F   Ingest JSONL spans or OTLP JSON file\n\
           trajectdb bulk-convert [--input-dir DIR | --spans FILE ...] [--companion TBL=FILE ...]\n\
                                 [--shards N] [--cutoff-ts ISO8601|UNIX_NS]\n\
                                 [--out-dir DIR] [--gcs-out gs://bucket/prefix | --object-store URI]\n\
                                 [--workers N] [--compression-profile fast|balanced|max_ratio]\n\
                                 [--report-out FILE] [--no-embeddings] [--no-verify]\n\
           trajectdb demo        [--data DIR]            Seed multi-agent, RL, memory & robotics demo\n\
           trajectdb quickstart  [--data DIR] [--bind ADDR] [--pg-bind ADDR] [--no-seed]\n\
                                 1-command local demo server + Web UI (/ui) + PGwire + sample AI data\n\
           trajectdb bench       [--traces N] [--turns M] Run storage, 2000-attr & query benchmarks\n\
           trajectdb stats       [--data DIR]            Print storage, Merkle-DAG & index stats\n\
           trajectdb scrub       [--data DIR]            Deep CRC32C + BLAKE3 bit-rot integrity scrub\n",
        env!("CARGO_PKG_VERSION")
    );
}

// ── Strict CLI Argument Parser (Rejects Unknown Flags + Supports TRAJECTDB_* Env Vars) ───────────

struct ParsedArgs {
    values: HashMap<String, String>,
    bools: HashSet<String>,
    positionals: Vec<String>,
}

impl ParsedArgs {
    fn parse(args: &[String], value_flags: &[&str], bool_flags: &[&str]) -> Result<Self> {
        let vset: HashSet<&str> = value_flags.iter().copied().collect();
        let bset: HashSet<&str> = bool_flags.iter().copied().collect();
        let mut values = HashMap::new();
        let mut bools = HashSet::new();
        let mut positionals = Vec::new();

        let mut i = 0usize;
        while i < args.len() {
            let tok = &args[i];
            if tok == "--" {
                positionals.extend(args[i + 1..].iter().cloned());
                break;
            }
            if tok.starts_with("--") {
                if let Some((k, v)) = tok.split_once('=') {
                    if vset.contains(k) {
                        values.insert(k.to_string(), v.to_string());
                        i += 1;
                        continue;
                    }
                    if bset.contains(k) {
                        if matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes") {
                            bools.insert(k.to_string());
                        }
                        i += 1;
                        continue;
                    }
                    return Err(DbError::InvalidArgument(format!("unknown flag: {k}")));
                }
                if vset.contains(tok.as_str()) {
                    if i + 1 >= args.len() {
                        return Err(DbError::InvalidArgument(format!(
                            "flag {tok} requires a value"
                        )));
                    }
                    values.insert(tok.clone(), args[i + 1].clone());
                    i += 2;
                    continue;
                }
                if bset.contains(tok.as_str()) {
                    bools.insert(tok.clone());
                    i += 1;
                    continue;
                }
                return Err(DbError::InvalidArgument(format!("unknown flag: {tok}")));
            } else if tok.starts_with('-') && tok.len() > 1 {
                if vset.contains(tok.as_str()) {
                    if i + 1 >= args.len() {
                        return Err(DbError::InvalidArgument(format!(
                            "flag {tok} requires a value"
                        )));
                    }
                    values.insert(tok.clone(), args[i + 1].clone());
                    i += 2;
                    continue;
                }
                if bset.contains(tok.as_str()) {
                    bools.insert(tok.clone());
                    i += 1;
                    continue;
                }
                return Err(DbError::InvalidArgument(format!("unknown flag: {tok}")));
            } else {
                positionals.push(tok.clone());
                i += 1;
            }
        }
        Ok(Self {
            values,
            bools,
            positionals,
        })
    }

    fn val(&self, flag: &str) -> Option<String> {
        self.values.get(flag).cloned()
    }

    fn val_or_env(&self, flag: &str, env_var: &str) -> Option<String> {
        self.values
            .get(flag)
            .cloned()
            .or_else(|| env::var(env_var).ok().filter(|s| !s.trim().is_empty()))
    }

    fn bool_or_env(&self, flag: &str, env_var: &str) -> bool {
        if self.bools.contains(flag) {
            return true;
        }
        env::var(env_var)
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
    }
}

fn flag_val(args: &[String], flag: &str) -> Option<String> {
    for i in 0..args.len() {
        if args[i] == flag && i + 1 < args.len() {
            return Some(args[i + 1].clone());
        }
    }
    None
}

fn data_dir_from(args: &[String]) -> PathBuf {
    flag_val(args, "--data")
        .or_else(|| env::var("TRAJECTDB_DATA_DIR").ok())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./trajectdb_data"))
}

fn is_loopback_bind(addr: &str) -> bool {
    let host = if let Some(rest) = addr.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        addr.rsplit_once(':').map(|(h, _)| h).unwrap_or(addr)
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

fn load_api_keys(parsed: &ParsedArgs) -> Result<Vec<(Option<String>, String)>> {
    let mut raw_lines = Vec::new();
    if let Some(path) = parsed.val_or_env("--api-keys-file", "TRAJECTDB_API_KEYS_FILE") {
        let content = fs::read_to_string(&path).map_err(|e| {
            DbError::InvalidArgument(format!("failed reading --api-keys-file '{path}': {e}"))
        })?;
        for line in content.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                raw_lines.push(trimmed.to_string());
            }
        }
    }
    if let Some(env_keys) = env::var("TRAJECTDB_API_KEYS")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        for part in env_keys.split([',', '\n']) {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                raw_lines.push(trimmed.to_string());
            }
        }
    }
    let mut out = Vec::new();
    for entry in raw_lines {
        if let Some((role, key)) = entry.split_once(':')
            && !role.trim().is_empty()
            && !key.trim().is_empty()
        {
            out.push((Some(role.trim().to_string()), key.trim().to_string()));
        } else {
            out.push((None, entry));
        }
    }
    Ok(out)
}

fn load_keyring(parsed: &ParsedArgs) -> Result<Option<KeyRing>> {
    if let Some(path) = parsed.val_or_env("--kms-key-file", "TRAJECTDB_KMS_KEY_FILE") {
        return Ok(Some(KeyRing::from_file(&path)?));
    }
    if let Some(env_name) = parsed.val("--kms-key-env") {
        let spec = env::var(&env_name).map_err(|_| {
            DbError::InvalidArgument(format!(
                "--kms-key-env specified environment variable '{env_name}', which is not set"
            ))
        })?;
        if spec.trim().is_empty() {
            return Err(DbError::InvalidArgument(format!(
                "--kms-key-env environment variable '{env_name}' is empty"
            )));
        }
        return Ok(Some(KeyRing::parse_spec(&spec)?));
    }
    for env_name in ["TRAJECTDB_KMS_KEYS", "TRAJECTDB_KMS_KEY_HEX"] {
        if let Ok(spec) = env::var(env_name)
            && !spec.trim().is_empty()
        {
            return Ok(Some(KeyRing::parse_spec(&spec)?));
        }
    }
    Ok(None)
}

fn load_oidc_config(parsed: &ParsedArgs) -> Result<Option<OidcConfig>> {
    let issuer = parsed.val_or_env("--oidc-issuer", "TRAJECTDB_OIDC_ISSUER");
    let audience = parsed.val_or_env("--oidc-audience", "TRAJECTDB_OIDC_AUDIENCE");
    let jwks_json = parsed.val_or_env("--oidc-jwks-json", "TRAJECTDB_OIDC_JWKS_JSON");
    let jwks_file = parsed.val_or_env("--oidc-jwks-file", "TRAJECTDB_OIDC_JWKS_FILE");
    let hs256_secret = parsed.val_or_env("--oidc-hs256-secret", "TRAJECTDB_OIDC_HS256_SECRET");

    if issuer.is_none()
        && audience.is_none()
        && jwks_json.is_none()
        && jwks_file.is_none()
        && hs256_secret.is_none()
    {
        return Ok(None);
    }
    let iss = issuer.ok_or_else(|| {
        DbError::InvalidArgument(
            "OIDC configuration requires --oidc-issuer / TRAJECTDB_OIDC_ISSUER".into(),
        )
    })?;
    let aud = audience.ok_or_else(|| {
        DbError::InvalidArgument(
            "OIDC configuration requires --oidc-audience / TRAJECTDB_OIDC_AUDIENCE".into(),
        )
    })?;
    let mut cfg = OidcConfig::new(iss, aud);
    if let Some(raw_jwks) = jwks_json {
        cfg.jwks.extend(JwkKey::parse_jwks_json(&raw_jwks)?);
    }
    if let Some(path) = jwks_file {
        let text = fs::read_to_string(&path).map_err(|e| {
            DbError::InvalidArgument(format!("failed reading --oidc-jwks-file '{path}': {e}"))
        })?;
        cfg.jwks.extend(JwkKey::parse_jwks_json(&text)?);
    }
    if let Some(sec) = hs256_secret {
        cfg.hs256_secret = Some(sec);
    }
    if let Some(algs) = parsed.val_or_env("--oidc-allowed-algs", "TRAJECTDB_OIDC_ALLOWED_ALGS") {
        cfg.allowed_algs = algs
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if let Some(rc) = parsed.val_or_env("--oidc-role-claim", "TRAJECTDB_OIDC_ROLE_CLAIM") {
        cfg.role_claim = rc;
    }
    if let Some(tc) = parsed.val_or_env("--oidc-tenant-claim", "TRAJECTDB_OIDC_TENANT_CLAIM") {
        cfg.tenant_claim = tc;
    }
    if let Some(col) = parsed.val_or_env("--oidc-tenant-column", "TRAJECTDB_OIDC_TENANT_COLUMN") {
        cfg.tenant_rls_column = col;
    }
    if let Some(skew) = parsed
        .val_or_env("--oidc-clock-skew-secs", "TRAJECTDB_OIDC_CLOCK_SKEW_SECS")
        .and_then(|s| s.parse::<u64>().ok())
    {
        cfg.clock_skew_secs = skew;
    }
    cfg.validate()?;
    Ok(Some(cfg))
}

fn load_kms_provider(parsed: &ParsedArgs) -> Result<Option<(Arc<dyn KmsProvider>, String)>> {
    let Some(provider_kind) = parsed.val_or_env("--kms-provider", "TRAJECTDB_KMS_PROVIDER") else {
        return Ok(None);
    };
    let key_id = parsed
        .val_or_env("--kms-key-id", "TRAJECTDB_KMS_KEY_ID")
        .unwrap_or_else(|| "trajectdb-master".into());
    let kms_tls = load_client_tls_from_flags(
        parsed.val_or_env("--kms-ca-cert", "TRAJECTDB_KMS_CA_CERT"),
        parsed.val_or_env("--kms-client-cert", "TRAJECTDB_KMS_CLIENT_CERT"),
        parsed.val_or_env("--kms-client-key", "TRAJECTDB_KMS_CLIENT_KEY"),
    )?;
    let provider: Arc<dyn KmsProvider> = match provider_kind.trim().to_ascii_lowercase().as_str() {
        "local" => {
            let secret = parsed
                .val_or_env("--kms-local-secret", "TRAJECTDB_KMS_LOCAL_SECRET")
                .ok_or_else(|| {
                    DbError::InvalidArgument(
                        "local KMS provider requires TRAJECTDB_KMS_LOCAL_SECRET".into(),
                    )
                })?;
            Arc::new(LocalKmsProvider::from_secret(&secret))
        }
        "vault" | "vault_transit" => {
            let addr = parsed
                .val_or_env("--kms-endpoint", "TRAJECTDB_KMS_ENDPOINT")
                .or_else(|| env::var("TRAJECTDB_KMS_VAULT_ADDR").ok())
                .or_else(|| env::var("VAULT_ADDR").ok())
                .ok_or_else(|| {
                    DbError::InvalidArgument(
                        "Vault KMS requires --kms-endpoint / TRAJECTDB_KMS_VAULT_ADDR / VAULT_ADDR"
                            .into(),
                    )
                })?;
            let token = env::var("TRAJECTDB_KMS_VAULT_TOKEN")
                .or_else(|_| env::var("VAULT_TOKEN"))
                .map_err(|_| {
                    DbError::InvalidArgument(
                        "Vault KMS requires TRAJECTDB_KMS_VAULT_TOKEN or VAULT_TOKEN".into(),
                    )
                })?;
            let mount = env::var("TRAJECTDB_KMS_VAULT_MOUNT").unwrap_or_else(|_| "transit".into());
            let ns = env::var("TRAJECTDB_KMS_VAULT_NAMESPACE")
                .or_else(|_| env::var("VAULT_NAMESPACE"))
                .ok();
            Arc::new(
                VaultTransitKmsProvider::new(&addr, token)?
                    .with_mount(mount)
                    .with_namespace(ns)
                    .with_tls(kms_tls),
            )
        }
        "aws" | "aws_kms" => {
            let region = env::var("TRAJECTDB_KMS_AWS_REGION")
                .or_else(|_| env::var("AWS_REGION"))
                .unwrap_or_else(|_| "us-east-1".into());
            let ak = env::var("TRAJECTDB_KMS_AWS_ACCESS_KEY")
                .or_else(|_| env::var("AWS_ACCESS_KEY_ID"))
                .map_err(|_| {
                    DbError::InvalidArgument(
                        "AWS KMS requires TRAJECTDB_KMS_AWS_ACCESS_KEY or AWS_ACCESS_KEY_ID".into(),
                    )
                })?;
            let sk = env::var("TRAJECTDB_KMS_AWS_SECRET_KEY")
                .or_else(|_| env::var("AWS_SECRET_ACCESS_KEY"))
                .map_err(|_| {
                    DbError::InvalidArgument(
                        "AWS KMS requires TRAJECTDB_KMS_AWS_SECRET_KEY or AWS_SECRET_ACCESS_KEY"
                            .into(),
                    )
                })?;
            let st = env::var("TRAJECTDB_KMS_AWS_SESSION_TOKEN")
                .or_else(|_| env::var("AWS_SESSION_TOKEN"))
                .ok();
            let ep = parsed
                .val_or_env("--kms-endpoint", "TRAJECTDB_KMS_ENDPOINT")
                .unwrap_or_else(|| format!("https://kms.{region}.amazonaws.com"));
            Arc::new(
                AwsKmsProvider::with_endpoint(&ep, region, ak, sk)?
                    .with_session_token(st)
                    .with_tls(kms_tls),
            )
        }
        "gcp" | "gcp_kms" => {
            let tok = env::var("TRAJECTDB_KMS_GCP_TOKEN").map_err(|_| {
                DbError::InvalidArgument("GCP KMS requires TRAJECTDB_KMS_GCP_TOKEN".into())
            })?;
            let ep = parsed
                .val_or_env("--kms-endpoint", "TRAJECTDB_KMS_ENDPOINT")
                .unwrap_or_else(|| "https://cloudkms.googleapis.com".into());
            Arc::new(GcpKmsProvider::with_endpoint(&ep, tok)?.with_tls(kms_tls))
        }
        other => {
            return Err(DbError::InvalidArgument(format!(
                "unsupported --kms-provider '{other}' (expected local, vault, aws, or gcp)"
            )));
        }
    };
    Ok(Some((provider, key_id)))
}

fn load_server_tls(parsed: &ParsedArgs) -> Result<Option<TlsServerConfig>> {
    let cert = parsed.val_or_env("--tls-cert", "TRAJECTDB_TLS_CERT");
    let key = parsed.val_or_env("--tls-key", "TRAJECTDB_TLS_KEY");
    let ca = parsed.val_or_env("--tls-client-ca", "TRAJECTDB_TLS_CLIENT_CA");
    match (cert, key) {
        (Some(c), Some(k)) => Ok(Some(TlsServerConfig::from_pem_files(
            c,
            k,
            ca.as_deref().map(Path::new),
        )?)),
        (None, None) => Ok(None),
        _ => Err(DbError::InvalidArgument(
            "both --tls-cert and --tls-key must be specified together".into(),
        )),
    }
}

fn load_client_tls_from_flags(
    ca_path: Option<String>,
    cert_path: Option<String>,
    key_path: Option<String>,
) -> Result<Option<TlsClientConfig>> {
    if ca_path.is_none() && cert_path.is_none() && key_path.is_none() {
        return Ok(None);
    }
    Ok(Some(TlsClientConfig::from_pem_files(
        ca_path.as_deref().map(Path::new),
        cert_path.as_deref().map(Path::new),
        key_path.as_deref().map(Path::new),
    )?))
}

/// Build an `ObjectStore` (`LocalFsObjectStore` for `file://` or `--object-store-dir`,
/// `GcsHttpObjectStore` for `gs://`, or `S3HttpObjectStore` for `s3://` / `--s3-*`).
/// Returns `(store, default_prefix)`.
fn build_object_store(parsed: &ParsedArgs) -> Result<Option<(Arc<dyn ObjectStore>, String)>> {
    let local_dir = parsed.val_or_env("--object-store-dir", "TRAJECTDB_OBJECT_STORE_DIR");
    let uri = parsed
        .val_or_env("--object-store", "TRAJECTDB_OBJECT_STORE")
        .or_else(|| parsed.val("--gcs-out"));
    let s3_bucket_flag = parsed.val_or_env("--s3-bucket", "TRAJECTDB_S3_BUCKET");
    let s3_endpoint_flag = parsed.val_or_env("--s3-endpoint", "TRAJECTDB_S3_ENDPOINT");

    if local_dir.is_none() && uri.is_none() && s3_bucket_flag.is_none() && s3_endpoint_flag.is_none()
    {
        return Ok(None);
    }

    if let Some(ref dir) = local_dir {
        let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(dir)?);
        let prefix = parsed
            .val_or_env("--object-store-prefix", "TRAJECTDB_OBJECT_STORE_PREFIX")
            .unwrap_or_else(|| "trajectdb".into());
        return Ok(Some((store, prefix)));
    }

    if let Some(ref u) = uri
        && let Some(local_path) = u.strip_prefix("file://")
    {
        let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(local_path)?);
        let prefix = parsed
            .val_or_env("--object-store-prefix", "TRAJECTDB_OBJECT_STORE_PREFIX")
            .unwrap_or_else(|| "trajectdb".into());
        return Ok(Some((store, prefix)));
    }

    if let Some(ref u) = uri
        && u.trim().starts_with("gs://")
    {
        let parsed_gcs = parse_gcs_uri(u)?;
        let mut gcs_cfg = GcsHttpConfig::new(parsed_gcs.bucket);
        if let Some(ep) = parsed.val_or_env("--gcs-endpoint", "TRAJECTDB_GCS_ENDPOINT") {
            gcs_cfg = gcs_cfg.with_endpoint(ep);
        }
        if let Some(ca) = parsed
            .val_or_env("--gcs-ca-cert", "TRAJECTDB_GCS_CA_CERT")
            .or_else(|| parsed.val_or_env("--s3-ca-cert", "TRAJECTDB_S3_CA_CERT"))
        {
            gcs_cfg = gcs_cfg.with_ca_cert_path(Some(Path::new(&ca)))?;
        }
        if let Some(tok) = parsed.val("--gcs-access-token")
            && !tok.trim().is_empty()
        {
            gcs_cfg = gcs_cfg.with_auth(GcsAuthSource::BearerToken(tok));
        } else if parsed.bool_or_env("--gcs-use-gcloud-auth", "GCS_USE_GCLOUD_AUTH")
            && let GcsAuthSource::Auto {
                explicit_token,
                metadata_endpoint,
                hmac_fallback,
                ..
            } = gcs_cfg.auth
        {
            gcs_cfg.auth = GcsAuthSource::Auto {
                explicit_token,
                metadata_endpoint,
                allow_gcloud_fallback: true,
                hmac_fallback,
            };
        }
        let store: Arc<dyn ObjectStore> = Arc::new(GcsHttpObjectStore::new(gcs_cfg)?);
        let prefix = parsed
            .val_or_env("--object-store-prefix", "TRAJECTDB_OBJECT_STORE_PREFIX")
            .or(parsed_gcs.prefix)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "trajectdb".into());
        return Ok(Some((store, prefix)));
    }

    // Parse `s3://bucket/optional/prefix`
    let (uri_bucket, uri_prefix) = if let Some(ref u) = uri {
        let rest = u.strip_prefix("s3://").ok_or_else(|| {
            DbError::InvalidArgument(format!(
                "unsupported --object-store URI '{u}' (expected gs://bucket/prefix, s3://bucket/prefix, or file:///path)"
            ))
        })?;
        match rest.split_once('/') {
            Some((b, p)) => (Some(b.to_string()), Some(p.trim_matches('/').to_string())),
            None => (Some(rest.to_string()), None),
        }
    } else {
        (None, None)
    };

    let bucket = s3_bucket_flag.or(uri_bucket).ok_or_else(|| {
        DbError::InvalidArgument("S3 object store requires --s3-bucket or s3://<bucket>".into())
    })?;
    let region = parsed
        .val_or_env("--s3-region", "TRAJECTDB_S3_REGION")
        .or_else(|| env::var("AWS_REGION").ok())
        .unwrap_or_else(|| "us-east-1".into());
    let endpoint_raw = s3_endpoint_flag
        .unwrap_or_else(|| format!("https://s3.{region}.amazonaws.com"));
    let (use_tls, host_port) = if let Some(r) = endpoint_raw.strip_prefix("https://") {
        (true, r.trim_end_matches('/'))
    } else if let Some(r) = endpoint_raw.strip_prefix("http://") {
        (false, r.trim_end_matches('/'))
    } else {
        (true, endpoint_raw.trim_end_matches('/'))
    };
    let (endpoint_host, endpoint_port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>().map_err(|_| {
                DbError::InvalidArgument(format!("invalid S3 endpoint port in '{endpoint_raw}'"))
            })?,
        ),
        None => (host_port.to_string(), if use_tls { 443 } else { 80 }),
    };

    let ak_var = parsed
        .val("--s3-access-key-env")
        .unwrap_or_else(|| "AWS_ACCESS_KEY_ID".into());
    let sk_var = parsed
        .val("--s3-secret-key-env")
        .unwrap_or_else(|| "AWS_SECRET_ACCESS_KEY".into());
    let st_var = parsed
        .val("--s3-session-token-env")
        .unwrap_or_else(|| "AWS_SESSION_TOKEN".into());
    let access_key = env::var(&ak_var).unwrap_or_default();
    let secret_key = env::var(&sk_var).unwrap_or_default();
    let session_token = env::var(&st_var)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let s3_ca = parsed.val_or_env("--s3-ca-cert", "TRAJECTDB_S3_CA_CERT");
    let tls_config = if use_tls {
        Some(TlsClientConfig::from_pem_files(
            s3_ca.as_deref().map(Path::new),
            None,
            None,
        )?)
    } else {
        None
    };

    let mut s3 = S3HttpObjectStore::new(S3HttpConfig {
        endpoint_host,
        endpoint_port,
        bucket,
        region: region.clone(),
        access_key,
        secret_key,
        session_token,
        timeout_secs: 30,
        use_tls,
        tls_config,
    });
    if let Some(creds_file) = parsed.val_or_env("--s3-creds-file", "TRAJECTDB_S3_CREDS_FILE") {
        s3 = s3.with_credential_source(S3CredentialSource::RotatingFile(PathBuf::from(creds_file)));
    } else if let (Ok(tok_file), Ok(role_arn)) = (
        env::var("AWS_WEB_IDENTITY_TOKEN_FILE"),
        env::var("AWS_ROLE_ARN"),
    ) && !tok_file.trim().is_empty()
        && !role_arn.trim().is_empty()
    {
        let sts_host = env::var("TRAJECTDB_STS_HOST")
            .unwrap_or_else(|_| format!("sts.{region}.amazonaws.com"));
        s3 = s3.with_credential_source(S3CredentialSource::AwsWebIdentity {
            token_file: PathBuf::from(tok_file.trim()),
            role_arn: role_arn.trim().to_string(),
            role_session_name: env::var("POD_NAME").unwrap_or_else(|_| "trajectdb".into()),
            sts_host,
            sts_port: 443,
            use_tls: true,
        });
    }
    let prefix = parsed
        .val_or_env("--object-store-prefix", "TRAJECTDB_OBJECT_STORE_PREFIX")
        .or(uri_prefix)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "trajectdb".into());
    Ok(Some((Arc::new(s3), prefix)))
}

/// Resolve one or more per-shard object-store prefixes for multi-shard Compactor & GC daemons
/// (`--object-store-prefixes` / `TRAJECTDB_OBJECT_STORE_PREFIXES`, falling back to single prefix).
fn resolve_object_store_prefixes(parsed: &ParsedArgs, default_prefix: String) -> Vec<String> {
    if let Some(raw) = parsed.val_or_env("--object-store-prefixes", "TRAJECTDB_OBJECT_STORE_PREFIXES") {
        let mut out = Vec::new();
        for part in raw.split(',') {
            let p = part.trim().trim_matches('/').to_string();
            if !p.is_empty() && !out.contains(&p) {
                out.push(p);
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    vec![default_prefix]
}

fn derive_pod_ordinal() -> Option<u64> {
    env::var("POD_NAME")
        .ok()
        .and_then(|p| p.rsplit_once('-').and_then(|(_, n)| n.parse::<u64>().ok()))
}

fn is_loopback_endpoint_url(url: &str) -> bool {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let authority = rest.split('/').next().unwrap_or(rest);
    is_loopback_bind(authority)
}

/// Parse `--multi-raft-shards` / `TRAJECTDB_MULTI_RAFT_SHARDS` specification:
/// `0=1@http://s0a:4318|127.0.0.1:7100+2@http://s0b:4318|127.0.0.1:7101,1=...`
fn parse_multi_raft_shards_spec(spec: &str) -> Result<HashMap<u32, Vec<ShardReplicaEndpoint>>> {
    let mut out: HashMap<u32, Vec<ShardReplicaEndpoint>> = HashMap::new();
    for shard_part in spec.split(',') {
        let sp = shard_part.trim();
        if sp.is_empty() {
            continue;
        }
        let (sid_raw, reps_raw) = sp.split_once('=').ok_or_else(|| {
            DbError::InvalidArgument(format!(
                "invalid --multi-raft-shards entry '{sp}' (expected '<shard_id>=<node_id>@<http_url>|<raft_addr>+...')"
            ))
        })?;
        let shard_id = sid_raw.trim().parse::<u32>().map_err(|_| {
            DbError::InvalidArgument(format!(
                "invalid shard_id '{sid_raw}' in --multi-raft-shards"
            ))
        })?;
        if out.contains_key(&shard_id) {
            return Err(DbError::InvalidArgument(format!(
                "duplicate shard_id {shard_id} in --multi-raft-shards"
            )));
        }
        let mut replicas = Vec::new();
        let mut seen_nodes = HashSet::new();
        for rep_part in reps_raw.split('+') {
            let rp = rep_part.trim();
            if rp.is_empty() {
                continue;
            }
            let (nid_raw, addrs_raw) = rp.split_once('@').ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "invalid replica '{rp}' for shard {shard_id} (expected '<node_id>@<http_url>|<raft_addr>')"
                ))
            })?;
            let node_id = nid_raw.trim().parse::<u64>().map_err(|_| {
                DbError::InvalidArgument(format!(
                    "invalid replica node_id '{nid_raw}' for shard {shard_id}"
                ))
            })?;
            if node_id == 0 {
                return Err(DbError::InvalidArgument(format!(
                    "replica node_id must be >= 1 for shard {shard_id}"
                )));
            }
            if !seen_nodes.insert(node_id) {
                return Err(DbError::InvalidArgument(format!(
                    "duplicate replica node_id {node_id} for shard {shard_id}"
                )));
            }
            let (http_raw, raft_raw) = addrs_raw.split_once('|').ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "invalid replica endpoints '{addrs_raw}' for shard {shard_id} node {node_id} (expected '<http_url>|<raft_addr>')"
                ))
            })?;
            let http_addr = http_raw.trim().trim_end_matches('/').to_string();
            let http_lower = http_addr.to_ascii_lowercase();
            let http_rest = if let Some(r) = http_lower.strip_prefix("https://") {
                r
            } else if let Some(r) = http_lower.strip_prefix("http://") {
                r
            } else {
                return Err(DbError::InvalidArgument(format!(
                    "invalid replica HTTP URL '{http_addr}' for shard {shard_id} node {node_id} (must start with http:// or https://)"
                )));
            };
            if http_rest.is_empty() {
                return Err(DbError::InvalidArgument(format!(
                    "empty host in replica HTTP URL '{http_addr}' for shard {shard_id} node {node_id}"
                )));
            }
            let raft_clean = raft_raw
                .trim()
                .strip_prefix("https://")
                .or_else(|| raft_raw.trim().strip_prefix("http://"))
                .unwrap_or(raft_raw.trim())
                .trim_end_matches('/');
            let Some((rhost, rport)) = raft_clean.rsplit_once(':') else {
                return Err(DbError::InvalidArgument(format!(
                    "invalid replica raft_addr '{raft_raw}' for shard {shard_id} node {node_id} (expected host:port)"
                )));
            };
            if rhost.trim().is_empty() || rport.trim().parse::<u16>().is_err() {
                return Err(DbError::InvalidArgument(format!(
                    "invalid replica raft_addr '{raft_raw}' for shard {shard_id} node {node_id} (expected host:port)"
                )));
            }
            replicas.push(ShardReplicaEndpoint::new(
                node_id,
                shard_id,
                http_addr,
                raft_clean.to_string(),
            ));
        }
        if replicas.is_empty() {
            return Err(DbError::InvalidArgument(format!(
                "shard {shard_id} in --multi-raft-shards has no replicas"
            )));
        }
        out.insert(shard_id, replicas);
    }
    if out.is_empty() {
        return Err(DbError::InvalidArgument(
            "--multi-raft-shards specified no valid shards".into(),
        ));
    }
    Ok(out)
}

fn print_serve_usage() {
    println!(
        "TrajectDB v{} — Storage Node (`serve`)\n\n\
         USAGE:\n\
           trajectdb serve [OPTIONS]\n\n\
         OPTIONS:\n\
           --data DIR                           Local data directory (env: TRAJECTDB_DATA_DIR)\n\
           --node-id ID                         Node identifier (env: TRAJECTDB_NODE_ID / POD_NAME)\n\
           --bind HOST:PORT                     HTTP/OTLP/ClickHouse bind address (env: TRAJECTDB_BIND)\n\
           --health-bind HOST:PORT              Plaintext /healthz,/readyz,/metrics probe bind\n\
           --pg-bind HOST:PORT                  PostgreSQL Wire Protocol v3.0 bind address\n\
           --grpc-bind HOST:PORT                Native HTTP/2 gRPC OTLP/Flight bind address\n\
           --clickhouse-tcp-port PORT           ClickHouse Native TCP protocol port, 0=disabled (env: TRAJECTDB_CLICKHOUSE_TCP_PORT)\n\
           --workers N                          HTTP/gRPC worker pool size (env: TRAJECTDB_WORKERS)\n\
           --wal-fsync-every N                  WAL fsync cadence: 1=always (default), 0=buffered, N=every N (env: TRAJECTDB_WAL_FSYNC_EVERY)\n\
           --stateless-s3                       Enable zero-local-WAL stateless S3-direct micro-segment mode (env: TRAJECTDB_STATELESS_S3)\n\
           --stateless-s3-durability sync|async Stateless S3 durability mode (default: sync, env: TRAJECTDB_STATELESS_DURABILITY)\n\
           --stateless-s3-snapshot-every N      Full manifest snapshot cadence (default: 64, env: TRAJECTDB_STATELESS_SNAPSHOT_EVERY)\n\
           --object-store URI                   Object store URI (gs://bucket/prefix, s3://bucket/prefix, or file:///path)\n\
           --gcs-endpoint URL                   Optional custom GCS API endpoint override (env: TRAJECTDB_GCS_ENDPOINT)\n\
           --gcs-ca-cert PEM                    Optional custom root CA PEM for GCS HTTPS (env: TRAJECTDB_GCS_CA_CERT)\n\
           --object-store-dir DIR               Local filesystem object store directory (env: TRAJECTDB_OBJECT_STORE_DIR)\n\
           --object-store-primary               Object-store-first manifest boot & CAS flush\n\
           --block-cache-mb N                   RAM LRU block cache budget in MiB for remote reads (env: TRAJECTDB_BLOCK_CACHE_MB)\n\
           --nvme-cache-dir DIR                 Local NVMe disk block cache directory for remote object reads (env: TRAJECTDB_NVME_CACHE_DIR)\n\
           --nvme-cache-mb N                    Local NVMe disk cache capacity in MiB (default: 4096, env: TRAJECTDB_NVME_CACHE_MB)\n\
           --auto-tenant-compaction             Enable online background tenant-partitioned compaction & 0xB4 SCOL upgrade (env: TRAJECTDB_AUTO_TENANT_COMPACTION)\n\
           --object-store-prefix PREFIX         Object store prefix (env: TRAJECTDB_OBJECT_STORE_PREFIX)\n\
           --multi-raft-shard-id U32            Multi-Raft data shard ID hosted on this node (env: TRAJECTDB_MULTI_RAFT_SHARD_ID)\n\
           --multi-raft-node-id U64             Multi-Raft replica node ID >= 1 (env: TRAJECTDB_MULTI_RAFT_NODE_ID)\n\
           --multi-raft-bind HOST:PORT          Multi-Raft multiplexed TCP/mTLS bind address (env: TRAJECTDB_MULTI_RAFT_BIND)\n\
           --multi-raft-peers SPEC              Multi-Raft peers '1=h1:7200,2=h2:7200,...' (env: TRAJECTDB_MULTI_RAFT_PEERS)\n\
           --multi-raft-ca PEM                  Optional CA PEM for outbound Multi-Raft peer mTLS\n\
           --multi-raft-client-cert PEM         Optional client cert PEM for outbound Multi-Raft peer mTLS\n\
           --multi-raft-client-key PEM          Optional client key PEM for outbound Multi-Raft peer mTLS\n\
           --multi-raft-sni NAME                TLS SNI override for IP-addressed Multi-Raft peers\n\
           --tls-cert PEM --tls-key PEM         Server TLS 1.3 certificate & private key\n\
           --tls-client-ca PEM                  Optional client CA for mutual TLS (mTLS)\n\
           --api-keys-file PATH                 RBAC API keys file (env: TRAJECTDB_API_KEYS_FILE)\n\
           --region-id REGION                   Local geographic cloud/datacenter region ID (env: TRAJECTDB_REGION_ID)\n\
           --run-crypto-post                    Run FIPS 140-3 style 11-engine Crypto POST on startup (env: TRAJECTDB_RUN_CRYPTO_POST)\n\
           --drain-secs N                       Graceful shutdown drain period in seconds\n\
           --allow-insecure-bind                Allow non-loopback plaintext bind (local dev only)\n",
        env!("CARGO_PKG_VERSION")
    );
}

fn print_coordinator_usage() {
    println!(
        "TrajectDB v{} — Distributed Cluster Coordinator (`coordinator`)\n\n\
         USAGE:\n\
           trajectdb coordinator [OPTIONS]\n\n\
         OPTIONS:\n\
           --bind HOST:PORT                     Coordinator HTTP/HTTPS bind address (env: TRAJECTDB_BIND)\n\
           --clickhouse-tcp-port PORT           ClickHouse Native TCP listener port (0=disabled, env: TRAJECTDB_CLICKHOUSE_TCP_PORT)\n\
           --health-bind HOST:PORT              Plaintext /healthz,/readyz,/metrics probe bind\n\
           --shards SPEC                        Static shard ring '0=http://s0:4318,1=http://s1:4318' (env: TRAJECTDB_SHARDS)\n\
           --multi-raft-shards SPEC             Per-shard Multi-Raft replica spec '0=1@http://s0a:4318|127.0.0.1:7100+2@...,1=...' (env: TRAJECTDB_MULTI_RAFT_SHARDS)\n\
           --multi-raft-sni NAME                TLS SNI override for IP-addressed Multi-Raft shard peers (env: TRAJECTDB_MULTI_RAFT_SNI)\n\
           --workers N                          Worker thread count (env: TRAJECTDB_WORKERS)\n\
           --tls-cert PEM --tls-key PEM         Public Coordinator TLS 1.3 cert & key\n\
           --tls-client-ca PEM                  Optional external client mTLS CA\n\
           --shard-ca PEM                       Shard mesh CA PEM (enables mTLS client & Multi-Raft TLS)\n\
           --shard-client-cert PEM              Shard mesh client certificate PEM\n\
           --shard-client-key PEM               Shard mesh client key PEM\n\
           --api-keys-file PATH                 Coordinator API keys file (env: TRAJECTDB_API_KEYS_FILE)\n\
           --kms-key-file PATH                  KMS KeyRing file for AEAD-encrypted coordinator spill (env: TRAJECTDB_KMS_KEY_FILE)\n\
           --kms-key-env VAR                    Env var containing KMS KeyRing spec/hex (default envs: TRAJECTDB_KMS_KEYS, TRAJECTDB_KMS_KEY_HEX)\n\
           --raft-endpoints URLS                Control-plane Raft /topology URLs (env: TRAJECTDB_RAFT_ENDPOINTS)\n\
           --raft-id N --raft-bind ADDR         Embedded Raft control-plane node ID & bind address\n\
           --raft-peers SPEC --raft-dir DIR     Embedded Raft peers & persistence directory\n\
           --coordinator-memory-limit-mb N      Coordinator shuffle/spill RAM budget in MiB (default: 256, env: TRAJECTDB_COORDINATOR_MEMORY_LIMIT_MB)\n\
           --broadcast-join-threshold-mb N      Max relation size in MiB eligible for BroadcastJoin (default: 16, env: TRAJECTDB_BROADCAST_JOIN_THRESHOLD_MB)\n\
           --drain-secs N                       Graceful drain timeout in seconds\n\
           --allow-insecure-bind                Allow non-loopback plaintext bind (local dev only)\n",
        env!("CARGO_PKG_VERSION")
    );
}

fn parse_raft_peers(spec: &str, self_id: u64) -> Result<HashMap<u64, String>> {
    let mut peers = HashMap::new();
    for part in spec.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        let (id_s, addr) = p.split_once('=').ok_or_else(|| {
            DbError::InvalidArgument(format!(
                "invalid Raft peer '{p}' (expected format '1=host:port,2=host:port')"
            ))
        })?;
        let id = id_s.trim().parse::<u64>().map_err(|_| {
            DbError::InvalidArgument(format!("invalid Raft node id '{id_s}'"))
        })?;
        if id != self_id {
            peers.insert(id, addr.trim().to_string());
        }
    }
    Ok(peers)
}

/// Spawn a minimal plaintext `/healthz`, `/readyz`, and optional `/topology` HTTP listener for Raft or Compactor pods.
#[allow(clippy::type_complexity)]
fn spawn_simple_health_server(
    bind: &str,
    role: &'static str,
    ready_fn: Arc<dyn Fn() -> std::result::Result<String, String> + Send + Sync>,
    topology_fn: Option<Arc<dyn Fn() -> std::result::Result<String, String> + Send + Sync>>,
    shutdown: Arc<AtomicBool>,
) -> Result<thread::JoinHandle<()>> {
    let listener = TcpListener::bind(bind)?;
    listener.set_nonblocking(true)?;
    let j = thread::Builder::new()
        .name(format!("trajectdb-{role}-health"))
        .spawn(move || {
            while !shutdown.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                        let _ = s.set_write_timeout(Some(Duration::from_secs(3)));
                        let mut buf = [0u8; 2048];
                        let n = s.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let path = req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/healthz");
                        let path_only = path.split('?').next().unwrap_or(path);
                        let (code, text, ct, body) = if path_only == "/topology" {
                            if let Some(ref tf) = topology_fn {
                                match tf() {
                                    Ok(json_body) => (200, "OK", "application/json", json_body),
                                    Err(err) => (
                                        503,
                                        "Service Unavailable",
                                        "application/json",
                                        format!(r#"{{"error":"{err}"}}"#),
                                    ),
                                }
                            } else {
                                (
                                    404,
                                    "Not Found",
                                    "application/json",
                                    r#"{"error":"topology not supported"}"#.into(),
                                )
                            }
                        } else if path_only == "/readyz" {
                            match ready_fn() {
                                Ok(info) => (
                                    200,
                                    "OK",
                                    "application/json",
                                    format!(r#"{{"status":"ready","role":"{role}","info":{info}}}"#),
                                ),
                                Err(err) => (
                                    503,
                                    "Service Unavailable",
                                    "application/json",
                                    format!(r#"{{"status":"not_ready","role":"{role}","error":"{err}"}}"#),
                                ),
                            }
                        } else if path_only == "/health" || path_only == "/healthz" {
                            (
                                200,
                                "OK",
                                "application/json",
                                format!(r#"{{"status":"ok","role":"{role}"}}"#),
                            )
                        } else if path_only == "/metrics" {
                            let ready_val = if ready_fn().is_ok() { 1 } else { 0 };
                            let prom = format!(
                                "# HELP trajectdb_component_ready Whether TrajectDB {role} component is ready (1=ready, 0=not_ready)\n\
                                 # TYPE trajectdb_component_ready gauge\n\
                                 trajectdb_component_ready{{role=\"{role}\"}} {ready_val}\n"
                            );
                            (200, "OK", "text/plain; version=0.0.4", prom)
                        } else {
                            (
                                404,
                                "Not Found",
                                "application/json",
                                format!(r#"{{"error":"not found","path":"{path_only}"}}"#),
                            )
                        };
                        let resp = format!(
                            "HTTP/1.1 {code} {text}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes());
                        let _ = s.flush();
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => thread::sleep(Duration::from_millis(20)),
                }
            }
        })?;
    Ok(j)
}

/// Dedicated concurrent mTLS/HTTPS `/topology` server for Raft control-plane nodes so shard ring
/// updates are NEVER served over plaintext HTTP when TLS is active, and slow/idle sockets never
/// stall healthy Coordinators (bounded 16-worker pool + 128-slot queue + 1s handshake deadline).
#[allow(clippy::type_complexity)]
fn spawn_tls_topology_server(
    bind: &str,
    tls_srv: TlsServerConfig,
    topology_fn: Arc<dyn Fn() -> std::result::Result<String, String> + Send + Sync>,
    shutdown: Arc<AtomicBool>,
) -> Result<thread::JoinHandle<()>> {
    let listener = TcpListener::bind(bind)?;
    listener.set_nonblocking(true)?;
    let (tx, rx) = std::sync::mpsc::sync_channel::<std::net::TcpStream>(128);
    let rx = Arc::new(std::sync::Mutex::new(rx));
    let mut workers = Vec::with_capacity(16);
    for wi in 0..16 {
        let rx_w = rx.clone();
        let tls_w = tls_srv.clone();
        let topo_w = topology_fn.clone();
        workers.push(
            thread::Builder::new()
                .name(format!("trajectdb-raft-topo-{wi}"))
                .spawn(move || loop {
                    let s = {
                        let Ok(g) = rx_w.lock() else {
                            break;
                        };
                        match g.recv() {
                            Ok(s) => s,
                            Err(_) => break,
                        }
                    };
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_millis(1000)));
                    let _ = s.set_write_timeout(Some(Duration::from_millis(1000)));
                    let deadline = std::time::Instant::now() + Duration::from_millis(1000);
                    let Ok(mut stream) = tls_w.accept_with_deadline(s, deadline) else {
                        continue;
                    };
                    let mut buf = [0u8; 2048];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let path_only = path.split('?').next().unwrap_or(path);
                    let (code, text, body) = if path_only == "/topology" {
                        match topo_w() {
                            Ok(json_body) => (200, "OK", json_body),
                            Err(err) => (
                                503,
                                "Service Unavailable",
                                format!(r#"{{"error":"{err}"}}"#),
                            ),
                        }
                    } else {
                        (
                            404,
                            "Not Found",
                            format!(r#"{{"error":"not found","path":"{path_only}"}}"#),
                        )
                    };
                    let resp = format!(
                        "HTTP/1.1 {code} {text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                })?,
        );
    }
    let j = thread::Builder::new()
        .name("trajectdb-raft-topology-tls".into())
        .spawn(move || {
            while !shutdown.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((s, _)) => {
                        let _ = tx.try_send(s);
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => thread::sleep(Duration::from_millis(20)),
                }
            }
            drop(tx);
            for w in workers {
                let _ = w.join();
            }
        })?;
    Ok(j)
}

fn cmd_serve(args: &[String]) -> Result<()> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_serve_usage();
        return Ok(());
    }
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--data",
            "--data-dir",
            "--node-id",
            "--bind",
            "--health-bind",
            "--pg-bind",
            "--grpc-bind",
            "--clickhouse-tcp-port",
            "--pg-max-conns",
            "--workers",
            "--tls-cert",
            "--tls-key",
            "--tls-client-ca",
            "--api-keys-file",
            "--kms-key-file",
            "--kms-key-env",
            "--kms-provider",
            "--kms-key-id",
            "--kms-endpoint",
            "--kms-local-secret",
            "--kms-ca-cert",
            "--kms-client-cert",
            "--kms-client-key",
            "--kms-cache-ttl-secs",
            "--oidc-issuer",
            "--oidc-audience",
            "--oidc-jwks-json",
            "--oidc-jwks-file",
            "--oidc-hs256-secret",
            "--oidc-allowed-algs",
            "--oidc-role-claim",
            "--oidc-tenant-claim",
            "--oidc-tenant-column",
            "--oidc-clock-skew-secs",
            "--audit-log-path",
            "--object-store",
            "--object-store-dir",
            "--object-store-prefix",
            "--stateless-s3-durability",
            "--stateless-s3-snapshot-every",
            "--s3-endpoint",
            "--s3-bucket",
            "--s3-region",
            "--s3-access-key-env",
            "--s3-secret-key-env",
            "--s3-session-token-env",
            "--s3-creds-file",
            "--s3-ca-cert",
            "--gcs-endpoint",
            "--gcs-ca-cert",
            "--gcs-access-token",
            "--block-cache-mb",
            "--block-cache-bytes",
            "--nvme-cache-dir",
            "--nvme-cache-mb",
            "--max-query-ms",
            "--max-query-memory-mb",
            "--rate-limit-rps",
            "--drain-secs",
            "--scrub-interval-secs",
            "--compression-profile",
            "--wal-fsync-every",
            "--multi-raft-shard-id",
            "--multi-raft-node-id",
            "--multi-raft-bind",
            "--multi-raft-peers",
            "--multi-raft-shards",
            "--multi-raft-replicas-per-shard",
            "--multi-raft-ca",
            "--multi-raft-client-cert",
            "--multi-raft-client-key",
            "--multi-raft-sni",
            "--multi-raft-heartbeat-ms",
            "--multi-raft-election-timeout-ms",
            "--region-id",
        ],
        &[
            "--pii-redact",
            "--object-store-primary",
            "--stateless-s3",
            "--gcs-use-gcloud-auth",
            "--allow-insecure-bind",
            "--auto-tenant-compaction",
            "--run-crypto-post",
        ],
    )?;
    if !parsed.positionals.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "unexpected positional arguments to 'serve': {:?}",
            parsed.positionals
        )));
    }

    let data_dir = parsed
        .val("--data")
        .or_else(|| parsed.val("--data-dir"))
        .or_else(|| env::var("TRAJECTDB_DATA_DIR").ok().filter(|s| !s.trim().is_empty()))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./trajectdb_data"));
    let bind = parsed
        .val_or_env("--bind", "TRAJECTDB_BIND")
        .unwrap_or_else(|| "127.0.0.1:4318".into());
    let health_bind = parsed.val_or_env("--health-bind", "TRAJECTDB_HEALTH_BIND");
    let pg_bind = parsed.val_or_env("--pg-bind", "TRAJECTDB_PG_BIND");
    let grpc_bind = parsed.val_or_env("--grpc-bind", "TRAJECTDB_GRPC_BIND");
    let clickhouse_tcp_port: u16 =
        match parsed.val_or_env("--clickhouse-tcp-port", "TRAJECTDB_CLICKHOUSE_TCP_PORT") {
            Some(raw) => raw.trim().parse::<u16>().map_err(|_| {
                DbError::InvalidArgument(format!(
                    "invalid --clickhouse-tcp-port '{raw}' (expected 0=disabled or 1..=65535)"
                ))
            })?,
            None => 0,
        };
    let ch_tcp_bind: Option<String> = if clickhouse_tcp_port > 0 {
        let host_part = if let Some(rest) = bind.strip_prefix('[') {
            if let Some(end) = rest.find(']') {
                format!("[{}]", &rest[..end])
            } else {
                "127.0.0.1".to_string()
            }
        } else {
            bind.rsplit_once(':')
                .map(|(h, _)| h.to_string())
                .filter(|h| !h.is_empty())
                .unwrap_or_else(|| "127.0.0.1".to_string())
        };
        Some(format!("{host_part}:{clickhouse_tcp_port}"))
    } else {
        None
    };
    let workers = parsed
        .val_or_env("--workers", "TRAJECTDB_WORKERS")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(16);
    let pg_max_conns = parsed
        .val_or_env("--pg-max-conns", "TRAJECTDB_PG_MAX_CONNS")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(256);
    let drain_secs = parsed
        .val_or_env("--drain-secs", "TRAJECTDB_DRAIN_SECS")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(2);
    let allow_insecure = parsed.bool_or_env("--allow-insecure-bind", "TRAJECTDB_ALLOW_INSECURE_BIND");
    let stateless_s3 = parsed.bool_or_env("--stateless-s3", "TRAJECTDB_STATELESS_S3");

    // Multi-Raft per-shard data-replication flags / env vars
    let mr_shard_id_raw = parsed.val_or_env("--multi-raft-shard-id", "TRAJECTDB_MULTI_RAFT_SHARD_ID");
    let mr_node_id_raw = parsed.val_or_env("--multi-raft-node-id", "TRAJECTDB_MULTI_RAFT_NODE_ID");
    let mr_bind_opt = parsed.val_or_env("--multi-raft-bind", "TRAJECTDB_MULTI_RAFT_BIND");
    let mr_peers_raw = parsed.val_or_env("--multi-raft-peers", "TRAJECTDB_MULTI_RAFT_PEERS");
    let mr_shards_raw = parsed.val_or_env("--multi-raft-shards", "TRAJECTDB_MULTI_RAFT_SHARDS");
    let multi_raft_enabled = mr_shard_id_raw.is_some()
        || mr_node_id_raw.is_some()
        || mr_bind_opt.is_some()
        || mr_peers_raw.is_some();

    let tls = load_server_tls(&parsed)?;
    let api_keys = load_api_keys(&parsed)?;
    let keyring = load_keyring(&parsed)?;
    let oidc_cfg = load_oidc_config(&parsed)?;
    let kms_cfg = load_kms_provider(&parsed)?;

    // Fail-closed security check on non-loopback binds (Audit A findings #2, #3, #10)!
    let non_loopback_http = !is_loopback_bind(&bind);
    let non_loopback_pg = pg_bind.as_deref().is_some_and(|p| !is_loopback_bind(p));
    let non_loopback_grpc = grpc_bind.as_deref().is_some_and(|g| !is_loopback_bind(g));
    let non_loopback_ch_tcp = ch_tcp_bind.as_deref().is_some_and(|c| !is_loopback_bind(c));
    let non_loopback_mr = mr_bind_opt.as_deref().is_some_and(|m| !is_loopback_bind(m));
    if (non_loopback_http
        || non_loopback_pg
        || non_loopback_grpc
        || non_loopback_ch_tcp
        || non_loopback_mr)
        && (tls.is_none() || (api_keys.is_empty() && oidc_cfg.is_none()))
        && !allow_insecure
    {
        return Err(DbError::InvalidArgument(
            "refusing to bind non-loopback address without BOTH TLS (--tls-cert/--tls-key) AND auth (--api-keys-file / TRAJECTDB_API_KEYS or TRAJECTDB_OIDC_*); pass --allow-insecure-bind only for isolated local dev".into(),
        ));
    }

    // Validate Multi-Raft configuration before opening storage so misconfigs fail fast!
    let multi_raft_setup = if multi_raft_enabled {
        let mr_bind = mr_bind_opt.ok_or_else(|| {
            DbError::InvalidArgument(
                "multi-raft requires --multi-raft-bind <host:port> (or TRAJECTDB_MULTI_RAFT_BIND)"
                    .into(),
            )
        })?;
        let mr_node_id = match mr_node_id_raw {
            Some(ref s) => {
                let id = s.trim().parse::<u64>().map_err(|_| {
                    DbError::InvalidArgument(format!("invalid --multi-raft-node-id '{s}'"))
                })?;
                if id == 0 {
                    return Err(DbError::InvalidArgument(
                        "--multi-raft-node-id must be >= 1".into(),
                    ));
                }
                id
            }
            None => derive_pod_ordinal().map(|ord| ord + 1).ok_or_else(|| {
                DbError::InvalidArgument(
                    "multi-raft requires --multi-raft-node-id <u64> (or POD_NAME ordinal)".into(),
                )
            })?,
        };
        let mr_shard_id = match mr_shard_id_raw {
            Some(ref s) => s.trim().parse::<u32>().map_err(|_| {
                DbError::InvalidArgument(format!("invalid --multi-raft-shard-id '{s}'"))
            })?,
            None => {
                let rps = parsed
                    .val_or_env(
                        "--multi-raft-replicas-per-shard",
                        "TRAJECTDB_MULTI_RAFT_REPLICAS_PER_SHARD",
                    )
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .filter(|&v| v > 0);
                match (derive_pod_ordinal(), rps) {
                    (Some(ord), Some(r)) => (ord / r) as u32,
                    _ => 0,
                }
            }
        };
        let mr_peers = if let Some(ref spec) = mr_peers_raw {
            parse_raft_peers(spec, mr_node_id)?
        } else if let Some(ref shards_spec_mr) = mr_shards_raw {
            let map = parse_multi_raft_shards_spec(shards_spec_mr)?;
            let mut peers = HashMap::new();
            if let Some(reps) = map.get(&mr_shard_id) {
                for ep in reps {
                    if ep.node_id != mr_node_id {
                        peers.insert(ep.node_id, ep.raft_addr.clone());
                    }
                }
            }
            peers
        } else {
            HashMap::new()
        };
        let explicit_mr_cli_tls = load_client_tls_from_flags(
            parsed.val_or_env("--multi-raft-ca", "TRAJECTDB_MULTI_RAFT_CA"),
            parsed.val_or_env(
                "--multi-raft-client-cert",
                "TRAJECTDB_MULTI_RAFT_CLIENT_CERT",
            ),
            parsed.val_or_env("--multi-raft-client-key", "TRAJECTDB_MULTI_RAFT_CLIENT_KEY"),
        )?;
        let mr_cli_tls = if explicit_mr_cli_tls.is_some() {
            explicit_mr_cli_tls
        } else if tls.is_some() {
            // Fall back to the node's mesh mTLS client cert/key/CA when server mTLS is active
            let ca = parsed.val_or_env("--tls-client-ca", "TRAJECTDB_TLS_CLIENT_CA");
            let cert = parsed.val_or_env("--tls-cert", "TRAJECTDB_TLS_CERT");
            let key = parsed.val_or_env("--tls-key", "TRAJECTDB_TLS_KEY");
            if ca.is_some() {
                load_client_tls_from_flags(ca, cert, key)?
            } else {
                None
            }
        } else {
            None
        };
        let mr_sni = parsed
            .val_or_env("--multi-raft-sni", "TRAJECTDB_MULTI_RAFT_SNI")
            .unwrap_or_else(|| "localhost".into());
        let mr_heartbeat_ms = parsed
            .val_or_env("--multi-raft-heartbeat-ms", "TRAJECTDB_MULTI_RAFT_HEARTBEAT_MS")
            .and_then(|s| s.trim().parse::<u64>().ok());
        let mr_election_timeout_ms = parsed
            .val_or_env(
                "--multi-raft-election-timeout-ms",
                "TRAJECTDB_MULTI_RAFT_ELECTION_TIMEOUT_MS",
            )
            .and_then(|s| s.trim().parse::<u64>().ok());
        Some((
            mr_shard_id,
            mr_node_id,
            mr_bind,
            mr_peers,
            mr_cli_tls,
            mr_sni,
            mr_heartbeat_ms,
            mr_election_timeout_ms,
        ))
    } else {
        None
    };

    let wal_fsync_every: u64 =
        match parsed.val_or_env("--wal-fsync-every", "TRAJECTDB_WAL_FSYNC_EVERY") {
            Some(raw) => raw.trim().parse::<u64>().map_err(|_| {
                DbError::InvalidArgument(format!(
                    "invalid --wal-fsync-every '{raw}' (expected 0=buffered, 1=always, or N)"
                ))
            })?,
            None => 1,
        };

    let node_id = parsed
        .val_or_env("--node-id", "TRAJECTDB_NODE_ID")
        .or_else(|| env::var("POD_NAME").ok().filter(|s| !s.trim().is_empty()))
        .or_else(|| env::var("HOSTNAME").ok().filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| "node-0".into());

    let mut cfg = DbConfig::new(&data_dir);
    cfg.node_id = node_id.clone();
    cfg.wal_sync_mode = match wal_fsync_every {
        0 => SyncMode::Buffered,
        1 => SyncMode::Always,
        n => SyncMode::EveryN(n),
    };
    cfg.enable_pii_redaction = parsed.bool_or_env("--pii-redact", "TRAJECTDB_PII_REDACT");
    cfg.pq_tls_enabled = tls.is_some();
    cfg.key_ring = keyring;
    cfg.oidc_config = oidc_cfg;
    if let Some((provider, key_id)) = kms_cfg {
        cfg.kms_provider = Some(provider);
        cfg.kms_key_id = Some(key_id);
    }
    if let Some(ttl) = parsed
        .val_or_env("--kms-cache-ttl-secs", "TRAJECTDB_KMS_CACHE_TTL_SECS")
        .and_then(|s| s.parse::<u64>().ok())
    {
        cfg.kms_cache_ttl_secs = ttl.max(1);
    }
    if let Some(audit_p) = parsed.val_or_env("--audit-log-path", "TRAJECTDB_AUDIT_LOG_PATH") {
        cfg.audit_log_path = Some(PathBuf::from(audit_p));
    }
    // Named `role:key` entries are governed strictly by least-privilege RBAC `RoleDef`s below
    // (NOT dumped into the flat superuser `cfg.api_keys` list!). Only unnamed legacy bare keys
    // are kept in `cfg.api_keys`.
    cfg.api_keys = api_keys
        .iter()
        .filter(|(role_opt, _)| role_opt.is_none())
        .map(|(_, k)| k.clone())
        .collect();
    // Fail-closed authentication: whenever any API keys or OIDC auth is configured,
    // NEVER fall back to anonymous admin even if the role store is temporarily empty or restarted!
    cfg.auth_required = !api_keys.is_empty() || cfg.oidc_config.is_some();

    if let Some(mb) = parsed
        .val_or_env("--block-cache-mb", "TRAJECTDB_BLOCK_CACHE_MB")
        .and_then(|s| s.parse::<usize>().ok())
    {
        cfg.block_cache_bytes = mb.saturating_mul(1024 * 1024);
    }
    if let Some(bytes) = parsed
        .val_or_env("--block-cache-bytes", "TRAJECTDB_BLOCK_CACHE_BYTES")
        .and_then(|s| s.parse::<usize>().ok())
    {
        cfg.block_cache_bytes = bytes;
    }
    if let Some(nvme_dir) = parsed.val_or_env("--nvme-cache-dir", "TRAJECTDB_NVME_CACHE_DIR")
        && !nvme_dir.trim().is_empty()
    {
        cfg.nvme_cache_dir = Some(PathBuf::from(nvme_dir));
    }
    if let Some(nvme_mb) = parsed
        .val_or_env("--nvme-cache-mb", "TRAJECTDB_NVME_CACHE_MB")
        .and_then(|s| s.parse::<u64>().ok())
    {
        cfg.nvme_cache_max_bytes = nvme_mb.saturating_mul(1024 * 1024);
    }
    if parsed.bool_or_env("--auto-tenant-compaction", "TRAJECTDB_AUTO_TENANT_COMPACTION") {
        cfg.auto_tenant_compaction.enabled = true;
    }
    if let Some(ms) = parsed
        .val_or_env("--max-query-ms", "TRAJECTDB_MAX_QUERY_MS")
        .and_then(|s| s.parse::<u64>().ok())
    {
        cfg.max_query_ms = Some(ms);
    }
    if let Some(mb) = parsed
        .val_or_env("--max-query-memory-mb", "TRAJECTDB_MAX_QUERY_MEMORY_MB")
        .and_then(|s| s.parse::<usize>().ok())
    {
        cfg.max_query_memory_bytes = mb.saturating_mul(1024 * 1024);
    }
    if let Some(profile_str) =
        parsed.val_or_env("--compression-profile", "TRAJECTDB_COMPRESSION_PROFILE")
    {
        cfg.compression_profile = DbConfig::parse_compression_profile(&profile_str)?;
    }
    if let Some(region_raw) = parsed.val_or_env("--region-id", "TRAJECTDB_REGION_ID") {
        let trimmed = region_raw.trim();
        if !trimmed.is_empty() {
            let valid = trajectdb::cluster::geo_replication::RegionId::new(trimmed)?;
            cfg = cfg.with_region_id(valid.as_str().to_string());
        }
    }
    if parsed.bool_or_env("--run-crypto-post", "TRAJECTDB_RUN_CRYPTO_POST") {
        cfg = cfg.with_run_crypto_post_on_open(true);
    }

    let object_store_opt = build_object_store(&parsed)?;
    let stateless_s3_cfg = if stateless_s3 {
        let (store, default_prefix) = object_store_opt.ok_or_else(|| {
            DbError::InvalidArgument(
                "--stateless-s3 requires an object store (--object-store-dir, --object-store gs://... or s3://... or file:///..., or --s3-bucket)"
                    .into(),
            )
        })?;
        let mut s3_cfg = StatelessS3Config::from_env();
        if let Some(dur_raw) =
            parsed.val_or_env("--stateless-s3-durability", "TRAJECTDB_STATELESS_DURABILITY")
        {
            s3_cfg.durability = StatelessDurability::parse_env(&dur_raw).ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "invalid --stateless-s3-durability '{dur_raw}' (expected 'sync' or 'async')"
                ))
            })?;
        }
        if let Some(snap_raw) = parsed.val_or_env(
            "--stateless-s3-snapshot-every",
            "TRAJECTDB_STATELESS_SNAPSHOT_EVERY",
        ) {
            let n = snap_raw.trim().parse::<usize>().map_err(|_| {
                DbError::InvalidArgument(format!(
                    "invalid --stateless-s3-snapshot-every '{snap_raw}' (expected positive integer)"
                ))
            })?;
            if n == 0 {
                return Err(DbError::InvalidArgument(
                    "--stateless-s3-snapshot-every must be >= 1".into(),
                ));
            }
            s3_cfg.snapshot_every = n;
        }
        if env::var("TRAJECTDB_STATELESS_PREFIX")
            .ok()
            .is_none_or(|v| v.trim().is_empty())
        {
            s3_cfg.prefix = default_prefix;
        }
        cfg.object_store_prefix = s3_cfg.prefix.clone();
        cfg.object_store_primary = false;
        cfg = cfg.with_stateless_s3(store, s3_cfg.clone());
        Some(s3_cfg)
    } else {
        if let Some((store, prefix)) = object_store_opt {
            cfg.cold_store = Some(store);
            cfg.object_store_prefix = prefix;
            cfg.object_store_primary =
                parsed.bool_or_env("--object-store-primary", "TRAJECTDB_OBJECT_STORE_PRIMARY");
        }
        None
    };
    let s3_primary_active = cfg.object_store_primary;

    // Install SIGTERM/SIGINT handlers BEFORE `TrajectDb::open` so shutdown during WAL replay is caught cleanly!
    install_signal_handlers();

    let db = TrajectDb::open(cfg)?;

    // Register least-privilege RBAC & SCRAM-SHA-256 roles for all configured API keys:
    // - `admin`/`superuser`/`root` (or first unnamed legacy key): superuser + admin + write
    // - `analyst`/`reader`/`readonly`/`viewer`/`auditor` (or `ro_*`/`read_*`/`*_readonly`): read-only (`can_write=false`, `can_admin=false`)
    // - other named roles (e.g. `ingestor`): write-only/query (`can_write=true`, `can_admin=false`, `is_superuser=false`)
    // Also revoke any previously persisted key-bearing roles removed from `--api-keys-file`!
    let existing_role_tables: std::collections::HashMap<String, HashSet<String>> = db
        .list_roles()?
        .into_iter()
        .map(|r| (r.role_name, r.allowed_tables))
        .collect();
    let mut active_role_names: HashSet<String> = HashSet::new();
    let mut unnamed_seen = 0usize;
    for (role_opt, raw_key) in &api_keys {
        let (rname, is_admin, can_write) = match role_opt {
            Some(name) => {
                let lower = name.trim().to_ascii_lowercase();
                let admin = matches!(lower.as_str(), "admin" | "superuser" | "root");
                let readonly = matches!(
                    lower.as_str(),
                    "analyst" | "reader" | "readonly" | "viewer" | "auditor"
                ) || lower.starts_with("ro_")
                    || lower.starts_with("read_")
                    || lower.ends_with("_readonly");
                (lower, admin, !readonly)
            }
            None => {
                let idx = unnamed_seen;
                unnamed_seen += 1;
                if idx == 0 {
                    ("admin".into(), true, true)
                } else {
                    (format!("user_{idx}"), false, true)
                }
            }
        };
        active_role_names.insert(rname.clone());
        let preserved_tables = existing_role_tables
            .get(&rname)
            .cloned()
            .unwrap_or_default();
        // Fail loudly on startup if an operator-configured RBAC role fails to persist so a fresh
        // named-key-only node can NEVER silently boot into anonymous unauthenticated mode!
        // Use `create_role_or_replace` so restarting a node with persisted roles (or rotating keys
        // in `--api-keys-file`) succeeds idempotently while SQL `CREATE ROLE` stays strict!
        db.create_role_or_replace(RoleDef {
            role_name: rname,
            is_superuser: is_admin,
            can_write,
            can_admin: is_admin,
            allowed_tables: preserved_tables,
            api_key: Some(raw_key.clone()),
            created_ns: now_unix_nanos(),
        })?;
    }
    if !api_keys.is_empty() {
        for r in db.list_roles()? {
            if r.api_key.is_some() && !active_role_names.contains(&r.role_name) {
                db.drop_role(&r.role_name)?;
            }
        }
    }

    let scrub_interval_secs = parsed
        .val_or_env("--scrub-interval-secs", "TRAJECTDB_SCRUB_INTERVAL_SECS")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(3600);
    let scrub_shutdown = Arc::new(AtomicBool::new(false));
    let scrub_handle = if scrub_interval_secs > 0 {
        Some(db.spawn_background_scrubber(
            Duration::from_secs(scrub_interval_secs),
            scrub_shutdown.clone(),
        ))
    } else {
        None
    };

    let mut http_cfg = HttpServerConfig::new(&bind);
    http_cfg.health_bind_addr = health_bind;
    http_cfg.workers = workers;
    http_cfg.tls = tls.clone();
    http_cfg.rate_limit_rps = parsed
        .val_or_env("--rate-limit-rps", "TRAJECTDB_RATE_LIMIT_RPS")
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&r| r > 0);

    let http_handle = spawn_server_with_config(db.clone(), http_cfg)?;
    let scheme = if tls.is_some() { "https" } else { "http" };
    println!(
        "TrajectDB v{} node '{}' listening on {scheme}://{} (workers={workers}, tls={}, auth={}, s3_primary={}, stateless_s3={}, wal_fsync_every={wal_fsync_every})",
        env!("CARGO_PKG_VERSION"),
        node_id,
        http_handle.addr,
        tls.is_some(),
        !api_keys.is_empty(),
        s3_primary_active,
        stateless_s3
    );
    if let Some(ref s3_cfg) = stateless_s3_cfg {
        println!(
            "  Stateless S3 mode enabled (prefix='{}', durability={}, snapshot_every={}, max_batch_spans={}, flush_interval_ms={}, max_cache_mb={})",
            s3_cfg.prefix,
            s3_cfg.durability.as_str(),
            s3_cfg.snapshot_every,
            s3_cfg.max_batch_spans,
            s3_cfg.flush_interval_ms,
            s3_cfg.max_cache_bytes / (1024 * 1024)
        );
    }
    if let Some(ref ha) = http_handle.health_addr {
        println!("  Health/Metrics probe port: http://{ha}/readyz");
    }

    let multi_raft_node = if let Some((
        mr_shard_id,
        mr_node_id,
        mr_bind,
        mr_peers,
        mr_cli_tls,
        mr_sni,
        mr_hb_ms,
        mr_et_ms,
    )) = multi_raft_setup
    {
        let peer_count = mr_peers.len();
        let mut mcfg = MultiRaftNodeConfig::new(mr_node_id, &mr_bind, &data_dir);
        mcfg.tls_server = tls.clone();
        mcfg.tls_client = mr_cli_tls;
        mcfg.tls_server_name = mr_sni;
        if let Some(hb) = mr_hb_ms {
            mcfg.heartbeat_ms = hb;
        }
        if let Some(et) = mr_et_ms {
            mcfg.election_timeout_ms = et;
        }
        let node = MultiRaftClusterNode::spawn(mcfg)?;
        node.add_shard(mr_shard_id, mr_peers, Arc::new(db.clone()), None)?;
        println!(
            "  Multi-Raft quorum group shard={mr_shard_id} node_id={mr_node_id} listening on {} (peers={peer_count}, tls={})",
            node.addr(),
            tls.is_some()
        );
        Some(node)
    } else {
        None
    };

    let pg_handle = if let Some(ref paddr) = pg_bind {
        let mut pg_cfg = PgWireConfig::new(paddr);
        pg_cfg.max_connections = pg_max_conns;
        pg_cfg.tls = tls.clone();
        pg_cfg.require_tls = tls.is_some();
        pg_cfg.auth_mode = PgAuthMode::ScramSha256;
        let h = spawn_pgwire_server_with_config(db.clone(), pg_cfg)?;
        println!(
            "  PostgreSQL Wire Protocol v3.0 listening on {} (tls={}, auth=SCRAM-SHA-256, max_conns={pg_max_conns})",
            h.addr,
            tls.is_some()
        );
        Some(h)
    } else {
        None
    };

    let grpc_handle = if let Some(ref gaddr) = grpc_bind {
        let mut gcfg = trajectdb::server::grpc::GrpcServerConfig::new(gaddr);
        gcfg.workers = workers;
        gcfg.tls = tls.clone();
        let gh = trajectdb::server::grpc::spawn_grpc_server(db.clone(), gcfg)?;
        println!(
            "  Native HTTP/2 gRPC (OTLP :4317 + Arrow Flight + Health) listening on {} (tls={}, auth={})",
            gh.addr,
            tls.is_some(),
            !api_keys.is_empty()
        );
        Some(gh)
    } else {
        None
    };

    let ch_tcp_handle = if let Some(ref ch_addr) = ch_tcp_bind {
        let ch_cfg = ClickHouseTcpConfig::new(ch_addr)
            .with_tls_config(tls.as_ref().map(|t| Arc::clone(&t.inner)));
        let ch = spawn_clickhouse_tcp_server_with_config(db.clone(), ch_cfg)?;
        println!(
            "  ClickHouse Native TCP protocol listening on {} (tls={})",
            ch.addr(),
            tls.is_some()
        );
        Some(ch)
    } else {
        None
    };

    // Wait cleanly for SIGTERM or SIGINT
    while !SIGNAL_STOP.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(100));
    }

    eprintln!("[trajectdb] signal received — entering graceful drain ({drain_secs}s)...");
    scrub_shutdown.store(true, Ordering::Release);
    http_handle.begin_drain();
    if let Some(ref gh) = grpc_handle {
        gh.begin_drain();
    }
    if drain_secs > 0 {
        thread::sleep(Duration::from_secs(drain_secs));
    }
    if let Some(ch) = ch_tcp_handle {
        ch.stop();
    }
    if let Some(pg) = pg_handle {
        pg.stop();
    }
    if let Some(gh) = grpc_handle {
        gh.stop();
    }
    if let Some(mr) = multi_raft_node {
        mr.stop();
    }
    http_handle.stop();
    if let Some(sh) = scrub_handle {
        let _ = sh.join();
    }
    eprintln!("[trajectdb] flushing memtable, Merkle-DAG, Eval LSM, WAL fsync & S3 sync...");
    db.flush()?;
    eprintln!("[trajectdb] shutdown complete.");
    Ok(())
}

fn cmd_coordinator(args: &[String]) -> Result<()> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_coordinator_usage();
        return Ok(());
    }
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--bind",
            "--clickhouse-tcp-port",
            "--health-bind",
            "--shards",
            "--multi-raft-shards",
            "--multi-raft-sni",
            "--workers",
            "--tls-cert",
            "--tls-key",
            "--tls-client-ca",
            "--shard-ca",
            "--shard-client-cert",
            "--shard-client-key",
            "--raft-ca",
            "--raft-client-cert",
            "--raft-client-key",
            "--raft-tls-cert",
            "--raft-tls-key",
            "--raft-tls-client-ca",
            "--raft-peer-identities",
            "--api-keys-file",
            "--kms-key-file",
            "--kms-key-env",
            "--raft-id",
            "--raft-bind",
            "--raft-peers",
            "--raft-endpoints",
            "--raft-dir",
            "--raft-sni",
            "--max-fanin-mb",
            "--shard-connect-timeout-ms",
            "--coordinator-memory-limit-mb",
            "--broadcast-join-threshold-mb",
            "--drain-secs",
        ],
        &["--allow-insecure-bind"],
    )?;
    if !parsed.positionals.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "unexpected positional arguments to 'coordinator': {:?}",
            parsed.positionals
        )));
    }

    let bind = parsed
        .val_or_env("--bind", "TRAJECTDB_BIND")
        .unwrap_or_else(|| "0.0.0.0:4318".into());
    let clickhouse_tcp_port: u16 =
        match parsed.val_or_env("--clickhouse-tcp-port", "TRAJECTDB_CLICKHOUSE_TCP_PORT") {
            Some(raw) => raw.trim().parse::<u16>().map_err(|_| {
                DbError::InvalidArgument(format!(
                    "invalid --clickhouse-tcp-port '{raw}' (expected 0=disabled or 1..=65535)"
                ))
            })?,
            None => 0,
        };
    let ch_tcp_bind: Option<String> = if clickhouse_tcp_port > 0 {
        let host_part = if let Some(rest) = bind.strip_prefix('[') {
            if let Some(end) = rest.find(']') {
                format!("[{}]", &rest[..end])
            } else {
                "127.0.0.1".to_string()
            }
        } else {
            bind.rsplit_once(':')
                .map(|(h, _)| h.to_string())
                .filter(|h| !h.is_empty())
                .unwrap_or_else(|| "127.0.0.1".to_string())
        };
        Some(format!("{host_part}:{clickhouse_tcp_port}"))
    } else {
        None
    };
    let health_bind = parsed.val_or_env("--health-bind", "TRAJECTDB_HEALTH_BIND");
    let workers = parsed
        .val_or_env("--workers", "TRAJECTDB_WORKERS")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(32);
    let drain_secs = parsed
        .val_or_env("--drain-secs", "TRAJECTDB_DRAIN_SECS")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(2);
    let allow_insecure = parsed.bool_or_env("--allow-insecure-bind", "TRAJECTDB_ALLOW_INSECURE_BIND");

    let server_tls = load_server_tls(&parsed)?;
    let shard_tls = load_client_tls_from_flags(
        parsed.val_or_env("--shard-ca", "TRAJECTDB_SHARD_CA"),
        parsed.val_or_env("--shard-client-cert", "TRAJECTDB_SHARD_CLIENT_CERT"),
        parsed.val_or_env("--shard-client-key", "TRAJECTDB_SHARD_CLIENT_KEY"),
    )?;
    let raft_tls = load_client_tls_from_flags(
        parsed.val_or_env("--raft-ca", "TRAJECTDB_RAFT_CA"),
        parsed.val_or_env("--raft-client-cert", "TRAJECTDB_RAFT_CLIENT_CERT"),
        parsed.val_or_env("--raft-client-key", "TRAJECTDB_RAFT_CLIENT_KEY"),
    )?;
    let api_keys_file = parsed.val_or_env("--api-keys-file", "TRAJECTDB_API_KEYS_FILE");
    let env_api_keys = env::var("TRAJECTDB_API_KEYS")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut cfg = CoordinatorConfig::new(&bind);
    if let Some(ref path) = api_keys_file {
        cfg = cfg.with_api_keys_file(path)?;
    }
    if let Some(ref raw_env) = env_api_keys {
        let trimmed = raw_env.trim();
        let normalized = if trimmed.starts_with('[') || trimmed.starts_with('{') {
            trimmed.to_string()
        } else {
            trimmed
                .split(['\n', ','])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join("\n")
        };
        let mut combined = cfg.api_key_policies.clone();
        combined.extend(parse_api_keys_file_for_coordinator(&normalized)?);
        cfg = cfg.with_api_key_policies(combined);
    }

    let non_loopback_ch_tcp = ch_tcp_bind.as_deref().is_some_and(|c| !is_loopback_bind(c));
    if (!is_loopback_bind(&bind) || non_loopback_ch_tcp)
        && (server_tls.is_none() || cfg.api_key_hashes.is_empty())
        && !allow_insecure
    {
        return Err(DbError::InvalidArgument(
            "coordinator refusing non-loopback bind without BOTH TLS (--tls-cert/--tls-key) AND API keys (--api-keys-file); pass --allow-insecure-bind for isolated local dev".into(),
        ));
    }

    let shards_spec = parsed.val_or_env("--shards", "TRAJECTDB_SHARDS");
    let multi_raft_shards_spec =
        parsed.val_or_env("--multi-raft-shards", "TRAJECTDB_MULTI_RAFT_SHARDS");
    let multi_raft_shards = if let Some(ref spec) = multi_raft_shards_spec {
        let mr_map = parse_multi_raft_shards_spec(spec)?;
        if !allow_insecure {
            let has_plaintext_http = mr_map.values().flatten().any(|ep| {
                !ep.http_addr.to_ascii_lowercase().starts_with("https://")
            });
            let has_non_loopback_http = mr_map
                .values()
                .flatten()
                .any(|ep| !is_loopback_endpoint_url(&ep.http_addr));
            let has_non_loopback_raft = mr_map
                .values()
                .flatten()
                .any(|ep| !is_loopback_bind(&ep.raft_addr));
            if (server_tls.is_some() || shard_tls.is_some()) && has_plaintext_http {
                return Err(DbError::InvalidArgument(
                    "TLS coordinator refusing plaintext http:// shard URLs in --multi-raft-shards; use https:// shards or pass --allow-insecure-bind".into(),
                ));
            }
            if shard_tls.is_none() && (has_non_loopback_http || has_non_loopback_raft) {
                return Err(DbError::InvalidArgument(
                    "coordinator refusing unencrypted non-loopback --multi-raft-shards endpoints without TLS (--shard-ca); use https:// + --shard-ca or pass --allow-insecure-bind".into(),
                ));
            }
        }
        Some(mr_map)
    } else {
        None
    };

    let raft_id_opt = parsed
        .val_or_env("--raft-id", "TRAJECTDB_RAFT_ID")
        .and_then(|s| s.parse::<u64>().ok());
    let raft_peers_spec = parsed.val_or_env("--raft-peers", "TRAJECTDB_RAFT_PEERS");
    let raft_endpoints: Vec<String> = parsed
        .val_or_env("--raft-endpoints", "TRAJECTDB_RAFT_ENDPOINTS")
        .map(|s| {
            s.split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if (server_tls.is_some() || shard_tls.is_some())
        && !allow_insecure
        && raft_endpoints
            .iter()
            .any(|ep| !ep.to_ascii_lowercase().starts_with("https://"))
    {
        return Err(DbError::InvalidArgument(
            "TLS coordinator refusing plaintext http:// --raft-endpoints; use https:// mTLS Raft topology endpoints or pass --allow-insecure-bind".into(),
        ));
    }

    let ring = if let Some(ref mr_map) = multi_raft_shards {
        if let Some(ref cli_shards_spec) = parsed.val("--shards") {
            let parsed_ring = parse_shard_spec(cli_shards_spec)?;
            if (server_tls.is_some() || shard_tls.is_some()) && !allow_insecure {
                let has_plaintext = parsed_ring.all_shards().iter().any(|sg| {
                    sg.endpoints
                        .iter()
                        .any(|ep| !ep.to_ascii_lowercase().starts_with("https://"))
                });
                if has_plaintext {
                    return Err(DbError::InvalidArgument(
                        "TLS coordinator refusing plaintext http:// shard URLs; use https:// shards or pass --allow-insecure-bind".into(),
                    ));
                }
            }
            parsed_ring
        } else {
            let mut r = ConsistentHashRing::new(128);
            let ordered: BTreeMap<u32, &Vec<ShardReplicaEndpoint>> =
                mr_map.iter().map(|(&sid, reps)| (sid, reps)).collect();
            for (sid, reps) in ordered {
                let http_eps: Vec<String> = reps.iter().map(|ep| ep.http_addr.clone()).collect();
                r.add_shard(sid, http_eps);
            }
            r
        }
    } else if let Some(ref spec) = shards_spec {
        let parsed_ring = parse_shard_spec(spec)?;
        if (server_tls.is_some() || shard_tls.is_some()) && !allow_insecure {
            let has_plaintext = parsed_ring.all_shards().iter().any(|sg| {
                sg.endpoints
                    .iter()
                    .any(|ep| !ep.to_ascii_lowercase().starts_with("https://"))
            });
            if has_plaintext {
                return Err(DbError::InvalidArgument(
                    "TLS coordinator refusing plaintext http:// shard URLs; use https:// shards or pass --allow-insecure-bind".into(),
                ));
            }
        }
        parsed_ring
    } else if raft_id_opt.is_some() || !raft_endpoints.is_empty() {
        ConsistentHashRing::new(128)
    } else {
        return Err(DbError::InvalidArgument(
            "coordinator requires --shards <SPEC>, --multi-raft-shards <SPEC>, --raft-endpoints <URLS>, or --raft-id + --raft-peers".into(),
        ));
    };

    // Only join Raft as an embedded voting peer when --raft-id is explicitly set;
    // stateless HPA coordinators use --raft-endpoints to poll the Raft StatefulSet's /topology!
    let raft_node = if let Some(rid) = raft_id_opt {
        let rpeers = raft_peers_spec.as_deref().unwrap_or("");
        let rbind = parsed
            .val_or_env("--raft-bind", "TRAJECTDB_RAFT_BIND")
            .unwrap_or_else(|| "0.0.0.0:7000".into());
        // Embedded Raft MUST use mutual TLS (with an explicit client CA) — NEVER reuse a public
        // coordinator TLS config that accepts unauthenticated clients without a client CA!
        let raft_tls_srv = match (
            parsed.val_or_env("--raft-tls-cert", "TRAJECTDB_RAFT_TLS_CERT"),
            parsed.val_or_env("--raft-tls-key", "TRAJECTDB_RAFT_TLS_KEY"),
            parsed.val_or_env("--raft-tls-client-ca", "TRAJECTDB_RAFT_TLS_CLIENT_CA"),
        ) {
            (Some(c), Some(k), Some(ca)) => {
                Some(TlsServerConfig::from_pem_files(&c, &k, Some(Path::new(&ca)))?)
            }
            (None, None, None) => {
                // Only fall back to coordinator's TLS config if `--tls-client-ca` is ALSO set!
                if parsed
                    .val_or_env("--tls-client-ca", "TRAJECTDB_TLS_CLIENT_CA")
                    .is_some()
                {
                    server_tls.clone()
                } else {
                    None
                }
            }
            _ => {
                return Err(DbError::InvalidArgument(
                    "embedded Raft mTLS requires all three of --raft-tls-cert, --raft-tls-key, and --raft-tls-client-ca".into(),
                ));
            }
        };
        if (!is_loopback_bind(&rbind) || server_tls.is_some())
            && raft_tls_srv.is_none()
            && !allow_insecure
        {
            return Err(DbError::InvalidArgument(
                "coordinator embedded Raft refusing unauthenticated port: configure dedicated Raft mTLS (--raft-tls-cert, --raft-tls-key, --raft-tls-client-ca) or pass --allow-insecure-bind for isolated dev".into(),
            ));
        }
        let peers = parse_raft_peers(rpeers, rid)?;
        let mut rcfg = RaftNetConfig::new(rid, rbind, peers);
        rcfg.persist_dir = parsed
            .val_or_env("--raft-dir", "TRAJECTDB_RAFT_DIR")
            .map(PathBuf::from);
        if raft_tls_srv.is_some() {
            rcfg.verify_peer_identity = true;
        }
        if let Some(pid_spec) =
            parsed.val_or_env("--raft-peer-identities", "TRAJECTDB_RAFT_PEER_IDENTITIES")
        {
            for part in pid_spec.split(',') {
                let p = part.trim();
                if let Some((id_s, san)) = p.split_once('=')
                    && let Ok(pid) = id_s.trim().parse::<u64>()
                    && !san.trim().is_empty()
                {
                    rcfg.peer_cert_identities.insert(pid, san.trim().to_string());
                }
            }
        }
        rcfg.tls_server = raft_tls_srv;
        rcfg.tls_client = raft_tls.clone().or_else(|| shard_tls.clone());
        if let Some(sni) = parsed.val_or_env("--raft-sni", "TRAJECTDB_RAFT_SNI") {
            rcfg.tls_server_name = sni;
        }
        Some(NetworkedRaftNode::spawn(rcfg)?)
    } else {
        None
    };

    let multi_raft_shard_count = multi_raft_shards.as_ref().map(|m| m.len()).unwrap_or(0);
    cfg.health_bind_addr = health_bind;
    cfg.workers = workers;
    cfg.server_tls = server_tls.clone();
    cfg.raft_client_tls = raft_tls;
    cfg.control_plane = raft_node.clone();
    cfg.raft_http_endpoints = raft_endpoints;
    if let Some(mr_map) = multi_raft_shards {
        let mr_sni = parsed
            .val_or_env("--multi-raft-sni", "TRAJECTDB_MULTI_RAFT_SNI")
            .or_else(|| parsed.val_or_env("--raft-sni", "TRAJECTDB_RAFT_SNI"))
            .unwrap_or_else(|| "localhost".into());
        let router = Arc::new(ShardLeaderRouter::with_replicas(
            mr_map,
            shard_tls.clone(),
            mr_sni,
        ));
        cfg = cfg.with_multi_raft_router(router);
    }
    if let Some(tls) = shard_tls {
        cfg = cfg.with_mtls_client(tls);
    }
    if let Some(mb) = parsed
        .val("--max-fanin-mb")
        .and_then(|s| s.parse::<usize>().ok())
    {
        cfg.max_fanin_bytes = mb.saturating_mul(1024 * 1024);
    }
    if let Some(ms) = parsed
        .val("--shard-connect-timeout-ms")
        .and_then(|s| s.parse::<u64>().ok())
    {
        cfg.shard_connect_timeout_ms = ms;
    }
    if let Some(raw_mb) = parsed.val_or_env(
        "--coordinator-memory-limit-mb",
        "TRAJECTDB_COORDINATOR_MEMORY_LIMIT_MB",
    ) {
        let mb = raw_mb.trim().parse::<usize>().map_err(|_| {
            DbError::InvalidArgument(format!(
                "invalid --coordinator-memory-limit-mb '{raw_mb}' (expected positive integer MiB)"
            ))
        })?;
        if mb == 0 {
            return Err(DbError::InvalidArgument(
                "--coordinator-memory-limit-mb must be >= 1".into(),
            ));
        }
        cfg = cfg.with_coordinator_memory_limit_bytes(mb.saturating_mul(1024 * 1024));
    }
    if let Some(raw_mb) = parsed.val_or_env(
        "--broadcast-join-threshold-mb",
        "TRAJECTDB_BROADCAST_JOIN_THRESHOLD_MB",
    ) {
        let mb = raw_mb.trim().parse::<usize>().map_err(|_| {
            DbError::InvalidArgument(format!(
                "invalid --broadcast-join-threshold-mb '{raw_mb}' (expected non-negative integer MiB)"
            ))
        })?;
        cfg = cfg.with_broadcast_join_threshold_bytes(mb.saturating_mul(1024 * 1024));
    }
    // Wire KMS spill encryption KeyRing into CoordinatorConfig (`[RT2-P0-2]`)!
    if let Some(spill_kr) = load_keyring(&parsed)? {
        cfg = cfg.with_spill_key_ring(spill_kr);
    }
    let spill_tde_enabled = cfg.spill_key_ring.is_some();

    install_signal_handlers();
    let count = ring.shard_count();
    let handle = spawn_coordinator_with_config(ring, cfg)?;
    let scheme = if server_tls.is_some() { "https" } else { "http" };
    println!(
        "TrajectDB v{} Distributed Coordinator listening on {scheme}://{} ({count} initial shards, multi_raft_shards={multi_raft_shard_count}, workers={workers}, raft={}, spill_tde={spill_tde_enabled})",
        env!("CARGO_PKG_VERSION"),
        handle.addr,
        raft_node.is_some()
    );
    if let Some(ref ha) = handle.health_addr {
        println!("  Health/Metrics probe port: http://{ha}/readyz");
    }
    let ch_tcp_handle = if let Some(ref ch_addr) = ch_tcp_bind {
        let ch_cfg = ClickHouseTcpConfig::new(ch_addr)
            .with_tls_config(server_tls.as_ref().map(|t| Arc::clone(&t.inner)));
        let ch = spawn_clickhouse_tcp_server_with_handler(handle.clickhouse_tcp_handler(), ch_cfg)?;
        println!(
            "  ClickHouse Native TCP protocol listening on {} (tls={})",
            ch.addr(),
            server_tls.is_some()
        );
        Some(ch)
    } else {
        None
    };

    while !SIGNAL_STOP.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(100));
    }

    eprintln!("[trajectdb-coord] signal received — draining ({drain_secs}s)...");
    handle.begin_drain();
    if drain_secs > 0 {
        thread::sleep(Duration::from_secs(drain_secs));
    }
    if let Some(ch) = ch_tcp_handle {
        ch.stop();
    }
    handle.stop();
    if let Some(rn) = raft_node {
        rn.stop();
    }
    eprintln!("[trajectdb-coord] shutdown complete.");
    Ok(())
}

fn cmd_raft(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--id",
            "--bind",
            "--peers",
            "--data",
            "--health-bind",
            "--topology-bind",
            "--tls-cert",
            "--tls-key",
            "--tls-client-ca",
            "--peer-ca",
            "--peer-client-cert",
            "--peer-client-key",
            "--tls-sni",
            "--peer-identities",
        ],
        &["--allow-insecure-bind", "--verify-peer-identity"],
    )?;
    if !parsed.positionals.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "unexpected positional arguments to 'raft': {:?}",
            parsed.positionals
        )));
    }
    let id = parsed
        .val_or_env("--id", "TRAJECTDB_RAFT_ID")
        .and_then(|s| s.parse::<u64>().ok())
        .or_else(|| {
            // Auto-derive ordinal from K8s StatefulSet POD_NAME (e.g. `trajectdb-raft-0` -> id 1)
            env::var("POD_NAME")
                .ok()
                .and_then(|p| p.rsplit_once('-').and_then(|(_, n)| n.parse::<u64>().ok()))
                .map(|ord| ord + 1)
        })
        .ok_or_else(|| {
            DbError::InvalidArgument("raft requires --id <u64> (or POD_NAME ordinal)".into())
        })?;
    let bind = parsed
        .val_or_env("--bind", "TRAJECTDB_RAFT_BIND")
        .unwrap_or_else(|| "0.0.0.0:7000".into());
    let peers_spec = parsed
        .val_or_env("--peers", "TRAJECTDB_RAFT_PEERS")
        .unwrap_or_default();
    let data_dir = parsed
        .val_or_env("--data", "TRAJECTDB_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./trajectdb_raft"));
    let allow_insecure = parsed.bool_or_env("--allow-insecure-bind", "TRAJECTDB_ALLOW_INSECURE_BIND");

    let tls_srv = load_server_tls(&parsed)?;
    let tls_cli = load_client_tls_from_flags(
        parsed.val_or_env("--peer-ca", "TRAJECTDB_PEER_CA"),
        parsed.val_or_env("--peer-client-cert", "TRAJECTDB_PEER_CLIENT_CERT"),
        parsed.val_or_env("--peer-client-key", "TRAJECTDB_PEER_CLIENT_KEY"),
    )?;
    let has_client_ca = parsed
        .val_or_env("--tls-client-ca", "TRAJECTDB_TLS_CLIENT_CA")
        .is_some();
    if !is_loopback_bind(&bind) && (tls_srv.is_none() || !has_client_ca) && !allow_insecure {
        return Err(DbError::InvalidArgument(
            "raft refusing non-loopback bind without mutual TLS (--tls-cert, --tls-key, AND --tls-client-ca); pass --allow-insecure-bind for isolated dev".into(),
        ));
    }

    let peers = parse_raft_peers(&peers_spec, id)?;
    let mut cfg = RaftNetConfig::new(id, &bind, peers);
    cfg.persist_dir = Some(data_dir);
    cfg.tls_server = tls_srv.clone();
    cfg.tls_client = tls_cli;
    if let Some(sni) = parsed.val_or_env("--tls-sni", "TRAJECTDB_RAFT_SNI") {
        cfg.tls_server_name = sni;
    }
    cfg.verify_peer_identity =
        parsed.bool_or_env("--verify-peer-identity", "TRAJECTDB_RAFT_VERIFY_PEER_IDENTITY");
    if let Some(pid_spec) = parsed.val_or_env("--peer-identities", "TRAJECTDB_RAFT_PEER_IDENTITIES")
    {
        for part in pid_spec.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            if let Some((id_s, san)) = p.split_once('=')
                && let Ok(pid) = id_s.trim().parse::<u64>()
                && !san.trim().is_empty()
            {
                cfg.peer_cert_identities.insert(pid, san.trim().to_string());
            }
        }
    }

    install_signal_handlers();
    let node = NetworkedRaftNode::spawn(cfg)?;
    let health_shutdown = Arc::new(AtomicBool::new(false));
    let n_topo_shared = node.clone();
    let topology_fn: Arc<dyn Fn() -> std::result::Result<String, String> + Send + Sync> =
        Arc::new(move || {
            let cat = n_topo_shared
                .catalog_quorum_checked()
                .map_err(|e| e.to_string())?;
            let mut shards_map = BTreeMap::new();
            for (sid, eps) in &cat.shards {
                shards_map.insert(
                    sid.to_string(),
                    JsonValue::Array(eps.iter().cloned().map(JsonValue::String).collect()),
                );
            }
            let mut root = BTreeMap::new();
            root.insert("epoch".into(), JsonValue::Int(cat.epoch as i64));
            root.insert("shards".into(), JsonValue::Object(shards_map));
            Ok(JsonValue::Object(root).to_canonical_string())
        });
    let health_join = if let Some(hb) = parsed.val_or_env("--health-bind", "TRAJECTDB_HEALTH_BIND") {
        let n_ready = node.clone();
        // NEVER expose `/topology` over plaintext HTTP when TLS is active!
        let plain_topo = if tls_srv.is_none() {
            Some(topology_fn.clone())
        } else {
            None
        };
        Some(spawn_simple_health_server(
            &hb,
            "raft",
            Arc::new(move || {
                if n_ready.has_fresh_quorum() {
                    let st = n_ready.status().map_err(|e| e.to_string())?;
                    Ok(format!(
                        r#"{{"node_id":{},"term":{},"commit_index":{}}}"#,
                        st.node_id, st.current_term, st.commit_index
                    ))
                } else {
                    Err("raft node has no fresh quorum lease".into())
                }
            }),
            plain_topo,
            health_shutdown.clone(),
        )?)
    } else {
        None
    };
    let topo_join = if let Some(tb) =
        parsed.val_or_env("--topology-bind", "TRAJECTDB_TOPOLOGY_BIND")
    {
        if let Some(ref srv_tls) = tls_srv {
            Some(spawn_tls_topology_server(
                &tb,
                srv_tls.clone(),
                topology_fn.clone(),
                health_shutdown.clone(),
            )?)
        } else {
            Some(spawn_simple_health_server(
                &tb,
                "raft-topology",
                Arc::new(|| Ok(r#"{"status":"ok"}"#.into())),
                Some(topology_fn.clone()),
                health_shutdown.clone(),
            )?)
        }
    } else {
        None
    };

    println!(
        "TrajectDB v{} Raft Control-Plane node {id} listening on {bind} (mtls={})",
        env!("CARGO_PKG_VERSION"),
        tls_srv.is_some()
    );

    while !SIGNAL_STOP.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(100));
    }
    health_shutdown.store(true, Ordering::Release);
    if let Some(j) = health_join {
        let _ = j.join();
    }
    if let Some(j) = topo_join {
        let _ = j.join();
    }
    node.stop();
    eprintln!("[trajectdb-raft] node {id} stopped cleanly.");
    Ok(())
}

fn cmd_compactor(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--worker-id",
            "--object-store",
            "--object-store-prefix",
            "--object-store-prefixes",
            "--s3-endpoint",
            "--s3-bucket",
            "--s3-region",
            "--s3-access-key-env",
            "--s3-secret-key-env",
            "--s3-session-token-env",
            "--s3-creds-file",
            "--s3-ca-cert",
            "--gcs-endpoint",
            "--gcs-ca-cert",
            "--gcs-access-token",
            "--scratch-dir",
            "--kms-key-file",
            "--kms-key-env",
            "--interval-secs",
            "--gc-grace-secs",
            "--keep-manifests",
            "--max-segments",
            "--max-rows",
            "--health-bind",
        ],
        &["--once", "--gcs-use-gcloud-auth"],
    )?;
    if !parsed.positionals.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "unexpected positional arguments to 'compactor': {:?}",
            parsed.positionals
        )));
    }
    let (store, default_prefix) = build_object_store(&parsed)?.ok_or_else(|| {
        DbError::InvalidArgument(
            "compactor requires --object-store (gs://..., s3://..., or file:///...) or --s3-bucket"
                .into(),
        )
    })?;
    let prefixes = resolve_object_store_prefixes(&parsed, default_prefix);
    let worker_id = parsed
        .val_or_env("--worker-id", "TRAJECTDB_WORKER_ID")
        .or_else(|| env::var("POD_NAME").ok().filter(|s| !s.trim().is_empty()))
        .or_else(|| env::var("HOSTNAME").ok().filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| "compactor-0".into());
    let scratch_dir = parsed
        .val_or_env("--scratch-dir", "TRAJECTDB_SCRATCH_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| env::temp_dir().join(format!("trajectdb_compactor_{worker_id}")));
    fs::create_dir_all(&scratch_dir)?;

    let keyring = load_keyring(&parsed)?;
    let interval_secs = parsed
        .val_or_env("--interval-secs", "TRAJECTDB_COMPACT_INTERVAL_SECS")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(30);
    let gc_grace_secs = parsed
        .val_or_env("--gc-grace-secs", "TRAJECTDB_GC_GRACE_SECS")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(3600);
    let keep_manifests = parsed
        .val_or_env("--keep-manifests", "TRAJECTDB_KEEP_MANIFESTS")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(32);
    let max_segments = parsed
        .val("--max-segments")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(16);
    let max_rows = parsed
        .val("--max-rows")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(250_000);

    let mut compactors = Vec::with_capacity(prefixes.len());
    for (idx, pfx) in prefixes.iter().enumerate() {
        let pfx_scratch = scratch_dir.join(format!("p_{idx}"));
        fs::create_dir_all(&pfx_scratch)?;
        let c = StatelessCompactor::new_with_keyring(
            format!("{worker_id}-{idx}"),
            store.clone(),
            pfx.clone(),
            pfx_scratch,
            keyring.clone(),
        )?;
        compactors.push((pfx.clone(), c));
    }

    if parsed.bools.contains("--once") {
        for (pfx, compactor) in &compactors {
            let rep = compactor.compact_once(max_segments, max_rows)?;
            let deleted = compactor.gc_retired_segments(gc_grace_secs.saturating_mul(1_000_000_000))?;
            let pruned = compactor
                .catalog()
                .prune_manifests(keep_manifests, gc_grace_secs.saturating_mul(1_000_000_000))?;
            println!(
                "Compactor '{worker_id}' prefix='{pfx}' cycle complete: epoch={:?}, merged_segments={}, rows={}, gc_deleted={}, manifests_pruned={}",
                rep.new_epoch,
                rep.input_segments,
                rep.compacted_rows,
                deleted.len(),
                pruned
            );
        }
        return Ok(());
    }

    install_signal_handlers();
    let health_shutdown = Arc::new(AtomicBool::new(false));
    let health_join = if let Some(hb) = parsed.val_or_env("--health-bind", "TRAJECTDB_HEALTH_BIND") {
        Some(spawn_simple_health_server(
            &hb,
            "compactor",
            Arc::new(|| Ok(r#"{"active":true}"#.into())),
            None,
            health_shutdown.clone(),
        )?)
    } else {
        None
    };

    let mut daemons = Vec::with_capacity(compactors.len());
    for (_, compactor) in compactors {
        daemons.push(Arc::new(compactor).spawn_daemon(
            Duration::from_secs(interval_secs.max(1)),
            gc_grace_secs.saturating_mul(1_000_000_000),
            keep_manifests,
            max_segments,
            max_rows,
        ));
    }
    println!(
        "TrajectDB v{} Stateless Compactor '{worker_id}' running (prefixes={:?}, interval={interval_secs}s, gc_grace={gc_grace_secs}s, keep_manifests={keep_manifests})",
        env!("CARGO_PKG_VERSION"),
        prefixes
    );

    while !SIGNAL_STOP.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(100));
    }
    health_shutdown.store(true, Ordering::Release);
    if let Some(j) = health_join {
        let _ = j.join();
    }
    for d in &daemons {
        d.stop();
    }
    for d in daemons {
        d.join();
    }
    eprintln!("[trajectdb-compactor] '{worker_id}' stopped cleanly.");
    Ok(())
}

fn cmd_gc(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--object-store",
            "--object-store-prefix",
            "--object-store-prefixes",
            "--s3-endpoint",
            "--s3-bucket",
            "--s3-region",
            "--s3-access-key-env",
            "--s3-secret-key-env",
            "--s3-session-token-env",
            "--s3-creds-file",
            "--s3-ca-cert",
            "--gcs-endpoint",
            "--gcs-ca-cert",
            "--gcs-access-token",
            "--gc-grace-secs",
            "--keep-manifests",
        ],
        &["--gcs-use-gcloud-auth"],
    )?;
    if !parsed.positionals.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "unexpected positional arguments to 'gc': {:?}",
            parsed.positionals
        )));
    }
    let (store, default_prefix) = build_object_store(&parsed)?.ok_or_else(|| {
        DbError::InvalidArgument(
            "gc requires --object-store (gs://..., s3://..., or file:///...) or --s3-bucket".into(),
        )
    })?;
    let prefixes = resolve_object_store_prefixes(&parsed, default_prefix);
    let gc_grace_secs = parsed
        .val_or_env("--gc-grace-secs", "TRAJECTDB_GC_GRACE_SECS")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(3600);
    let keep_manifests = parsed
        .val_or_env("--keep-manifests", "TRAJECTDB_KEEP_MANIFESTS")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(32);

    let mut total_deleted = 0usize;
    let mut total_pruned = 0usize;
    for (idx, prefix) in prefixes.iter().enumerate() {
        let scratch = env::temp_dir().join(format!("trajectdb_gc_scratch_{idx}"));
        let compactor =
            StatelessCompactor::new("gc-job", store.clone(), prefix.clone(), scratch, None)?;
        let deleted = compactor.gc_retired_segments(gc_grace_secs.saturating_mul(1_000_000_000))?;
        let catalog = ManifestCatalog::new(store.clone(), prefix.clone());
        let pruned =
            catalog.prune_manifests(keep_manifests, gc_grace_secs.saturating_mul(1_000_000_000))?;
        total_deleted += deleted.len();
        total_pruned += pruned;
        println!(
            "TrajectDB GC prefix='{prefix}': retired_segments_deleted={}, old_manifests_pruned={}",
            deleted.len(),
            pruned
        );
    }
    println!(
        "TrajectDB GC complete ({} prefixes): retired_segments_deleted={total_deleted}, old_manifests_pruned={total_pruned}",
        prefixes.len()
    );
    Ok(())
}

/// Native HTTP/HTTPS request helper for `healthcheck` and `flush` (eliminates bash `/dev/tcp`!).
#[allow(clippy::too_many_arguments)]
fn cli_http_request(
    url: &str,
    method: &str,
    body: &[u8],
    ca_cert: Option<String>,
    client_cert: Option<String>,
    client_key: Option<String>,
    api_key: Option<String>,
    timeout_secs: u64,
) -> Result<(u16, String)> {
    let (use_tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(DbError::InvalidArgument(format!(
            "URL must start with http:// or https://, got '{url}'"
        )));
    };
    let (host_port, path) = match rest.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (rest, "/".into()),
    };
    let resolve_addr = if host_port.starts_with('[') {
        if host_port.contains("]:") {
            host_port.to_string()
        } else {
            format!("{host_port}:{}", if use_tls { 443 } else { 80 })
        }
    } else if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:{}", if use_tls { 443 } else { 80 })
    };
    let timeout = Duration::from_secs(timeout_secs.max(1));
    let addrs: Vec<_> = resolve_addr
        .to_socket_addrs()
        .map_err(|e| DbError::Http(format!("resolve '{resolve_addr}': {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(DbError::Http(format!(
            "no addresses resolved for '{host_port}'"
        )));
    }
    let mut tcp_opt = None;
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                tcp_opt = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let tcp = tcp_opt.ok_or_else(|| {
        DbError::Io(last_err.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::TimedOut, "connect_timeout failed")
        }))
    })?;
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));
    let mut stream = if use_tls {
        let tls = TlsClientConfig::from_pem_files(
            ca_cert.as_deref().map(Path::new),
            client_cert.as_deref().map(Path::new),
            client_key.as_deref().map(Path::new),
        )?;
        let sni = if let Some(rest_v6) = host_port.strip_prefix('[') {
            rest_v6.split(']').next().unwrap_or("localhost")
        } else {
            host_port.rsplit_once(':').map(|(h, _)| h).unwrap_or(host_port)
        };
        tls.connect(sni, tcp)?
    } else {
        MaybeTlsStream::Plain(tcp)
    };
    let clean_api_key = match api_key {
        Some(k) => {
            let trimmed = k.trim().to_string();
            if trimmed.contains('\r') || trimmed.contains('\n') {
                return Err(DbError::InvalidArgument(
                    "API key must not contain CR/LF newline characters".into(),
                ));
            }
            if trimmed.is_empty() { None } else { Some(trimmed) }
        }
        None => None,
    };
    let auth_hdr = clean_api_key
        .as_ref()
        .map(|k| format!("Authorization: Bearer {k}\r\n"))
        .unwrap_or_default();
    let ct_hdr = if body.is_empty() {
        ""
    } else {
        "Content-Type: application/json\r\n"
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\n{auth_hdr}{ct_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(req.as_bytes()).map_err(|e| {
        DbError::Http(redact_secret(
            &format!("HTTP write error to {}: {e}", redact_url_credentials(url)),
            clean_api_key.as_deref(),
        ))
    })?;
    if !body.is_empty() {
        stream.write_all(body).map_err(|e| {
            DbError::Http(redact_secret(
                &format!("HTTP body write error to {}: {e}", redact_url_credentials(url)),
                clean_api_key.as_deref(),
            ))
        })?;
    }
    stream.flush().map_err(|e| {
        DbError::Http(redact_secret(
            &format!("HTTP flush error to {}: {e}", redact_url_credentials(url)),
            clean_api_key.as_deref(),
        ))
    })?;
    let mut raw = Vec::new();
    let read_res = stream.read_to_end(&mut raw);
    if raw.is_empty()
        && let Err(e) = read_res
    {
        return Err(DbError::Http(redact_secret(
            &format!("HTTP read error from {}: {e}", redact_url_credentials(url)),
            clean_api_key.as_deref(),
        )));
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| {
            let detail = read_res
                .err()
                .map(|e| format!(" ({e})"))
                .unwrap_or_default();
            DbError::Http(redact_secret(
                &format!("malformed HTTP response from {}{detail}", redact_url_credentials(url)),
                clean_api_key.as_deref(),
            ))
        })?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| DbError::Http("missing HTTP status code".into()))?;
    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().ok();
            }
        }
    }
    let raw_body = &raw[split + 4..];
    let body_bytes = if is_chunked {
        decode_http_chunked_body(raw_body)?
    } else {
        if let Some(expected) = content_length
            && raw_body.len() < expected
        {
            return Err(DbError::Http(format!(
                "truncated HTTP response body (received {} of {expected} bytes)",
                raw_body.len()
            )));
        }
        raw_body.to_vec()
    };
    let body_str = String::from_utf8_lossy(&body_bytes).to_string();
    Ok((status, body_str))
}

fn cmd_healthcheck(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--url",
            "--ca-cert",
            "--client-cert",
            "--client-key",
            "--timeout-secs",
        ],
        &[],
    )?;
    let url = parsed
        .val_or_env("--url", "TRAJECTDB_HEALTH_URL")
        .unwrap_or_else(|| "http://127.0.0.1:8081/healthz".into());
    let timeout = parsed
        .val("--timeout-secs")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(3);
    let (status, body) = cli_http_request(
        &url,
        "GET",
        &[],
        parsed.val("--ca-cert"),
        parsed.val("--client-cert"),
        parsed.val("--client-key"),
        None,
        timeout,
    )?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(DbError::Http(format!(
            "healthcheck {url} failed with HTTP {status}: {body}"
        )))
    }
}

fn cmd_flush(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--url",
            "--ca-cert",
            "--client-cert",
            "--client-key",
            "--api-key-file",
            "--timeout-secs",
        ],
        &[],
    )?;
    let url = parsed
        .val_or_env("--url", "TRAJECTDB_FLUSH_URL")
        .unwrap_or_else(|| "http://127.0.0.1:4318/api/v1/admin/flush".into());
    let timeout = parsed
        .val("--timeout-secs")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(30);
    let api_key = if let Some(path) = parsed.val_or_env("--api-key-file", "TRAJECTDB_API_KEYS_FILE") {
        let content = fs::read_to_string(&path)?;
        let entries: Vec<(Option<&str>, &str)> = content
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| match l.split_once(':') {
                Some((r, k)) => (Some(r.trim()), k.trim()),
                None => (None, l),
            })
            .collect();
        entries
            .iter()
            .find(|(r, _)| {
                r.is_some_and(|name| {
                    matches!(
                        name.to_ascii_lowercase().as_str(),
                        "admin" | "superuser" | "root"
                    )
                })
            })
            .or_else(|| entries.first())
            .map(|(_, k)| (*k).to_string())
    } else {
        env::var("TRAJECTDB_API_KEY").ok()
    };
    let (status, body) = cli_http_request(
        &url,
        "POST",
        b"{}",
        parsed.val("--ca-cert"),
        parsed.val("--client-cert"),
        parsed.val("--client-key"),
        api_key,
        timeout,
    )?;
    if (200..300).contains(&status) {
        println!("Flushed cleanly (HTTP {status}): {body}");
        Ok(())
    } else {
        Err(DbError::Http(format!(
            "flush {url} failed with HTTP {status}: {body}"
        )))
    }
}

struct CliHttpOpts {
    ca_cert: Option<String>,
    client_cert: Option<String>,
    client_key: Option<String>,
    api_key: Option<String>,
    timeout_secs: u64,
}

impl CliHttpOpts {
    fn from_parsed(parsed: &ParsedArgs, default_timeout: u64) -> Result<Self> {
        let timeout_secs = parsed
            .val("--timeout-secs")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(default_timeout);
        let api_key = resolve_cli_api_key(parsed)?;
        Ok(Self {
            ca_cert: parsed.val("--ca-cert"),
            client_cert: parsed.val("--client-cert"),
            client_key: parsed.val("--client-key"),
            api_key,
            timeout_secs,
        })
    }

    fn request(&self, base_url: &str, path: &str, method: &str, body: &[u8]) -> Result<(u16, String)> {
        let full = join_http_url(base_url, path);
        let (status, resp_body) = cli_http_request(
            &full,
            method,
            body,
            self.ca_cert.clone(),
            self.client_cert.clone(),
            self.client_key.clone(),
            self.api_key.clone(),
            self.timeout_secs,
        )?;
        let safe_body = if (200..300).contains(&status) {
            resp_body
        } else {
            redact_secret(&resp_body, self.api_key.as_deref())
        };
        Ok((status, safe_body))
    }
}

fn join_http_url(base: &str, path: &str) -> String {
    let b = base.trim().trim_end_matches('/');
    let p = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    format!("{b}{p}")
}

fn resolve_cli_api_key(parsed: &ParsedArgs) -> Result<Option<String>> {
    if let Some(k) = parsed.val("--api-key") {
        let t = k.trim().to_string();
        if !t.is_empty() {
            return Ok(Some(t));
        }
    }
    if let Some(path) = parsed.val_or_env("--api-key-file", "TRAJECTDB_API_KEYS_FILE") {
        let content = fs::read_to_string(&path)?;
        let entries: Vec<(Option<&str>, &str)> = content
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| match l.split_once(':') {
                Some((r, k)) => (Some(r.trim()), k.trim()),
                None => (None, l),
            })
            .collect();
        let chosen = entries
            .iter()
            .find(|(r, _)| {
                r.is_some_and(|name| {
                    matches!(
                        name.to_ascii_lowercase().as_str(),
                        "admin" | "superuser" | "root"
                    )
                })
            })
            .or_else(|| entries.first())
            .map(|(_, k)| (*k).to_string());
        if chosen.is_some() {
            return Ok(chosen);
        }
    }
    Ok(env::var("TRAJECTDB_API_KEY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty()))
}

fn resolve_cli_data_dir(parsed: &ParsedArgs) -> Option<PathBuf> {
    parsed
        .val("--data-dir")
        .or_else(|| parsed.val("--data"))
        .map(PathBuf::from)
}

fn resolve_cli_target_url_or_dir(parsed: &ParsedArgs) -> Result<(Option<String>, PathBuf)> {
    let explicit_url = parsed.val("--url");
    let explicit_dir = resolve_cli_data_dir(parsed);
    if explicit_url.is_some() && explicit_dir.is_some() {
        return Err(DbError::InvalidArgument(
            "specify either --url OR --data-dir/--data, not both".into(),
        ));
    }
    if let Some(u) = explicit_url {
        return Ok((Some(u), PathBuf::new()));
    }
    if let Some(d) = explicit_dir {
        return Ok((None, d));
    }
    if let Ok(env_url) = env::var("TRAJECTDB_URL")
        && !env_url.trim().is_empty()
    {
        return Ok((Some(env_url.trim().to_string()), PathBuf::new()));
    }
    let dir = env::var("TRAJECTDB_DATA_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./trajectdb_data"));
    Ok((None, dir))
}

fn redact_secret(msg: &str, secret: Option<&str>) -> String {
    if let Some(k) = secret.map(str::trim).filter(|s| !s.is_empty())
        && msg.contains(k)
    {
        return msg.replace(k, "[REDACTED]");
    }
    msg.to_string()
}

fn redact_url_credentials(url: &str) -> String {
    if let Some(scheme_end) = url.find("://") {
        let rest = &url[scheme_end + 3..];
        let auth_end = rest.find('/').unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            return format!(
                "{}://[REDACTED]@{}",
                &url[..scheme_end],
                &rest[at_pos + 1..]
            );
        }
    }
    url.to_string()
}

fn decode_http_chunked_body(raw: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(DbError::Http("truncated chunked HTTP response".into()));
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_crlf])
            .map_err(|_| DbError::Http("invalid UTF-8 in chunk size".into()))?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| DbError::Http(format!("invalid HTTP chunk size '{hex_part}'")))?;
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len > raw.len() {
            return Err(DbError::Http(
                "truncated chunked HTTP payload before chunk end".into(),
            ));
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if raw.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }
    Ok(out)
}

fn extract_complete_shell_statements(buf: &mut String) -> Vec<String> {
    let bytes = buf.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut last_semi_end: Option<usize> = None;

    while i < len {
        let b = bytes[i];
        // Line comment `-- ... \n`
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment `/* ... */`
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < len {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                // Still inside unclosed block comment
                break;
            }
            continue;
        }
        // Quoted strings / identifiers: `'...'`, `"..."`, `` `...` ``
        if b == b'\'' || b == b'"' || b == b'`' {
            let quote = b;
            i += 1;
            let mut closed = false;
            while i < len {
                let c = bytes[i];
                if c == b'\\' && quote != b'`' && i + 1 < len {
                    i += 2;
                    continue;
                }
                if c == quote {
                    if i + 1 < len && bytes[i + 1] == quote {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                // Still inside unclosed quoted literal
                break;
            }
            continue;
        }
        if b == b';' {
            last_semi_end = Some(i + 1);
        }
        i += 1;
    }

    let Some(cut) = last_semi_end else {
        return Vec::new();
    };
    let ready = buf[..cut].to_string();
    let remainder = buf[cut..].to_string();
    *buf = if remainder.trim().is_empty() {
        String::new()
    } else {
        remainder
    };
    trajectdb::storage::migrations::split_sql_statements(&ready)
}
struct CliTableResult {
    columns: Vec<String>,
    rows: Vec<Vec<JsonValue>>,
    text_output: Option<String>,
}

fn execute_remote_sql(
    base_url: &str,
    http: &CliHttpOpts,
    sql: &str,
) -> Result<CliTableResult> {
    let mut payload = BTreeMap::new();
    payload.insert("query".into(), JsonValue::String(sql.to_string()));
    let body_bytes = JsonValue::Object(payload)
        .to_canonical_string()
        .into_bytes();
    let (status, body) = http.request(base_url, "/api/v1/query", "POST", &body_bytes)?;
    if !(200..300).contains(&status) {
        let msg = json::parse(&body)
            .ok()
            .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(String::from))
            .unwrap_or(body);
        let safe_msg = redact_secret(&msg, http.api_key.as_deref());
        return Err(DbError::Http(format!("HTTP {status}: {safe_msg}")));
    }
    let parsed = json::parse(&body)?;
    let columns: Vec<String> = parsed
        .get("columns")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let rows: Vec<Vec<JsonValue>> = parsed
        .get("rows")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .map(|r| match r {
                    JsonValue::Array(vals) => vals.clone(),
                    JsonValue::Object(map) => columns
                        .iter()
                        .map(|c| map.get(c).cloned().unwrap_or(JsonValue::Null))
                        .collect(),
                    other => vec![other.clone()],
                })
                .collect()
        })
        .unwrap_or_default();
    let text_output = parsed
        .get("text_output")
        .and_then(|v| v.as_str())
        .map(String::from);
    Ok(CliTableResult {
        columns,
        rows,
        text_output,
    })
}

fn json_cell_to_plain_string(v: &JsonValue) -> String {
    match v {
        JsonValue::Null => "NULL".to_string(),
        JsonValue::Bool(b) => b.to_string(),
        JsonValue::Int(i) => i.to_string(),
        JsonValue::Float(f) => {
            if (f.fract()).abs() < 1e-12 && f.abs() < 1e15 {
                format!("{f:.1}")
            } else {
                format!("{f}")
            }
        }
        JsonValue::String(s) => s.clone(),
        other => other.to_canonical_string(),
    }
}

fn render_ascii_table(columns: &[String], rows: &[Vec<JsonValue>]) -> String {
    if columns.is_empty() {
        return "OK\n".to_string();
    }
    let mut widths: Vec<usize> = columns.iter().map(|c| c.chars().count()).collect();
    let str_rows: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            columns
                .iter()
                .enumerate()
                .map(|(i, _)| {
                    let s = r
                        .get(i)
                        .map(json_cell_to_plain_string)
                        .unwrap_or_default();
                    let char_len = s.chars().count();
                    if char_len > widths[i] {
                        widths[i] = char_len.min(96);
                    }
                    s
                })
                .collect()
        })
        .collect();
    let mut out = String::new();
    let sep: String = widths
        .iter()
        .map(|w| "-".repeat(*w + 2))
        .collect::<Vec<_>>()
        .join("+");
    let border = format!("+{sep}+\n");
    out.push_str(&border);
    out.push('|');
    for (c, w) in columns.iter().zip(widths.iter()) {
        out.push_str(&format!(" {:width$} |", c, width = *w));
    }
    out.push('\n');
    out.push_str(&border);
    for r in &str_rows {
        out.push('|');
        for (cell, w) in r.iter().zip(widths.iter()) {
            let disp: String = if cell.chars().count() > 96 {
                format!("{}...", cell.chars().take(93).collect::<String>())
            } else {
                cell.clone()
            };
            out.push_str(&format!(" {:width$} |", disp, width = *w));
        }
        out.push('\n');
    }
    out.push_str(&border);
    out.push_str(&format!("({} row(s))\n", rows.len()));
    out
}

fn escape_csv_field(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn render_formatted_result(res: &CliTableResult, format: &str) -> Result<String> {
    if res.columns.is_empty()
        && let Some(ref txt) = res.text_output
    {
        if format.eq_ignore_ascii_case("json") {
            let mut m = BTreeMap::new();
            m.insert("text_output".into(), JsonValue::String(txt.clone()));
            return Ok(format!("{}\n", JsonValue::Object(m).to_canonical_string()));
        }
        return Ok(format!("{txt}\n"));
    }
    match format.trim().to_ascii_lowercase().as_str() {
        "table" | "ascii" | "pretty" => Ok(render_ascii_table(&res.columns, &res.rows)),
        "json" => {
            let mut m = BTreeMap::new();
            m.insert(
                "columns".into(),
                JsonValue::Array(res.columns.iter().cloned().map(JsonValue::String).collect()),
            );
            m.insert("row_count".into(), JsonValue::Int(res.rows.len() as i64));
            m.insert(
                "rows".into(),
                JsonValue::Array(
                    res.rows
                        .iter()
                        .map(|r| JsonValue::Array(r.clone()))
                        .collect(),
                ),
            );
            Ok(format!("{}\n", JsonValue::Object(m).to_canonical_string()))
        }
        "tsv" | "tabseparated" => {
            let mut out = String::new();
            if !res.columns.is_empty() {
                out.push_str(&res.columns.join("\t"));
                out.push('\n');
            }
            for r in &res.rows {
                let cells: Vec<String> = r
                    .iter()
                    .map(|v| {
                        json_cell_to_plain_string(v)
                            .replace('\t', " ")
                            .replace('\n', "\\n")
                    })
                    .collect();
                out.push_str(&cells.join("\t"));
                out.push('\n');
            }
            Ok(out)
        }
        "csv" => {
            let mut out = String::new();
            if !res.columns.is_empty() {
                let hdr: Vec<String> = res.columns.iter().map(|c| escape_csv_field(c)).collect();
                out.push_str(&hdr.join(","));
                out.push('\n');
            }
            for r in &res.rows {
                let cells: Vec<String> = r
                    .iter()
                    .map(|v| escape_csv_field(&json_cell_to_plain_string(v)))
                    .collect();
                out.push_str(&cells.join(","));
                out.push('\n');
            }
            Ok(out)
        }
        other => Err(DbError::InvalidArgument(format!(
            "unsupported --format '{other}' (expected table, json, tsv, or csv)"
        ))),
    }
}

fn fetch_remote_migrations(
    base_url: &str,
    http: &CliHttpOpts,
) -> Result<Vec<trajectdb::storage::migrations::MigrationRecord>> {
    let (status, body) = http.request(base_url, "/api/v1/admin/migrations", "GET", &[])?;
    if !(200..300).contains(&status) {
        return Err(DbError::Http(format!(
            "GET /api/v1/admin/migrations failed with HTTP {status}: {body}"
        )));
    }
    let parsed = json::parse(&body)?;
    let mut records = Vec::new();
    if let Some(arr) = parsed.get("migrations").and_then(|v| v.as_array()) {
        for item in arr {
            records.push(trajectdb::storage::migrations::MigrationRecord::from_json(
                item,
            )?);
        }
    }
    Ok(records)
}

fn plan_against_records(
    dir: &Path,
    applied: Vec<trajectdb::storage::migrations::MigrationRecord>,
) -> Result<trajectdb::storage::migrations::MigrationPlan> {
    let discovered = trajectdb::storage::migrations::discover_migrations(dir)?;
    let applied_map: BTreeMap<String, trajectdb::storage::migrations::MigrationRecord> = applied
        .iter()
        .cloned()
        .map(|r| (r.version.clone(), r))
        .collect();
    let mut pending = Vec::new();
    let mut drifted = Vec::new();
    for mig in discovered {
        if let Some(rec) = applied_map.get(&mig.version) {
            if rec.checksum != mig.checksum {
                drifted.push(trajectdb::storage::migrations::MigrationDrift {
                    version: mig.version,
                    name: mig.name,
                    expected_checksum: rec.checksum.clone(),
                    actual_checksum: mig.checksum,
                });
            }
        } else {
            pending.push(mig);
        }
    }
    Ok(trajectdb::storage::migrations::MigrationPlan {
        applied,
        pending,
        drifted,
    })
}

fn short_checksum(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn print_migrate_help() {
    println!(
        "USAGE:\n\
           trajectdb migrate <plan|up|status|validate> --dir <DIR> [--url <URL> | --data-dir <DIR>]\n\
                             [--api-key <KEY>] [--api-key-file <PATH>] [--ca-cert <PEM>]\n\
                             [--client-cert <PEM> --client-key <PEM>] [--timeout-secs <N>] [--json]\n\n\
         SUBCOMMANDS:\n\
           plan      Dry-run: show applied, pending, and drifted migrations without executing\n\
           up        Validate checksums and apply all pending .sql migrations in order\n\
           status    Display status table for every discovered and applied migration\n\
           validate  Verify BLAKE3 checksums of all applied migrations (exits non-zero on drift)"
    );
}

fn cmd_migrate(args: &[String]) -> Result<()> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_migrate_help();
        return Ok(());
    }
    let sub = args[0].as_str();
    let parsed = ParsedArgs::parse(
        &args[1..],
        &[
            "--dir",
            "--url",
            "--data-dir",
            "--data",
            "--api-key",
            "--api-key-file",
            "--ca-cert",
            "--client-cert",
            "--client-key",
            "--timeout-secs",
        ],
        &["--json", "--help", "-h"],
    )?;
    if parsed.bools.contains("--help") || parsed.bools.contains("-h") {
        print_migrate_help();
        return Ok(());
    }
    let dir_str = parsed
        .val("--dir")
        .or_else(|| parsed.positionals.first().cloned())
        .ok_or_else(|| DbError::InvalidArgument("migrate requires --dir <migrations-dir>".into()))?;
    let dir = PathBuf::from(&dir_str);
    let (url_opt, data_dir) = resolve_cli_target_url_or_dir(&parsed)?;
    let http = CliHttpOpts::from_parsed(&parsed, 120)?;
    let as_json = parsed.bools.contains("--json");

    match sub {
        "plan" => {
            let plan = if let Some(ref url) = url_opt {
                let applied = fetch_remote_migrations(url, &http)?;
                plan_against_records(&dir, applied)?
            } else {
                let _lock = trajectdb::storage::backup::DataDirLock::acquire(&data_dir)?;
                let store = trajectdb::storage::migrations::MigrationStore::open(&data_dir)?;
                store.plan(&dir)?
            };
            if as_json {
                let mut m = BTreeMap::new();
                m.insert(
                    "applied".into(),
                    JsonValue::Array(plan.applied.iter().map(|r| r.to_json()).collect()),
                );
                m.insert(
                    "pending".into(),
                    JsonValue::Array(plan.pending.iter().map(|p| p.to_json()).collect()),
                );
                m.insert(
                    "drifted".into(),
                    JsonValue::Array(plan.drifted.iter().map(|d| d.to_json()).collect()),
                );
                println!("{}", JsonValue::Object(m).to_canonical_string());
            } else {
                println!(
                    "Migration Plan (dir: {}): applied={}, pending={}, drifted={}",
                    dir.display(),
                    plan.applied.len(),
                    plan.pending.len(),
                    plan.drifted.len()
                );
                if !plan.pending.is_empty() {
                    println!("Pending migrations:");
                    for p in &plan.pending {
                        let stmts = trajectdb::storage::migrations::split_sql_statements(&p.sql);
                        println!(
                            "  [PENDING] {} ({} statement(s), blake3:{}..)",
                            p.version,
                            stmts.len(),
                            short_checksum(&p.checksum, 12)
                        );
                    }
                }
                if !plan.drifted.is_empty() {
                    println!("DRIFTED migrations:");
                    for d in &plan.drifted {
                        println!(
                            "  [DRIFT]   {} expected={}.. actual={}..",
                            d.version,
                            short_checksum(&d.expected_checksum, 12),
                            short_checksum(&d.actual_checksum, 12)
                        );
                    }
                }
            }
            Ok(())
        }
        "status" => {
            let plan = if let Some(ref url) = url_opt {
                let applied = fetch_remote_migrations(url, &http)?;
                plan_against_records(&dir, applied)?
            } else {
                let _lock = trajectdb::storage::backup::DataDirLock::acquire(&data_dir)?;
                let store = trajectdb::storage::migrations::MigrationStore::open(&data_dir)?;
                store.plan(&dir)?
            };
            if as_json {
                let mut m = BTreeMap::new();
                m.insert("applied_count".into(), JsonValue::Int(plan.applied.len() as i64));
                m.insert("pending_count".into(), JsonValue::Int(plan.pending.len() as i64));
                m.insert("drifted_count".into(), JsonValue::Int(plan.drifted.len() as i64));
                m.insert(
                    "applied".into(),
                    JsonValue::Array(plan.applied.iter().map(|r| r.to_json()).collect()),
                );
                m.insert(
                    "pending".into(),
                    JsonValue::Array(plan.pending.iter().map(|p| p.to_json()).collect()),
                );
                m.insert(
                    "drifted".into(),
                    JsonValue::Array(plan.drifted.iter().map(|d| d.to_json()).collect()),
                );
                println!("{}", JsonValue::Object(m).to_canonical_string());
            } else {
                let drifted_set: HashSet<&str> =
                    plan.drifted.iter().map(|d| d.version.as_str()).collect();
                let mut rows = Vec::new();
                for r in &plan.applied {
                    let st = if drifted_set.contains(r.version.as_str()) {
                        "DRIFTED"
                    } else {
                        "APPLIED"
                    };
                    rows.push(vec![
                        JsonValue::String(r.version.clone()),
                        JsonValue::String(st.to_string()),
                        JsonValue::Int(r.statements_count as i64),
                        JsonValue::Int(r.execution_ms as i64),
                        JsonValue::String(short_checksum(&r.checksum, 12)),
                    ]);
                }
                for p in &plan.pending {
                    rows.push(vec![
                        JsonValue::String(p.version.clone()),
                        JsonValue::String("PENDING".to_string()),
                        JsonValue::Int(
                            trajectdb::storage::migrations::split_sql_statements(&p.sql).len()
                                as i64,
                        ),
                        JsonValue::Int(0),
                        JsonValue::String(short_checksum(&p.checksum, 12)),
                    ]);
                }
                let cols = vec![
                    "version".to_string(),
                    "status".to_string(),
                    "statements".to_string(),
                    "execution_ms".to_string(),
                    "checksum".to_string(),
                ];
                print!("{}", render_ascii_table(&cols, &rows));
            }
            Ok(())
        }
        "validate" => {
            let plan = if let Some(ref url) = url_opt {
                let applied = fetch_remote_migrations(url, &http)?;
                plan_against_records(&dir, applied)?
            } else {
                let _lock = trajectdb::storage::backup::DataDirLock::acquire(&data_dir)?;
                let store = trajectdb::storage::migrations::MigrationStore::open(&data_dir)?;
                store.plan(&dir)?
            };
            if !plan.drifted.is_empty() {
                let mut msgs = Vec::new();
                for d in &plan.drifted {
                    msgs.push(format!(
                        "{}: expected {} != actual {}",
                        d.version,
                        short_checksum(&d.expected_checksum, 16),
                        short_checksum(&d.actual_checksum, 16)
                    ));
                }
                return Err(DbError::Corruption(format!(
                    "migration validation FAILED ({} drifted): {}",
                    plan.drifted.len(),
                    msgs.join("; ")
                )));
            }
            println!(
                "VALID: {} applied migration(s) verified cleanly (0 drifted, {} pending).",
                plan.applied.len(),
                plan.pending.len()
            );
            Ok(())
        }
        "up" => {
            if let Some(ref url) = url_opt {
                let applied = fetch_remote_migrations(url, &http)?;
                let plan = plan_against_records(&dir, applied)?;
                if !plan.drifted.is_empty() {
                    return Err(DbError::Corruption(format!(
                        "refusing to apply migrations: {} applied file(s) drifted ({})",
                        plan.drifted.len(),
                        plan.drifted
                            .iter()
                            .map(|d| d.version.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )));
                }
                if plan.pending.is_empty() {
                    println!(
                        "Up to date: 0 pending migrations ({} already applied).",
                        plan.applied.len()
                    );
                    return Ok(());
                }
                let mut applied_count = 0usize;
                for mig in plan.pending {
                    let mut body_map = BTreeMap::new();
                    body_map.insert("version".into(), JsonValue::String(mig.version.clone()));
                    body_map.insert("name".into(), JsonValue::String(mig.name.clone()));
                    body_map.insert("checksum".into(), JsonValue::String(mig.checksum.clone()));
                    body_map.insert("sql".into(), JsonValue::String(mig.sql.clone()));
                    let bytes = JsonValue::Object(body_map)
                        .to_canonical_string()
                        .into_bytes();
                    let (status, resp_body) = http.request(
                        url,
                        "/api/v1/admin/migrations/record",
                        "POST",
                        &bytes,
                    )?;
                    if !(200..300).contains(&status) {
                        return Err(DbError::Http(format!(
                            "migration '{}' failed with HTTP {status}: {resp_body}",
                            mig.version
                        )));
                    }
                    applied_count += 1;
                    println!(
                        "  [APPLIED] {} (blake3:{}..)",
                        mig.version,
                        short_checksum(&mig.checksum, 12)
                    );
                }
                println!("Applied {applied_count} migration(s) cleanly against {url}.");
                Ok(())
            } else {
                let db = TrajectDb::open_path(&data_dir)?;
                let applied_now = db.apply_migrations_dir(&dir, None)?;
                db.flush()?;
                if applied_now.is_empty() {
                    let total = db.migrations().list_applied()?.len();
                    println!("Up to date: 0 pending migrations ({total} already applied).");
                } else {
                    for r in &applied_now {
                        println!(
                            "  [APPLIED] {} ({} statement(s), {}ms)",
                            r.version, r.statements_count, r.execution_ms
                        );
                    }
                    println!(
                        "Applied {} migration(s) cleanly to {}.",
                        applied_now.len(),
                        data_dir.display()
                    );
                }
                Ok(())
            }
        }
        other => {
            print_migrate_help();
            Err(DbError::InvalidArgument(format!(
                "unknown migrate subcommand '{other}' (expected plan, up, status, or validate)"
            )))
        }
    }
}

fn cmd_backup(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--data-dir",
            "--data",
            "--url",
            "--out",
            "--api-key",
            "--api-key-file",
            "--ca-cert",
            "--client-cert",
            "--client-key",
            "--timeout-secs",
        ],
        &["--help", "-h"],
    )?;
    if parsed.bools.contains("--help") || parsed.bools.contains("-h") {
        println!(
            "USAGE:\n\
               trajectdb backup --data-dir <SRC> --out <DST>\n\
               trajectdb backup --url <URL> --out <DST> [--api-key <KEY>]"
        );
        return Ok(());
    }
    let out = parsed
        .val("--out")
        .ok_or_else(|| DbError::InvalidArgument("backup requires --out <dst-dir>".into()))?;
    let (url_opt, data_dir) = resolve_cli_target_url_or_dir(&parsed)?;
    if let Some(url) = url_opt {
        let http = CliHttpOpts::from_parsed(&parsed, 300)?;
        let mut req = BTreeMap::new();
        req.insert("out".into(), JsonValue::String(out.clone()));
        let body_bytes = JsonValue::Object(req).to_canonical_string().into_bytes();
        let (status, resp) = http.request(&url, "/api/v1/admin/backup", "POST", &body_bytes)?;
        if !(200..300).contains(&status) {
            return Err(DbError::Http(format!(
                "remote backup failed with HTTP {status}: {resp}"
            )));
        }
        println!("Backup completed cleanly: {resp}");
        Ok(())
    } else {
        let db = TrajectDb::open_path(&data_dir)?;
        let rep = db.backup_to(&out)?;
        println!(
            "Backup completed cleanly: dir={} files={} bytes={}",
            rep.backup_dir, rep.files_copied, rep.total_bytes
        );
        Ok(())
    }
}

fn cmd_restore(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(args, &["--backup", "--data-dir", "--data"], &["--help", "-h"])?;
    if parsed.bools.contains("--help") || parsed.bools.contains("-h") {
        println!("USAGE:\n  trajectdb restore --backup <SRC> --data-dir <DST>");
        return Ok(());
    }
    let backup = parsed
        .val("--backup")
        .ok_or_else(|| DbError::InvalidArgument("restore requires --backup <src-dir>".into()))?;
    let dst = resolve_cli_data_dir(&parsed).ok_or_else(|| {
        DbError::InvalidArgument("restore requires --data-dir <dst-dir>".into())
    })?;
    let rep = TrajectDb::restore_from_backup(&backup, &dst)?;
    println!(
        "Restore completed cleanly: backup={} -> data_dir={} (files={}, bytes={})",
        rep.backup_dir,
        dst.display(),
        rep.files_copied,
        rep.total_bytes
    );
    Ok(())
}

fn cmd_verify_backup(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(args, &["--backup"], &["--help", "-h"])?;
    if parsed.bools.contains("--help") || parsed.bools.contains("-h") {
        println!("USAGE:\n  trajectdb verify-backup --backup <DIR>");
        return Ok(());
    }
    let backup = parsed
        .val("--backup")
        .or_else(|| parsed.positionals.first().cloned())
        .ok_or_else(|| {
            DbError::InvalidArgument("verify-backup requires --backup <dir>".into())
        })?;
    let rep = TrajectDb::verify_backup(&backup)?;
    println!(
        "Backup VERIFIED (BLAKE3-256 OK): dir={} files={} bytes={}",
        rep.backup_dir, rep.files_copied, rep.total_bytes
    );
    Ok(())
}

fn cmd_doctor(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--url",
            "--data-dir",
            "--data",
            "--api-key",
            "--api-key-file",
            "--ca-cert",
            "--client-cert",
            "--client-key",
            "--timeout-secs",
        ],
        &["--json", "--help", "-h"],
    )?;
    if parsed.bools.contains("--help") || parsed.bools.contains("-h") {
        println!(
            "USAGE:\n\
               trajectdb doctor [--url <URL> | --data-dir <DIR>] [--api-key <KEY>] [--json]"
        );
        return Ok(());
    }
    let (url_opt, data_dir) = resolve_cli_target_url_or_dir(&parsed)?;
    let report: JsonValue = if let Some(url) = url_opt {
        let http = CliHttpOpts::from_parsed(&parsed, 60)?;
        let (status, body) = http.request(&url, "/api/v1/admin/doctor", "GET", &[])?;
        if !(200..300).contains(&status) {
            return Err(DbError::Http(format!(
                "GET /api/v1/admin/doctor failed with HTTP {status}: {body}"
            )));
        }
        json::parse(&body)?
    } else {
        let db = TrajectDb::open_path(&data_dir)?;
        db.doctor_report()
    };

    let healthy = report
        .get("healthy")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if parsed.bools.contains("--json") {
        println!("{}", report.to_canonical_string());
    } else {
        let ver = report
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let status = report
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let uptime = report
            .get("uptime_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let disk = report
            .get("disk_usage_bytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let migs = report
            .get("migrations")
            .and_then(|m| m.get("applied_count"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let custom_tables = report
            .get("tables")
            .and_then(|t| t.get("custom_tables_count"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let total_parts = report
            .get("parts")
            .and_then(|p| p.get("total_parts_count"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let all_checks = report
            .get("checks")
            .and_then(|c| c.get("all_passed"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let spans_total = report
            .get("stats")
            .and_then(|s| s.get("total_spans"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        println!("=== TrajectDB Doctor Diagnostic Report ===");
        println!("Version:            {ver}");
        println!("Status:             {} (healthy={healthy})", status.to_uppercase());
        println!("Uptime:             {uptime}s");
        println!("Total spans:        {spans_total}");
        println!("Custom tables:      {custom_tables}");
        println!("Total parts:        {total_parts}");
        println!("Applied migrations: {migs}");
        println!("Integrity checks:   {}", if all_checks { "ALL PASSED" } else { "FAILED" });
        println!("Disk usage:         {disk} bytes");
        println!("Report JSON:        {}", report.to_canonical_string());
    }
    if !healthy {
        return Err(DbError::Corruption(
            "doctor reported unhealthy storage integrity checks".into(),
        ));
    }
    Ok(())
}

fn cmd_verify_compliance(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--url",
            "--api-key",
            "--api-key-file",
            "--public-key",
            "--ca-cert",
            "--client-cert",
            "--client-key",
            "--timeout-secs",
        ],
        &["--json", "--fetch-attestation-key", "--help", "-h"],
    )?;
    if parsed.bools.contains("--help") || parsed.bools.contains("-h") {
        println!(
            "USAGE:\n\
               trajectdb verify-compliance --url <http://...> [--api-key <KEY>] [--api-key-file <PATH>]\n\
                                           [--public-key <FILE_OR_JSON>] [--fetch-attestation-key]\n\
                                           [--ca-cert <PEM>] [--client-cert <PEM> --client-key <PEM>]\n\
                                           [--timeout-secs N] [--json]"
        );
        return Ok(());
    }
    let url = parsed
        .val_or_env("--url", "TRAJECTDB_URL")
        .ok_or_else(|| {
            DbError::InvalidArgument(
                "verify-compliance requires --url <http://host:port> (or TRAJECTDB_URL)".into(),
            )
        })?;
    let http = CliHttpOpts::from_parsed(&parsed, 30)?;
    let trimmed_url = url.trim_end_matches('/');
    let base_url = trimmed_url
        .strip_suffix("/api/v1/security/compliance-report")
        .unwrap_or(trimmed_url);
    let (status, body) = if trimmed_url.ends_with("/api/v1/security/compliance-report") {
        cli_http_request(
            trimmed_url,
            "GET",
            &[],
            http.ca_cert.clone(),
            http.client_cert.clone(),
            http.client_key.clone(),
            http.api_key.clone(),
            http.timeout_secs,
        )?
    } else {
        http.request(base_url, "/api/v1/security/compliance-report", "GET", &[])?
    };
    if !(200..300).contains(&status) {
        return Err(DbError::Http(format!(
            "GET /api/v1/security/compliance-report failed with HTTP {status}: {body}"
        )));
    }
    let report = json::parse(&body)?;

    // Fail-closed cryptographic verification of the signed Hybrid PQ ComplianceEvidenceBundle (`[RT5-P0-5]`)!
    // Never trust a bare unsigned `{"all_passed": true}` JSON response.
    let bundle_val = report.get("bundle").ok_or_else(|| {
        DbError::Corruption(
            "compliance verification failed: response missing signed 'bundle' object".into(),
        )
    })?;
    let bundle = ComplianceEvidenceBundle::from_json_value(bundle_val).map_err(|e| {
        DbError::Corruption(format!(
            "compliance verification failed: invalid ComplianceEvidenceBundle: {e}"
        ))
    })?;
    if !bundle.crypto_self_test.verify_integrity() {
        return Err(DbError::Corruption(
            "compliance verification failed: crypto_self_test integrity check failed".into(),
        ));
    }
    let computed_digest = hex_encode(&bundle.compute_canonical_digest());
    if computed_digest != bundle.bundle_digest {
        return Err(DbError::Corruption(format!(
            "compliance verification failed: canonical bundle_digest mismatch (computed={computed_digest}, claimed={})",
            bundle.bundle_digest
        )));
    }

    let public_key_opt = parsed.val("--public-key");
    let force_fetch = parsed.bools.contains("--fetch-attestation-key");
    let vk = if let Some(ref pk_arg) = public_key_opt
        && !force_fetch
    {
        let trimmed = pk_arg.trim();
        if trimmed.starts_with('{') {
            HybridPqVerifyingKey::from_json(trimmed)?
        } else {
            let pk_text = fs::read_to_string(trimmed).map_err(|e| {
                DbError::InvalidArgument(format!(
                    "failed to read --public-key file '{trimmed}': {e}"
                ))
            })?;
            HybridPqVerifyingKey::from_json(pk_text.trim())?
        }
    } else {
        if !force_fetch {
            eprintln!(
                "[trajectdb] WARNING: --public-key not supplied; fetching attestation verifying key from {base_url}/api/v1/security/attestation-key (TOFU). Pin --public-key <file_or_json> for zero-trust offline verification."
            );
        }
        let (ak_status, ak_body) =
            http.request(base_url, "/api/v1/security/attestation-key", "GET", &[])?;
        if !(200..300).contains(&ak_status) {
            return Err(DbError::Http(format!(
                "GET /api/v1/security/attestation-key failed with HTTP {ak_status}: {ak_body}"
            )));
        }
        HybridPqVerifyingKey::from_json(&ak_body).map_err(|e| {
            DbError::Corruption(format!(
                "compliance verification failed: invalid attestation verifying key JSON: {e}"
            ))
        })?
    };

    verify_compliance_bundle_strict(&bundle, &vk).map_err(|e| {
        DbError::Corruption(format!(
            "compliance verification failed: Hybrid PQ ML-DSA-65+Ed25519 signature verification failed: {e}"
        ))
    })?;

    let top_all_passed = report
        .get("all_passed")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let all_passed = top_all_passed && bundle.crypto_self_test.all_passed;
    if !all_passed {
        return Err(DbError::Corruption(
            "compliance verification failed: all_passed != true".into(),
        ));
    }

    if parsed.bools.contains("--json") {
        println!("{}", report.to_canonical_string());
    } else {
        let passed_count = bundle.crypto_self_test.passed_count;
        let primitives_tested = bundle.crypto_self_test.total_count;
        let elapsed_us = bundle.crypto_self_test.total_elapsed_us;
        let scheme = report
            .get("signature_scheme")
            .and_then(|v| v.as_str())
            .unwrap_or("ML-DSA-65+Ed25519");
        let digest = &bundle.crypto_self_test.report_digest;
        let bundle_id = &bundle.bundle_id;
        let signer_key_id = &bundle.signer_key_id;
        let controls_count = bundle.controls.len();
        let tde = bundle.security_posture.tde_enabled;
        let pq_tls = bundle.security_posture.pq_tls_enabled;
        let rls = bundle.security_posture.rls_enabled;
        println!("=== TrajectDB Compliance & Crypto POST Verification ===");
        println!("Status:             PASS (all_passed={all_passed})");
        println!("Signature Verified: PASS ({scheme}, offline ML-DSA-65+Ed25519 verified)");
        println!("Crypto POST KATs:   {passed_count}/{primitives_tested} passed in {elapsed_us} us");
        println!("Signature Scheme:   {scheme}");
        println!("Signer Key ID:      {signer_key_id}");
        println!("Bundle ID:          {bundle_id}");
        println!("Report Digest:      {digest}");
        println!("Security Posture:   tde_enabled={tde}, pq_tls_enabled={pq_tls}, rls_enabled={rls}, controls={controls_count}");
        println!("Report JSON:        {}", report.to_canonical_string());
    }
    Ok(())
}

fn cmd_query(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--url",
            "--data-dir",
            "--data",
            "--api-key",
            "--api-key-file",
            "--format",
            "-f",
            "--file",
            "--ca-cert",
            "--client-cert",
            "--client-key",
            "--timeout-secs",
        ],
        &["--help", "-h"],
    )?;
    if parsed.bools.contains("--help") || parsed.bools.contains("-h") {
        println!(
            "USAGE:\n\
               trajectdb query [--url <URL> | --data-dir <DIR>] [--api-key <KEY>]\n\
                               [--format table|json|tsv|csv] [<SQL> | -f <file.sql>]"
        );
        return Ok(());
    }
    let format = parsed.val("--format").unwrap_or_else(|| "table".into());
    let file_opt = parsed.val("-f").or_else(|| parsed.val("--file"));
    let statements: Vec<String> = if let Some(fpath) = file_opt {
        let content = fs::read_to_string(&fpath)?;
        let clean = content.strip_prefix('\u{FEFF}').unwrap_or(&content);
        let stmts = trajectdb::storage::migrations::split_sql_statements(clean);
        if stmts.is_empty() {
            return Err(DbError::InvalidArgument(format!(
                "SQL file '{fpath}' contains no executable statements"
            )));
        }
        stmts
    } else if !parsed.positionals.is_empty() {
        let raw_sql = if parsed.positionals.len() == 1 {
            parsed.positionals[0].clone()
        } else {
            parsed.positionals.join(" ")
        };
        let clean = raw_sql.strip_prefix('\u{FEFF}').unwrap_or(&raw_sql);
        let stmts = trajectdb::storage::migrations::split_sql_statements(clean);
        if stmts.is_empty() {
            vec![clean.to_string()]
        } else {
            stmts
        }
    } else {
        return Err(DbError::InvalidArgument(
            "query requires a SQL statement argument or -f <file.sql>".into(),
        ));
    };

    let (url_opt, data_dir) = resolve_cli_target_url_or_dir(&parsed)?;
    if let Some(url) = url_opt {
        let http = CliHttpOpts::from_parsed(&parsed, 60)?;
        for stmt in &statements {
            let res = execute_remote_sql(&url, &http, stmt)?;
            print!("{}", render_formatted_result(&res, &format)?);
        }
        Ok(())
    } else {
        let db = TrajectDb::open_path(data_dir)?;
        for stmt in &statements {
            let qres = db.query(stmt)?;
            let res = CliTableResult {
                columns: qres.columns,
                rows: qres.rows,
                text_output: qres.text_output,
            };
            print!("{}", render_formatted_result(&res, &format)?);
        }
        Ok(())
    }
}

fn cmd_ingest(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(args, &["--data", "--file"], &[])?;
    let dir = parsed
        .val_or_env("--data", "TRAJECTDB_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./trajectdb_data"));
    let file = parsed
        .val("--file")
        .ok_or_else(|| DbError::InvalidArgument("missing --file <path>".into()))?;
    let content = fs::read_to_string(&file)?;
    let db = TrajectDb::open_path(dir)?;
    let trimmed = content.trim();
    if trimmed.starts_with('{') && trimmed.contains("resourceSpans") {
        let count = db.ingest_otlp_json(trimmed)?;
        db.flush()?;
        println!("Ingested {count} OTLP span(s) from {file}.");
        return Ok(());
    }
    let mut spans = Vec::new();
    for line in content.lines() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        let v = json::parse(l)?;
        spans.push(Span::from_json(&v)?);
    }
    let n = spans.len();
    db.ingest_spans(spans)?;
    db.flush()?;
    println!("Ingested {n} JSONL span(s) from {file}.");
    Ok(())
}

fn print_bulk_convert_usage() {
    println!(
        "TrajectDB v{} — High-Throughput Multi-Shard Bulk Converter (`bulk-convert`)\n\n\
         USAGE:\n\
           trajectdb bulk-convert [OPTIONS]\n\n\
         INPUTS:\n\
           --input-dir DIR                      Auto-discover spans*.jsonl[.zst] and companion exports in DIR\n\
           --spans FILE[,FILE...]               Span JSONEachRow .jsonl / .jsonl.zst file(s) (repeatable)\n\
           --spans-file FILE                    Alias for --spans (repeatable)\n\
           --companion TABLE=FILE               Companion table export (repeatable; e.g. traces=traces.jsonl.zst)\n\
           --traces FILE                        Shortcut for --companion traces=FILE\n\
           --trace-sessions FILE                Shortcut for --companion trace_sessions=FILE\n\
           --end-users FILE                     Shortcut for --companion end_users=FILE\n\
           --tracer-eval-logger FILE            Shortcut for --companion tracer_eval_logger=FILE\n\
           --model-hub-cell FILE                Shortcut for --companion model_hub_cell=FILE\n\
           --usage-apicalllog FILE              Shortcut for --companion usage_apicalllog=FILE\n\
           --trajectory-items FILE              Shortcut for --companion trajectory_items=FILE\n\
           --scores FILE                        Shortcut for --companion scores=FILE (native Eval LSM)\n\n\
         SHARDING, CUTOFF & OUTPUTS:\n\
           --shards N                           Number of output shards shard_0..shard_{{N-1}} (default: 4)\n\
           --num-shards N                       Alias for --shards\n\
           --cutoff-ts ISO8601|UNIX_NS          Strictly exclude records after T0 & write cutoff_manifest.json\n\
           --out-dir DIR                        Local shard output root (<DIR>/shard_0..shard_{{N-1}})\n\
           --gcs-out gs://bucket/prefix         Publish shards + CAS manifests directly to GCS (or --object-store)\n\
           --object-store URI                   Publish shards to gs://, s3://, or file:// object store\n\
           --object-store-prefix PREFIX         Override object store prefix (default: URI prefix or 'trajectdb')\n\
           --gcs-endpoint URL                   Optional custom GCS API endpoint override\n\
           --gcs-ca-cert PEM                    Optional custom root CA PEM for GCS HTTPS\n\
           --gcs-access-token TOKEN             Optional explicit GCS OAuth2 Bearer token\n\
           --gcs-use-gcloud-auth                Allow local-dev gcloud auth print-access-token fallback\n\
           --scratch-dir DIR                    Scratch dir when publishing to GCS/S3 without --out-dir\n\n\
         TUNING & REPORT:\n\
           --workers N                          Parallel JSON parser workers (default: CPU count)\n\
           --segment-rows N                     Rows per flushed .tseg segment (default: 32768)\n\
           --segment-bytes N                    Raw bytes per flushed .tseg segment (default: 134217728)\n\
           --compression-profile PROFILE        fast | balanced (default) | max_ratio\n\
           --kms-key-file PATH                  Optional AEAD encryption key file\n\
           --kms-key-env VAR                    Optional AEAD encryption key env var\n\
           --report-out FILE                    Also write structured JSON summary report to FILE\n\
           --publish-only                       Publish already-converted --out-dir/shard_0..{{N-1}} to GCS/S3 without re-converting\n\
           --no-embeddings                      Skip auto semantic sketch embeddings during bulk ingest\n\
           --no-verify                          Skip post-convert verify_integrity() check\n",
        env!("CARGO_PKG_VERSION")
    );
}

fn cmd_bulk_convert(args: &[String]) -> Result<()> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_bulk_convert_usage();
        return Ok(());
    }

    // Extract repeatable multi-value flags (`--spans`, `--spans-file`, `--companion`) before
    // handing the remaining flags to the strict single-value `ParsedArgs` parser.
    let mut raw_spans_args: Vec<String> = Vec::new();
    let mut raw_companion_args: Vec<String> = Vec::new();
    let mut remaining: Vec<String> = Vec::with_capacity(args.len());
    let mut i = 0usize;
    while i < args.len() {
        let tok = &args[i];
        if let Some(v) = tok
            .strip_prefix("--spans=")
            .or_else(|| tok.strip_prefix("--spans-file="))
        {
            raw_spans_args.push(v.to_string());
            i += 1;
            continue;
        }
        if tok == "--spans" || tok == "--spans-file" {
            if i + 1 >= args.len() {
                return Err(DbError::InvalidArgument(format!(
                    "flag {tok} requires a value"
                )));
            }
            raw_spans_args.push(args[i + 1].clone());
            i += 2;
            continue;
        }
        if let Some(v) = tok.strip_prefix("--companion=") {
            raw_companion_args.push(v.to_string());
            i += 1;
            continue;
        }
        if tok == "--companion" {
            if i + 1 >= args.len() {
                return Err(DbError::InvalidArgument(
                    "flag --companion requires TABLE=PATH".into(),
                ));
            }
            raw_companion_args.push(args[i + 1].clone());
            i += 2;
            continue;
        }
        remaining.push(tok.clone());
        i += 1;
    }

    let parsed = ParsedArgs::parse(
        &remaining,
        &[
            "--input-dir",
            "--traces",
            "--trace-sessions",
            "--end-users",
            "--tracer-eval-logger",
            "--model-hub-cell",
            "--usage-apicalllog",
            "--trajectory-items",
            "--scores",
            "--shards",
            "--num-shards",
            "--cutoff-ts",
            "--out-dir",
            "--scratch-dir",
            "--gcs-out",
            "--object-store",
            "--object-store-dir",
            "--object-store-prefix",
            "--gcs-endpoint",
            "--gcs-ca-cert",
            "--gcs-access-token",
            "--s3-endpoint",
            "--s3-bucket",
            "--s3-region",
            "--s3-access-key-env",
            "--s3-secret-key-env",
            "--s3-session-token-env",
            "--s3-creds-file",
            "--s3-ca-cert",
            "--workers",
            "--segment-rows",
            "--segment-bytes",
            "--compression-profile",
            "--kms-key-file",
            "--kms-key-env",
            "--report-out",
        ],
        &[
            "--gcs-use-gcloud-auth",
            "--publish-only",
            "--no-embeddings",
            "--no-verify",
        ],
    )?;
    if !parsed.positionals.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "unexpected positional arguments to 'bulk-convert': {:?}",
            parsed.positionals
        )));
    }

    let mut cfg = BulkConvertConfig::default();

    if let Some(in_dir) = parsed.val("--input-dir") {
        let (disc_spans, disc_comp) = discover_export_files(Path::new(&in_dir))?;
        cfg.span_files.extend(disc_spans);
        cfg.companion_files.extend(disc_comp);
    }

    for entry in raw_spans_args {
        for part in entry.split(',') {
            let p = part.trim();
            if !p.is_empty() {
                cfg.span_files.push(PathBuf::from(p));
            }
        }
    }

    for entry in raw_companion_args {
        for part in entry.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            let (tbl, path_str) = p.split_once('=').ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "invalid --companion '{p}' (expected TABLE=PATH)"
                ))
            })?;
            cfg.companion_files.push(CompanionTableInput {
                table: tbl.trim().to_string(),
                path: PathBuf::from(path_str.trim()),
            });
        }
    }

    for (flag, tbl) in [
        ("--traces", "traces"),
        ("--trace-sessions", "trace_sessions"),
        ("--end-users", "end_users"),
        ("--tracer-eval-logger", "tracer_eval_logger"),
        ("--model-hub-cell", "model_hub_cell"),
        ("--usage-apicalllog", "usage_apicalllog"),
        ("--trajectory-items", "trajectory_items"),
        ("--scores", "scores"),
    ] {
        if let Some(p) = parsed.val(flag) {
            cfg.companion_files.push(CompanionTableInput {
                table: tbl.to_string(),
                path: PathBuf::from(p),
            });
        }
    }

    if let Some(s) = parsed.val("--shards").or_else(|| parsed.val("--num-shards")) {
        cfg.num_shards = s.trim().parse::<usize>().map_err(|_| {
            DbError::InvalidArgument(format!("invalid --shards '{s}' (expected integer >= 1)"))
        })?;
    }
    cfg.cutoff_ts = parsed.val("--cutoff-ts");
    cfg.out_dir = parsed.val("--out-dir").map(PathBuf::from);
    cfg.scratch_dir = parsed.val("--scratch-dir").map(PathBuf::from);
    cfg.object_store = build_object_store(&parsed)?;
    cfg.key_ring = load_keyring(&parsed)?;

    if let Some(w) = parsed.val("--workers") {
        cfg.workers = w.trim().parse::<usize>().map_err(|_| {
            DbError::InvalidArgument(format!("invalid --workers '{w}'"))
        })?;
    }
    if let Some(sr) = parsed.val("--segment-rows") {
        cfg.segment_rows = sr.trim().parse::<usize>().map_err(|_| {
            DbError::InvalidArgument(format!("invalid --segment-rows '{sr}'"))
        })?;
    }
    if let Some(sb) = parsed.val("--segment-bytes") {
        cfg.segment_bytes = sb.trim().parse::<usize>().map_err(|_| {
            DbError::InvalidArgument(format!("invalid --segment-bytes '{sb}'"))
        })?;
    }
    if let Some(prof) = parsed.val("--compression-profile") {
        cfg.compression_profile = DbConfig::parse_compression_profile(&prof)?;
    }
    if parsed.bools.contains("--no-embeddings") {
        cfg.auto_sketch_embeddings = false;
    }
    if parsed.bools.contains("--no-verify") {
        cfg.verify_integrity = false;
    }

    if parsed.bools.contains("--publish-only") {
        let out_dir = cfg.out_dir.as_deref().ok_or_else(|| {
            DbError::InvalidArgument("--publish-only requires --out-dir <DIR>".into())
        })?;
        let (store, prefix) = cfg.object_store.clone().ok_or_else(|| {
            DbError::InvalidArgument(
                "--publish-only requires --gcs-out <gs://...> or --object-store <URI>".into(),
            )
        })?;
        let rep = publish_existing_shards(
            out_dir,
            cfg.num_shards,
            store,
            &prefix,
            cfg.key_ring.as_ref(),
        )?;
        let report_json = rep.to_canonical_string();
        if let Some(rep_path) = parsed.val("--report-out") {
            if let Some(parent) = Path::new(&rep_path).parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            fs::write(&rep_path, format!("{report_json}\n"))?;
        }
        println!("{report_json}");
        return Ok(());
    }

    let report = bulk_convert(&cfg)?;
    let report_json = report.to_json().to_canonical_string();
    if let Some(rep_path) = parsed.val("--report-out") {
        if let Some(parent) = Path::new(&rep_path).parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(&rep_path, format!("{report_json}\n"))?;
    }
    println!("{report_json}");
    Ok(())
}

fn cmd_stats(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(args, &["--data"], &[])?;
    let dir = parsed
        .val_or_env("--data", "TRAJECTDB_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./trajectdb_data"));
    let db = TrajectDb::open_path(dir)?;
    let res = db.query("STATS")?;
    print!("{}", res.render_ascii());
    Ok(())
}

fn cmd_compact(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--url",
            "--data-dir",
            "--data",
            "--table",
            "--api-key",
            "--api-key-file",
            "--ca-cert",
            "--client-cert",
            "--client-key",
            "--timeout-secs",
            "--target-rows",
            "--workers",
        ],
        &["--help", "-h", "--tenant-partition"],
    )?;
    if parsed.bools.contains("--help") || parsed.bools.contains("-h") {
        println!(
            "USAGE:\n\
               trajectdb compact [--url <URL> | --data-dir <DIR>] [--table <NAME>] [--api-key <KEY>]\n\
                                 [--tenant-partition] [--target-rows <N>] [--workers <W>]"
        );
        return Ok(());
    }
    let table_opt = parsed.val("--table");
    let tenant_part = parsed.bools.contains("--tenant-partition");
    let target_rows: usize = parsed
        .val("--target-rows")
        .map(|s| {
            s.parse::<usize>()
                .map_err(|_| DbError::InvalidArgument(format!("invalid --target-rows '{s}'")))
        })
        .transpose()?
        .unwrap_or(262_144);
    let workers: usize = parsed
        .val("--workers")
        .map(|s| {
            s.parse::<usize>()
                .map_err(|_| DbError::InvalidArgument(format!("invalid --workers '{s}'")))
        })
        .transpose()?
        .unwrap_or(4)
        .clamp(1, 16);
    let (url_opt, data_dir) = resolve_cli_target_url_or_dir(&parsed)?;
    if let Some(url) = url_opt {
        if tenant_part {
            return Err(DbError::InvalidArgument(
                "--tenant-partition cannot be combined with --url; run tenant-partitioned compaction locally with --data-dir".into(),
            ));
        }
        let http = CliHttpOpts::from_parsed(&parsed, 120)?;
        let body = if let Some(ref tbl) = table_opt {
            let mut m = BTreeMap::new();
            m.insert("table".into(), JsonValue::String(tbl.clone()));
            JsonValue::Object(m).to_canonical_string().into_bytes()
        } else {
            b"{}".to_vec()
        };
        let (status, resp) = http.request(&url, "/api/v1/admin/compact", "POST", &body)?;
        if !(200..300).contains(&status) {
            return Err(DbError::Http(format!(
                "compact failed with HTTP {status}: {resp}"
            )));
        }
        println!("Compacted cleanly: {resp}");
        Ok(())
    } else if tenant_part {
        // Support both single-node `--data-dir` and sharded parent dirs containing `shard_0`, `shard_1`, ...
        let mut shard_dirs: Vec<PathBuf> = Vec::new();
        for sid in 0..1024usize {
            let cand = data_dir.join(format!("shard_{sid}"));
            if cand.is_dir() {
                shard_dirs.push(cand);
            } else if !shard_dirs.is_empty() {
                break;
            }
        }
        if shard_dirs.is_empty() {
            shard_dirs.push(data_dir);
        }
        let started = std::time::Instant::now();
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let conc = shard_dirs.len().min(workers);
        let results: Vec<Result<(PathBuf, usize, usize, usize)>> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..conc)
                .map(|_| {
                    let dirs_ref = &shard_dirs;
                    let idx_ref = &next_idx;
                    scope.spawn(move || -> Result<Vec<(PathBuf, usize, usize, usize)>> {
                        let mut local = Vec::new();
                        loop {
                            let i = idx_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if i >= dirs_ref.len() {
                                break;
                            }
                            let dir = dirs_ref[i].clone();
                            let mut cfg = DbConfig::new(&dir);
                            cfg.disable_inmem_secondary_indexes = true;
                            cfg.max_mmap_segments = 0;
                            cfg.solid_block_cache_bytes = Some(256 * 1024 * 1024);
                            cfg.enable_query_cache = false;
                            let db = TrajectDb::open(cfg)?;
                            let (segs_in, ssts_in) = db.compact_tenant_partitioned(target_rows)?;
                            let segs_after = db.stats()?.columnar_segments;
                            local.push((dir, segs_in, segs_after, ssts_in));
                        }
                        Ok(local)
                    })
                })
                .collect();
            let mut flat = Vec::new();
            for h in handles {
                match h.join() {
                    Ok(Ok(v)) => {
                        for item in v {
                            flat.push(Ok(item));
                        }
                    }
                    Ok(Err(e)) => flat.push(Err(e)),
                    Err(_) => flat.push(Err(DbError::Storage("compact worker panicked".into()))),
                }
            }
            flat
        });
        let mut total_in = 0usize;
        let mut total_after = 0usize;
        let mut total_ssts = 0usize;
        for r in results {
            let (dir, sin, safter, ssts) = r?;
            total_in += sin;
            total_after += safter;
            total_ssts += ssts;
            println!(
                "  [{}] tenant-compacted {} segs -> {} segs, eval_lsm compacted {} SSTs",
                dir.display(),
                sin,
                safter,
                ssts
            );
        }
        println!(
            "Tenant-partitioned compaction complete in {:.2}s: {} -> {} span segments, {} score SSTs compacted.",
            started.elapsed().as_secs_f64(),
            total_in,
            total_after,
            total_ssts
        );
        Ok(())
    } else {
        if let Some(ref tbl) = table_opt
            && matches!(tbl.to_ascii_lowercase().as_str(), "scores" | "eval_scores")
        {
            let mut shard_dirs: Vec<PathBuf> = Vec::new();
            for sid in 0..1024usize {
                let cand = data_dir.join(format!("shard_{sid}"));
                if cand.is_dir() {
                    shard_dirs.push(cand);
                } else if !shard_dirs.is_empty() {
                    break;
                }
            }
            if shard_dirs.is_empty() {
                shard_dirs.push(data_dir);
            }
            let started = std::time::Instant::now();
            let mut total_ssts = 0usize;
            for dir in &shard_dirs {
                let mut cfg = DbConfig::new(dir);
                cfg.disable_inmem_secondary_indexes = true;
                cfg.max_mmap_segments = 0;
                cfg.enable_query_cache = false;
                let db = TrajectDb::open(cfg)?;
                total_ssts += db.compact_scores_only()?;
            }
            println!(
                "Scores-only 0xB4 SCOL compaction complete across {} shard(s) in {:.2}s ({} SSTs compacted).",
                shard_dirs.len(),
                started.elapsed().as_secs_f64(),
                total_ssts
            );
            return Ok(());
        }
        let db = TrajectDb::open_path(data_dir)?;
        if let Some(tbl) = table_opt
            && !tbl.eq_ignore_ascii_case("spans")
        {
            let rep = db.custom_tables().compact_table(&tbl)?;
            println!("Compacted custom table '{tbl}': {rep:?}");
            return Ok(());
        }
        let res = db.query("COMPACT")?;
        print!("{}", res.render_ascii());
        Ok(())
    }
}

fn cmd_rebuild_fst(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--data",
            "--data-dir",
            "--workers",
            "--kms-key-file",
            "--kms-key-env",
        ],
        &["--json", "--help", "-h"],
    )?;
    if parsed.bools.contains("--help") || parsed.bools.contains("-h") {
        println!(
            "USAGE:\n\
               trajectdb rebuild-fst --data <DIR> [--workers <N>] [--kms-key-file <PATH> | --kms-key-env <VAR>] [--json]\n\n\
             Atomically rebuilds `.tidx` FST inverted index sidecars in parallel across all flushed `.tseg`\n\
             segments using the current 256 KiB / 8,192-token budgets and pack-locality-ordered Merkle reads."
        );
        return Ok(());
    }
    if !parsed.positionals.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "unexpected positional arguments to 'rebuild-fst': {:?}",
            parsed.positionals
        )));
    }
    let dir = resolve_cli_data_dir(&parsed)
        .or_else(|| env::var("TRAJECTDB_DATA_DIR").ok().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("./trajectdb_data"));
    let workers: Option<usize> = match parsed.val("--workers") {
        Some(v) => {
            let n: usize = v.parse().map_err(|_| {
                DbError::InvalidArgument(format!("invalid --workers value '{v}'"))
            })?;
            if n == 0 {
                return Err(DbError::InvalidArgument(
                    "--workers must be >= 1".into(),
                ));
            }
            Some(n)
        }
        None => None,
    };
    let mut cfg = DbConfig::new(&dir);
    if let Some(kr) = load_keyring(&parsed)? {
        cfg.key_ring = Some(kr);
    }
    let db = TrajectDb::open(cfg)?;
    let report = db.rebuild_fst_indexes_with_workers(workers)?;
    if parsed.bools.contains("--json") {
        println!("{}", report.to_json_string());
    } else {
        println!(
            "rebuild-fst complete ({}): segments_rebuilt={} spans_indexed={} overflow_rows_before={} overflow_rows_after={} (core={} attr={}) tidx_total_bytes={} ({:.2} MiB) elapsed_secs={:.3}\n{}",
            dir.display(),
            report.segments_rebuilt,
            report.spans_indexed,
            report.overflow_rows_before,
            report.overflow_rows_after,
            report.core_overflow_rows_after,
            report.attr_overflow_rows_after,
            report.tidx_total_bytes,
            report.tidx_total_bytes as f64 / (1024.0 * 1024.0),
            report.elapsed_secs,
            report.to_json_string(),
        );
    }
    Ok(())
}

fn cmd_check_table(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--url",
            "--data-dir",
            "--data",
            "--table",
            "--api-key",
            "--api-key-file",
            "--ca-cert",
            "--client-cert",
            "--client-key",
            "--timeout-secs",
        ],
        &["--help", "-h"],
    )?;
    if parsed.bools.contains("--help") || parsed.bools.contains("-h") {
        println!(
            "USAGE:\n\
               trajectdb check-table [--url <URL> | --data-dir <DIR>] --table <NAME> [--api-key <KEY>]"
        );
        return Ok(());
    }
    let table = parsed
        .val("--table")
        .or_else(|| parsed.positionals.first().cloned())
        .ok_or_else(|| {
            DbError::InvalidArgument("check-table requires --table <name>".into())
        })?;
    let (url_opt, data_dir) = resolve_cli_target_url_or_dir(&parsed)?;

    if let Some(url) = url_opt {
        let http = CliHttpOpts::from_parsed(&parsed, 120)?;
        let res = execute_remote_sql(&url, &http, &format!("CHECK TABLE {table}"))?;
        print!("{}", render_ascii_table(&res.columns, &res.rows));
        let passed_idx = res
            .columns
            .iter()
            .position(|c| {
                c.eq_ignore_ascii_case("is_passed") || c.eq_ignore_ascii_case("passed")
            })
            .unwrap_or(1);
        let mut failed = 0usize;
        for r in &res.rows {
            if let Some(v) = r.get(passed_idx) {
                let ok = match v {
                    JsonValue::Bool(b) => *b,
                    JsonValue::Int(i) => *i != 0,
                    JsonValue::String(s) => {
                        s.eq_ignore_ascii_case("true") || s == "1"
                    }
                    _ => false,
                };
                if !ok {
                    failed += 1;
                }
            }
        }
        if failed > 0 {
            return Err(DbError::Corruption(format!(
                "CHECK TABLE {table} failed on {failed} part(s)"
            )));
        }
        Ok(())
    } else {
        let db = TrajectDb::open_path(data_dir)?;
        let parts = if table.eq_ignore_ascii_case("spans") {
            db.check_spans_integrity()?
        } else {
            db.custom_tables().check_table(&table)?
        };
        let cols = vec![
            "part_name".to_string(),
            "is_passed".to_string(),
            "rows".to_string(),
            "bytes".to_string(),
            "message".to_string(),
        ];
        let mut failed = 0usize;
        let rows: Vec<Vec<JsonValue>> = parts
            .iter()
            .map(|p| {
                if !p.passed {
                    failed += 1;
                }
                vec![
                    JsonValue::String(p.part_name.clone()),
                    JsonValue::Bool(p.passed),
                    JsonValue::Int(p.rows as i64),
                    JsonValue::Int(p.bytes as i64),
                    JsonValue::String(p.message.clone()),
                ]
            })
            .collect();
        print!("{}", render_ascii_table(&cols, &rows));
        if failed > 0 {
            return Err(DbError::Corruption(format!(
                "CHECK TABLE {table} failed on {failed} part(s)"
            )));
        }
        Ok(())
    }
}

fn cmd_scrub(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(args, &["--data", "--data-dir"], &[])?;
    let dir = resolve_cli_data_dir(&parsed)
        .or_else(|| env::var("TRAJECTDB_DATA_DIR").ok().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("./trajectdb_data"));
    let db = TrajectDb::open_path(dir)?;
    let res = db.query("VERIFY INTEGRITY")?;
    print!("{}", res.render_ascii());
    Ok(())
}

fn cmd_shell(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--url",
            "--data-dir",
            "--data",
            "--api-key",
            "--api-key-file",
            "--ca-cert",
            "--client-cert",
            "--client-key",
            "--timeout-secs",
        ],
        &["--help", "-h"],
    )?;
    if parsed.bools.contains("--help") || parsed.bools.contains("-h") {
        println!(
            "USAGE:\n\
               trajectdb shell [--url <URL> | --data-dir <DIR>] [--api-key <KEY>]\n\n\
             META COMMANDS:\n\
               \\dt           List tables (SHOW TABLES)\n\
               \\d <table>    Describe table (DESCRIBE <table>)\n\
               \\l            List databases (SHOW DATABASES)\n\
               :stats        Show storage statistics (STATS)\n\
               \\q | exit     Exit shell"
        );
        return Ok(());
    }
    let (url_opt, data_dir) = resolve_cli_target_url_or_dir(&parsed)?;
    let http = CliHttpOpts::from_parsed(&parsed, 60)?;
    let local_db = if url_opt.is_none() {
        Some(TrajectDb::open_path(&data_dir)?)
    } else {
        None
    };

    let target_label = url_opt
        .as_deref()
        .map(redact_url_credentials)
        .unwrap_or_else(|| data_dir.display().to_string());
    println!(
        "TrajectDB v{} Interactive SQL/ATQL Shell ({target_label})",
        env!("CARGO_PKG_VERSION")
    );
    println!("Enter ';'-terminated SQL statements or \\dt, \\d <table>, \\l, :stats, \\q\n");

    let run_sql = |sql: &str| -> Result<CliTableResult> {
        if let Some(ref url) = url_opt {
            execute_remote_sql(url, &http, sql)
        } else if let Some(ref db) = local_db {
            let r = db.query(sql)?;
            Ok(CliTableResult {
                columns: r.columns,
                rows: r.rows,
                text_output: r.text_output,
            })
        } else {
            unreachable!()
        }
    };

    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut buf = String::new();
    for line in stdin.lock().lines() {
        if buf.is_empty() {
            print!("trajectdb> ");
        } else {
            print!("        -> ");
        }
        let _ = stdout.flush();
        let Ok(raw) = line else { break };
        let raw = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw).to_string();
        let trimmed = raw.trim();
        if buf.is_empty() && trimmed.is_empty() {
            continue;
        }

        // Single-line meta commands when buffer is empty
        if buf.is_empty() {
            let low = trimmed.trim_end_matches(';').trim().to_ascii_lowercase();
            match low.as_str() {
                "\\q" | ":q" | ":quit" | "exit" | "quit" => break,
                "\\?" | ":help" | "help" => {
                    println!(
                        "Meta commands: \\dt (tables), \\d <table> (describe), \\l (databases), :stats, \\q (quit)\n\
                         SQL examples:\n\
                           SELECT model, COUNT(*), SUM(cost_usd) FROM spans GROUP BY model;\n\
                           SHOW TABLES;\n\
                           SHOW DATABASES;\n\
                           SELECT * FROM system.migrations;\n\
                           CHECK TABLE spans;\n"
                    );
                    continue;
                }
                "\\dt" => {
                    match run_sql("SHOW TABLES") {
                        Ok(r) => print!("{}", render_ascii_table(&r.columns, &r.rows)),
                        Err(e) => eprintln!("Error: {}", redact_secret(&e.to_string(), http.api_key.as_deref())),
                    }
                    continue;
                }
                "\\l" => {
                    match run_sql("SHOW DATABASES") {
                        Ok(r) => print!("{}", render_ascii_table(&r.columns, &r.rows)),
                        Err(e) => eprintln!("Error: {}", redact_secret(&e.to_string(), http.api_key.as_deref())),
                    }
                    continue;
                }
                ":stats" => {
                    match run_sql("STATS") {
                        Ok(r) => print!("{}", render_ascii_table(&r.columns, &r.rows)),
                        Err(e) => eprintln!("Error: {}", redact_secret(&e.to_string(), http.api_key.as_deref())),
                    }
                    continue;
                }
                _ => {}
            }
            if let Some(rest) = trimmed.strip_prefix("\\d ") {
                let tbl = rest.trim().trim_end_matches(';').trim();
                if !tbl.is_empty() {
                    match run_sql(&format!("DESCRIBE {tbl}")) {
                        Ok(r) => print!("{}", render_ascii_table(&r.columns, &r.rows)),
                        Err(e) => eprintln!("Error: {}", redact_secret(&e.to_string(), http.api_key.as_deref())),
                    }
                    continue;
                }
            }
        }

        buf.push_str(&raw);
        buf.push('\n');
        let stmts = extract_complete_shell_statements(&mut buf);
        for s in stmts {
            match run_sql(&s) {
                Ok(r) => match render_formatted_result(&r, "table") {
                    Ok(txt) => print!("{txt}"),
                    Err(e) => eprintln!("Error: {}", redact_secret(&e.to_string(), http.api_key.as_deref())),
                },
                Err(e) => eprintln!("Error: {}", redact_secret(&e.to_string(), http.api_key.as_deref())),
            }
        }
    }
    // Execute any remaining unterminated SQL statement on EOF
    let rem = buf.trim();
    if !rem.is_empty() {
        for s in trajectdb::storage::migrations::split_sql_statements(rem) {
            match run_sql(&s) {
                Ok(r) => {
                    if let Ok(txt) = render_formatted_result(&r, "table") {
                        print!("{txt}");
                    }
                }
                Err(e) => eprintln!("Error: {}", redact_secret(&e.to_string(), http.api_key.as_deref())),
            }
        }
    }
    Ok(())
}

/// Seed a realistic multi-agent coding/research dataset showcasing EVERY TrajectDB capability.
fn cmd_demo(args: &[String]) -> trajectdb::Result<()> {
    let dir = data_dir_from(args);
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_pii_redaction = true;
    let db = TrajectDb::open(cfg)?;

    println!("Seeding realistic multi-agent telemetry into {}...", dir.display());
    let base_ns = now_unix_nanos().saturating_sub(600_000_000_000);

    // Register two experiments: baseline v1 vs candidate v2
    for (eid, ver, model) in [
        ("exp_v1_baseline", "1.0.0", "claude-3-7-sonnet"),
        ("exp_v2_candidate", "2.0.0", "claude-4-sonnet"),
    ] {
        db.put_experiment(Experiment {
            experiment_id: eid.into(),
            name: eid.into(),
            dataset_name: "swe_agent_bench".into(),
            dataset_version: 1,
            agent_name: "CodeFixAgent".into(),
            agent_version: ver.into(),
            model: model.into(),
            prompt_hash: format!("sha_{ver}"),
            config: BTreeMap::new(),
            created_ns: base_ns,
        })?;
    }

    // Register two policy generations for recursive self-improvement lineage (`gen_0 -> gen_1`)
    db.put_generation(PolicyGeneration {
        generation_id: "gen_0".into(),
        parent_generation_id: None,
        model_name: "claude-3-7-sonnet".into(),
        policy_weights_sha: "sha_gen0_baseline".into(),
        training_method: "SFT".into(),
        training_dataset_ref: "swe_agent_bench@v1".into(),
        notes: "Initial baseline agent policy".into(),
        created_ns: base_ns,
    })?;
    db.put_generation(PolicyGeneration {
        generation_id: "gen_1".into(),
        parent_generation_id: Some("gen_0".into()),
        model_name: "claude-4-sonnet".into(),
        policy_weights_sha: "sha_gen1_grpo".into(),
        training_method: "GRPO".into(),
        training_dataset_ref: "mined_dpo_grpo_gen0".into(),
        notes: "Self-improved generation trained on TrajectDB mined rollouts".into(),
        created_ns: base_ns + 1_000_000,
    })?;

    let system_prompt = ChatMessage::new(
        "system",
        "You are CodeFixAgent, an autonomous Rust/Python software engineering agent. \
         Always run tests before proposing patches. Tools available: [bash, read_file, edit_file, sql_query, web_search]. "
            .repeat(12),
    );

    let mut sample_trace_v1 = TraceId::ZERO;
    let mut sample_trace_v2 = TraceId::ZERO;
    let mut cache_bust_trace = TraceId::ZERO;

    for item_idx in 0..20usize {
        let item_id = format!("task_{item_idx:03}");
        for &(exp_id, model, is_v2) in &[
            ("exp_v1_baseline", "claude-3-7-sonnet", false),
            ("exp_v2_candidate", "claude-4-sonnet", true),
        ] {
            let tid = TraceId::new_random();
            if item_idx == 2 && !is_v2 {
                sample_trace_v1 = tid;
            }
            if item_idx == 2 && is_v2 {
                sample_trace_v2 = tid;
            }
            if item_idx == 5 && !is_v2 {
                cache_bust_trace = tid;
            }

            let root_id = SpanId::new_random();
            let t0 = base_ns + (item_idx as u64) * 5_000_000_000 + if is_v2 { 1_000_000_000 } else { 0 };
            let mut spans = Vec::new();

            let uid = format!("user_{}", item_idx % 5);
            let conv_id = format!("conv_{}", item_idx % 10);
            let gen_id = if is_v2 { "gen_1" } else { "gen_0" };

            // Root agent span
            let mut root = Span {
                trace_id: tid,
                span_id: root_id,
                parent_span_id: None,
                user_id: uid.clone(),
                conversation_id: conv_id.clone(),
                session_id: format!("sess_{item_idx}"),
                agent_name: "CodeFixAgent".into(),
                agent_version: if is_v2 { "2.0.0".into() } else { "1.0.0".into() },
                generation_id: gen_id.into(),
                rollout_group_id: item_id.clone(),
                name: "invoke_agent CodeFixAgent".into(),
                operation_name: "invoke_agent".into(),
                kind: SpanKind::Agent,
                start_ns: t0,
                end_ns: t0 + 3_500_000_000,
                status: SpanStatus::Ok,
                step_index: 0,
                experiment_id: exp_id.into(),
                dataset_item_id: item_id.clone(),
                ..Span::default()
            };

            let mut history = vec![
                system_prompt.clone(),
                ChatMessage::new(
                    "user",
                    format!("Fix bug #{item_idx}: authentication handler returns 429 or SQL timeout. Contact dev@example.com"),
                ),
            ];

            let mut cur_t = t0 + 50_000_000;
            let turns = if is_v2 { 6u32 } else { 8u32 };
            let mut had_failure = false;

            for turn in 1..=turns {
                // Deliberately simulate a prompt-cache bust on trace 5 in v1!
                if tid == cache_bust_trace && turn == 5 {
                    history[0] = ChatMessage::new("system", "DYNAMIC TIMESTAMP MUTATED SYSTEM PROMPT!");
                }

                let llm_id = SpanId::new_random();
                let in_toks = 1200 + (turn as u64) * 650;
                let cache_read = if turn > 1 && !(tid == cache_bust_trace && turn >= 5) {
                    in_toks - 650
                } else {
                    0
                };
                let llm_dur = (if is_v2 { 320 } else { 480 } + (turn as u64) * 35) * 1_000_000;

                let llm_span = Span {
                    trace_id: tid,
                    span_id: llm_id,
                    parent_span_id: Some(root_id),
                    user_id: uid.clone(),
                    conversation_id: conv_id.clone(),
                    agent_name: "CodeFixAgent".into(),
                    generation_id: gen_id.into(),
                    rollout_group_id: item_id.clone(),
                    name: format!("chat turn_{turn}"),
                    operation_name: "chat".into(),
                    kind: SpanKind::Llm,
                    provider: "anthropic".into(),
                    model: model.into(),
                    start_ns: cur_t,
                    end_ns: cur_t + llm_dur,
                    status: SpanStatus::Ok,
                    finish_reason: if turn == turns { "stop".into() } else { "tool_calls".into() },
                    input_tokens: in_toks,
                    output_tokens: 240,
                    cache_read_tokens: cache_read,
                    step_index: turn * 2 - 1,
                    input_messages: history.clone(),
                    output_text: format!("Step {turn} reasoning for {item_id}"),
                    experiment_id: exp_id.into(),
                    dataset_item_id: item_id.clone(),
                    ..Span::default()
                };
                spans.push(llm_span);
                cur_t += llm_dur + 20_000_000;

                // Tool call span
                let (tool_name, is_err, err_msg) = if !is_v2 && item_idx % 3 == 0 && turn <= 3 {
                    ("bash", true, "cargo test failed: exit code 101 borrow checker E0499")
                } else if !is_v2 && item_idx % 5 == 1 && turn == 2 {
                    ("web_search", true, "HTTP 429 Too Many Requests: API rate limit exceeded")
                } else if item_idx % 7 == 2 && turn == 2 && !is_v2 {
                    ("sql_query", true, "PostgreSQL connection refused port 5432 auth timeout")
                } else if turn % 2 == 0 {
                    ("bash", false, "")
                } else {
                    ("read_file", false, "")
                };
                if is_err {
                    had_failure = true;
                }
                let tool_dur = 90_000_000;
                let mut attrs = BTreeMap::new();
                if err_msg.contains("429") {
                    attrs.insert("error.code".into(), JsonValue::Int(429));
                }
                let tool_span = Span {
                    trace_id: tid,
                    span_id: SpanId::new_random(),
                    parent_span_id: Some(llm_id),
                    user_id: uid.clone(),
                    conversation_id: conv_id.clone(),
                    agent_name: "CodeFixAgent".into(),
                    generation_id: gen_id.into(),
                    rollout_group_id: item_id.clone(),
                    name: format!("execute_tool {tool_name}"),
                    operation_name: "execute_tool".into(),
                    kind: SpanKind::Tool,
                    start_ns: cur_t,
                    end_ns: cur_t + tool_dur,
                    status: if is_err { SpanStatus::Error } else { SpanStatus::Ok },
                    status_message: err_msg.into(),
                    step_index: turn * 2,
                    tool_name: tool_name.into(),
                    tool_args: format!(r#"{{"task":"{item_id}","turn":{turn}}}"#),
                    tool_result: if is_err {
                        err_msg.into()
                    } else {
                        format!("ok: step {turn} passed all checks")
                    },
                    experiment_id: exp_id.into(),
                    dataset_item_id: item_id.clone(),
                    attributes: attrs,
                    ..Span::default()
                };
                spans.push(tool_span);
                cur_t += tool_dur + 10_000_000;

                history.push(ChatMessage::new("assistant", format!("Calling {tool_name} at turn {turn}")));
                history.push(ChatMessage::new(
                    "tool",
                    if is_err { err_msg.to_string() } else { format!("Tool {tool_name} returned OK") },
                ));
            }

            root.end_ns = cur_t;
            if had_failure && !is_v2 {
                root.status = SpanStatus::Error;
            }
            spans.insert(0, root);
            db.ingest_spans(spans)?;

            // Attach late-arriving eval scores into mutable LSM overlay
            let passed = if is_v2 {
                item_idx != 13 && item_idx != 19 // 90% pass rate in v2
            } else {
                item_idx % 3 != 0 && item_idx % 5 != 1 // 55% pass rate in v1
            };
            let score_val = if passed {
                if is_v2 { 0.92 } else { 0.85 }
            } else {
                0.22
            };
            db.put_score(EvalScore {
                score_id: format!("judge_{exp_id}_{item_id}"),
                trace_id: tid,
                span_id: None,
                name: "correctness".into(),
                value_num: Some(score_val),
                value_bool: Some(passed),
                value_cat: Some(if passed { "PASS".into() } else { "FAIL".into() }),
                source: ScoreSource::LlmJudge,
                evaluator_version: "judge-2026-v2".into(),
                rationale: if passed {
                    "Unit tests pass and patch is minimal".into()
                } else {
                    "Failed tool execution or incomplete fix".into()
                },
                experiment_id: exp_id.into(),
                dataset_item_id: item_id.clone(),
                created_ns: cur_t + 1_000_000,
                version_ns: cur_t + 1_000_000,
            })?;
            db.put_rl_signal(RlSignal {
                signal_id: format!("rl_{exp_id}_{item_id}"),
                trace_id: tid,
                span_id: None,
                rollout_group_id: item_id.clone(),
                generation_id: gen_id.into(),
                policy_version: if is_v2 { 2 } else { 1 },
                step_index: turns,
                prm_reward: Some(score_val),
                outcome_reward: Some(score_val),
                verifier_passed: Some(score_val >= 0.5),
                logprob_sum: Some(if is_v2 { -11.4 } else { -14.2 }),
                ref_logprob_sum: Some(-11.8),
                entropy: Some(0.35),
                verifier: "swe_unit_tests".into(),
                created_ns: cur_t + 1_500_000,
                ..RlSignal::default()
            })?;
        }
    }

    // Seed bi-temporal cognitive memories (showing belief superseding without erasing history)
    db.put_memory(MemoryRecord {
        memory_id: "mem_deploy_v1".into(),
        tier: MemoryTier::Procedural,
        agent_name: "CodeFixAgent".into(),
        user_id: "user_0".into(),
        conversation_id: "conv_0".into(),
        content: "User deploys Rust services using legacy Docker Compose scripts".into(),
        edges: vec![MemoryEdge {
            subject: "user_0".into(),
            predicate: "deploys_with".into(),
            object: "docker-compose".into(),
        }],
        confidence: 0.90,
        salience: 0.80,
        valid_from_ns: base_ns,
        valid_until_ns: None,
        recorded_ns: base_ns,
        superseded_by: None,
        source_trace_id: Some(sample_trace_v1),
        source_span_id: None,
        tags: vec!["ops".into()],
        attributes: BTreeMap::new(),
    })?;
    db.supersede_memory(
        "mem_deploy_v1",
        MemoryRecord {
            memory_id: "mem_deploy_v2".into(),
            tier: MemoryTier::Procedural,
            agent_name: "CodeFixAgent".into(),
            user_id: "user_0".into(),
            conversation_id: "conv_0".into(),
            content: "User migrated Rust services to Kubernetes StatefulSets with Prometheus scraping".into(),
            edges: vec![MemoryEdge {
                subject: "user_0".into(),
                predicate: "deploys_with".into(),
                object: "kubernetes".into(),
            }],
            confidence: 0.98,
            salience: 0.95,
            valid_from_ns: base_ns + 300_000_000_000,
            valid_until_ns: None,
            recorded_ns: base_ns + 300_000_000_000,
            superseded_by: None,
            source_trace_id: Some(sample_trace_v2),
            source_span_id: None,
            tags: vec!["ops".into(), "k8s".into()],
            attributes: BTreeMap::new(),
        },
    )?;

    // Seed embodied robotics kinematics/VLA frames + hierarchical plan graph
    for step in 0..3u32 {
        let mut blobs = BTreeMap::new();
        blobs.insert(
            "camera.rgb_wrist".into(),
            Hash256(trajectdb::crypto::blake3::hash(format!("demo_frame_{step}").as_bytes())),
        );
        db.put_sensor_frame(SensorFrame {
            frame_id: format!("demo_frm_{step}"),
            embodiment_id: "unitree_g1_demo".into(),
            episode_id: "ep_demo_01".into(),
            trace_id: sample_trace_v2,
            step_index: step,
            timestamp_ns: base_ns + (step as u64) * 20_000_000,
            control_hz: 50.0,
            joint_positions: vec![0.1 * step as f32; 7],
            joint_velocities: vec![0.02; 7],
            joint_torques: vec![1.5; 7],
            ee_pose: [0.4, 0.1, 0.85, 0.0, 0.0, 0.0, 1.0],
            action_chunk: vec![0.01; 7],
            modal_blob_refs: blobs,
            task_instruction: "Assemble battery pack safely".into(),
            vla_latency_ms: 12.4 + step as f64,
            safety_interlock_triggered: false,
            battery_pct: 91.0,
            thermal_c: 39.5,
            reward: Some(if step == 2 { 1.0 } else { 0.2 }),
            is_terminal: step == 2,
            attributes: BTreeMap::new(),
        })?;
    }
    db.put_plan(PlanGraph {
        plan_id: "plan_demo_01".into(),
        trace_id: sample_trace_v2,
        agent_name: "CodeFixAgent".into(),
        version: 1,
        goal: "Fix authentication 429 regression and verify tests".into(),
        steps: vec![PlanStep {
            node_id: "p1".into(),
            parent_id: None,
            description: "Run targeted auth integration test".into(),
            status: "DONE".into(),
            predicted_outcome: "passes after retry backoff".into(),
            actual_outcome: "passed in 420ms".into(),
            prediction_error: 0.04,
        }],
        created_ns: base_ns,
    })?;

    db.flush()?;
    println!("\n1) Engine & Merkle-DAG Prefix Deduplication Stats:");
    print!("{}", db.query("STATS")?.render_ascii());

    println!("\n2) Columnar Analytical Aggregation (Cost & Latency by Model):");
    print!(
        "{}",
        db.query("SELECT model, COUNT(*) AS calls, SUM(cost_usd) AS total_cost, P50(duration_ms) AS p50_ms, P95(duration_ms) AS p95_ms FROM spans WHERE kind = 'LLM' GROUP BY model ORDER BY total_cost DESC")?
            .render_ascii()
    );

    println!("\n3) Experiment Statistical Diff (Welch t-test + McNemar + 95% Bootstrap CI):");
    print!(
        "{}",
        db.query("DIFF EXPERIMENTS 'exp_v1_baseline' VS 'exp_v2_candidate' METRIC 'correctness'")?
            .render_ascii()
    );

    println!("\n4) Structural Trajectory Pattern Query (Bash Retry Loops):");
    print!(
        "{}",
        db.query("SELECT trace_id, experiment_id, error_count, anomalies FROM traces WHERE TRAJECTORY 'TOOL(bash, ERROR) >> TOOL(bash){>=3}' LIMIT 5")?
            .render_ascii()
    );

    println!("\n5) Merkle-DAG Prompt-Cache Invalidation Diagnosis:");
    print!(
        "{}",
        db.query(&format!("ANALYZE CACHE '{}'", cache_bust_trace.to_hex()))?
            .render_ascii()
    );

    println!("\n6) Semantic Failure Mode Clustering (k=3):");
    print!("{}", db.query("CLUSTER FAILURES K 3")?.render_ascii());

    println!("\n7) Trajectory LCS Divergence Diff (v1 vs v2 on task_002):");
    print!(
        "{}",
        db.query(&format!(
            "DIFF TRAJECTORIES '{}' VS '{}'",
            sample_trace_v1.to_hex(),
            sample_trace_v2.to_hex()
        ))?
        .render_ascii()
    );

    println!("\n8) Zero-Copy Promotion of Failing Traces to Regression Dataset:");
    print!(
        "{}",
        db.query("PROMOTE TO DATASET 'regression_golden' FROM TRACES WHERE error_count > 0")?
            .render_ascii()
    );

    println!("\n9) Forkable Replay Checkpoint from Step 4:");
    print!(
        "{}",
        db.query(&format!("REPLAY '{}' FROM STEP 4", sample_trace_v1.to_hex()))?
            .render_ascii()
    );

    println!("\n10) 4-Level User Analytics (Conversations, Traces, Cost, Pass Rate):");
    print!(
        "{}",
        db.query("SELECT user_id, conversation_count, trace_count, total_cost_usd, pass_rate FROM users ORDER BY total_cost_usd DESC")?
            .render_ascii()
    );

    println!("\n11) Recursive Self-Improvement Policy Lineage (gen_0 -> gen_1):");
    print!("{}", db.query("SHOW LINEAGE")?.render_ascii());

    println!("\n12) Automated DPO Preference Pair Mining (margin >= 0.5):");
    print!("{}", db.query("MINE DPO PAIRS MIN_MARGIN 0.5")?.render_ascii());

    println!("\n13) Bi-Temporal Cognitive Memory Recall (Active Belief for user_0):");
    print!(
        "{}",
        db.query("RECALL MEMORY 'deploy Rust services' USER 'user_0' LIMIT 3")?
            .render_ascii()
    );

    println!("\n14) Deep CRC32C + BLAKE3 Integrity Scrubber:");
    print!("{}", db.query("VERIFY INTEGRITY")?.render_ascii());

    println!("\nDemo DB persisted at {}. Launch Web UI with:\n  trajectdb serve --data {}", dir.display(), dir.display());
    Ok(())
}

/// Comprehensive performance & compression benchmark suite.
fn cmd_bench(args: &[String]) -> trajectdb::Result<()> {
    let num_traces = flag_val(args, "--traces")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(200);
    let turns_per_trace = flag_val(args, "--turns")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(20);

    let dir = env::temp_dir().join(format!("trajectdb_bench_{}", SpanId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&dir);
    cfg.wal_sync_mode = SyncMode::EveryN(512);
    cfg.span_memtable_flush_rows = 2000;
    cfg.auto_sketch_embeddings = true;
    let db = TrajectDb::open(cfg)?;

    let sys = ChatMessage::new(
        "system",
        "You are a production autonomous software agent with 24 tool definitions and repository coding standards. "
            .repeat(20),
    );

    let mut raw_json_bytes: u64 = 0;
    let mut trace_ids = Vec::with_capacity(num_traces);
    let total_spans = num_traces * turns_per_trace;

    let mut batches = Vec::with_capacity(num_traces);
    for tr in 0..num_traces {
        let tid = TraceId::new_random();
        trace_ids.push(tid);
        let mut history = vec![
            sys.clone(),
            ChatMessage::new("user", format!("Solve production issue #{tr} in microservice auth-gateway")),
        ];
        let mut batch = Vec::with_capacity(turns_per_trace);
        for step in 0..turns_per_trace {
            history.push(ChatMessage::new(
                "assistant",
                format!("Turn {step} analysis for trace {tr}: inspecting logs and running tests"),
            ));
            let s = Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                user_id: format!("user_{}", tr % 25),
                conversation_id: format!("conv_{}", tr % 80),
                agent_name: "BenchAgent".into(),
                name: format!("llm_turn_{step}"),
                kind: if step % 2 == 0 { SpanKind::Llm } else { SpanKind::Tool },
                model: if tr % 2 == 0 { "claude-4-sonnet".into() } else { "gpt-4o".into() },
                tool_name: if step % 2 == 1 { "bash".into() } else { String::new() },
                start_ns: 1_700_000_000_000_000_000 + ((tr * turns_per_trace + step) as u64) * 1_000_000,
                end_ns: 1_700_000_000_000_000_000 + ((tr * turns_per_trace + step) as u64) * 1_000_000 + 250_000_000,
                status: if step == 3 && tr % 10 == 0 { SpanStatus::Error } else { SpanStatus::Ok },
                status_message: if step == 3 && tr % 10 == 0 {
                    "HTTP 429 rate limit exceeded".into()
                } else {
                    String::new()
                },
                input_tokens: 1500 + (step as u64) * 400,
                output_tokens: 180,
                cache_read_tokens: if step > 0 { 1500 + ((step - 1) as u64) * 400 } else { 0 },
                step_index: step as u32,
                input_messages: if step % 2 == 0 { history.clone() } else { Vec::new() },
                output_text: format!("Completed turn {step} for issue #{tr}"),
                experiment_id: if tr % 2 == 0 { "bench_a".into() } else { "bench_b".into() },
                dataset_item_id: format!("item_{}", tr / 2),
                ..Span::default()
            };
            raw_json_bytes += s.to_json().to_canonical_string().len() as u64;
            batch.push(s);
        }
        batches.push(batch);
    }
    let t_ingest = Instant::now();
    for batch in batches {
        db.ingest_spans(batch)?;
    }
    let hot_ingest_secs = t_ingest.elapsed().as_secs_f64();
    db.flush()?;
    let ingest_secs = t_ingest.elapsed().as_secs_f64();

    // Benchmark mutable LSM eval score upserts
    let t_eval = Instant::now();
    let mut scores = Vec::with_capacity(num_traces);
    for (i, &tid) in trace_ids.iter().enumerate() {
        scores.push(EvalScore {
            score_id: format!("sc_{i}"),
            trace_id: tid,
            span_id: None,
            name: "correctness".into(),
            value_num: Some(if i % 4 == 0 { 0.2 } else { 0.95 }),
            value_bool: Some(i % 4 != 0),
            value_cat: None,
            source: ScoreSource::LlmJudge,
            evaluator_version: "v1".into(),
            rationale: "automated benchmark".into(),
            experiment_id: if i % 2 == 0 { "bench_a".into() } else { "bench_b".into() },
            dataset_item_id: format!("item_{}", i / 2),
            created_ns: now_unix_nanos(),
            version_ns: now_unix_nanos(),
        });
    }
    db.put_scores(scores)?;
    let eval_ms = t_eval.elapsed().as_secs_f64() * 1000.0;

    // Benchmark queries
    let t_agg = Instant::now();
    let _ = db.query("SELECT model, COUNT(*), SUM(cost_usd), P95(duration_ms) FROM spans GROUP BY model")?;
    let agg_ms = t_agg.elapsed().as_secs_f64() * 1000.0;

    let t_cached = Instant::now();
    let _ = db.query("SELECT model, COUNT(*), SUM(cost_usd), P95(duration_ms) FROM spans GROUP BY model")?;
    let cached_ms = t_cached.elapsed().as_secs_f64() * 1000.0;

    let t_tree = Instant::now();
    let _ = db.get_trace_tree(&trace_ids[num_traces / 2])?;
    let tree_ms = t_tree.elapsed().as_secs_f64() * 1000.0;

    let t_bm25 = Instant::now();
    let hits = db.search_fulltext("429 rate limit", 10)?;
    let bm25_ms = t_bm25.elapsed().as_secs_f64() * 1000.0;

    let t_hnsw = Instant::now();
    let vhits = db.search_vector_text("HTTP 429 rate limit exceeded", 10)?;
    let hnsw_ms = t_hnsw.elapsed().as_secs_f64() * 1000.0;

    let t_diff = Instant::now();
    let _ = db.diff_experiments("bench_a", "bench_b", "correctness")?;
    let diff_ms = t_diff.elapsed().as_secs_f64() * 1000.0;

    let t_users = Instant::now();
    let users_res = db.query("SELECT user_id, conversation_count, trace_count, total_cost_usd, pass_rate FROM users ORDER BY total_cost_usd DESC LIMIT 10")?;
    let users_ms = t_users.elapsed().as_secs_f64() * 1000.0;

    let t_scrub = Instant::now();
    let scrub_rep = db.verify_integrity()?;
    let scrub_ms = t_scrub.elapsed().as_secs_f64() * 1000.0;

    let stats = db.stats()?;
    let total_disk_bytes = dir_size(&dir);

    // Benchmark cold restart / recovery
    drop(db);
    let t_reopen = Instant::now();
    let _db2 = TrajectDb::open_path(&dir)?;
    let reopen_ms = t_reopen.elapsed().as_secs_f64() * 1000.0;

    // Dedicated Ultra-Wide 2,000-Attribute Shredded Columnar Benchmark (100 spans x 2,000 attrs = 200,000 attrs)
    let wide_dir = env::temp_dir().join(format!("trajectdb_wide_bench_{}", SpanId::new_random().to_hex()));
    let wide_db = TrajectDb::open(DbConfig::new(&wide_dir))?;
    let mut wide_batch = Vec::with_capacity(100);
    for i in 0..100usize {
        let mut attrs = BTreeMap::new();
        attrs.insert("tenant.region".into(), JsonValue::String(if i % 2 == 0 { "us-west".into() } else { "eu-central".into() }));
        attrs.insert("flag.canary".into(), JsonValue::Bool(i % 4 == 0));
        for k in 0..1998usize {
            attrs.insert(format!("attr_{k:04}"), JsonValue::Int((k + i) as i64));
        }
        wide_batch.push(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            user_id: format!("u_{}", i % 10),
            agent_name: "WideBench".into(),
            name: "wide_span".into(),
            kind: SpanKind::Llm,
            model: "claude-4-sonnet".into(),
            start_ns: 1_700_000_000_000_000_000 + (i as u64) * 1_000_000,
            end_ns: 1_700_000_000_000_000_000 + (i as u64) * 1_000_000 + 100_000_000,
            cost_usd: 0.02,
            attributes: attrs,
            ..Span::default()
        });
    }
    let t_wide_in = Instant::now();
    wide_db.ingest_spans(wide_batch)?;
    wide_db.flush()?;
    let wide_ingest_ms = t_wide_in.elapsed().as_secs_f64() * 1000.0;

    let t_wide_q = Instant::now();
    let wide_res = wide_db.query("SELECT attributes->'tenant.region' AS region, COUNT(*) AS cnt, SUM(cost_usd) AS cost FROM spans WHERE attributes->'flag.canary' = true GROUP BY attributes->'tenant.region'")?;
    let wide_query_ms = t_wide_q.elapsed().as_secs_f64() * 1000.0;
    drop(wide_db);
    let _ = fs::remove_dir_all(&wide_dir);

    println!("=== TrajectDB Benchmark Report ===");
    println!("Workload:                  {num_traces} traces x {turns_per_trace} turns = {total_spans} spans");
    println!("Hot Path Ingest (WAL+DAG): {:.3}s ({:.0} spans/sec)", hot_ingest_secs, total_spans as f64 / hot_ingest_secs.max(1e-6));
    println!("Ingest + Async Idx + Flush:{:.3}s ({:.0} spans/sec)", ingest_secs, total_spans as f64 / ingest_secs.max(1e-6));
    println!("Raw Uncompressed JSON:     {:.2} MiB", raw_json_bytes as f64 / (1024.0 * 1024.0));
    println!("Total On-Disk Footprint:   {:.2} MiB ({:.2}x overall compression vs raw JSON)",
        total_disk_bytes as f64 / (1024.0 * 1024.0),
        raw_json_bytes as f64 / total_disk_bytes.max(1) as f64
    );
    println!("Merkle-DAG Payload Dedup:  {:.2}x ({:.2} MiB logical -> {:.2} MiB physical, {} deduped msg refs)",
        stats.merkle.dedup_savings_ratio(),
        stats.merkle.total_logical_bytes as f64 / (1024.0 * 1024.0),
        stats.merkle.total_physical_bytes as f64 / (1024.0 * 1024.0),
        stats.merkle.deduplicated_message_refs
    );
    println!("Eval LSM Overlay Upsert:   {num_traces} scores in {eval_ms:.2} ms");
    println!("SQL Analytical Group-By:   {agg_ms:.2} ms (vectorized columnar fast-path; cached repeat: {cached_ms:.3} ms)");
    println!("4-Level User Aggregation:  {users_ms:.2} ms ({} users)", users_res.rows.len());
    println!("2,000-Attr Shredded Query: {wide_query_ms:.2} ms (200k attrs shredded in {wide_ingest_ms:.1} ms, {} groups)", wide_res.rows.len());
    println!("Single Trace Tree Lookup:  {tree_ms:.2} ms (Bloom-pruned)");
    println!("BM25 Full-Text Search:     {bm25_ms:.2} ms ({} hits)", hits.len());
    println!("HNSW Vector Search (SQ8):  {hnsw_ms:.2} ms ({} hits)", vhits.len());
    println!("Experiment Diff + Boot CI: {diff_ms:.2} ms");
    println!("Deep BLAKE3 Integrity Scrub: {scrub_ms:.2} ms ({} chunks verified, healthy={})", scrub_rep.chunks_blake3_verified, scrub_rep.is_healthy());
    println!("Cold Reopen & Recovery:    {reopen_ms:.2} ms");

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

fn dir_size(path: &PathBuf) -> u64 {
    let mut sum = 0u64;
    if let Ok(entries) = fs::read_dir(path) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                sum += dir_size(&p);
            } else if let Ok(m) = p.metadata() {
                sum += m.len();
            }
        }
    }
    sum
}

/// 1-command local interactive quickstart: seeds realistic AI agent traces, MCP calls, 40+ typed
/// shredded attributes, voice turns, eval scores & cognitive memories, then serves HTTP/Web UI + PGwire!
fn cmd_quickstart(args: &[String]) -> Result<()> {
    let parsed = ParsedArgs::parse(
        args,
        &["--data", "--bind", "--pg-bind"],
        &["--no-seed"],
    )?;
    if !parsed.positionals.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "unexpected positional arguments to 'quickstart': {:?}",
            parsed.positionals
        )));
    }
    let data_dir = parsed
        .val_or_env("--data", "TRAJECTDB_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./trajectdb_quickstart"));
    let bind = parsed
        .val_or_env("--bind", "TRAJECTDB_BIND")
        .unwrap_or_else(|| "127.0.0.1:4318".into());
    let pg_bind = parsed
        .val_or_env("--pg-bind", "TRAJECTDB_PG_BIND")
        .unwrap_or_else(|| "127.0.0.1:5432".into());
    if !is_loopback_bind(&bind) || !is_loopback_bind(&pg_bind) {
        return Err(DbError::InvalidArgument(
            "quickstart binds to loopback only for safety; use 'trajectdb serve' with TLS + API keys for network binds".into(),
        ));
    }

    let db = TrajectDb::open(DbConfig::new(&data_dir))?;
    if !parsed.bool_or_env("--no-seed", "TRAJECTDB_NO_SEED")
        && db.stats()?.total_spans == 0
    {
        let base_ns = now_unix_nanos().saturating_sub(60_000_000_000);
        let sys_prompt = "You are a Frontier AI Software Engineering & Voice Agent powered by TrajectDB. \
                          Always verify SQL queries, cite tool outputs, and respect latency SLAs.";
        let mut seed_spans = Vec::new();
        let projects = ["proj_futureagi", "proj_voice_ops"];
        let regions = ["us-east", "us-west", "eu-central"];
        let models = ["claude-4-sonnet", "gpt-5", "gemini-2.5-pro"];
        for t_idx in 0..6u64 {
            let tid = TraceId::new_random();
            let root_id = SpanId::new_random();
            let proj = projects[(t_idx as usize) % projects.len()];
            let reg = regions[(t_idx as usize) % regions.len()];
            let model = models[(t_idx as usize) % models.len()];
            let mut msgs = vec![ChatMessage::new("system", sys_prompt)];
            for step in 0..4u32 {
                msgs.push(ChatMessage::new(
                    "user",
                    format!("Step {step}: analyze latency spike in {reg} for {proj}"),
                ));
                let mut attrs = BTreeMap::new();
                attrs.insert("project_id".into(), JsonValue::String(proj.into()));
                attrs.insert("environment".into(), JsonValue::String("production".into()));
                attrs.insert("prompt_name".into(), JsonValue::String("incident_triage".into()));
                attrs.insert("prompt_version".into(), JsonValue::String("v3".into()));
                attrs.insert("tenant.region".into(), JsonValue::String(reg.into()));
                attrs.insert("flag.canary".into(), JsonValue::Bool(t_idx % 2 == 0));
                attrs.insert("ttft_ms".into(), JsonValue::Float(95.0 + (step as f64) * 18.0));
                for k in 0..32usize {
                    attrs.insert(
                        format!("telemetry.metric_{k:02}"),
                        JsonValue::Float(((t_idx as usize * 11 + k) % 100) as f64),
                    );
                }
                let is_mcp = step == 1;
                let sp = Span {
                    trace_id: tid,
                    span_id: if step == 0 {
                        root_id
                    } else {
                        SpanId::new_random()
                    },
                    parent_span_id: if step == 0 { None } else { Some(root_id) },
                    user_id: format!("user_{}", (t_idx % 3) + 1),
                    conversation_id: format!("sess_{}", (t_idx % 2) + 1),
                    session_id: format!("sess_{}", (t_idx % 2) + 1),
                    agent_name: if t_idx % 2 == 0 {
                        "TriageAgent".into()
                    } else {
                        "VoiceCopilot".into()
                    },
                    name: if is_mcp {
                        "mcp.query_metrics".into()
                    } else {
                        format!("llm.turn_{step}")
                    },
                    kind: if is_mcp { SpanKind::Mcp } else { SpanKind::Llm },
                    model: model.into(),
                    tool_name: if is_mcp {
                        "trajectdb_query_sql".into()
                    } else {
                        String::new()
                    },
                    start_ns: base_ns + (t_idx * 5 + step as u64) * 1_000_000_000,
                    end_ns: base_ns
                        + (t_idx * 5 + step as u64) * 1_000_000_000
                        + (140 + step as u64 * 45) * 1_000_000,
                    status: if t_idx == 5 && step == 1 {
                        SpanStatus::Error
                    } else {
                        SpanStatus::Ok
                    },
                    input_tokens: 900 + step as u64 * 250,
                    output_tokens: 210 + step as u64 * 40,
                    cost_usd: 0.004 + (step as f64) * 0.0015,
                    step_index: step,
                    input_messages: msgs.clone(),
                    output_text: if is_mcp {
                        "Returned 12 p95 latency buckets cleanly".into()
                    } else {
                        format!("Root cause isolated in {reg}; timeout retry threshold tuned.")
                    },
                    attributes: attrs,
                    ..Span::default()
                };
                seed_spans.push(sp);
                msgs.push(ChatMessage::new(
                    "assistant",
                    format!("Completed step {step} analysis cleanly."),
                ));
            }
            let _ = db.put_score(EvalScore {
                score_id: format!("qs_score_{t_idx}"),
                trace_id: tid,
                span_id: None,
                name: "groundedness".into(),
                value_num: Some(if t_idx == 5 { 0.42 } else { 0.94 }),
                value_bool: Some(t_idx != 5),
                value_cat: None,
                source: ScoreSource::LlmJudge,
                evaluator_version: "judge-v3".into(),
                rationale: "Verified against tool outputs".into(),
                experiment_id: if t_idx < 3 {
                    "exp_baseline".into()
                } else {
                    "exp_v3_candidate".into()
                },
                dataset_item_id: format!("item_{}", t_idx % 3),
                created_ns: now_unix_nanos(),
                version_ns: now_unix_nanos(),
            });
        }
        db.ingest_spans(seed_spans)?;
        let _ = db.put_memory(MemoryRecord {
            memory_id: "mem_quickstart_01".into(),
            tier: MemoryTier::Procedural,
            user_id: "user_1".into(),
            agent_name: "TriageAgent".into(),
            conversation_id: "sess_1".into(),
            content: "Always check attribute_catalog and P95(duration_ms) by tenant.region before scaling replicas.".into(),
            confidence: 0.96,
            salience: 0.92,
            valid_from_ns: base_ns,
            valid_until_ns: None,
            superseded_by: None,
            source_trace_id: None,
            source_span_id: None,
            tags: vec!["quickstart".into(), "ops".into()],
            edges: Vec::new(),
            attributes: BTreeMap::new(),
            recorded_ns: base_ns,
        });
        db.flush()?;
    }

    install_signal_handlers();
    let mut http_cfg = HttpServerConfig::new(&bind);
    http_cfg.workers = 8;
    let http_srv = spawn_server_with_config(db.clone(), http_cfg)?;
    let pg_cfg = PgWireConfig::new(&pg_bind);
    let pg_srv = spawn_pgwire_server_with_config(db.clone(), pg_cfg).ok();

    println!("=========================================================================");
    println!("  TrajectDB v{} Quickstart LIVE!", env!("CARGO_PKG_VERSION"));
    println!("=========================================================================");
    println!("  Web Console & Autocomplete : http://{}/ui", http_srv.addr);
    println!("  OTLP/HTTP Endpoint         : http://{}/v1/traces", http_srv.addr);
    println!("  ClickHouse HTTP Drop-In    : http://{}/?query=SELECT+COUNT(*)+FROM+observations", http_srv.addr);
    println!("  Live Autocomplete API      : http://{}/api/v1/autocomplete?prefix=pro", http_srv.addr);
    println!("  Native MCP Server          : http://{}/mcp", http_srv.addr);
    if let Some(ref pg) = pg_srv {
        println!("  PostgreSQL Wire (psql)     : psql \"host=127.0.0.1 port={} dbname=trajectdb\"", pg.addr.rsplit_once(':').map(|(_, p)| p).unwrap_or("5432"));
    }
    println!("  Data Directory             : {}", data_dir.display());
    println!("=========================================================================");
    println!("  Press Ctrl+C to stop cleanly.");

    while !SIGNAL_STOP.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(100));
    }
    http_srv.begin_drain();
    if let Some(pg) = pg_srv {
        pg.stop();
    }
    http_srv.stop();
    let _ = db.flush();
    Ok(())
}

fn cmd_pack(args: &[String]) -> Result<()> {
    if args.len() != 2 {
        return Err(DbError::InvalidArgument(
            "usage: trajectdb pack <src_data_dir> <out_file.tdb>".into(),
        ));
    }
    let stats = trajectdb::pack_dir_to_tdb(&args[0], &args[1])?;
    println!(
        "Packed {} files ({} B -> {} B, {:.2}x) into {} [blake3={}]",
        stats.file_count,
        stats.raw_bytes,
        stats.compressed_bytes,
        stats.ratio,
        args[1],
        stats.blake3_hex
    );
    Ok(())
}

fn cmd_unpack(args: &[String]) -> Result<()> {
    if args.len() != 2 {
        return Err(DbError::InvalidArgument(
            "usage: trajectdb unpack <in_file.tdb> <dst_data_dir>".into(),
        ));
    }
    let stats = trajectdb::unpack_tdb_to_dir(&args[0], &args[1])?;
    println!(
        "Unpacked {} files ({} B -> {} B) into {} [blake3={} VERIFIED]",
        stats.file_count,
        stats.compressed_bytes,
        stats.raw_bytes,
        args[1],
        stats.blake3_hex
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_multi_raft_shards_spec_valid() {
        let spec = "0=1@http://s0a:4318|127.0.0.1:7100+2@http://s0b:4318|127.0.0.1:7101,1=4@https://s1a:4318/|s1a:7200+5@https://s1b:4318|s1b:7200";
        let map = parse_multi_raft_shards_spec(spec).expect("valid multi-raft spec");
        assert_eq!(map.len(), 2);
        let s0 = &map[&0];
        assert_eq!(s0.len(), 2);
        assert_eq!(s0[0].node_id, 1);
        assert_eq!(s0[0].shard_id, 0);
        assert_eq!(s0[0].http_addr, "http://s0a:4318");
        assert_eq!(s0[0].raft_addr, "127.0.0.1:7100");
        assert_eq!(s0[1].node_id, 2);
        assert_eq!(s0[1].raft_addr, "127.0.0.1:7101");

        let s1 = &map[&1];
        assert_eq!(s1.len(), 2);
        assert_eq!(s1[0].node_id, 4);
        assert_eq!(s1[0].http_addr, "https://s1a:4318");
        assert_eq!(s1[0].raft_addr, "s1a:7200");
    }

    #[test]
    fn test_parse_multi_raft_shards_spec_rejects_malformed() {
        assert!(parse_multi_raft_shards_spec("").is_err());
        // duplicate shard
        assert!(
            parse_multi_raft_shards_spec(
                "0=1@http://127.0.0.1:4318|127.0.0.1:7100,0=2@http://127.0.0.1:4319|127.0.0.1:7101"
            )
            .is_err()
        );
        // duplicate node id in same shard
        assert!(
            parse_multi_raft_shards_spec(
                "0=1@http://127.0.0.1:4318|127.0.0.1:7100+1@http://127.0.0.1:4319|127.0.0.1:7101"
            )
            .is_err()
        );
        // node_id 0 rejected
        assert!(
            parse_multi_raft_shards_spec("0=0@http://127.0.0.1:4318|127.0.0.1:7100").is_err()
        );
        // missing scheme
        assert!(parse_multi_raft_shards_spec("0=1@127.0.0.1:4318|127.0.0.1:7100").is_err());
        // missing raft port
        assert!(
            parse_multi_raft_shards_spec("0=1@http://127.0.0.1:4318|127.0.0.1").is_err()
        );
    }

    #[test]
    fn test_is_loopback_endpoint_url() {
        assert!(is_loopback_endpoint_url("http://127.0.0.1:4318"));
        assert!(is_loopback_endpoint_url("https://localhost:4318/api"));
        assert!(is_loopback_endpoint_url("http://[::1]:4318"));
        assert!(!is_loopback_endpoint_url("http://10.0.0.5:4318"));
        assert!(!is_loopback_endpoint_url("https://s0a.svc.cluster.local:4318"));
    }

    #[test]
    fn test_coordinator_with_api_keys_file_loads_rbac_and_tenant_policies() {
        let path = env::temp_dir().join(format!(
            "trajectdb_coord_keys_{}.txt",
            SpanId::new_random().to_hex()
        ));
        fs::write(
            &path,
            "admin:k_admin\nanalyst:k_ro\ningestor:k_t1:project_id=proj_alpha\n",
        )
        .expect("write temp api keys file");
        let cfg = CoordinatorConfig::new("127.0.0.1:0")
            .with_api_keys_file(&path)
            .expect("load coordinator api keys file");
        let _ = fs::remove_file(&path);
        assert_eq!(cfg.api_key_hashes.len(), 3);
        assert_eq!(cfg.admin_api_key_hashes.len(), 1);
        assert_eq!(cfg.api_key_policies.len(), 3);
        assert!(cfg.api_key_policies[0].is_admin);
        assert!(!cfg.api_key_policies[1].can_write);
        assert!(cfg.api_key_policies[2].can_write);
        assert_eq!(
            cfg.api_key_policies[2].tenant_scopes.get("project_id"),
            Some(&vec!["proj_alpha".to_string()])
        );
    }

    #[test]
    fn test_coordinator_kms_key_file_and_env_wire_spill_key_ring() {
        let key_hex = "a1".repeat(32);
        let key_path = env::temp_dir().join(format!(
            "trajectdb_coord_kms_{}.key",
            SpanId::new_random().to_hex()
        ));
        fs::write(&key_path, &key_hex).expect("write temp kms key file");

        let args = vec![
            "--kms-key-file".to_string(),
            key_path.display().to_string(),
        ];
        let parsed = ParsedArgs::parse(&args, &["--kms-key-file", "--kms-key-env"], &[]).unwrap();
        let kr = load_keyring(&parsed)
            .expect("load keyring from --kms-key-file")
            .expect("expected Some(KeyRing)");
        let cfg = CoordinatorConfig::new("127.0.0.1:0").with_spill_key_ring(kr);
        assert!(cfg.spill_key_ring.is_some());
        let _ = fs::remove_file(&key_path);

        // Unset --kms-key-env MUST fail closed instead of silently returning None!
        let bad_args = vec![
            "--kms-key-env".to_string(),
            "TRAJECTDB_DEFINITELY_UNSET_KMS_VAR_9999".to_string(),
        ];
        let parsed_bad =
            ParsedArgs::parse(&bad_args, &["--kms-key-file", "--kms-key-env"], &[]).unwrap();
        assert!(load_keyring(&parsed_bad).is_err());
    }
}
