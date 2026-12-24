//! `trajectdb <command> --help` prints usage and exits 0 for commands whose parsers have no
//! help handling of their own, without starting a daemon, probing a URL or touching data.
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use trajectdb::SpanId;

#[test]
fn subcommand_help_prints_usage_without_side_effects() {
    let dir = std::env::temp_dir().join(format!("ome2264-{}", SpanId::new_random().to_hex()));
    fs::create_dir(&dir).unwrap();
    let cases: &[(&str, &str)] = &[
        ("raft", "trajectdb raft"),
        ("compactor", "trajectdb compactor"),
        ("gc", "trajectdb gc"),
        ("healthcheck", "trajectdb healthcheck"),
        ("flush", "trajectdb flush"),
        ("ingest", "trajectdb ingest"),
        ("quickstart", "trajectdb quickstart"),
        ("stats", "trajectdb stats"),
        ("pack", "trajectdb pack"),
        ("unpack", "trajectdb unpack"),
        ("embedded-recover", "trajectdb embedded-recover"),
        ("scrub", "trajectdb scrub"),
        ("verify", "trajectdb scrub"),
    ];
    for &(command, expected) in cases {
        for flag in ["-h", "--help"] {
            let out = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
                .current_dir(&dir)
                .args([command, flag])
                .env_remove("TRAJECTDB_DATA_DIR")
                .env_remove("TRAJECTDB_URL")
                .output()
                .unwrap();
            assert!(out.status.success(), "{command} {flag}: {out:?}");
            let stdout = String::from_utf8(out.stdout).unwrap();
            assert!(stdout.starts_with("USAGE:"), "{command} {flag}: {stdout}");
            assert!(stdout.contains(expected), "{command} {flag}: {stdout}");
        }
    }
    let leftovers: Vec<PathBuf> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).collect();
    let _ = fs::remove_dir_all(&dir);
    assert!(leftovers.is_empty(), "help created files: {leftovers:?}");
}

#[test]
fn unknown_flags_still_fail_for_commands_without_help() {
    for command in ["raft", "compactor", "gc"] {
        let out = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
            .args([command, "--drain-secs", "1"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{command}: {out:?}");
    }
}
