//! `scripts/run_72h_soak_gcp.sh` must fail closed before it calls gcloud.
//!
//! - An empty project, subnet or network tag list is refused, as is a project name that contains
//!   "prod", and no `gcloud` command runs. There is no built-in subnet or tag to fall back to.
//! - The create call passes the caller's project, subnet and tags together with
//!   `--no-service-account --no-scopes --no-address`, and no service account, scope, address or
//!   network interface. It comes only after the read-only project-label, subnet and firewall
//!   queries, each against the caller's project.
//!
//! A fake `gcloud` first on `PATH` records each call and answers those three queries for an
//! allowlisted, labelled staging project whose tags have a deny-all ingress rule (the approach of
//! `tests/soak_script_guard.rs`), so no test reaches GCP. HOME and XDG_CONFIG_HOME point into the
//! scratch directory, so an operator's own soak configuration never reaches a run.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Launcher settings a developer shell may export; each run starts without them.
const SOAK_ENV: [&str; 8] = [
    "TRAJECTDB_SOAK_PROJECT",
    "TRAJECTDB_SOAK_ZONE",
    "TRAJECTDB_SOAK_SUBNET",
    "TRAJECTDB_SOAK_TAGS",
    "TRAJECTDB_SOAK_MACHINE",
    "TRAJECTDB_SOAK_ALLOWED_PROJECTS",
    "TRAJECTDB_SOAK_REQUIRED_LABEL",
    "TRAJECTDB_SOAK_ALLOWED_REGIONS",
];

/// The staging label the fake `gcloud` reports for every project, and the one region it holds
/// the subnets in.
const LABEL_KEY: &str = "env";
const LABEL_VALUE: &str = "staging";
const REGION: &str = "us-central1";
const NETWORK: &str =
    "https://www.googleapis.com/compute/v1/projects/stg/global/networks/soak-network";

/// The operator allowlist, label and region list the create cases pass in the environment.
const OPERATOR_ENV: [(&str, &str); 3] = [
    ("TRAJECTDB_SOAK_ALLOWED_PROJECTS", "stg, stg2"),
    ("TRAJECTDB_SOAK_REQUIRED_LABEL", "env=staging"),
    ("TRAJECTDB_SOAK_ALLOWED_REGIONS", REGION),
];

/// Ends each call in the fake `gcloud` log, so calls can be told apart.
const CALL_END: &str = "-- end of gcloud call --";

/// The read-only queries the launcher must make before it creates the VM.
const READ_ONLY_QUERIES: [&[&str]; 3] = [
    &["projects", "describe"],
    &["compute", "networks", "subnets", "describe"],
    &["compute", "firewall-rules", "list"],
];

const PROJECT_IS_REQUIRED_MESSAGE: &str =
    "--project <gcp-project> (or TRAJECTDB_SOAK_PROJECT) is required";
const PROD_PROJECT_REFUSED_MESSAGE: &str =
    "Refusing to launch soak VM in production-named project 'prod'";
const SUBNET_IS_REQUIRED_MESSAGE: &str =
    "--subnet <vpc-subnet> (or TRAJECTDB_SOAK_SUBNET) is required";
const TAGS_ARE_REQUIRED_MESSAGE: &str = "--tags <net-tags> (or TRAJECTDB_SOAK_TAGS) is required";

/// The fake `gcloud`: appends each argument, one per line, then `CALL_END` to `$GCLOUD_LOG`. It
/// answers the label query for `LABEL_KEY`, the subnet query in `REGION` and the firewall list
/// (from `$FAKE_FIREWALL_JSON`), accepts the create, and fails any other call.
fn fake_gcloud() -> String {
    format!(
        r#"#!/bin/sh
printf '%s\n' "$@" >> "$GCLOUD_LOG"
printf '%s\n' '{CALL_END}' >> "$GCLOUD_LOG"
if [ "$1 $2" = "projects describe" ]; then
  for a in "$@"; do
    if [ "$a" = "--format=value(labels.{LABEL_KEY})" ]; then
      printf '%s\n' '{LABEL_VALUE}'
      exit 0
    fi
  done
  printf '\n'
  exit 0
fi
if [ "$1 $2 $3 $4" = "compute networks subnets describe" ]; then
  region=""
  prev=""
  for a in "$@"; do
    if [ "$prev" = "--region" ]; then region="$a"; fi
    prev="$a"
  done
  if [ "$region" = '{REGION}' ]; then
    printf '%s\n' '{NETWORK}'
    exit 0
  fi
  echo "ERROR: (gcloud.compute.networks.subnets.describe) subnet not found" >&2
  exit 1
fi
if [ "$1 $2 $3" = "compute firewall-rules list" ]; then
  cat "$FAKE_FIREWALL_JSON"
  exit 0
fi
if [ "$1 $2 $3" = "compute instances create" ]; then
  exit 0
fi
echo "fake gcloud: unexpected call: $*" >&2
exit 2
"#
    )
}

/// Firewall rules on `NETWORK`: a deny-all ingress rule for the tags the create cases use, and
/// the IAP tcp:22 allow that the launcher lets outrank it.
fn firewall_rules() -> String {
    format!(
        r#"[{{"name":"soak-deny-all","network":"{NETWORK}","direction":"INGRESS","priority":1000,"sourceRanges":["0.0.0.0/0"],"targetTags":["fw","fw2"],"denied":[{{"IPProtocol":"all"}}],"disabled":false}},{{"name":"allow-iap","network":"{NETWORK}","direction":"INGRESS","priority":900,"sourceRanges":["35.235.240.0/20"],"allowed":[{{"IPProtocol":"tcp","ports":["22"]}}],"disabled":false}}]"#
    )
}

/// A scratch directory with a recording `gcloud` in `bin/`, removed when the test ends.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Scratch {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "tra1-{tag}-{}-{nanos}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let bin = dir.join("bin");
        fs::create_dir_all(&bin).unwrap();
        let gcloud = bin.join("gcloud");
        fs::write(&gcloud, fake_gcloud()).unwrap();
        fs::set_permissions(gcloud, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(dir.join("firewall.json"), firewall_rules()).unwrap();
        // Empty HOME and XDG_CONFIG_HOME: no operator soak.env is ever read.
        fs::create_dir_all(dir.join("home")).unwrap();
        fs::create_dir_all(dir.join("config")).unwrap();
        Scratch(dir)
    }

    fn log(&self) -> PathBuf {
        self.0.join("gcloud.log")
    }

    /// Runs the launcher with `args` and `env`, the recording `gcloud` first on `PATH`, HOME and
    /// XDG_CONFIG_HOME inside the scratch directory, and no inherited `TRAJECTDB_SOAK_*` value.
    fn launch(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        let inherited = std::env::var_os("PATH").unwrap_or_default();
        let bin = std::iter::once(self.0.join("bin"));
        let path = std::env::join_paths(bin.chain(std::env::split_paths(&inherited))).unwrap();
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/run_72h_soak_gcp.sh");
        let mut cmd = Command::new("bash");
        cmd.arg(script)
            .args(args)
            .current_dir(&self.0)
            .env("PATH", path)
            .env("HOME", self.0.join("home"))
            .env("XDG_CONFIG_HOME", self.0.join("config"))
            .env("FAKE_FIREWALL_JSON", self.0.join("firewall.json"))
            .env("GCLOUD_LOG", self.log());
        for name in SOAK_ENV {
            cmd.env_remove(name);
        }
        for &(name, value) in env {
            cmd.env(name, value);
        }
        cmd.output().expect("start bash")
    }

    /// Arguments of every recorded gcloud call, one per line; empty when gcloud never ran.
    fn recorded(&self) -> Vec<String> {
        match fs::read_to_string(self.log()) {
            Ok(text) => text.lines().map(str::to_owned).collect(),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(err) => panic!("read {}: {err}", self.log().display()),
        }
    }

    /// The recorded gcloud calls in order, each as its list of arguments.
    fn calls(&self) -> Vec<Vec<String>> {
        let mut calls = Vec::new();
        let mut call = Vec::new();
        for line in self.recorded() {
            if line == CALL_END {
                calls.push(std::mem::take(&mut call));
            } else {
                call.push(line);
            }
        }
        assert!(call.is_empty(), "unterminated gcloud call in the log: {call:?}");
        calls
    }
}

fn describe(out: &Output) -> String {
    format!(
        "status {}\n--- stdout ---\n{}\n--- stderr ---\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// The value after the only `flag` argument.
fn value_after<'a>(args: &'a [String], flag: &str) -> &'a str {
    let at: Vec<usize> = (0..args.len()).filter(|&i| args[i] == flag).collect();
    assert_eq!(at.len(), 1, "expected one {flag} argument: {args:?}");
    args.get(at[0] + 1).map_or("", String::as_str)
}

/// Finds the one create call among the recorded calls and checks it against the project, subnet,
/// tags and zone it was given. Before it, each read-only query in `READ_ONLY_QUERIES` must have
/// run once against the same project, and no other gcloud call may have run.
fn assert_isolated_create(
    calls: &[Vec<String>],
    project: &str,
    subnet: &str,
    tags: &str,
    zone: &str,
) {
    let creates: Vec<usize> = calls
        .iter()
        .enumerate()
        .filter(|(_, call)| call.len() > 4 && call[..3] == ["compute", "instances", "create"])
        .map(|(at, _)| at)
        .collect();
    assert_eq!(
        creates.len(),
        1,
        "expected one instance create call from the launcher: {calls:?}"
    );
    let create_at = creates[0];
    for query in READ_ONLY_QUERIES {
        let runs: Vec<usize> = calls
            .iter()
            .enumerate()
            .filter(|(_, call)| call.len() > query.len() && call[..query.len()] == query[..])
            .map(|(at, _)| at)
            .collect();
        assert_eq!(
            runs.len(),
            1,
            "expected one {query:?} query from the launcher: {calls:?}"
        );
        assert!(
            runs[0] < create_at,
            "the {query:?} query must run before the VM is created: {calls:?}"
        );
        assert!(
            calls[runs[0]].iter().any(|arg| arg == project),
            "the {query:?} query must name project {project}: {calls:?}"
        );
    }
    assert_eq!(
        calls.len(),
        READ_ONLY_QUERIES.len() + 1,
        "the launcher may only run the read-only queries and the create: {calls:?}"
    );
    let args = &calls[create_at];
    assert_eq!(value_after(args, "--project"), project, "{args:?}");
    let subnet = format!("--subnet={subnet}");
    let tags = format!("--tags={tags}");
    let zone = format!("--zone={zone}");
    for flag in [
        "--no-service-account",
        "--no-scopes",
        "--no-address",
        subnet.as_str(),
        tags.as_str(),
        zone.as_str(),
        "--instance-termination-action=DELETE",
    ] {
        let count = args.iter().filter(|arg| *arg == flag).count();
        assert_eq!(count, 1, "expected {flag} once: {args:?}");
    }
    for prefix in ["--subnet", "--tags"] {
        let count = args.iter().filter(|arg| arg.starts_with(prefix)).count();
        assert_eq!(count, 1, "expected one {prefix} argument: {args:?}");
    }
    for forbidden in [
        "--service-account",
        "--scopes",
        "--address",
        "--network-interface",
        "--project=",
    ] {
        assert!(
            !args.iter().any(|arg| arg.starts_with(forbidden)),
            "the create call must not pass {forbidden}: {args:?}"
        );
    }
}

#[test]
fn soak_launcher_refuses_missing_isolation_inputs_before_calling_gcloud() {
    #[allow(clippy::type_complexity)]
    let cases: [(&[&str], &[(&str, &str)], &str); 7] = [
        (
            &["--subnet", "sn", "--tags", "fw"],
            &[],
            PROJECT_IS_REQUIRED_MESSAGE,
        ),
        (
            &["--project", "prod", "--subnet", "sn", "--tags", "fw"],
            &[],
            PROD_PROJECT_REFUSED_MESSAGE,
        ),
        (
            &["--project", "stg", "--tags", "fw"],
            &[],
            SUBNET_IS_REQUIRED_MESSAGE,
        ),
        (
            &["--project", "stg", "--subnet", "", "--tags", "fw"],
            &[],
            SUBNET_IS_REQUIRED_MESSAGE,
        ),
        (
            &["--project", "stg", "--subnet", "sn"],
            &[],
            TAGS_ARE_REQUIRED_MESSAGE,
        ),
        (
            &["--project", "stg", "--subnet", "sn"],
            &[("TRAJECTDB_SOAK_TAGS", "")],
            TAGS_ARE_REQUIRED_MESSAGE,
        ),
        (
            &["--project", "stg", "--subnet", "sn", "--tags", ""],
            &[],
            TAGS_ARE_REQUIRED_MESSAGE,
        ),
    ];
    for (args, env, expected) in cases {
        let dir = Scratch::new("refuse");
        let out = dir.launch(args, env);
        assert!(
            !out.status.success(),
            "launcher must refuse {args:?} {env:?}: {}",
            describe(&out)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(expected),
            "launcher must say {expected:?} for {args:?} {env:?}: {}",
            describe(&out)
        );
        assert_eq!(
            dir.recorded(),
            Vec::<String>::new(),
            "a refused launch must not call gcloud for {args:?} {env:?}"
        );
    }
}

#[test]
fn soak_launcher_create_call_pins_project_subnet_tags_and_no_credentials() {
    // Flags, with a non-default zone.
    let dir = Scratch::new("flags");
    let args = [
        "--project",
        "stg",
        "--subnet",
        "sn",
        "--tags",
        "fw",
        "--zone",
        "us-central1-b",
    ];
    let out = dir.launch(&args, &OPERATOR_ENV);
    assert!(out.status.success(), "{}", describe(&out));
    assert_isolated_create(&dir.calls(), "stg", "sn", "fw", "us-central1-b");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("subnet=sn, tags=fw, project=stg"),
        "{}",
        describe(&out)
    );

    // Environment variables, with the default zone.
    let dir = Scratch::new("env");
    let env = [
        OPERATOR_ENV[0],
        OPERATOR_ENV[1],
        OPERATOR_ENV[2],
        ("TRAJECTDB_SOAK_PROJECT", "stg2"),
        ("TRAJECTDB_SOAK_SUBNET", "sn2"),
        ("TRAJECTDB_SOAK_TAGS", "fw2"),
    ];
    let out = dir.launch(&[], &env);
    assert!(out.status.success(), "{}", describe(&out));
    assert_isolated_create(&dir.calls(), "stg2", "sn2", "fw2", "us-central1-a");
}
