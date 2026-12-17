//! Compare shipped ClickHouse SQL with the Rust regex crate on a seeded corpus.
//! Run after building the server with
//! `cargo run --locked --manifest-path tests/tra182-regex-oracle/Cargo.toml -- target/debug/trajectdb`.
//! The separate test manifest does not add regex to the production engine.
use regex::Regex;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::Duration;

struct Node {
    child: Child,
    dir: PathBuf,
    addr: String,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Node {
    fn start() -> Self {
        let dir = std::env::temp_dir().join(format!("tra182-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let addr = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .to_string();
        let child = Command::new(
            std::env::args_os()
                .nth(1)
                .expect("pass the path to trajectdb"),
        )
        .args(["serve", "--bind", &addr, "--data"])
        .arg(&dir)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
        let mut node = Self { child, dir, addr };
        for _ in 0..600 {
            assert!(
                node.child.try_wait().unwrap().is_none(),
                "server exited during startup"
            );
            if TcpStream::connect(&node.addr).is_ok() {
                return node;
            }
            sleep(Duration::from_millis(50));
        }
        panic!("server unavailable");
    }

    fn query(&self, sql: &str) -> String {
        let out = Command::new("curl")
            .args([
                "--noproxy",
                "*",
                "-fsS",
                "--max-time",
                "30",
                "--data-binary",
                sql,
                &format!("http://{}/", self.addr),
            ])
            .output()
            .expect("curl");
        assert!(
            out.status.success(),
            "{sql}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }
}

fn main() {
    let n = Node::start();
    let mut state = 0x641af53cb4a18802_u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state as usize
    };
    let alphabet = ['a', 'b', 'a', 'a', 'c', '-', 'b', 'x', 'é', 'λ'];
    let mut inputs: Vec<String> = [
        "https://www.example.com/x",
        "aaa-b",
        "k=1;kk=22",
        "www.xy/",
        "abba",
        "abax",
        "a-b-c",
        "aaa",
        "ééλ",
        "",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    for i in 0..200 {
        let length = next() % 24;
        let word: String = (0..length)
            .map(|_| alphabet[next() % alphabet.len()])
            .collect();
        inputs.push(match i % 5 {
            0 => format!("https://www.{word}.com/x"),
            1 => format!("aaa{word}b"),
            2 => format!("ab{word}ab"),
            3 => format!("www.{word}/"),
            _ => word,
        });
    }
    n.query("CREATE TABLE corpus (id Int64, hay String) ENGINE=MergeTree ORDER BY id");
    let rows: Vec<String> = inputs
        .iter()
        .enumerate()
        .map(|(i, s)| format!("({i},'{s}')"))
        .collect();
    n.query(&format!("INSERT INTO corpus VALUES {}", rows.join(",")));
    let patterns = [
        r"^https?://(?:www\.)?([^/]+)/",
        r"^(a*)(a)-",
        r"(k+)=",
        r"^(?:www\.)??([^/]+)/",
        r"^(?:ab|a)([ab]+)$",
        r"(?:ab|a)(b+)",
        r"(?:a|ab)(b+)",
        r"(?:a+)([ab]+)",
        r"(?:a+?)([ab]+)",
        r"a*([abc]+)",
        r"a*?([abc]+)",
        r"^(.*?)-(.*)$",
        r"(?:a|b)*?([ab]+)x",
        r"(?:é|λ)+(λ|é)",
        r"(?:ab)?(a+?)",
        r"^(?:ab|a){1,3}([ab]+)$",
        r"(?:a|b){1,3}?([ab]+)",
        r"(?:(a+)|b)x",
        r"(?:ab)*(a*)b",
        r"(a*)",
        r"(?:a|b)*(c?)",
    ];
    let mut errors = 0;
    for pattern in patterns {
        let re = Regex::new(pattern).unwrap();
        let escaped = pattern.replace('\\', "\\\\");
        let sql = format!(
            "SELECT id, extract(hay,'{escaped}'), length(extractAll(hay,'{escaped}')), arrayStringConcat(extractAll(hay,'{escaped}'), '|') FROM corpus ORDER BY id"
        );
        let actual = n.query(&sql);
        let lines: Vec<_> = actual.lines().collect();
        assert_eq!(lines.len(), inputs.len(), "{pattern}");
        let mut count = 0;
        let mut mismatches = 0;
        for (i, hay) in inputs.iter().enumerate() {
            let first = re
                .captures(hay)
                .and_then(|c| c.get(1))
                .map_or("", |m| m.as_str());
            let all: Vec<&str> = re
                .captures_iter(hay)
                .map(|c| c.get(1).map_or("", |m| m.as_str()))
                .collect();
            count += all.len();
            let expected = format!("{i}\t{first}\t{}\t{}", all.len(), all.join("|"));
            if expected != lines[i] {
                if mismatches < 2 {
                    eprintln!(
                        "pattern={pattern:?} hay={hay:?} expected={expected:?} got={:?}",
                        lines[i]
                    );
                }
                mismatches += 1;
            }
        }
        assert!(count > 0, "no positive match for {pattern}");
        println!(
            "{pattern:?} {} inputs, {count} matches, {mismatches} mismatches",
            inputs.len()
        );
        errors += mismatches;
    }
    assert_eq!(errors, 0);
}
