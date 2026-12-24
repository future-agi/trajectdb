//! Standalone regression & property test (public APIs that predate the fix):
//! `extract(s, pattern)` and `extractAll(s, pattern)` MUST compute capture spans with real
//! leftmost-greedy (and lazy `*?`/`+?`/`??`) RE2/ClickHouse semantics instead of picking
//! the shortest prefix before the capture group!

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};

fn make_temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_tra182_{tag}_{}_{}",
        std::process::id(),
        trajectdb::model::ids::now_unix_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_extract_and_extract_all_repros_lazy_and_controls() {
    let dir = make_temp_dir("repros");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Repro 1: optional non-capturing prefix `(?:www\.)?` MUST be greedy!
    let r1 = db
        .query("SELECT extract('https://www.example.com/x', '^https?://(?:www\\.)?([^/]+)/')")
        .unwrap();
    assert_eq!(
        r1.rows,
        vec![vec![JsonValue::String("example.com".into())]],
        "TRA-182 Repro 1: optional (?:www.)? must be greedy and yield 'example.com'"
    );

    // Repro 2: repeated greedy first capture group `(a*)` before `(a)-` MUST take 'aa'!
    let r2 = db.query("SELECT extract('aaa-b', '^(a*)(a)-')").unwrap();
    assert_eq!(
        r2.rows,
        vec![vec![JsonValue::String("aa".into())]],
        "TRA-182 Repro 2: greedy ^(a*)(a)- on 'aaa-b' must capture 'aa'"
    );

    // Repro 3: extractAll with repeated capture `(k+)=` MUST return ['k', 'kk']!
    let r3 = db.query("SELECT extractAll('k=1;kk=22', '(k+)=')").unwrap();
    assert_eq!(
        r3.rows,
        vec![vec![JsonValue::Array(vec![
            JsonValue::String("k".into()),
            JsonValue::String("kk".into()),
        ])]],
        "TRA-182 Repro 3: extractAll('k=1;kk=22', '(k+)=') must return ['k', 'kk']"
    );

    // Lazy quantifier checks (must NOT be broken by simply reversing prefix loop!)
    let r_lazy1 = db.query("SELECT extract('a-b-c', '^(.*?)-(.*)$')").unwrap();
    assert_eq!(
        r_lazy1.rows,
        vec![vec![JsonValue::String("a".into())]],
        "lazy ^(.*?)-(.*)$ must capture 'a', not 'a-b'"
    );
    let r_lazy2 = db.query("SELECT extract('a-b-c', '^.*?-(.*)$')").unwrap();
    assert_eq!(
        r_lazy2.rows,
        vec![vec![JsonValue::String("b-c".into())]],
        "lazy prefix ^.*?-(.*)$ must capture 'b-c', not 'c'"
    );
    let r_lazy_opt = db
        .query("SELECT extract('www.example.com/x', '^(?:www\\.)??([^/]+)/')")
        .unwrap();
    assert_eq!(
        r_lazy_opt.rows,
        vec![vec![JsonValue::String("www.example.com".into())]],
        "lazy optional (?:www.)?? must prefer empty prefix and capture 'www.example.com'"
    );

    // Alternation leftmost priority & non-participating capture group
    let r_alt = db.query("SELECT extract('ab', '(?:a|ab)(b?)')").unwrap();
    assert_eq!(
        r_alt.rows,
        vec![vec![JsonValue::String("b".into())]],
        "leftmost alternation branch (?:a|ab) tries 'a' first, leaving 'b' for capture"
    );
    let r_alt2 = db.query("SELECT extract('ab', '(?:ab|a)(b?)')").unwrap();
    assert_eq!(
        r_alt2.rows,
        vec![vec![JsonValue::String("".into())]],
        "leftmost alternation branch (?:ab|a) takes 'ab' first, leaving '' for capture"
    );

    // Positive controls: ClickBench Q28 REGEXP_REPLACE and row-path REGEXP_REPLACE unchanged!
    let r_rep = db
        .query("SELECT REGEXP_REPLACE('https://www.google.com/search?q=1', '^https?://(?:www\\.)?([^/]+)/.*$', '\\1')")
        .unwrap();
    assert_eq!(r_rep.rows, vec![vec![JsonValue::String("google.com".into())]]);

    db.query("CREATE TABLE q28_hits (Referer String, id Int64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query(
        "INSERT INTO q28_hits (Referer, id) VALUES \
         ('https://www.google.com/a', 1), \
         ('http://google.com/b', 2), \
         ('https://docs.trajectdb.dev/sql', 3)",
    )
    .unwrap();
    let q28 = db
        .query(
            "SELECT REGEXP_REPLACE(Referer, '^https?://(?:www\\.)?([^/]+)/.*$', '\\1') AS k, \
                    COUNT(*) AS c \
             FROM q28_hits GROUP BY k ORDER BY c DESC, k ASC",
        )
        .unwrap();
    assert_eq!(
        q28.rows,
        vec![
            vec![JsonValue::String("google.com".into()), JsonValue::Int(2)],
            vec![JsonValue::String("docs.trajectdb.dev".into()), JsonValue::Int(1)],
        ]
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Independent reference leftmost-greedy/lazy capture oracle for the randomized property test
/// over optional, repeated, alternated, and lazy prefixes (without adding any external crate).
fn ref_extract_all_for_pattern(pat_id: usize, hay: &str) -> Vec<String> {
    let b = hay.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    match pat_id {
        0 => {
            // `^(?:www\.)?([a-z]+)/` (greedy optional prefix)
            let start = if let Some(rest) = hay.strip_prefix("www.") {
                // try consuming www. first (greedy); fall back to not consuming if needed
                if let Some(sl) = rest.find('/')
                    && sl > 0
                    && rest.as_bytes()[..sl].iter().all(|c| c.is_ascii_lowercase())
                {
                    return vec![rest[..sl].to_string()];
                }
                0
            } else {
                0
            };
            let rest = &hay[start..];
            if let Some(sl) = rest.find('/')
                && sl > 0
                && rest.as_bytes()[..sl].iter().all(|c| c.is_ascii_lowercase())
            {
                out.push(rest[..sl].to_string());
            }
        }
        1 => {
            // `^(a*)(a)-` (greedy repeated capture before mandatory 'a-')
            if let Some(dash) = hay.find('-') {
                let pre = &hay[..dash];
                if !pre.is_empty() && pre.bytes().all(|c| c == b'a') {
                    out.push(pre[..pre.len() - 1].to_string());
                }
            }
        }
        2 => {
            // `(a+)b` (extractAll greedy repeated capture)
            while i < b.len() {
                if b[i] == b'a' {
                    let s = i;
                    while i < b.len() && b[i] == b'a' {
                        i += 1;
                    }
                    if i < b.len() && b[i] == b'b' {
                        out.push(hay[s..i].to_string());
                        i += 1;
                    }
                } else {
                    i += 1;
                }
            }
        }
        3 => {
            // `^(?:ab|a)([ab]+)$` (leftmost alternation before capture)
            if hay.starts_with("ab") && hay.len() > 2 && hay[2..].bytes().all(|c| c == b'a' || c == b'b') {
                out.push(hay[2..].to_string());
            } else if hay.starts_with('a') && hay.len() > 1 && hay[1..].bytes().all(|c| c == b'a' || c == b'b') {
                out.push(hay[1..].to_string());
            }
        }
        _ => {
            // `^([ab]*?)b([ab]*)$` (lazy repeated capture before first 'b')
            if let Some(pos) = hay.find('b')
                && hay.bytes().all(|c| c == b'a' || c == b'b')
            {
                out.push(hay[..pos].to_string());
            }
        }
    }
    out
}

#[test]
fn test_property_random_strings_against_reference_oracle() {
    let dir = make_temp_dir("prop");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let patterns = [
        r"^(?:www\.)?([a-z]+)/",
        r"^(a*)(a)-",
        r"(a+)b",
        r"^(?:ab|a)([ab]+)$",
        r"^([ab]*?)b([ab]*)$",
    ];

    // Deterministic xorshift64 PRNG over 200 random test strings across all 5 pattern families.
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next_u64 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    for (pid, pat) in patterns.iter().enumerate() {
        for _ in 0..40 {
            let s = match pid {
                0 => {
                    let prefix = if next_u64() % 2 == 0 { "www." } else { "" };
                    let len = (next_u64() % 6) as usize;
                    let mut body = String::new();
                    for _ in 0..len {
                        let ch = (b'a' + (next_u64() % 4) as u8) as char;
                        body.push(ch);
                    }
                    let tail = if next_u64() % 3 == 0 { "" } else { "/end" };
                    format!("{prefix}{body}{tail}")
                }
                1 => {
                    let n = (next_u64() % 8) as usize;
                    let dash = if next_u64() % 4 == 0 { "x" } else { "-z" };
                    format!("{}{dash}", "a".repeat(n))
                }
                _ => {
                    let len = 1 + (next_u64() % 10) as usize;
                    let alphabet: &[u8] = if pid == 2 { b"abx" } else { b"ab" };
                    let mut out = String::with_capacity(len);
                    for _ in 0..len {
                        out.push(alphabet[(next_u64() as usize) % alphabet.len()] as char);
                    }
                    out
                }
            };
            let expected = ref_extract_all_for_pattern(pid, &s);
            let q_all = format!("SELECT extractAll('{s}', '{pat}')");
            let got_all = db.query(&q_all).unwrap();
            let JsonValue::Array(ref arr) = got_all.rows[0][0] else {
                panic!("expected Array for {q_all}");
            };
            let got_vec: Vec<String> = arr
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect();
            assert_eq!(
                got_vec, expected,
                "TRA-182 property mismatch on extractAll('{s}', '{pat}')"
            );

            let q_one = format!("SELECT extract('{s}', '{pat}')");
            let got_one = db.query(&q_one).unwrap();
            let exp_one = expected.first().cloned().unwrap_or_default();
            assert_eq!(
                got_one.rows[0][0],
                JsonValue::String(exp_one),
                "TRA-182 property mismatch on extract('{s}', '{pat}')"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}


#[test]
fn test_columnar_regexp_replace_end_anchor_stall_and_compile_budget() {
    let dir = make_temp_dir("columnar_anchor_budget");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // 1. Non-fast-path scalar REGEXP_REPLACE (misses Q28 exact-string fast path!)
    let rr = db
        .query("SELECT REGEXP_REPLACE('https://www.example.com/x', '^https?://(?:www\\.)?([^/]+)/', '\\1')")
        .unwrap();
    assert_eq!(
        rr.rows,
        vec![vec![JsonValue::String("example.comx".into())]],
        "scalar REGEXP_REPLACE off Q28 fast path must use greedy (?:www.)?"
    );

    // 2. Columnar custom_tables GROUP BY REGEXP_REPLACE off Q28 fast path (no trailing `$`)
    db.query("CREATE TABLE r (Referer String, id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO r VALUES ('https://www.example.com/x', 1), ('https://sub.example.com/y', 2)")
        .unwrap();
    db.custom_tables().flush_table("r").unwrap();
    let col_rr = db
        .query("SELECT REGEXP_REPLACE(Referer, '^https?://(?:www\\.)?([^/]+)/.*', '\\1') AS k, count() FROM r GROUP BY k ORDER BY k")
        .unwrap();
    assert_eq!(
        col_rr.rows,
        vec![
            vec![JsonValue::String("example.com".into()), JsonValue::Int(1)],
            vec![JsonValue::String("sub.example.com".into()), JsonValue::Int(1)],
        ],
        "columnar GROUP BY REGEXP_REPLACE must use greedy capture groups"
    );

    // 3. End-anchor search stall regression: `countMatches('abc', '$')` and `^x|$` must return 1!
    let cm_end = db.query("SELECT countMatches('abc', '$')").unwrap();
    assert_eq!(
        cm_end.rows,
        vec![vec![JsonValue::Int(1)]],
        "countMatches('abc', '$') must return 1 (not 0 from gen_curr stall)"
    );
    let cm_alt = db.query("SELECT countMatches('abc', '^x|$')").unwrap();
    assert_eq!(
        cm_alt.rows,
        vec![vec![JsonValue::Int(1)]],
        "countMatches('abc', '^x|$') must return 1"
    );

    // 4. Compile-growth budget: `(a{15}){64}` must still compile cleanly despite capture Save insts!
    let m_big = db.query("SELECT match('a', '(a{15}){64}')").unwrap();
    assert_eq!(
        m_big.rows,
        vec![vec![JsonValue::Bool(false)]],
        "match('a', '(a{{15}}){{64}}') must compile without hitting 'regex too complex'"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Capture span `(start, end)` of group 1 in the differential oracle below.
type Caps = (Option<usize>, Option<usize>);

/// Quantifier on one generated atom: `?`, `*`, `+` and the lazy forms `??`, `*?`, `+?`.
#[derive(Clone, Copy, Debug)]
struct Quant {
    min: usize,
    max: Option<usize>,
    lazy: bool,
}

/// AST of a generated pattern. The grammar is restricted so that a priority-ordered
/// backtracking search gives exactly the RE2 / Perl leftmost-first answer: every quantified
/// body is a non-nullable atom, and the capture-group body (so the whole pattern) is
/// non-nullable. `^` appears only first and `$` only last.
#[derive(Debug)]
enum Node {
    Lit(u8),
    Class { set: &'static [u8], negated: bool },
    Any,
    Start,
    End,
    Cat(Vec<Node>),
    Alt(Vec<Node>),
    Group(Box<Node>),
    Rep(Box<Node>, Quant),
}

fn push_unique(out: &mut Vec<(usize, Caps)>, item: (usize, Caps)) {
    if !out.contains(&item) {
        out.push(item);
    }
}

/// Every way `node` can match `s` starting at byte `i`, as `(end, caps)` in match-priority
/// order (greedy tries one more iteration first, lazy tries stopping first, alternation tries
/// its branches left to right). A later duplicate `(end, caps)` pair is dropped: it has the same
/// continuations as the earlier, higher-priority one, so the first overall success is unchanged.
fn oracle_runs(node: &Node, s: &[u8], i: usize, caps: Caps) -> Vec<(usize, Caps)> {
    match node {
        Node::Lit(c) => {
            if s.get(i) == Some(c) {
                vec![(i + 1, caps)]
            } else {
                Vec::new()
            }
        }
        Node::Class { set, negated } => match s.get(i) {
            Some(b) if set.contains(b) != *negated => vec![(i + 1, caps)],
            _ => Vec::new(),
        },
        Node::Any => match s.get(i) {
            Some(b) if *b != b'\n' => vec![(i + 1, caps)],
            _ => Vec::new(),
        },
        Node::Start => {
            if i == 0 {
                vec![(i, caps)]
            } else {
                Vec::new()
            }
        }
        Node::End => {
            if i == s.len() {
                vec![(i, caps)]
            } else {
                Vec::new()
            }
        }
        Node::Cat(items) => {
            let mut cur = vec![(i, caps)];
            for item in items {
                let mut next = Vec::new();
                for (pos, c) in cur {
                    for r in oracle_runs(item, s, pos, c) {
                        push_unique(&mut next, r);
                    }
                }
                cur = next;
            }
            cur
        }
        Node::Alt(branches) => {
            let mut out = Vec::new();
            for b in branches {
                for r in oracle_runs(b, s, i, caps) {
                    push_unique(&mut out, r);
                }
            }
            out
        }
        Node::Group(inner) => {
            let mut out = Vec::new();
            for (end, _) in oracle_runs(inner, s, i, caps) {
                push_unique(&mut out, (end, (Some(i), Some(end))));
            }
            out
        }
        Node::Rep(inner, q) => oracle_rep_runs(inner, *q, 0, s, i, caps),
    }
}

fn oracle_rep_runs(
    inner: &Node,
    q: Quant,
    count: usize,
    s: &[u8],
    i: usize,
    caps: Caps,
) -> Vec<(usize, Caps)> {
    let mut out = Vec::new();
    let can_stop = count >= q.min;
    if q.lazy && can_stop {
        push_unique(&mut out, (i, caps));
    }
    if q.max.is_none_or(|m| count < m) {
        for (end, c) in oracle_runs(inner, s, i, caps) {
            // Quantified bodies are non-nullable by construction; never loop on an empty pass.
            if end == i {
                continue;
            }
            for r in oracle_rep_runs(inner, q, count + 1, s, end, c) {
                push_unique(&mut out, r);
            }
        }
    }
    if !q.lazy && can_stop {
        push_unique(&mut out, (i, caps));
    }
    out
}

/// Mirror of the executor's `extract` / `extractAll` loop over the oracle: the leftmost start
/// wins, then the highest-priority path; group 1's text is returned (`""` if it did not
/// participate); the next search starts at the end of a non-empty match.
fn oracle_extract_all(pat: &Node, hay: &str) -> Vec<String> {
    let s = hay.as_bytes();
    let mut out = Vec::new();
    let mut start_b = 0usize;
    while start_b <= s.len() {
        let found = (start_b..=s.len()).find_map(|st| {
            oracle_runs(pat, s, st, (None, None))
                .first()
                .map(|&(end, caps)| (st, end, caps))
        });
        let Some((m_start, m_end, caps)) = found else {
            break;
        };
        out.push(match caps {
            (Some(a), Some(b)) => hay[a..b].to_string(),
            _ => String::new(),
        });
        if m_end > m_start {
            start_b = m_end;
        } else if m_end < s.len() {
            start_b = m_end + 1;
        } else {
            break;
        }
    }
    out
}

struct XorShift(u64);

impl XorShift {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

/// One non-nullable atom: a literal, a class, `.`, or a non-capturing alternation of short
/// literals such as `(?:ab|a|b)`, rendered next to its AST.
fn gen_atom(rng: &mut XorShift) -> (String, Node) {
    match rng.below(7) {
        0 => ("a".to_string(), Node::Lit(b'a')),
        1 => ("b".to_string(), Node::Lit(b'b')),
        2 => (
            "[ab]".to_string(),
            Node::Class {
                set: b"ab",
                negated: false,
            },
        ),
        3 => (
            "[^a]".to_string(),
            Node::Class {
                set: b"a",
                negated: true,
            },
        ),
        4 => (".".to_string(), Node::Any),
        _ => {
            let mut text = String::from("(?:");
            let mut branches = Vec::new();
            let n_branches = 2 + rng.below(2);
            for k in 0..n_branches {
                if k > 0 {
                    text.push('|');
                }
                let mut lits = Vec::new();
                for _ in 0..1 + rng.below(2) {
                    let ch = if rng.below(2) == 0 { b'a' } else { b'b' };
                    text.push(ch as char);
                    lits.push(Node::Lit(ch));
                }
                branches.push(Node::Cat(lits));
            }
            text.push(')');
            (text, Node::Alt(branches))
        }
    }
}

/// An atom with a random quantifier (none, greedy or lazy). Returns the rendered text, the AST,
/// and whether the result can match the empty string.
fn gen_quantified(rng: &mut XorShift) -> (String, Node, bool) {
    let (text, atom) = gen_atom(rng);
    let (suffix, min, max, lazy) = match rng.below(9) {
        0 => ("?", 0, Some(1), false),
        1 => ("*", 0, None, false),
        2 => ("+", 1, None, false),
        3 => ("??", 0, Some(1), true),
        4 => ("*?", 0, None, true),
        5 => ("+?", 1, None, true),
        _ => return (text, atom, false),
    };
    (
        format!("{text}{suffix}"),
        Node::Rep(Box::new(atom), Quant { min, max, lazy }),
        min == 0,
    )
}

/// `[^] prefix (body) suffix [$]` with optional, repeated, alternated and lazy prefix parts.
fn gen_pattern(rng: &mut XorShift) -> (String, Node) {
    let mut text = String::new();
    let mut items = Vec::new();
    if rng.below(3) == 0 {
        text.push('^');
        items.push(Node::Start);
    }
    for _ in 0..1 + rng.below(3) {
        let (t, n, _) = gen_quantified(rng);
        text.push_str(&t);
        items.push(n);
    }
    text.push('(');
    let mut body = Vec::new();
    let mut body_nullable = true;
    for _ in 0..1 + rng.below(2) {
        let (t, n, nullable) = gen_quantified(rng);
        text.push_str(&t);
        body.push(n);
        body_nullable &= nullable;
    }
    if body_nullable {
        let (t, n) = gen_atom(rng);
        text.push_str(&t);
        body.push(n);
    }
    text.push(')');
    items.push(Node::Group(Box::new(Node::Cat(body))));
    for _ in 0..rng.below(3) {
        let (t, n, _) = gen_quantified(rng);
        text.push_str(&t);
        items.push(n);
    }
    if rng.below(4) == 0 {
        text.push('$');
        items.push(Node::End);
    }
    (text, Node::Cat(items))
}

/// Acceptance 2: differential test of `extract` / `extractAll` against an independent
/// backtracking oracle (no extra crate) over generated patterns with optional, repeated,
/// alternated and lazy parts before the capture group, on generated strings.
#[test]
fn test_extract_differential_against_backtracking_oracle() {
    let dir = make_temp_dir("diff_oracle");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let mut rng = XorShift(0x2545_F491_4F6C_DD1D);
    for _ in 0..120 {
        let (pat, ast) = gen_pattern(&mut rng);
        for _ in 0..6 {
            let len = 1 + rng.below(8) as usize;
            let hay: String = (0..len)
                .map(|_| b"aabbc"[rng.below(5) as usize] as char)
                .collect();
            let expected = oracle_extract_all(&ast, &hay);

            let q_all = format!("SELECT extractAll('{hay}', '{pat}')");
            let got_all = db
                .query(&q_all)
                .unwrap_or_else(|e| panic!("{q_all} failed: {e}"));
            let JsonValue::Array(ref arr) = got_all.rows[0][0] else {
                panic!("expected Array for {q_all}, got {:?}", got_all.rows[0][0]);
            };
            let got_vec: Vec<String> = arr
                .iter()
                .map(|v| {
                    v.as_str()
                        .unwrap_or_else(|| panic!("non-string element {v:?} for {q_all}"))
                        .to_string()
                })
                .collect();
            assert_eq!(
                got_vec, expected,
                "TRA-182 differential mismatch on extractAll('{hay}', '{pat}')"
            );

            let q_one = format!("SELECT extract('{hay}', '{pat}')");
            let got_one = db
                .query(&q_one)
                .unwrap_or_else(|e| panic!("{q_one} failed: {e}"));
            assert_eq!(
                got_one.rows[0][0],
                JsonValue::String(expected.first().cloned().unwrap_or_default()),
                "TRA-182 differential mismatch on extract('{hay}', '{pat}')"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// One result row of `SELECT extractAll(..), countMatches(..)` for the expected match list.
fn extract_all_and_count_row(expected: &[&str]) -> Vec<Vec<JsonValue>> {
    vec![vec![
        JsonValue::Array(
            expected
                .iter()
                .map(|s| JsonValue::String((*s).into()))
                .collect(),
        ),
        JsonValue::Int(expected.len() as i64),
    ]]
}

/// `extractAll` / `countMatches` follow `regex::Regex::captures_iter` at zero-width matches: an
/// empty match at the exact end of the previous match is skipped, while other empty matches (at
/// the start, between multi-byte UTF-8 scalars and at the end) still count.
#[test]
fn skip_adjacent_empty_matches_but_keep_other_utf8_boundaries() {
    let dir = make_temp_dir("zero_width");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let cases: &[(&str, &[&str])] = &[
        ("aaa", &["aaa"]),
        ("aaa-b", &["aaa", "", ""]),
        ("éaé", &["", "a", ""]),
        ("λ", &["", ""]),
        ("", &[""]),
    ];
    for &(hay, expected) in cases {
        let result = db
            .query(&format!(
                "SELECT extractAll('{hay}', '(a*)'), countMatches('{hay}', '(a*)')"
            ))
            .unwrap();
        assert_eq!(result.rows, extract_all_and_count_row(expected), "{hay:?}");
    }
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A replicated or Multi-Raft log entry keeps the earlier zero-width behaviour, in which the
/// empty match right after a match also counts, so an entry committed by an older build stores
/// the same value on every replica and on replay. A direct statement skips that empty match.
#[test]
fn replicated_apply_keeps_earlier_empty_match_count() {
    let dir = make_temp_dir("zero_width_apply");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let applied = db
        .query_as_role_replicated_apply(
            "SELECT extractAll('baa-', '(a*)') AS applied_all, \
             countMatches('baa-', '(a*)') AS applied_n",
            None,
        )
        .unwrap();
    assert_eq!(applied.rows, extract_all_and_count_row(&["", "aa", "", ""]));
    let direct = db
        .query(
            "SELECT extractAll('baa-', '(a*)') AS direct_all, \
             countMatches('baa-', '(a*)') AS direct_n",
        )
        .unwrap();
    assert_eq!(direct.rows, extract_all_and_count_row(&["", "aa", ""]));
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The two documented regex differences from ClickHouse, pinned for direct statements and for
/// replicated apply: `.` does not match `\n` (ClickHouse's does), and `\s` uses Unicode
/// whitespace, so it matches `\v` and U+00A0 (RE2's `\s` is `[\t\n\f\r ]`). A negated class
/// matches `\n` in both engines. `\d` and `\w` stay ASCII-only, as in RE2. The documented
/// replacement class `[\t\n\x0C\r ]` compiles and matches U+000C but not `\v`. The query cache is
/// off so the replicated-apply leg evaluates the statement instead of reusing the direct result.
#[test]
fn regex_dot_excludes_newline_and_space_class_is_unicode_whitespace() {
    let dir = make_temp_dir("documented_differences");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    let sql = "SELECT extract('a\nb', 'a(.)b') AS dot_nl, \
               extract('a\nb', 'a([^x])b') AS class_nl, \
               extract('a\u{0B}b', 'a(\\s)b') AS space_vt, \
               extract('a\u{A0}b', 'a(\\s)b') AS space_nbsp, \
               extract('a\u{A0}b', 'a(\\S)b') AS not_space_nbsp, \
               extract('a\tb', 'a(\\s)b') AS space_tab, \
               extract('x\u{0663}y', 'x(\\d)y') AS arabic_digit, \
               extract('x\u{E9}y', 'x(\\w)y') AS e_acute, \
               extract('a\u{0C}b', 'a([\\t\\n\\x0C\\r ])b') AS re2_class_ff, \
               extract('a\u{0B}b', 'a([\\t\\n\\x0C\\r ])b') AS re2_class_vt";
    let expected = vec![vec![
        JsonValue::String(String::new()),
        JsonValue::String("\n".into()),
        JsonValue::String("\u{0B}".into()),
        JsonValue::String("\u{A0}".into()),
        JsonValue::String(String::new()),
        JsonValue::String("\t".into()),
        JsonValue::String(String::new()),
        JsonValue::String(String::new()),
        JsonValue::String("\u{0C}".into()),
        JsonValue::String(String::new()),
    ]];
    let direct = db.query(sql).unwrap();
    assert_eq!(direct.rows, expected, "direct statement");
    let applied = db.query_as_role_replicated_apply(sql, None).unwrap();
    assert_eq!(applied.rows, expected, "replicated apply");
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
