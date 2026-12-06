//! Pure-Rust Linear-Time Thompson NFA Regex Engine (Russ Cox / RE2 lineage).
//!
//! Guarantees strict `O(len(text) * len(states))` worst-case execution time — 100% immune to
//! catastrophic backtracking (ReDoS) with zero third-party crate dependencies!
//!
//! Supported syntax:
//! - Literals, `.` (any char), `^` (start), `$` (end)
//! - Character classes `[abc]`, `[a-z0-9_]`, negated `[^0-9]`, escapes `\d`, `\D`, `\w`, `\W`, `\s`, `\S`, `\.`
//! - Quantifiers `*`, `+`, `?`, alternation `a|b`, grouping `(...)`, inline `(?i)` flag.

use crate::error::{DbError, Result};

const MAX_PATTERN_CHARS: usize = 512;
const MAX_NFA_STATES: usize = 1024;

#[derive(Debug, Clone)]
enum CharMatcher {
    Any,
    Literal(char),
    Digit(bool),
    Word(bool),
    Space(bool),
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

impl CharMatcher {
    #[inline]
    fn matches(&self, ch: char, ci: bool) -> bool {
        let c = if ci { ch.to_ascii_lowercase() } else { ch };
        match self {
            CharMatcher::Any => c != '\n',
            CharMatcher::Literal(lit) => {
                if ci {
                    c == lit.to_ascii_lowercase()
                } else {
                    c == *lit
                }
            }
            CharMatcher::Digit(neg) => c.is_ascii_digit() ^ *neg,
            CharMatcher::Word(neg) => (c.is_ascii_alphanumeric() || c == '_') ^ *neg,
            CharMatcher::Space(neg) => c.is_whitespace() ^ *neg,
            CharMatcher::Class { negated, ranges } => {
                let hit = ranges.iter().any(|&(lo, hi)| {
                    if ci {
                        let l = lo.to_ascii_lowercase();
                        let h = hi.to_ascii_lowercase();
                        c >= l && c <= h
                    } else {
                        c >= lo && c <= hi
                    }
                });
                hit ^ *negated
            }
        }
    }
}

#[derive(Debug, Clone)]
enum Inst {
    Match,
    Char(CharMatcher, usize),
    Split(usize, usize),
    Jump(usize),
    AnchorStart(usize),
    AnchorEnd(usize),
}

#[derive(Debug, Clone)]
enum Ast {
    Empty,
    Char(CharMatcher),
    AnchorStart,
    AnchorEnd,
    Concat(Vec<Ast>),
    Alt(Vec<Ast>),
    ZeroOrMore(Box<Ast>),
    OneOrMore(Box<Ast>),
    ZeroOrOne(Box<Ast>),
}

/// Compiled linear-time NFA regex.
#[derive(Debug, Clone)]
pub struct LinearRegex {
    insts: Vec<Inst>,
    case_insensitive: bool,
    anchored_start: bool,
}

impl LinearRegex {
    pub fn compile(pattern: &str, case_insensitive: bool) -> Result<Self> {
        let mut pat = pattern;
        let mut ci = case_insensitive;
        if let Some(rest) = pat.strip_prefix("(?i)") {
            ci = true;
            pat = rest;
        }
        let chars: Vec<char> = pat.chars().collect();
        if chars.len() > MAX_PATTERN_CHARS {
            return Err(DbError::InvalidArgument(format!(
                "regex pattern exceeds {MAX_PATTERN_CHARS} chars"
            )));
        }
        let mut p = Parser { chars: &chars, pos: 0 };
        let ast = p.parse_alt()?;
        if p.pos < chars.len() {
            return Err(DbError::InvalidArgument(
                "unexpected ')' in regex pattern".into(),
            ));
        }
        let anchored_start = starts_with_anchor(&ast);
        let mut insts = Vec::with_capacity(chars.len() * 2 + 4);
        compile_ast(&ast, &mut insts)?;
        insts.push(Inst::Match);
        if insts.len() > MAX_NFA_STATES {
            return Err(DbError::InvalidArgument(format!(
                "compiled regex exceeds {MAX_NFA_STATES} NFA states"
            )));
        }
        Ok(Self {
            insts,
            case_insensitive: ci,
            anchored_start,
        })
    }

    /// Returns true if `text` contains a match anywhere (unless anchored with `^`/`$`).
    pub fn is_match(&self, text: &str) -> bool {
        let chars: Vec<char> = text.chars().collect();
        let n_states = self.insts.len();
        let mut curr_gen = vec![0u32; n_states];
        let mut next_gen = vec![0u32; n_states];
        let mut curr: Vec<usize> = Vec::with_capacity(32);
        let mut next: Vec<usize> = Vec::with_capacity(32);
        let mut gen_id = 1u32;

        // Add start states at index 0
        self.add_state(&mut curr, &mut curr_gen, gen_id, 0, true, chars.is_empty());

        for (i, &ch) in chars.iter().enumerate() {
            let at_end = i + 1 == chars.len();
            gen_id = gen_id.wrapping_add(1).max(1);
            next.clear();

            for &pc in &curr {
                match &self.insts[pc] {
                    Inst::Match => return true,
                    Inst::Char(m, target) if m.matches(ch, self.case_insensitive) => {
                        self.add_state(&mut next, &mut next_gen, gen_id, *target, false, at_end);
                    }
                    _ => {}
                }
            }
            // For unanchored search, allow a new match to begin after every character!
            if !self.anchored_start {
                self.add_state(&mut next, &mut next_gen, gen_id, 0, false, at_end);
            }
            std::mem::swap(&mut curr, &mut next);
            std::mem::swap(&mut curr_gen, &mut next_gen);
            if curr.is_empty() && self.anchored_start {
                return false;
            }
        }
        curr.iter().any(|&pc| matches!(self.insts[pc], Inst::Match))
    }

    fn add_state(
        &self,
        list: &mut Vec<usize>,
        visited: &mut [u32],
        gen_id: u32,
        pc: usize,
        at_start: bool,
        at_end: bool,
    ) {
        let mut stack = vec![pc];
        while let Some(s) = stack.pop() {
            if s >= self.insts.len() || visited[s] == gen_id {
                continue;
            }
            visited[s] = gen_id;
            match &self.insts[s] {
                Inst::Jump(t) => stack.push(*t),
                Inst::Split(a, b) => {
                    stack.push(*b);
                    stack.push(*a);
                }
                Inst::AnchorStart(t) => {
                    if at_start {
                        stack.push(*t);
                    }
                }
                Inst::AnchorEnd(t) => {
                    if at_end {
                        stack.push(*t);
                    }
                }
                _ => list.push(s),
            }
        }
    }
}

/// Extract guaranteed >=3-byte ASCII literal substrings from a regex pattern by parsing it into
/// the exact `Ast` used by `LinearRegex` and collecting only mandatory literal runs.
///
/// Soundness invariants (ZERO false negatives):
/// - Recurses ONLY through `Ast::Concat` and `Ast::OneOrMore` (mandatory >= 1 occurrence).
/// - NEVER extracts mandatory needles from `Ast::ZeroOrMore`, `Ast::ZeroOrOne`, or `Ast::Alt`.
/// - Splits literal runs at non-literal nodes (`Any`, `Class`, `Start`, `End`, `Alt`, `ZeroOrMore`,
///   `ZeroOrOne`), around `OneOrMore`, and at non-ASCII / ASCII control characters (e.g. `\n`).
/// - Returns empty on unparseable/oversized patterns so invalid regexes are never silently pruned.
pub fn extract_regex_literal_needles(pattern: &str) -> Vec<String> {
    let pat = pattern.strip_prefix("(?i)").unwrap_or(pattern);
    let chars: Vec<char> = pat.chars().collect();
    if chars.len() > MAX_PATTERN_CHARS {
        return Vec::new();
    }
    let mut p = Parser {
        chars: &chars,
        pos: 0,
    };
    let Ok(ast) = p.parse_alt() else {
        return Vec::new();
    };
    if p.pos < chars.len() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    collect_mandatory_needles(&ast, &mut cur, &mut out);
    flush_needle(&mut cur, &mut out);
    out
}

fn flush_needle(cur: &mut String, out: &mut Vec<String>) {
    if cur.len() >= 3 && cur.is_ascii() {
        out.push(std::mem::take(cur));
    } else {
        cur.clear();
    }
}

fn collect_mandatory_needles(ast: &Ast, cur: &mut String, out: &mut Vec<String>) {
    match ast {
        Ast::Empty => {}
        Ast::Char(CharMatcher::Literal(c)) if c.is_ascii() && !c.is_ascii_control() => {
            cur.push(*c);
        }
        Ast::Char(_)
        | Ast::AnchorStart
        | Ast::AnchorEnd
        | Ast::Alt(_)
        | Ast::ZeroOrMore(_)
        | Ast::ZeroOrOne(_) => {
            flush_needle(cur, out);
        }
        Ast::Concat(items) => {
            for item in items {
                collect_mandatory_needles(item, cur, out);
            }
        }
        Ast::OneOrMore(inner) => {
            flush_needle(cur, out);
            collect_mandatory_needles(inner, cur, out);
            flush_needle(cur, out);
        }
    }
}

fn starts_with_anchor(ast: &Ast) -> bool {
    match ast {
        Ast::AnchorStart => true,
        Ast::Concat(items) => items.first().is_some_and(starts_with_anchor),
        Ast::Alt(alts) => !alts.is_empty() && alts.iter().all(starts_with_anchor),
        _ => false,
    }
}

struct Parser<'a> {
    chars: &'a [char],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn parse_alt(&mut self) -> Result<Ast> {
        let mut branches = vec![self.parse_concat()?];
        while self.peek() == Some('|') {
            self.pos += 1;
            branches.push(self.parse_concat()?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().unwrap())
        } else {
            Ok(Ast::Alt(branches))
        }
    }

    fn parse_concat(&mut self) -> Result<Ast> {
        let mut items = Vec::new();
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                break;
            }
            let atom = self.parse_atom()?;
            let quant = match self.peek() {
                Some('*') => {
                    self.pos += 1;
                    Ast::ZeroOrMore(Box::new(atom))
                }
                Some('+') => {
                    self.pos += 1;
                    Ast::OneOrMore(Box::new(atom))
                }
                Some('?') => {
                    self.pos += 1;
                    Ast::ZeroOrOne(Box::new(atom))
                }
                _ => atom,
            };
            items.push(quant);
        }
        match items.len() {
            0 => Ok(Ast::Empty),
            1 => Ok(items.pop().unwrap()),
            _ => Ok(Ast::Concat(items)),
        }
    }

    fn parse_atom(&mut self) -> Result<Ast> {
        let Some(c) = self.peek() else {
            return Ok(Ast::Empty);
        };
        self.pos += 1;
        match c {
            '.' => Ok(Ast::Char(CharMatcher::Any)),
            '^' => Ok(Ast::AnchorStart),
            '$' => Ok(Ast::AnchorEnd),
            '(' => {
                // Support optional non-capturing `(?:...)`
                if self.peek() == Some('?') && self.chars.get(self.pos + 1) == Some(&':') {
                    self.pos += 2;
                }
                let inner = self.parse_alt()?;
                if self.peek() != Some(')') {
                    return Err(DbError::InvalidArgument("unclosed '(' in regex".into()));
                }
                self.pos += 1;
                Ok(inner)
            }
            '[' => self.parse_class(),
            '\\' => {
                let esc = self
                    .peek()
                    .ok_or_else(|| DbError::InvalidArgument("trailing '\\' in regex".into()))?;
                self.pos += 1;
                let m = match esc {
                    'd' => CharMatcher::Digit(false),
                    'D' => CharMatcher::Digit(true),
                    'w' => CharMatcher::Word(false),
                    'W' => CharMatcher::Word(true),
                    's' => CharMatcher::Space(false),
                    'S' => CharMatcher::Space(true),
                    'n' => CharMatcher::Literal('\n'),
                    't' => CharMatcher::Literal('\t'),
                    'r' => CharMatcher::Literal('\r'),
                    other => CharMatcher::Literal(other),
                };
                Ok(Ast::Char(m))
            }
            '*' | '+' | '?' => Err(DbError::InvalidArgument(format!(
                "dangling quantifier '{c}' in regex"
            ))),
            other => Ok(Ast::Char(CharMatcher::Literal(other))),
        }
    }

    fn parse_class(&mut self) -> Result<Ast> {
        let negated = if self.peek() == Some('^') {
            self.pos += 1;
            true
        } else {
            false
        };
        let mut ranges = Vec::new();
        while let Some(c) = self.peek() {
            if c == ']' && !ranges.is_empty() {
                self.pos += 1;
                return Ok(Ast::Char(CharMatcher::Class { negated, ranges }));
            }
            self.pos += 1;
            let start = if c == '\\' {
                let e = self
                    .peek()
                    .ok_or_else(|| DbError::InvalidArgument("unclosed '[' in regex".into()))?;
                self.pos += 1;
                e
            } else {
                c
            };
            if self.peek() == Some('-') && self.chars.get(self.pos + 1) != Some(&']') {
                self.pos += 1;
                let end = self
                    .peek()
                    .ok_or_else(|| DbError::InvalidArgument("unclosed '[' range".into()))?;
                self.pos += 1;
                ranges.push((start.min(end), start.max(end)));
            } else {
                ranges.push((start, start));
            }
        }
        Err(DbError::InvalidArgument("unclosed '[' in regex".into()))
    }
}

fn compile_ast(ast: &Ast, insts: &mut Vec<Inst>) -> Result<()> {
    if insts.len() > MAX_NFA_STATES {
        return Err(DbError::InvalidArgument("regex too complex".into()));
    }
    match ast {
        Ast::Empty => {}
        Ast::Char(m) => {
            let next = insts.len() + 1;
            insts.push(Inst::Char(m.clone(), next));
        }
        Ast::AnchorStart => {
            let next = insts.len() + 1;
            insts.push(Inst::AnchorStart(next));
        }
        Ast::AnchorEnd => {
            let next = insts.len() + 1;
            insts.push(Inst::AnchorEnd(next));
        }
        Ast::Concat(items) => {
            for item in items {
                compile_ast(item, insts)?;
            }
        }
        Ast::Alt(branches) => {
            let mut jump_patches = Vec::new();
            for (i, b) in branches.iter().enumerate() {
                let is_last = i + 1 == branches.len();
                if !is_last {
                    let split_idx = insts.len();
                    insts.push(Inst::Split(split_idx + 1, 0));
                    compile_ast(b, insts)?;
                    let jmp_idx = insts.len();
                    insts.push(Inst::Jump(0));
                    jump_patches.push(jmp_idx);
                    let next_branch = insts.len();
                    if let Inst::Split(_, ref mut second) = insts[split_idx] {
                        *second = next_branch;
                    }
                } else {
                    compile_ast(b, insts)?;
                }
            }
            let end = insts.len();
            for j in jump_patches {
                insts[j] = Inst::Jump(end);
            }
        }
        Ast::ZeroOrMore(inner) => {
            let split_idx = insts.len();
            insts.push(Inst::Split(split_idx + 1, 0));
            compile_ast(inner, insts)?;
            insts.push(Inst::Jump(split_idx));
            let after = insts.len();
            if let Inst::Split(_, ref mut exit) = insts[split_idx] {
                *exit = after;
            }
        }
        Ast::OneOrMore(inner) => {
            let start = insts.len();
            compile_ast(inner, insts)?;
            let after = insts.len() + 1;
            insts.push(Inst::Split(start, after));
        }
        Ast::ZeroOrOne(inner) => {
            let split_idx = insts.len();
            insts.push(Inst::Split(split_idx + 1, 0));
            compile_ast(inner, insts)?;
            let after = insts.len();
            if let Inst::Split(_, ref mut exit) = insts[split_idx] {
                *exit = after;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_linear_regex_features_and_redos_immunity() {
        let re = LinearRegex::compile(r"^err_[0-9]+_(timeout|oom)$", true).unwrap();
        assert!(re.is_match("ERR_504_Timeout"));
        assert!(re.is_match("err_137_OOM"));
        assert!(!re.is_match("err_abc_timeout"));
        assert!(!re.is_match("prefix_err_504_timeout"));

        // Classic ReDoS evil pattern `(a+)+b` against 50 'a's finishes in <1ms!
        let evil = LinearRegex::compile("(a+)+b", false).unwrap();
        assert!(!evil.is_match(&"a".repeat(50)));
        assert!(evil.is_match(&format!("{}b", "a".repeat(50))));

        // Literal needle extraction for trigram Bloom pruning
        let needles = extract_regex_literal_needles(r"stripe_webhook_[0-9]+_failed");
        assert!(needles.contains(&"stripe_webhook_".to_string()));
        assert!(needles.contains(&"_failed".to_string()));
    }

    #[test]
    fn test_extract_regex_literal_needles_soundness_no_false_negatives() {
        // Optional / zero-or-more groups must NEVER be emitted as mandatory needles
        let n_opt = extract_regex_literal_needles("(foo)?bar");
        assert_eq!(n_opt, vec!["bar".to_string()]);
        assert!(!n_opt.iter().any(|s| s.contains("foo")));

        let n_star = extract_regex_literal_needles("(foo)*bar");
        assert_eq!(n_star, vec!["bar".to_string()]);
        assert!(!n_star.iter().any(|s| s.contains("foo")));

        // OneOrMore IS mandatory at least once
        let n_plus = extract_regex_literal_needles("(foo)+bar");
        assert_eq!(n_plus, vec!["foo".to_string(), "bar".to_string()]);

        // Non-capturing group `(?:foo)` must emit `"foo"`, NOT `":foo"`
        assert_eq!(extract_regex_literal_needles("(?:foo)"), vec!["foo".to_string()]);

        // Escaped control chars split runs cleanly: `foo\nbar` -> `"foo"` & `"bar"`, NOT `"foonbar"`
        assert_eq!(
            extract_regex_literal_needles(r"foo\nbar"),
            vec!["foo".to_string(), "bar".to_string()]
        );

        // Escaped `]` and leading `]` inside character classes must not break class parsing
        assert_eq!(extract_regex_literal_needles(r"[\]]foo"), vec!["foo".to_string()]);
        assert_eq!(extract_regex_literal_needles(r"[]a]foo"), vec!["foo".to_string()]);

        // Alternation must not emit branch-only literals, but surrounding mandatory runs still extract
        assert!(extract_regex_literal_needles("foo|bar").is_empty());
        assert_eq!(
            extract_regex_literal_needles("^err_[0-9]+_(timeout|oom)$"),
            vec!["err_".to_string()]
        );

        // Non-ASCII chars never enter emitted needles (UTF-8 byte len >= 3 like "üa" or "日本語" emits empty,
        // and "über" emits only its ASCII suffix "ber", which matches both "über" and "ÜBER"!)
        assert!(extract_regex_literal_needles("üa").is_empty());
        assert!(extract_regex_literal_needles("日本語").is_empty());
        assert_eq!(extract_regex_literal_needles("über"), vec!["ber".to_string()]);
        assert!(extract_regex_literal_needles("foo(unclosed").is_empty());
        assert_eq!(
            extract_regex_literal_needles("(?i)(foo)?bar"),
            vec!["bar".to_string()]
        );
    }
}
