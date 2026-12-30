//! Pure-Rust Thompson NFA regex engine (PikeVM simulation, Russ Cox / RE2 lineage).
//!
//! It never backtracks, so it has no catastrophic-backtracking (ReDoS) case. One match call is
//! `O(len * states * slots)`; a loop over all matches is `O(matches * len)` times that factor.
//!
//! Supported syntax:
//! - Literals, `.` (any char), `^` / `\A` (start), `$` / `\z` (end)
//! - Character classes `[abc]`, `[a-z0-9_]`, negated `[^0-9]`
//! - Escapes: `\d`, `\D`, `\w`, `\W`, `\s`, `\S`, `\n`, `\t`, `\r`, `\xHH`, `\x{...}`, and
//!   escaped punctuation (`\.`, `\\`, `\$`, `\(`, etc.); unsupported letter/digit escapes
//!   (including `\b`, `\B`, `\p{...}`, `\P{...}`, `\1`..`\9`, and shorthand classes inside `[...]`)
//!   return `DbError::InvalidArgument`
//! - Quantifiers `*`, `+`, `?`, `{m,n}` (greedy and lazy `*?`, `+?`, `??`, `{m,n}?`),
//!   alternation `a|b`, capturing `(...)` and non-capturing `(?:...)` groups, inline `(?i)` flag.

use crate::error::{DbError, Result};

const MAX_PATTERN_CHARS: usize = 512;
const MAX_NFA_STATES: usize = 1024;
const MAX_CAPTURE_GROUPS: usize = 32;

/// Cooperative query deadline / cancel hook for the PikeVM loops. A caller that evaluates a
/// regex on behalf of a query installs the query's deadline and cancel flag with
/// [`install_abort`]; the match loops then stop early once either trips and the caller reads
/// [`AbortGuard::tripped`]. Without the `full` feature (Edge / WASM) every item is a no-op.
#[cfg(feature = "full")]
mod abort_hook {
    use std::cell::{Cell, RefCell};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    type Hook = (Option<Instant>, Arc<AtomicBool>, Arc<AtomicBool>);

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
        static TICKS: Cell<u32> = const { Cell::new(0) };
        static TRIPPED: Cell<bool> = const { Cell::new(false) };
    }

    /// Check the clock once per this many ticks (one tick is one text position).
    const CHECK_EVERY: u32 = 1024;

    pub struct AbortGuard {
        prev: Option<Hook>,
        prev_tripped: bool,
        shared_tripped: Arc<AtomicBool>,
    }

    impl AbortGuard {
        /// True once the deadline or cancel flag tripped on this thread or any worker thread
        /// sharing this guard's abort scope.
        pub fn tripped(&self) -> bool {
            TRIPPED.with(Cell::get) || self.shared_tripped.load(Ordering::Relaxed)
        }
    }

    impl Drop for AbortGuard {
        fn drop(&mut self) {
            let prev = self.prev.take();
            let prev_tripped = self.prev_tripped;
            HOOK.with(|h| *h.borrow_mut() = prev);
            TRIPPED.with(|t| t.set(prev_tripped));
        }
    }

    pub fn install_abort(deadline: Option<Instant>, cancel: Arc<AtomicBool>) -> AbortGuard {
        install_abort_shared(deadline, cancel, Arc::new(AtomicBool::new(false)))
    }

    pub fn install_abort_shared(
        deadline: Option<Instant>,
        cancel: Arc<AtomicBool>,
        shared_tripped: Arc<AtomicBool>,
    ) -> AbortGuard {
        let prev = HOOK.with(|h| {
            h.borrow_mut()
                .replace((deadline, cancel, Arc::clone(&shared_tripped)))
        });
        let prev_tripped = TRIPPED.with(|t| t.replace(false));
        AbortGuard {
            prev,
            prev_tripped,
            shared_tripped,
        }
    }

    /// Suspend any active abort hook on the current thread so replicated log apply never
    /// inherits a caller's deadline or cancel state.
    pub fn suspend_abort() -> AbortGuard {
        let prev = HOOK.with(|h| h.borrow_mut().take());
        let prev_tripped = TRIPPED.with(|t| t.replace(false));
        AbortGuard {
            prev,
            prev_tripped,
            shared_tripped: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Clone the currently installed `(deadline, cancel, shared_tripped)` hook so scoped pool
    /// workers inherit the caller's cooperative abort scope and report trips back to the caller.
    #[inline]
    pub fn current_abort_hook() -> Option<Hook> {
        HOOK.with(|h| {
            h.borrow()
                .as_ref()
                .map(|(d, c, t)| (*d, Arc::clone(c), Arc::clone(t)))
        })
    }

    #[inline]
    pub fn is_active() -> bool {
        HOOK.with(|h| h.borrow().is_some())
    }

    /// Account `n` units of work; returns true when the caller must stop.
    #[inline]
    pub fn tick(n: u32) -> bool {
        if TRIPPED.with(Cell::get) {
            return true;
        }
        let due = TICKS.with(|t| {
            let v = t.get().saturating_add(n);
            if v >= CHECK_EVERY {
                t.set(0);
                true
            } else {
                t.set(v);
                false
            }
        });
        if !due {
            return false;
        }
        let stop = HOOK.with(|h| match h.borrow().as_ref() {
            Some((deadline, cancel, shared_tripped))
                if shared_tripped.load(Ordering::Relaxed)
                    || cancel.load(Ordering::Relaxed)
                    || deadline.is_some_and(|d| Instant::now() >= d) =>
            {
                shared_tripped.store(true, Ordering::Relaxed);
                true
            }
            _ => false,
        });
        if stop {
            TRIPPED.with(|t| t.set(true));
            // Keep ticks armed so subsequent regex calls on the same expired query bail out on
            // their very first tick without allocating character tables.
            TICKS.with(|t| t.set(CHECK_EVERY));
        }
        stop
    }

    #[inline(always)]
    pub fn is_tripped() -> bool {
        TRIPPED.with(|t| t.get())
            || HOOK.with(|h| {
                h.borrow()
                    .as_ref()
                    .is_some_and(|(_, _, shared)| shared.load(Ordering::Relaxed))
            })
    }

    #[inline(always)]
    pub fn is_cancelled() -> bool {
        HOOK.with(|h| {
            h.borrow()
                .as_ref()
                .is_some_and(|(_, cancel, _)| cancel.load(Ordering::Relaxed))
        })
    }
}

#[cfg(not(feature = "full"))]
mod abort_hook {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;

    pub struct AbortGuard;

    impl AbortGuard {
        pub fn tripped(&self) -> bool {
            false
        }
    }

    pub fn install_abort(_deadline: Option<Instant>, _cancel: Arc<AtomicBool>) -> AbortGuard {
        AbortGuard
    }

    pub fn install_abort_shared(
        _deadline: Option<Instant>,
        _cancel: Arc<AtomicBool>,
        _shared_tripped: Arc<AtomicBool>,
    ) -> AbortGuard {
        AbortGuard
    }

    pub fn suspend_abort() -> AbortGuard {
        AbortGuard
    }

    #[inline(always)]
    pub fn current_abort_hook() -> Option<(Option<Instant>, Arc<AtomicBool>, Arc<AtomicBool>)> {
        None
    }

    #[inline(always)]
    pub fn is_active() -> bool {
        false
    }

    #[inline(always)]
    pub fn tick(_n: u32) -> bool {
        false
    }

    #[inline(always)]
    pub fn is_tripped() -> bool {
        false
    }

    #[inline(always)]
    pub fn is_cancelled() -> bool {
        false
    }
}

pub(crate) use abort_hook::tick as abort_tick;
pub use abort_hook::{
    AbortGuard, current_abort_hook, install_abort, install_abort_shared, is_cancelled, is_tripped,
    suspend_abort,
};

/// Returns true iff `pattern` ends with an unescaped `$` or `\z` end-of-text anchor.
/// Counts consecutive preceding backslashes so `\\z` (literal `\z`) and `\$` (literal `$`)
/// are NOT misclassified as end anchors, while `\\$` and `\\\z` ARE.
pub fn pattern_ends_with_end_anchor(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let last = bytes[bytes.len() - 1];
    let mut bs = 0usize;
    let mut i = bytes.len() - 1;
    while i > 0 && bytes[i - 1] == b'\\' {
        bs += 1;
        i -= 1;
    }
    match last {
        b'$' => bs.is_multiple_of(2),
        b'z' => !bs.is_multiple_of(2),
        _ => false,
    }
}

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

    /// Return the suffix after the maximal run matched by this atom.
    fn skip_run<'a>(&self, text: &'a str, ci: bool) -> &'a str {
        let stop = match self {
            Self::Any => text.find('\n'),
            Self::Class {
                negated: true,
                ranges,
            } if !ci && ranges.len() == 1 && ranges[0].0 == ranges[0].1 => text.find(ranges[0].0),
            _ => text.find(|ch| !self.matches(ch, ci)),
        };
        &text[stop.unwrap_or(text.len())..]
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
    Save(usize, usize),
}

#[derive(Debug, Clone)]
enum Ast {
    Empty,
    Char(CharMatcher),
    AnchorStart,
    AnchorEnd,
    Concat(Vec<Ast>),
    Alt(Vec<Ast>),
    Capture {
        idx: usize,
        inner: Box<Ast>,
    },
    ZeroOrMore {
        inner: Box<Ast>,
        lazy: bool,
    },
    OneOrMore {
        inner: Box<Ast>,
        lazy: bool,
    },
    ZeroOrOne {
        inner: Box<Ast>,
        lazy: bool,
    },
    Repeat {
        inner: Box<Ast>,
        min: usize,
        max: Option<usize>,
        lazy: bool,
    },
}

/// Compiled Thompson NFA regex with no backtracking. `find_captures_from` documents its cost.
#[derive(Debug, Clone)]
pub struct LinearRegex {
    insts: Vec<Inst>,
    case_insensitive: bool,
    anchored_start: bool,
    num_captures: usize,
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
        let mut p = Parser {
            chars: &chars,
            pos: 0,
            next_capture: 1,
        };
        let ast = p.parse_alt()?;
        if p.pos < chars.len() {
            return Err(DbError::InvalidArgument(
                "unexpected ')' in regex pattern".into(),
            ));
        }
        let anchored_start = starts_with_anchor(&ast);
        let num_captures = (p.next_capture - 1).min(MAX_CAPTURE_GROUPS);
        let mut insts = Vec::with_capacity(chars.len() * 2 + 4);
        let mut steps = 0usize;
        compile_ast(&ast, &mut insts, &mut steps)?;
        insts.push(Inst::Match);
        if nfa_state_budget_exceeded(&insts) {
            return Err(DbError::InvalidArgument(format!(
                "compiled regex exceeds {MAX_NFA_STATES} NFA states"
            )));
        }
        Ok(Self {
            insts,
            case_insensitive: ci,
            anchored_start,
            num_captures,
        })
    }

    /// Number of capturing groups `(...)` in the compiled pattern (excluding group 0).
    pub fn num_captures(&self) -> usize {
        self.num_captures
    }

    /// Find the leftmost-first match starting at or after byte offset `start_byte` in `text`,
    /// returning capture byte spans `(start, end)` for group 0 (full match) and groups
    /// `1..=num_captures` using a PikeVM simulation.
    ///
    /// Cost of one call: it first collects every character position of `text[start_byte..]`,
    /// then makes one pass over at most those positions. At each position every NFA state is
    /// visited at most once, and a capture-slot vector (`2 * (num_captures() + 1)` entries) is
    /// cloned at each `Split`, so one call is `O(len * states * slots)` with no backtracking.
    /// Callers that loop over successive matches (`extractAll`, `countMatches`, and
    /// [`Self::replace_into`] with `replace_all`) call this once per match, and each call
    /// re-collects the rest of `text`, so a full loop is `O(matches * len)` times the per-call
    /// factor above, not linear in `len`.
    ///
    /// Preserves exact RE2/ClickHouse semantics:
    /// - Leftmost match start wins; ties broken by greedy (`*`, `+`, `?`, `{m,n}`) vs lazy
    ///   (`*?`, `+?`, `??`, `{m,n}?`) quantifier priority and leftmost alternation branch.
    /// - `^` / `\A` match only at byte 0 of `text`; `$` / `\z` match only at `text.len()`.
    /// - Bounded PikeVM simulation with zero catastrophic backtracking (ReDoS-immune).
    pub fn find_captures_from(
        &self,
        text: &str,
        start_byte: usize,
    ) -> Option<Vec<Option<(usize, usize)>>> {
        if start_byte > text.len() || (self.anchored_start && start_byte > 0) {
            return None;
        }
        let abort_active = abort_hook::is_active();
        if abort_active && abort_hook::tick(64) {
            return None;
        }
        let tail = &text[start_byte..];
        let mut positions: Vec<(usize, Option<char>)> = tail
            .char_indices()
            .map(|(off, ch)| (start_byte + off, Some(ch)))
            .collect();
        positions.push((text.len(), None));

        let n_states = self.insts.len();
        let num_slots = (self.num_captures + 1) * 2;
        let mut curr: Vec<(usize, Vec<Option<usize>>)> = Vec::with_capacity(32);
        let mut next: Vec<(usize, Vec<Option<usize>>)> = Vec::with_capacity(32);
        let mut visited_curr = vec![0u32; n_states];
        let mut visited_next = vec![0u32; n_states];
        let mut gen_curr = 1u32;
        let mut gen_next = 2u32;
        let mut best: Option<Vec<Option<usize>>> = None;

        for &(byte_pos, ch_opt) in &positions {
            if abort_active && abort_hook::tick(1) {
                return None;
            }
            let at_start = byte_pos == 0;
            let at_end = byte_pos == text.len();

            if best.is_none() && (!self.anchored_start || at_start) {
                let mut slots = vec![None; num_slots];
                slots[0] = Some(byte_pos);
                self.pike_add_thread(
                    &mut curr,
                    &mut visited_curr,
                    gen_curr,
                    0,
                    slots,
                    byte_pos,
                    at_start,
                    at_end,
                );
            }
            if curr.is_empty() {
                if best.is_some() || self.anchored_start {
                    break;
                }
                gen_curr = gen_curr.wrapping_add(1);
                if gen_curr == 0 {
                    visited_curr.fill(0);
                    gen_curr = 1;
                }
                continue;
            }

            next.clear();
            for (pc, mut slots) in curr.drain(..) {
                match &self.insts[pc] {
                    Inst::Match => {
                        slots[1] = Some(byte_pos);
                        best = Some(slots);
                        // All remaining threads in `curr` have strictly lower priority.
                        break;
                    }
                    Inst::Char(m, target) => {
                        if let Some(ch) = ch_opt
                            && m.matches(ch, self.case_insensitive)
                        {
                            let next_byte = byte_pos + ch.len_utf8();
                            self.pike_add_thread(
                                &mut next,
                                &mut visited_next,
                                gen_next,
                                *target,
                                slots,
                                next_byte,
                                false,
                                next_byte == text.len(),
                            );
                        }
                    }
                    _ => {}
                }
            }
            curr.clear();
            if best.is_some() && next.is_empty() {
                break;
            }
            std::mem::swap(&mut curr, &mut next);
            std::mem::swap(&mut visited_curr, &mut visited_next);
            gen_curr = gen_next;
            gen_next = gen_next.wrapping_add(1).max(1);
            if gen_next == gen_curr {
                visited_next.fill(0);
                gen_next = gen_next.wrapping_add(1).max(1);
            }
        }

        best.map(|slots| {
            (0..=self.num_captures)
                .map(|g| match (slots[g * 2], slots[g * 2 + 1]) {
                    (Some(s), Some(e)) if s <= e => Some((s, e)),
                    _ => None,
                })
                .collect()
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn pike_add_thread(
        &self,
        list: &mut Vec<(usize, Vec<Option<usize>>)>,
        visited: &mut [u32],
        gen_id: u32,
        pc: usize,
        slots: Vec<Option<usize>>,
        byte_pos: usize,
        at_start: bool,
        at_end: bool,
    ) {
        let mut stack: Vec<(usize, Vec<Option<usize>>)> = vec![(pc, slots)];
        while let Some((s, mut cur_slots)) = stack.pop() {
            if s >= self.insts.len() || visited[s] == gen_id {
                continue;
            }
            visited[s] = gen_id;
            match &self.insts[s] {
                Inst::Jump(t) => stack.push((*t, cur_slots)),
                Inst::Split(a, b) => {
                    stack.push((*b, cur_slots.clone()));
                    stack.push((*a, cur_slots));
                }
                Inst::Save(slot, t) => {
                    if *slot < cur_slots.len() {
                        cur_slots[*slot] = Some(byte_pos);
                    }
                    stack.push((*t, cur_slots));
                }
                Inst::AnchorStart(t) => {
                    if at_start {
                        stack.push((*t, cur_slots));
                    }
                }
                Inst::AnchorEnd(t) => {
                    if at_end {
                        stack.push((*t, cur_slots));
                    }
                }
                Inst::Char(..) | Inst::Match => list.push((s, cur_slots)),
            }
        }
    }

    /// Try the highest-priority path of an anchored match without allocating PikeVM
    /// threads. A lower-priority edge is safe only when the first edge cannot consume
    /// the current character. Any later failure must retry the original NFA, including
    /// cases where a greedy quantifier needs to give characters back to the suffix.
    fn preferred_captures(&self, text: &str, caps: &mut [Option<(usize, usize)>]) -> bool {
        let mut pc = 0;
        let mut rest = text;
        // Give up on cycles through empty subexpressions and long epsilon chains.
        // This probe adds only linear work, regardless of whether the VM must retry.
        let abort_active = abort_hook::is_active();
        if abort_active && abort_hook::tick(64) {
            return false;
        }
        let budget = self
            .insts
            .len()
            .saturating_add(text.len().saturating_mul(4));
        for _ in 0..budget {
            if abort_active && abort_hook::tick(1) {
                return false;
            }
            pc = match &self.insts[pc] {
                Inst::Match => {
                    caps[0] = Some((0, text.len() - rest.len()));
                    return true;
                }
                Inst::AnchorStart(next) if rest.len() == text.len() => *next,
                Inst::AnchorEnd(next) if rest.is_empty() => *next,
                Inst::AnchorStart(_) | Inst::AnchorEnd(_) => return false,
                Inst::Jump(next) => *next,
                Inst::Save(slot, next) => {
                    if let Some(span) = caps.get_mut(slot / 2) {
                        let pos = text.len() - rest.len();
                        if slot.is_multiple_of(2) {
                            *span = Some((pos, pos));
                        } else if let Some((_, end)) = span {
                            *end = pos;
                        }
                    }
                    *next
                }
                Inst::Char(m, next) => {
                    let Some(ch) = rest.chars().next() else {
                        return false;
                    };
                    if !m.matches(ch, self.case_insensitive) {
                        return false;
                    }
                    rest = &rest[ch.len_utf8()..];
                    *next
                }
                Inst::Split(first, second) => {
                    if let Inst::Char(m, next) = &self.insts[*first] {
                        // A single-character greedy loop returns directly to this Split
                        // (+) or via a Jump (*). No capture is modified inside that loop.
                        if *next == pc || matches!(self.insts[*next], Inst::Jump(t) if t == pc) {
                            rest = m.skip_run(rest, self.case_insensitive);
                            *second
                        } else if let Some(ch) = rest.chars().next()
                            && m.matches(ch, self.case_insensitive)
                        {
                            rest = &rest[ch.len_utf8()..];
                            *next
                        } else {
                            *second
                        }
                    } else {
                        *first
                    }
                }
            };
        }
        false
    }

    /// Expand a `REGEXP_REPLACE` replacement template (`\0`–`\9`, `$0`–`$9`, `${N}`, `\\`, `$$`)
    /// using capture byte spans returned by [`Self::find_captures_from`].
    pub fn expand_replacement(
        repl: &str,
        text: &str,
        caps: &[Option<(usize, usize)>],
        out: &mut Vec<u8>,
    ) {
        let rb = repl.as_bytes();
        let tb = text.as_bytes();
        let mut i = 0usize;
        while i < rb.len() {
            if rb[i] == b'\\' && i + 1 < rb.len() {
                match rb[i + 1] {
                    b'\\' => {
                        out.push(b'\\');
                        i += 2;
                        continue;
                    }
                    d @ b'0'..=b'9' => {
                        let idx = (d - b'0') as usize;
                        if let Some(Some((s, e))) = caps.get(idx) {
                            out.extend_from_slice(&tb[*s..*e]);
                        }
                        i += 2;
                        continue;
                    }
                    _ => {}
                }
            } else if rb[i] == b'$' && i + 1 < rb.len() {
                match rb[i + 1] {
                    b'$' => {
                        out.push(b'$');
                        i += 2;
                        continue;
                    }
                    b'{' => {
                        let mut j = i + 2;
                        let mut idx: usize = 0;
                        let mut has_digit = false;
                        while j < rb.len() && rb[j].is_ascii_digit() {
                            has_digit = true;
                            idx = idx
                                .saturating_mul(10)
                                .saturating_add((rb[j] - b'0') as usize);
                            j += 1;
                        }
                        if has_digit && j < rb.len() && rb[j] == b'}' {
                            if let Some(Some((s, e))) = caps.get(idx) {
                                out.extend_from_slice(&tb[*s..*e]);
                            }
                            i = j + 1;
                            continue;
                        }
                    }
                    d @ b'0'..=b'9' => {
                        let idx = (d - b'0') as usize;
                        if let Some(Some((s, e))) = caps.get(idx) {
                            out.extend_from_slice(&tb[*s..*e]);
                        }
                        i += 2;
                        continue;
                    }
                    _ => {}
                }
            }
            out.push(rb[i]);
            i += 1;
        }
    }

    /// Compute the exact output byte length of expanding `repl` with `caps` without allocating.
    pub fn expanded_replacement_len(repl: &str, caps: &[Option<(usize, usize)>]) -> usize {
        let rb = repl.as_bytes();
        let mut total = 0usize;
        let mut i = 0usize;
        while i < rb.len() {
            if rb[i] == b'\\' && i + 1 < rb.len() {
                match rb[i + 1] {
                    b'\\' => {
                        total = total.saturating_add(1);
                        i += 2;
                        continue;
                    }
                    d @ b'0'..=b'9' => {
                        let idx = (d - b'0') as usize;
                        if let Some(Some((s, e))) = caps.get(idx) {
                            total = total.saturating_add(e.saturating_sub(*s));
                        }
                        i += 2;
                        continue;
                    }
                    _ => {}
                }
            } else if rb[i] == b'$' && i + 1 < rb.len() {
                match rb[i + 1] {
                    b'$' => {
                        total = total.saturating_add(1);
                        i += 2;
                        continue;
                    }
                    b'{' => {
                        let mut j = i + 2;
                        let mut idx: usize = 0;
                        let mut has_digit = false;
                        while j < rb.len() && rb[j].is_ascii_digit() {
                            has_digit = true;
                            idx = idx
                                .saturating_mul(10)
                                .saturating_add((rb[j] - b'0') as usize);
                            j += 1;
                        }
                        if has_digit && j < rb.len() && rb[j] == b'}' {
                            if let Some(Some((s, e))) = caps.get(idx) {
                                total = total.saturating_add(e.saturating_sub(*s));
                            }
                            i = j + 1;
                            continue;
                        }
                    }
                    d @ b'0'..=b'9' => {
                        let idx = (d - b'0') as usize;
                        if let Some(Some((s, e))) = caps.get(idx) {
                            total = total.saturating_add(e.saturating_sub(*s));
                        }
                        i += 2;
                        continue;
                    }
                    _ => {}
                }
            }
            total = total.saturating_add(1);
            i += 1;
        }
        total
    }

    /// Bounded variant of [`Self::replace_into`] that invokes `reserve(add_bytes)` BEFORE every
    /// output extension. Returns `None` if `reserve` rejects (e.g., query memory budget or
    /// cancellation/deadline hit), `Some(true)` if at least one match was replaced, or
    /// `Some(false)` if `text` did not match.
    pub fn replace_into_checked<F: FnMut(usize) -> bool>(
        &self,
        text: &str,
        replacement: &str,
        replace_all: bool,
        out: &mut Vec<u8>,
        mut reserve: F,
    ) -> Option<bool> {
        if !replace_all {
            let mut preferred = [None; MAX_CAPTURE_GROUPS + 1];
            let full;
            let caps = if self.anchored_start && self.preferred_captures(text, &mut preferred) {
                &preferred[..=self.num_captures]
            } else {
                let Some(found) = self.find_captures_from(text, 0) else {
                    return Some(false);
                };
                full = found;
                full.as_slice()
            };
            let Some((m_start, m_end)) = caps.first().copied().flatten() else {
                return Some(false);
            };
            let need = m_start
                .saturating_add(Self::expanded_replacement_len(replacement, caps))
                .saturating_add(text.len().saturating_sub(m_end));
            if !reserve(need) {
                return None;
            }
            out.clear();
            out.reserve(need);
            out.extend_from_slice(&text.as_bytes()[..m_start]);
            Self::expand_replacement(replacement, text, caps, out);
            out.extend_from_slice(&text.as_bytes()[m_end..]);
            return Some(true);
        }

        let mut start_b = 0usize;
        let mut last_emitted = 0usize;
        let mut replaced_any = false;
        while start_b <= text.len() {
            let Some(caps) = self.find_captures_from(text, start_b) else {
                break;
            };
            let Some((m_start, m_end)) = caps.first().copied().flatten() else {
                break;
            };
            let need = m_start
                .saturating_sub(last_emitted)
                .saturating_add(Self::expanded_replacement_len(replacement, &caps));
            if !reserve(need) {
                return None;
            }
            if !replaced_any {
                out.clear();
                replaced_any = true;
            }
            out.extend_from_slice(&text.as_bytes()[last_emitted..m_start]);
            Self::expand_replacement(replacement, text, &caps, out);
            last_emitted = m_end;
            if m_end > m_start {
                start_b = m_end;
            } else if m_end < text.len() {
                let ch_len = text[m_end..]
                    .chars()
                    .next()
                    .map(|c| c.len_utf8())
                    .unwrap_or(1);
                start_b = m_end + ch_len;
            } else {
                break;
            }
        }
        if replaced_any {
            let tail = text.len().saturating_sub(last_emitted);
            if tail > 0 && !reserve(tail) {
                return None;
            }
            out.extend_from_slice(&text.as_bytes()[last_emitted..]);
            Some(true)
        } else {
            Some(false)
        }
    }

    /// Apply leftmost-first (`replace_all == false`) or global (`replace_all == true`) RE2/PikeVM
    /// regex replacement into `out`. Returns `true` if at least one match was replaced (so `out`
    /// contains the valid UTF-8 replacement bytes), or `false` if `text` did not match (`out` is
    /// untouched, allowing zero-copy passthrough).
    pub fn replace_into(
        &self,
        text: &str,
        replacement: &str,
        replace_all: bool,
        out: &mut Vec<u8>,
    ) -> bool {
        if !replace_all {
            let mut preferred = [None; MAX_CAPTURE_GROUPS + 1];
            let full;
            let caps = if self.anchored_start && self.preferred_captures(text, &mut preferred) {
                &preferred[..=self.num_captures]
            } else {
                let Some(found) = self.find_captures_from(text, 0) else {
                    return false;
                };
                full = found;
                full.as_slice()
            };
            let Some((m_start, m_end)) = caps.first().copied().flatten() else {
                return false;
            };
            out.clear();
            out.extend_from_slice(&text.as_bytes()[..m_start]);
            Self::expand_replacement(replacement, text, caps, out);
            out.extend_from_slice(&text.as_bytes()[m_end..]);
            return true;
        }

        let mut start_b = 0usize;
        let mut last_emitted = 0usize;
        let mut replaced_any = false;
        while start_b <= text.len() {
            let Some(caps) = self.find_captures_from(text, start_b) else {
                break;
            };
            let Some((m_start, m_end)) = caps.first().copied().flatten() else {
                break;
            };
            if !replaced_any {
                out.clear();
                replaced_any = true;
            }
            out.extend_from_slice(&text.as_bytes()[last_emitted..m_start]);
            Self::expand_replacement(replacement, text, &caps, out);
            last_emitted = m_end;
            if m_end > m_start {
                start_b = m_end;
            } else if m_end < text.len() {
                let ch_len = text[m_end..]
                    .chars()
                    .next()
                    .map(|c| c.len_utf8())
                    .unwrap_or(1);
                start_b = m_end + ch_len;
            } else {
                break;
            }
        }
        if replaced_any {
            out.extend_from_slice(&text.as_bytes()[last_emitted..]);
            true
        } else {
            false
        }
    }

    /// Returns true if `text` contains a match anywhere (unless anchored with `^`/`$`).
    pub fn is_match(&self, text: &str) -> bool {
        let abort_active = abort_hook::is_active();
        if abort_active && abort_hook::tick(64) {
            return false;
        }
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
            if abort_active && abort_hook::tick(1) {
                return false;
            }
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

    /// Returns true iff this regex matches the ENTIRE `text` slice when evaluated in the context
    /// of a larger haystack (`at_input_start` controls `^`/`\A` at byte 0 of `text`, and
    /// `at_input_end` controls `$`/`\z` at `text.len`). Guaranteed O(N * M) time.
    pub fn is_full_match_in_context(
        &self,
        text: &str,
        at_input_start: bool,
        at_input_end: bool,
    ) -> bool {
        let abort_active = abort_hook::is_active();
        if abort_active && abort_hook::tick(64) {
            return false;
        }
        let chars: Vec<char> = text.chars().collect();
        let n_states = self.insts.len();
        let mut curr_gen = vec![0u32; n_states];
        let mut next_gen = vec![0u32; n_states];
        let mut curr: Vec<usize> = Vec::with_capacity(32);
        let mut next: Vec<usize> = Vec::with_capacity(32);
        let mut gen_id = 1u32;

        self.add_state(
            &mut curr,
            &mut curr_gen,
            gen_id,
            0,
            at_input_start,
            at_input_end && chars.is_empty(),
        );

        for (i, &ch) in chars.iter().enumerate() {
            if abort_active && abort_hook::tick(1) {
                return false;
            }
            let at_end = at_input_end && (i + 1 == chars.len());
            gen_id = gen_id.wrapping_add(1).max(1);
            next.clear();

            for &pc in &curr {
                if let Inst::Char(m, target) = &self.insts[pc]
                    && m.matches(ch, self.case_insensitive)
                {
                    self.add_state(&mut next, &mut next_gen, gen_id, *target, false, at_end);
                }
            }
            std::mem::swap(&mut curr, &mut next);
            std::mem::swap(&mut curr_gen, &mut next_gen);
            if curr.is_empty() {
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
                Inst::Jump(t) | Inst::Save(_, t) => stack.push(*t),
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

/// Collects flattened AST nodes inside `Ast::Concat`, omitting `Ast::Empty`.
fn flatten_ast_concat<'a>(ast: &'a Ast, out: &mut Vec<&'a Ast>) {
    match ast {
        Ast::Empty => {}
        Ast::Concat(items) => {
            for item in items {
                flatten_ast_concat(item, out);
            }
        }
        other => out.push(other),
    }
}

/// Returns `Some(ch)` if `ast` matches a single exact character literal (`c` or `[c]`).
fn ast_single_literal_char(ast: &Ast) -> Option<char> {
    match ast {
        Ast::Char(CharMatcher::Literal(c)) => Some(*c),
        Ast::Char(CharMatcher::Class {
            negated: false,
            ranges,
        }) if ranges.len() == 1 && ranges[0].0 == ranges[0].1 => Some(ranges[0].0),
        _ => None,
    }
}

/// Returns `true` if `ast` is a non-lazy optional (`?` or `{0,1}`).
fn ast_as_optional_non_lazy(ast: &Ast) -> Option<&Ast> {
    match ast {
        Ast::ZeroOrOne { inner, lazy: false } => Some(inner.as_ref()),
        Ast::Repeat {
            inner,
            min: 0,
            max: Some(1),
            lazy: false,
        } => Some(inner.as_ref()),
        _ => None,
    }
}

/// Checks whether flattened AST items begin with `http` + optional `s` (`https?`, `(?:https?)`,
/// `http(?:s)?`, `(?:http|https)`, `(?:https|http)`), returning the number of items consumed.
fn match_http_scheme_prefix(items: &[&Ast]) -> Option<usize> {
    if items.len() >= 5
        && ast_single_literal_char(items[0]) == Some('h')
        && ast_single_literal_char(items[1]) == Some('t')
        && ast_single_literal_char(items[2]) == Some('t')
        && ast_single_literal_char(items[3]) == Some('p')
        && let Some(opt_inner) = ast_as_optional_non_lazy(items[4])
    {
        let mut opt_flat = Vec::new();
        flatten_ast_concat(opt_inner, &mut opt_flat);
        if opt_flat.len() == 1 && ast_single_literal_char(opt_flat[0]) == Some('s') {
            return Some(5);
        }
    }
    if let Some(Ast::Alt(branches)) = items.first()
        && branches.len() == 2
    {
        let chars_of = |b: &Ast| -> Option<String> {
            let mut flat = Vec::new();
            flatten_ast_concat(b, &mut flat);
            let mut s = String::with_capacity(flat.len());
            for item in flat {
                s.push(ast_single_literal_char(item)?);
            }
            Some(s)
        };
        if let (Some(a), Some(b)) = (chars_of(&branches[0]), chars_of(&branches[1]))
            && ((a == "http" && b == "https") || (a == "https" && b == "http"))
        {
            return Some(1);
        }
    }
    None
}

/// Fast path for the URL host pattern that ClickBench query 28 uses, in any spelling. Other patterns use the general engine.
///
/// Structural AST check for URL domain extraction regexes equivalent to
/// `^https?://(?:www\.)?([^/]+)/.*$` with replacement `\1`, `$1`, or `${1}`.
/// Inspects the parsed `LinearRegex` `Ast` directly (ignoring non-capturing `(?:...)` grouping
/// and equivalent character classes like `[.]`) so equivalent spellings match the O(N) domain
/// extractor and radix path.
pub fn is_url_domain_extract_pattern(
    pattern: &str,
    replacement: &str,
    case_insensitive: bool,
) -> bool {
    if case_insensitive
        || pattern.starts_with("(?i)")
        || !matches!(replacement, r"\1" | "$1" | "${1}")
    {
        return false;
    }
    let chars: Vec<char> = pattern.chars().collect();
    if chars.len() > MAX_PATTERN_CHARS {
        return false;
    }
    let mut p = Parser {
        chars: &chars,
        pos: 0,
        next_capture: 1,
    };
    let Ok(ast) = p.parse_alt() else {
        return false;
    };
    if p.pos < chars.len() {
        return false;
    }

    let mut items = Vec::new();
    flatten_ast_concat(&ast, &mut items);

    // 1. Leading start anchor (`^` or `\A`).
    if !matches!(items.first(), Some(Ast::AnchorStart)) {
        return false;
    }
    let mut idx = 1usize;

    // 2. `https?` scheme.
    let Some(scheme_len) = match_http_scheme_prefix(&items[idx..]) else {
        return false;
    };
    idx += scheme_len;

    // 3. `://`
    if items.len() < idx + 3
        || ast_single_literal_char(items[idx]) != Some(':')
        || ast_single_literal_char(items[idx + 1]) != Some('/')
        || ast_single_literal_char(items[idx + 2]) != Some('/')
    {
        return false;
    }
    idx += 3;

    // 4. Optional non-lazy `www.` (`(?:www\.)?` or `(?:www[.])?`, etc.).
    let Some(opt_www) = items.get(idx).and_then(|a| ast_as_optional_non_lazy(a)) else {
        return false;
    };
    let mut www_flat = Vec::new();
    flatten_ast_concat(opt_www, &mut www_flat);
    if www_flat.len() != 4
        || ast_single_literal_char(www_flat[0]) != Some('w')
        || ast_single_literal_char(www_flat[1]) != Some('w')
        || ast_single_literal_char(www_flat[2]) != Some('w')
        || ast_single_literal_char(www_flat[3]) != Some('.')
    {
        return false;
    }
    idx += 1;

    // 5. Capture group 1: `([^/]+)`.
    let Some(Ast::Capture { idx: 1, inner: cap_inner }) = items.get(idx) else {
        return false;
    };
    let mut cap_flat = Vec::new();
    flatten_ast_concat(cap_inner, &mut cap_flat);
    if cap_flat.len() != 1 {
        return false;
    }
    let host_char_ast = match cap_flat[0] {
        Ast::OneOrMore { inner, .. } => inner.as_ref(),
        Ast::Repeat {
            inner,
            min: 1,
            max: None,
            ..
        } => inner.as_ref(),
        _ => return false,
    };
    if !matches!(
        host_char_ast,
        Ast::Char(CharMatcher::Class { negated: true, ranges }) if ranges.as_slice() == [('/', '/')]
    ) {
        return false;
    }
    idx += 1;

    // 6. `/` followed by `.*` and trailing end anchor (`$` or `\z`).
    if items.len() != idx + 3 {
        return false;
    }
    if ast_single_literal_char(items[idx]) != Some('/') {
        return false;
    }
    let rest_inner = match items[idx + 1] {
        Ast::ZeroOrMore { inner, .. } => inner.as_ref(),
        Ast::Repeat {
            inner,
            min: 0,
            max: None,
            ..
        } => inner.as_ref(),
        _ => return false,
    };
    if !matches!(rest_inner, Ast::Char(CharMatcher::Any)) {
        return false;
    }
    matches!(items[idx + 2], Ast::AnchorEnd)
}

/// Fast NEON (aarch64) + 8-byte SWAR newline detector.
#[inline(always)]
pub fn bytes_contains_newline(hay: &[u8]) -> bool {
    let n = hay.len();
    let mut i = 0usize;
    #[cfg(target_arch = "aarch64")]
    {
        use std::arch::aarch64::{vceqq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vorrq_u8};
        // SAFETY: NEON is baseline on aarch64 and bounds checks `i + 32 <= n` / `i + 16 <= n`
        // ensure every unaligned vector load stays strictly inside `hay`.
        unsafe {
            let nl = vdupq_n_u8(b'\n');
            while i + 32 <= n {
                let a = vceqq_u8(vld1q_u8(hay.as_ptr().add(i)), nl);
                let b = vceqq_u8(vld1q_u8(hay.as_ptr().add(i + 16)), nl);
                if vmaxvq_u8(vorrq_u8(a, b)) != 0 {
                    return true;
                }
                i += 32;
            }
            if i + 16 <= n {
                let a = vceqq_u8(vld1q_u8(hay.as_ptr().add(i)), nl);
                if vmaxvq_u8(a) != 0 {
                    return true;
                }
                i += 16;
            }
        }
    }
    const NL_MASK: u64 = 0x0A0A_0A0A_0A0A_0A0A;
    const LO_BITS: u64 = 0x0101_0101_0101_0101;
    const HI_BITS: u64 = 0x8080_8080_8080_8080;
    while i + 8 <= n {
        let w = u64::from_ne_bytes([
            hay[i],
            hay[i + 1],
            hay[i + 2],
            hay[i + 3],
            hay[i + 4],
            hay[i + 5],
            hay[i + 6],
            hay[i + 7],
        ]);
        let x = w ^ NL_MASK;
        if (x.wrapping_sub(LO_BITS) & !x & HI_BITS) != 0 {
            return true;
        }
        i += 8;
    }
    while i < n {
        if hay[i] == b'\n' {
            return true;
        }
        i += 1;
    }
    false
}

/// Extract the domain slice from a URL matching `^https?://(?:www\.)?([^/]+)/.*$`.
/// Returns `Some(domain)` on match, or `None` if the input does not match.
#[inline]
pub fn extract_url_domain_bytes(b: &[u8]) -> Option<&[u8]> {
    let scheme_len = if b.starts_with(b"http://") {
        7
    } else if b.starts_with(b"https://") {
        8
    } else {
        return None;
    };
    let rest = &b[scheme_len..];
    // Respect `(?:www\.)?([^/]+)/`: only strip `www.` when at least 1 non-'/' char follows it.
    let dom_start = if rest.starts_with(b"www.") && rest.len() > 4 && rest[4] != b'/' {
        scheme_len + 4
    } else {
        scheme_len
    };
    let tail = &b[dom_start..];
    let mut slash = 0usize;
    while slash < tail.len() && tail[slash] != b'/' {
        slash += 1;
    }
    if slash == 0 || slash >= tail.len() {
        return None;
    }
    if bytes_contains_newline(&tail[slash + 1..]) {
        return None;
    }
    Some(&tail[..slash])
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
        next_capture: 1,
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
        | Ast::ZeroOrMore { .. }
        | Ast::ZeroOrOne { .. } => {
            flush_needle(cur, out);
        }
        Ast::Capture { inner, .. } => {
            collect_mandatory_needles(inner, cur, out);
        }
        Ast::Concat(items) => {
            for item in items {
                collect_mandatory_needles(item, cur, out);
            }
        }
        Ast::OneOrMore { inner, .. } => {
            flush_needle(cur, out);
            collect_mandatory_needles(inner, cur, out);
            flush_needle(cur, out);
        }
        Ast::Repeat { inner, min, .. } => {
            flush_needle(cur, out);
            if *min >= 1 {
                collect_mandatory_needles(inner, cur, out);
                flush_needle(cur, out);
            }
        }
    }
}

fn starts_with_anchor(ast: &Ast) -> bool {
    match ast {
        Ast::AnchorStart => true,
        Ast::Capture { inner, .. } => starts_with_anchor(inner),
        Ast::Concat(items) => items.first().is_some_and(starts_with_anchor),
        Ast::Alt(alts) => !alts.is_empty() && alts.iter().all(starts_with_anchor),
        Ast::Repeat { inner, min, .. } => *min >= 1 && starts_with_anchor(inner),
        _ => false,
    }
}

fn is_trivially_empty(ast: &Ast) -> bool {
    match ast {
        Ast::Empty => true,
        Ast::Capture { inner, .. } => is_trivially_empty(inner),
        _ => false,
    }
}

fn is_empty_or_optional_empty(ast: &Ast) -> bool {
    match ast {
        Ast::ZeroOrOne { inner, .. } => is_empty_or_optional_empty(inner),
        other => is_trivially_empty(other),
    }
}

struct Parser<'a> {
    chars: &'a [char],
    pos: usize,
    next_capture: usize,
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
            let mut atom = self.parse_atom()?;
            while let Some(q) = self.peek() {
                match q {
                    '*' => {
                        self.pos += 1;
                        let lazy = if self.peek() == Some('?') {
                            self.pos += 1;
                            true
                        } else {
                            false
                        };
                        if matches!(atom, Ast::Empty) {
                            // no-op
                        } else if is_empty_or_optional_empty(&atom) {
                            if !matches!(atom, Ast::ZeroOrOne { .. }) {
                                atom = Ast::ZeroOrOne {
                                    inner: Box::new(atom),
                                    lazy,
                                };
                            }
                        } else {
                            atom = Ast::ZeroOrMore {
                                inner: Box::new(atom),
                                lazy,
                            };
                        }
                    }
                    '+' => {
                        self.pos += 1;
                        let lazy = if self.peek() == Some('?') {
                            self.pos += 1;
                            true
                        } else {
                            false
                        };
                        if !is_empty_or_optional_empty(&atom) {
                            atom = Ast::OneOrMore {
                                inner: Box::new(atom),
                                lazy,
                            };
                        }
                    }
                    '?' => {
                        self.pos += 1;
                        let lazy = if self.peek() == Some('?') {
                            self.pos += 1;
                            true
                        } else {
                            false
                        };
                        if matches!(atom, Ast::Empty) {
                            // no-op
                        } else if is_empty_or_optional_empty(&atom) {
                            if !matches!(atom, Ast::ZeroOrOne { .. }) {
                                atom = Ast::ZeroOrOne {
                                    inner: Box::new(atom),
                                    lazy,
                                };
                            }
                        } else {
                            atom = Ast::ZeroOrOne {
                                inner: Box::new(atom),
                                lazy,
                            };
                        }
                    }
                    '{' => {
                        if let Some((min, max, next_pos)) = self.try_parse_brace_quantifier()? {
                            self.pos = next_pos;
                            let lazy = if self.peek() == Some('?') {
                                self.pos += 1;
                                true
                            } else {
                                false
                            };
                            if matches!(atom, Ast::Empty) || (min == 0 && max == Some(0)) {
                                atom = Ast::Empty;
                            } else if is_empty_or_optional_empty(&atom) {
                                if min == 0 && !matches!(atom, Ast::ZeroOrOne { .. }) {
                                    atom = Ast::ZeroOrOne {
                                        inner: Box::new(atom),
                                        lazy,
                                    };
                                }
                            } else {
                                atom = Ast::Repeat {
                                    inner: Box::new(atom),
                                    min,
                                    max,
                                    lazy,
                                };
                            }
                        } else {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            items.push(atom);
        }
        match items.len() {
            0 => Ok(Ast::Empty),
            1 => Ok(items.pop().unwrap()),
            _ => Ok(Ast::Concat(items)),
        }
    }

    fn try_parse_brace_quantifier(&self) -> Result<Option<(usize, Option<usize>, usize)>> {
        let mut p = self.pos + 1;
        let mut min_val = 0usize;
        let mut has_min = false;
        while p < self.chars.len() && self.chars[p].is_ascii_digit() {
            has_min = true;
            min_val = min_val
                .saturating_mul(10)
                .saturating_add((self.chars[p] as u8 - b'0') as usize);
            p += 1;
        }
        if !has_min || p >= self.chars.len() {
            return Ok(None);
        }
        let max_val = if self.chars[p] == '}' {
            Some(min_val)
        } else if self.chars[p] == ',' {
            p += 1;
            if p < self.chars.len() && self.chars[p] == '}' {
                None
            } else {
                let mut mv = 0usize;
                let mut has_max = false;
                while p < self.chars.len() && self.chars[p].is_ascii_digit() {
                    has_max = true;
                    mv = mv
                        .saturating_mul(10)
                        .saturating_add((self.chars[p] as u8 - b'0') as usize);
                    p += 1;
                }
                if !has_max || p >= self.chars.len() || self.chars[p] != '}' {
                    return Ok(None);
                }
                Some(mv)
            }
        } else {
            return Ok(None);
        };
        if min_val > 64 || max_val.is_some_and(|m| m > 64 || m < min_val) {
            return Err(DbError::InvalidArgument(
                "invalid or oversized regex brace quantifier (cap 64)".into(),
            ));
        }
        Ok(Some((min_val, max_val, p + 1)))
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
                // Support optional non-capturing `(?:...)` vs capturing `(...)`
                let non_capturing =
                    if self.peek() == Some('?') && self.chars.get(self.pos + 1) == Some(&':') {
                        self.pos += 2;
                        true
                    } else {
                        false
                    };
                let cap_idx = if non_capturing {
                    None
                } else {
                    let idx = self.next_capture;
                    self.next_capture = self.next_capture.saturating_add(1);
                    Some(idx)
                };
                let inner = self.parse_alt()?;
                if self.peek() != Some(')') {
                    return Err(DbError::InvalidArgument("unclosed '(' in regex".into()));
                }
                self.pos += 1;
                match cap_idx {
                    Some(idx) if idx <= MAX_CAPTURE_GROUPS => Ok(Ast::Capture {
                        idx,
                        inner: Box::new(inner),
                    }),
                    _ => Ok(inner),
                }
            }
            '[' => self.parse_class(),
            '\\' => {
                let esc = self
                    .peek()
                    .ok_or_else(|| DbError::InvalidArgument("trailing '\\' in regex".into()))?;
                self.pos += 1;
                match esc {
                    'd' => Ok(Ast::Char(CharMatcher::Digit(false))),
                    'D' => Ok(Ast::Char(CharMatcher::Digit(true))),
                    'w' => Ok(Ast::Char(CharMatcher::Word(false))),
                    'W' => Ok(Ast::Char(CharMatcher::Word(true))),
                    's' => Ok(Ast::Char(CharMatcher::Space(false))),
                    'S' => Ok(Ast::Char(CharMatcher::Space(true))),
                    'n' => Ok(Ast::Char(CharMatcher::Literal('\n'))),
                    't' => Ok(Ast::Char(CharMatcher::Literal('\t'))),
                    'r' => Ok(Ast::Char(CharMatcher::Literal('\r'))),
                    'A' => Ok(Ast::AnchorStart),
                    'z' => Ok(Ast::AnchorEnd),
                    'x' => {
                        let ch = self.parse_hex_escape()?;
                        Ok(Ast::Char(CharMatcher::Literal(ch)))
                    }
                    c if c.is_ascii_alphanumeric() => Err(DbError::InvalidArgument(format!(
                        "unsupported regex escape '\\{c}'"
                    ))),
                    other => Ok(Ast::Char(CharMatcher::Literal(other))),
                }
            }
            '*' | '+' | '?' => Err(DbError::InvalidArgument(format!(
                "dangling quantifier '{c}' in regex"
            ))),
            other => Ok(Ast::Char(CharMatcher::Literal(other))),
        }
    }

    fn parse_hex_escape(&mut self) -> Result<char> {
        if self.peek() == Some('{') {
            self.pos += 1;
            let mut val: u32 = 0;
            let mut digits = 0usize;
            while let Some(h) = self.peek() {
                if h == '}' {
                    self.pos += 1;
                    if digits == 0 {
                        return Err(DbError::InvalidArgument(
                            "empty \\x{} hex escape in regex".into(),
                        ));
                    }
                    return char::from_u32(val).ok_or_else(|| {
                        DbError::InvalidArgument(format!(
                            "invalid Unicode scalar value 0x{val:x} in regex \\x{{...}}"
                        ))
                    });
                }
                let Some(d) = h.to_digit(16) else {
                    return Err(DbError::InvalidArgument(format!(
                        "invalid hex digit '{h}' in regex \\x{{...}}"
                    )));
                };
                digits += 1;
                if digits > 6 {
                    return Err(DbError::InvalidArgument(
                        "hex escape \\x{...} exceeds 6 hex digits".into(),
                    ));
                }
                val = (val << 4) | d;
                self.pos += 1;
            }
            return Err(DbError::InvalidArgument(
                "unclosed \\x{...} hex escape in regex".into(),
            ));
        }
        let h1 = self
            .peek()
            .and_then(|c| c.to_digit(16))
            .ok_or_else(|| DbError::InvalidArgument("invalid \\xHH hex escape in regex".into()))?;
        self.pos += 1;
        let h2 = self
            .peek()
            .and_then(|c| c.to_digit(16))
            .ok_or_else(|| DbError::InvalidArgument("invalid \\xHH hex escape in regex".into()))?;
        self.pos += 1;
        let code = (h1 << 4) | h2;
        char::from_u32(code).ok_or_else(|| {
            DbError::InvalidArgument(format!("invalid hex code 0x{code:02x} in regex"))
        })
    }

    fn parse_class_escape(&mut self) -> Result<char> {
        let e = self
            .peek()
            .ok_or_else(|| DbError::InvalidArgument("unclosed '[' in regex".into()))?;
        self.pos += 1;
        match e {
            'n' => Ok('\n'),
            't' => Ok('\t'),
            'r' => Ok('\r'),
            'x' => self.parse_hex_escape(),
            c if c.is_ascii_alphanumeric() => Err(DbError::InvalidArgument(format!(
                "unsupported regex character-class escape '\\{c}'"
            ))),
            other => Ok(other),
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
                self.parse_class_escape()?
            } else {
                c
            };
            if self.peek() == Some('-') && self.chars.get(self.pos + 1) != Some(&']') {
                self.pos += 1;
                let raw_end = self
                    .peek()
                    .ok_or_else(|| DbError::InvalidArgument("unclosed '[' range".into()))?;
                self.pos += 1;
                let end = if raw_end == '\\' {
                    self.parse_class_escape()?
                } else {
                    raw_end
                };
                if start > end
                    && crate::cluster::apply_level::forwarded_apply_level().is_none()
                {
                    return Err(DbError::InvalidArgument(format!(
                        "invalid reversed character class range '{start}-{end}'"
                    )));
                }
                ranges.push((start.min(end), start.max(end)));
            } else {
                ranges.push((start, start));
            }
        }
        Err(DbError::InvalidArgument("unclosed '[' in regex".into()))
    }
}

#[inline]
fn nfa_state_budget_exceeded(insts: &[Inst]) -> bool {
    if insts.len() > MAX_NFA_STATES * 3 {
        return true;
    }
    insts
        .iter()
        .filter(|i| !matches!(i, Inst::Save(..)))
        .count()
        > MAX_NFA_STATES
}

fn compile_ast(ast: &Ast, insts: &mut Vec<Inst>, steps: &mut usize) -> Result<()> {
    *steps = steps.saturating_add(1);
    if *steps > MAX_NFA_STATES * 4 || nfa_state_budget_exceeded(insts) {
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
                compile_ast(item, insts, steps)?;
            }
        }
        Ast::Alt(branches) => {
            let mut jump_patches = Vec::new();
            for (i, b) in branches.iter().enumerate() {
                let is_last = i + 1 == branches.len();
                if !is_last {
                    let split_idx = insts.len();
                    insts.push(Inst::Split(split_idx + 1, 0));
                    compile_ast(b, insts, steps)?;
                    let jmp_idx = insts.len();
                    insts.push(Inst::Jump(0));
                    jump_patches.push(jmp_idx);
                    let next_branch = insts.len();
                    if let Inst::Split(_, ref mut second) = insts[split_idx] {
                        *second = next_branch;
                    }
                } else {
                    compile_ast(b, insts, steps)?;
                }
            }
            let end = insts.len();
            for j in jump_patches {
                insts[j] = Inst::Jump(end);
            }
        }
        Ast::Capture { idx, inner } => {
            let start_slot = *idx * 2;
            let end_slot = start_slot + 1;
            let next_after_start = insts.len() + 1;
            insts.push(Inst::Save(start_slot, next_after_start));
            compile_ast(inner, insts, steps)?;
            let next_after_end = insts.len() + 1;
            insts.push(Inst::Save(end_slot, next_after_end));
        }
        Ast::ZeroOrMore { inner, lazy } => {
            if matches!(inner.as_ref(), Ast::Empty) {
                return Ok(());
            }
            let split_idx = insts.len();
            insts.push(Inst::Split(split_idx + 1, 0));
            compile_ast(inner, insts, steps)?;
            insts.push(Inst::Jump(split_idx));
            let after = insts.len();
            insts[split_idx] = if *lazy {
                Inst::Split(after, split_idx + 1)
            } else {
                Inst::Split(split_idx + 1, after)
            };
        }
        Ast::OneOrMore { inner, lazy } => {
            if matches!(inner.as_ref(), Ast::Empty) {
                return Ok(());
            }
            let start = insts.len();
            compile_ast(inner, insts, steps)?;
            let after = insts.len() + 1;
            insts.push(if *lazy {
                Inst::Split(after, start)
            } else {
                Inst::Split(start, after)
            });
        }
        Ast::ZeroOrOne { inner, lazy } => {
            if matches!(inner.as_ref(), Ast::Empty) {
                return Ok(());
            }
            let split_idx = insts.len();
            insts.push(Inst::Split(split_idx + 1, 0));
            compile_ast(inner, insts, steps)?;
            let after = insts.len();
            insts[split_idx] = if *lazy {
                Inst::Split(after, split_idx + 1)
            } else {
                Inst::Split(split_idx + 1, after)
            };
        }
        Ast::Repeat {
            inner,
            min,
            max,
            lazy,
        } => {
            if matches!(inner.as_ref(), Ast::Empty) || (*min == 0 && *max == Some(0)) {
                return Ok(());
            }
            for _ in 0..*min {
                compile_ast(inner, insts, steps)?;
                if *steps > MAX_NFA_STATES * 4 || nfa_state_budget_exceeded(insts) {
                    return Err(DbError::InvalidArgument("regex too complex".into()));
                }
            }
            match max {
                None => {
                    let split_idx = insts.len();
                    insts.push(Inst::Split(split_idx + 1, 0));
                    compile_ast(inner, insts, steps)?;
                    insts.push(Inst::Jump(split_idx));
                    let after = insts.len();
                    insts[split_idx] = if *lazy {
                        Inst::Split(after, split_idx + 1)
                    } else {
                        Inst::Split(split_idx + 1, after)
                    };
                }
                Some(m) => {
                    for _ in *min..*m {
                        let split_idx = insts.len();
                        insts.push(Inst::Split(split_idx + 1, 0));
                        compile_ast(inner, insts, steps)?;
                        let after = insts.len();
                        insts[split_idx] = if *lazy {
                            Inst::Split(after, split_idx + 1)
                        } else {
                            Inst::Split(split_idx + 1, after)
                        };
                        if *steps > MAX_NFA_STATES * 4 || nfa_state_budget_exceeded(insts) {
                            return Err(DbError::InvalidArgument("regex too complex".into()));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchored_capture_probe_accepts_only_the_priority_match() {
        for (pattern, text, expected) in [
            (
                r"^(https?)://([^/]+)/.*$",
                "https://café.org/one",
                Some("café.org"),
            ),
            (
                r"^((?:v[0-9]+)?):([^:]+):.*$",
                "v4:東京:delta",
                Some("東京"),
            ),
            (r"^([a-z]*)([0-9]+)$", "abc42", Some("42")),
            (r"^((?:a|ab))(b*)$", "ab", Some("b")),
            (r"^((?:a|ab))(c*)$", "ab", None),
            (r"^(.*)/(.*)$", "a/b/c", None),
            (r"^((a?)*)b$", "aaab", None),
            (r"^([^/]+)/(.+)$", "missing-delimiter", None),
        ] {
            let re = LinearRegex::compile(pattern, false).unwrap();
            let mut caps = [None; MAX_CAPTURE_GROUPS + 1];
            let hit = re.preferred_captures(text, &mut caps);
            assert_eq!(hit, expected.is_some(), "{pattern:?} {text:?}");
            if let Some(want) = expected {
                let (a, b) = caps[2].unwrap();
                assert_eq!(&text[a..b], want);
                let reference = re.find_captures_from(text, 0).unwrap();
                assert_eq!(&caps[..reference.len()], reference.as_slice());
            }
        }
    }

    #[test]
    fn anchored_replacements_preserve_pikevm_capture_priority() {
        let patterns = [
            r"^(a|ab)(b*)",
            r"^(ab|a)(b*)",
            r"^(a?)(b*)$",
            r"^(a*?)(a*)$",
            r"^((?:ab)?)([^/]+)/.*$",
            r"^((?:a??)*)(.*)$",
            r"^((a?)*)b$",
            r"^([^/.]+)(\..*)",
            r"^([^é]*)(é.*)$",
            r"^([a-b]{1,3})(.*)$",
            r"^((?:ab)+?)(b*)",
            r"^([^/]+)(/.*)",
            r"^(.*)/(.*)$",
            r"^()(.*)",
            r"^(\w+)(\s*)",
            r"^(\d*)(a*)$",
            r"^(.*?)(a+)$",
            r"^(a*)?([a-b]*)$",
        ];
        let values = [
            "", "a", "ab", "abb", "aaab", "aba", "aaa/b.c", "ab/b/baa", "aéβ", "é", "éa", "ab\nb",
            "a/b\n", "ABC", "12ab", "a ", "AB/a", "ä.b",
        ];
        for pattern in patterns {
            for ci in [true, false] {
                let re = LinearRegex::compile(pattern, ci).unwrap();
                for text in values {
                    let mut expected = Vec::new();
                    let reference = re.find_captures_from(text, 0);
                    if let Some(caps) = &reference {
                        let (_, end) = caps[0].unwrap();
                        LinearRegex::expand_replacement(r"<$2:$1:$0>", text, caps, &mut expected);
                        expected.extend_from_slice(&text.as_bytes()[end..]);
                    }
                    let mut actual = Vec::new();
                    let hit = re.replace_into(text, r"<$2:$1:$0>", false, &mut actual);
                    assert_eq!(hit, reference.is_some(), "{pattern:?} {text:?} {ci}");
                    assert_eq!(actual, expected, "{pattern:?} {text:?} {ci}");
                }
            }
        }
    }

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

    #[test]
    fn test_linear_regex_brace_quantifiers_and_lazy_modifiers() {
        let re = LinearRegex::compile(r"^err\d{2,3}$", false).unwrap();
        assert!(!re.is_match("err1"));
        assert!(re.is_match("err12"));
        assert!(re.is_match("err504"));
        assert!(!re.is_match("err1234"));
        assert!(!re.is_match("errab"));

        let re_exact = LinearRegex::compile(r"^[a-f]{4}$", false).unwrap();
        assert!(re_exact.is_match("dead"));
        assert!(!re_exact.is_match("dea"));
        assert!(!re_exact.is_match("deadb"));

        let re_open = LinearRegex::compile(r"^x\d{2,}$", false).unwrap();
        assert!(!re_open.is_match("x1"));
        assert!(re_open.is_match("x12"));
        assert!(re_open.is_match("x123456"));

        let re_lazy = LinearRegex::compile(r"^foo.*?bar$", false).unwrap();
        assert!(re_lazy.is_match("foo123bar"));
        assert!(re_lazy.is_match("foobar"));

        // Non-quantifier braces stay literal
        let re_lit = LinearRegex::compile(r"a{notnum}b", false).unwrap();
        assert!(re_lit.is_match("a{notnum}b"));

        // Invalid / oversized brace quantifiers fail cleanly
        assert!(LinearRegex::compile(r"a{5,2}", false).is_err());
        assert!(LinearRegex::compile(r"a{65}", false).is_err());

        // Mandatory needle extraction for brace quantifiers
        assert!(extract_regex_literal_needles("(foo){0,2}bar") == vec!["bar".to_string()]);
        assert_eq!(
            extract_regex_literal_needles("(foo){2,3}bar"),
            vec!["foo".to_string(), "bar".to_string()]
        );
    }

    #[test]
    fn test_p0_empty_repeat_dos_and_step_cap() {
        let t0 = std::time::Instant::now();
        let re = LinearRegex::compile("(){64}{64}{64}{64}{64}", false).unwrap();
        let elapsed = t0.elapsed();
        assert!(
            elapsed.as_millis() < 50,
            "nested empty brace quantifiers must compile instantly, took {elapsed:?}"
        );
        assert!(re.is_match(""));
        assert!(re.is_match("abc"));

        // Zero-repeat empty folding: `(a{0}){64}{64}{64}{64}{64}` also folds in <1ms.
        let t1 = std::time::Instant::now();
        let re_zero = LinearRegex::compile("(a{0}){64}{64}{64}{64}{64}", false).unwrap();
        assert!(t1.elapsed().as_millis() < 50);
        assert!(re_zero.is_match(""));

        // Non-empty exponential expansion hits step/state cap cleanly without hanging.
        let t2 = std::time::Instant::now();
        let err = LinearRegex::compile("(a|){64}{64}{64}{64}", false);
        assert!(err.is_err(), "oversized nested repeat must return InvalidArgument");
        assert!(t2.elapsed().as_millis() < 50);

        // Even direct AST repeat of Empty inside compile_ast obeys step cap & folding.
        let mut insts = Vec::new();
        let mut steps = 0usize;
        let nested_empty = Ast::Repeat {
            inner: Box::new(Ast::Empty),
            min: 64,
            max: Some(64),
            lazy: false,
        };
        compile_ast(&nested_empty, &mut insts, &mut steps).unwrap();
        assert!(insts.is_empty());
        assert_eq!(steps, 1);

        // Verify explicit step cap trips on zero-instruction Concat(Empty, ...) repeated.
        let noop_concat = Ast::Concat(vec![Ast::Empty, Ast::Empty]);
        let mut big = noop_concat;
        for _ in 0..4 {
            big = Ast::Repeat {
                inner: Box::new(big),
                min: 64,
                max: Some(64),
                lazy: false,
            };
        }
        let mut insts2 = Vec::new();
        let mut steps2 = 0usize;
        let res = compile_ast(&big, &mut insts2, &mut steps2);
        assert!(res.is_err(), "step limit must abort non-emitting AST blowup");
        assert!(steps2 > MAX_NFA_STATES * 4);
    }

    #[test]
    fn test_p1_class_range_endpoint_escape_parity() {
        // Escaped punctuation range endpoints `[\(-\\]` and `[0-\]]` unescape BOTH endpoints!
        let re_bs = LinearRegex::compile(r"^[\x30-\\]$", false).unwrap();
        assert!(re_bs.is_match("0"));
        assert!(re_bs.is_match("A"));
        assert!(re_bs.is_match("\\"));

        let re_rb = LinearRegex::compile(r"^[0-\]]$", false).unwrap();
        assert!(re_rb.is_match("0"));
        assert!(re_rb.is_match("]"));
        assert!(!re_rb.is_match("a"));

        // Unsupported alphanumeric escapes inside [...] fail closed.
        assert!(LinearRegex::compile(r"^[\0-\9]$", false).is_err());
        assert!(LinearRegex::compile(r"^[\b]$", false).is_err());

        // Unclosed trailing backslash after `-` fails cleanly.
        assert!(LinearRegex::compile(r"[0-\", false).is_err());
    }

    #[test]
    fn test_tra12_regex_escapes_and_backref_rejection() {
        // Supported RE2 escapes: \A, \z, \xHH, \x{...}
        let re_a = LinearRegex::compile(r"\Afoo", false).unwrap();
        assert!(re_a.is_match("foo"));
        assert!(!re_a.is_match("Afoo"));

        let re_z = LinearRegex::compile(r"foo\z", false).unwrap();
        assert!(re_z.is_match("foo"));
        assert!(!re_z.is_match("fooz"));

        let re_x = LinearRegex::compile(r"\x41", false).unwrap();
        assert!(re_x.is_match("A"));
        assert!(!re_x.is_match("x41"));

        let re_xb = LinearRegex::compile(r"\x{41}", false).unwrap();
        assert!(re_xb.is_match("A"));
        assert!(!re_xb.is_match("x{41}"));

        // Unsupported escapes (\b, \B, \p{L}) and backreferences (\1..\9) MUST error (never match literals!)
        assert!(LinearRegex::compile(r"\bERROR\b", false).is_err());
        assert!(LinearRegex::compile(r"a\Bb", false).is_err());
        assert!(LinearRegex::compile(r"\p{L}", false).is_err());
        assert!(LinearRegex::compile(r"(a)\1", false).is_err());

        // Escaped punctuation remains literal
        let re_dot = LinearRegex::compile(r"a\.b", false).unwrap();
        assert!(re_dot.is_match("a.b"));
        assert!(!re_dot.is_match("axb"));
    }

    #[test]
    fn test_tra98_url_domain_ast_equivalence_and_property_parity() {
        let equiv_patterns = [
            r"^https?://(?:www\.)?([^/]+)/.*$",
            r"^(?:https?)://(?:www\.)?([^/]+)/.*$",
            r"^http(?:s)?://(?:www[.])?([^/]+)/.*$",
            r"^https?://(?:www[.])?([^/]+)/.*$",
            r"^(?:http|https)://(?:www\.)?([^/]+)/.*$",
            r"\Ahttps?://(?:www\.)?([^/]+)/.*\z",
        ];
        for pat in equiv_patterns {
            for repl in [r"\1", "$1", "${1}"] {
                assert!(
                    is_url_domain_extract_pattern(pat, repl, false),
                    "expected AST equivalence for pattern={pat} repl={repl}"
                );
                assert!(!is_url_domain_extract_pattern(pat, repl, true));
            }
            assert!(!is_url_domain_extract_pattern(pat, r"\2", false));
        }

        // Negative AST cases: must NOT match fast path
        let non_equiv = [
            r"^https?://(www\.)?([^/]+)/.*$",         // capturing www shifts \1
            r"^https?://(?:www\.)??([^/]+)/.*$",      // lazy www.? keeps www.
            r"^https?://(?:www\.)?([^/\n]+)/.*$",     // excludes \n in host
            r"https?://(?:www\.)?([^/]+)/.*$",        // missing ^
            r"^https?://(?:www\.)?([^/]+)/.*",        // missing $
            r"(?i)^https?://(?:www\.)?([^/]+)/.*$",   // inline (?i)
            r"^ftp://(?:www\.)?([^/]+)/.*$",          // different scheme
        ];
        for pat in non_equiv {
            assert!(
                !is_url_domain_extract_pattern(pat, r"\1", false),
                "unexpected fast-path match for {pat}"
            );
        }

        // Property-style comparison against generic LinearRegex::replace_into over edge cases + pseudo-random URLs.
        let canonical = LinearRegex::compile(r"^https?://(?:www\.)?([^/]+)/.*$", false).unwrap();
        let mut cases: Vec<String> = vec![
            "".into(),
            "not a url".into(),
            "http://".into(),
            "http:///".into(),
            "http:///abc".into(),
            "http://www.".into(),
            "https://www.".into(),
            "http://www./".into(),
            "http://www./abc".into(),
            "https://www./a/b".into(),
            "http://www.example.com".into(),
            "http://www.example.com/".into(),
            "https://www.example.com/a/b?c=1".into(),
            "http://www.www.example.com/path".into(),
            "https://sub.www.example.com/x".into(),
            "http://foo\nbar/baz".into(),
            "http://www.foo.com/bar\nbaz".into(),
            "https://www.example.com/\n".into(),
            "https://example.com/a\nb\nc".into(),
            "HTTP://www.example.com/a".into(),
        ];
        // Deterministic LCG fuzz cases
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next_u64 = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            seed
        };
        let schemes = ["", "http://", "https://", "ftp://", "https:/"];
        let prefixes = ["", "www.", "www", "www.www.", "api."];
        let hosts = ["", "a", "example.com", "foo\nbar", "sub.domain.org:8080"];
        let tails = ["", "/", "/a", "/a/b/c", "/a\nb", "/\n", "/path_long_for_swar_0123456789abcdef"];
        for _ in 0..400 {
            let s = schemes[(next_u64() as usize) % schemes.len()];
            let p = prefixes[(next_u64() as usize) % prefixes.len()];
            let h = hosts[(next_u64() as usize) % hosts.len()];
            let t = tails[(next_u64() as usize) % tails.len()];
            cases.push(format!("{s}{p}{h}{t}"));
        }

        let mut scratch = Vec::new();
        for c in &cases {
            let fast = extract_url_domain_bytes(c.as_bytes())
                .map(|b| String::from_utf8(b.to_vec()).unwrap())
                .unwrap_or_else(|| c.clone());
            let generic = if canonical.replace_into(c, r"\1", false, &mut scratch) {
                String::from_utf8(scratch.clone()).unwrap()
            } else {
                c.clone()
            };
            assert_eq!(fast, generic, "mismatch for input={c:?}");
        }
    }

    #[test]
    fn tra67_end_anchor_only_patterns_match_at_end() {
        for (pattern, text, want) in [
            ("$", "abc", "abcX"),
            (r"\z", "abc", "abcX"),
            ("^a|$", "bc", "bcX"),
            ("$", "", "X"),
        ] {
            let re = LinearRegex::compile(pattern, false).unwrap();
            let mut out = Vec::new();
            assert!(re.replace_into(text, "X", false, &mut out), "{pattern:?} {text:?}");
            assert_eq!(out, want.as_bytes(), "{pattern:?} {text:?}");
        }
        let re = LinearRegex::compile("$", false).unwrap();
        let caps = re.find_captures_from("abc", 0).unwrap();
        assert_eq!(caps[0], Some((3, 3)));
    }

    #[test]
    fn tra67_expand_replacement_edge_cases() {
        let text = "abcdefghij";
        let mut caps: Vec<Option<(usize, usize)>> = vec![None; 10];
        caps[0] = Some((0, 10));
        caps[1] = Some((0, 1));
        caps[2] = Some((1, 3));
        caps[9] = Some((9, 10));
        // caps[3] stays None: a group that did not participate.
        let expand = |repl: &str| {
            let mut out = Vec::new();
            LinearRegex::expand_replacement(repl, text, &caps, &mut out);
            String::from_utf8(out).unwrap()
        };
        for (repl, want) in [
            (r"\0", "abcdefghij"),
            ("$0", "abcdefghij"),
            ("${0}", "abcdefghij"),
            (r"\2", "bc"),
            ("$2", "bc"),
            ("${2}", "bc"),
            (r"\9", "j"),
            ("$9", "j"),
            ("${9}", "j"),
            (r"[\3]", "[]"),
            ("[$3]", "[]"),
            ("[${3}]", "[]"),
            (r"\\", "\\"),
            ("$$", "$"),
            ("x\\", "x\\"),
            (r"<${2}|\1|$9>", "<bc|a|j>"),
        ] {
            assert_eq!(expand(repl), want, "{repl:?}");
        }
    }
}
