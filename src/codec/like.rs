//! SQL wildcard matching shared by compressed scans, row queries and the edge engine.
//!
//! `%` matches any sequence of characters and `_` matches one character. An optional escape
//! character makes the next pattern character literal; it is resolved on the raw pattern before
//! any case folding, so `ILIKE 'AX_B' ESCAPE 'X'` treats `X` as the escape. An
//! escape at the very end of the pattern is a literal escape character. `None` disables escaping.
//!
//! The matcher keeps one rolling row of booleans per pattern atom, so memory is
//! O(|pattern|) whatever the text length.

/// Whether `ILIKE` folds non-ASCII letters with full Unicode lowercasing. The WASM build folds
/// ASCII letters only, so it does not link the Unicode case tables into its size budget.
const UNICODE_FOLD: bool = cfg!(not(target_arch = "wasm32"));

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LikeCharAtom {
    Percent,
    AnyChar,
    Literal(char),
}

/// A compiled SQL `LIKE` / `ILIKE` pattern.
pub(crate) struct LikePattern {
    atoms: Vec<LikeCharAtom>,
    case_insensitive: bool,
}

impl LikePattern {
    /// Compile `pattern`. ASCII patterns fold with ASCII rules and other patterns with full
    /// Unicode lowercasing when `case_insensitive` is set (ASCII rules only in the WASM build).
    pub(crate) fn compile(pattern: &str, case_insensitive: bool, escape: Option<char>) -> Self {
        let unicode_ci = case_insensitive && UNICODE_FOLD && !pattern.is_ascii();
        let ascii_ci = case_insensitive && !unicode_ci;

        let mut atoms: Vec<LikeCharAtom> = Vec::with_capacity(pattern.len());
        let mut chars = pattern.chars();
        while let Some(ch) = chars.next() {
            if Some(ch) == escape {
                let lit = chars.next().unwrap_or(ch);
                if ascii_ci {
                    atoms.push(LikeCharAtom::Literal(lit.to_ascii_lowercase()));
                } else if unicode_ci {
                    for lc in lit.to_lowercase() {
                        atoms.push(LikeCharAtom::Literal(lc));
                    }
                } else {
                    atoms.push(LikeCharAtom::Literal(lit));
                }
            } else if ch == '%' {
                if !matches!(atoms.last(), Some(LikeCharAtom::Percent)) {
                    atoms.push(LikeCharAtom::Percent);
                }
            } else if ch == '_' {
                atoms.push(LikeCharAtom::AnyChar);
            } else if ascii_ci {
                atoms.push(LikeCharAtom::Literal(ch.to_ascii_lowercase()));
            } else if unicode_ci {
                for lc in ch.to_lowercase() {
                    atoms.push(LikeCharAtom::Literal(lc));
                }
            } else {
                atoms.push(LikeCharAtom::Literal(ch));
            }
        }

        Self {
            atoms,
            case_insensitive,
        }
    }

    /// Whether `text` matches the whole compiled pattern.
    fn matches(&self, text: &str, mut abort: impl FnMut(u32) -> bool) -> bool {
        let atoms = &self.atoms;
        let unicode_ci = self.case_insensitive && UNICODE_FOLD && !text.is_ascii();
        let ascii_ci = self.case_insensitive && !unicode_ci;
        let m = atoms.len();
        let mut prev = vec![false; m + 1];
        let mut curr = vec![false; m + 1];
        prev[0] = true;
        for j in 1..=m {
            if atoms[j - 1] == LikeCharAtom::Percent {
                prev[j] = prev[j - 1];
            }
        }

        let mut step_char = |tc: char, prev: &mut [bool], curr: &mut [bool]| {
            if abort(1) {
                return false;
            }
            curr[0] = false;
            for j in 1..=m {
                if j.is_multiple_of(4096) && abort(4096) {
                    return false;
                }
                curr[j] = match atoms[j - 1] {
                    LikeCharAtom::Percent => prev[j] || curr[j - 1],
                    LikeCharAtom::AnyChar => prev[j - 1],
                    LikeCharAtom::Literal(pc) => prev[j - 1] && tc == pc,
                };
            }
            true
        };

        // Fold scalars individually, as in the pattern compiler. Whole-string lowercasing
        // would map a word-final capital sigma to a different scalar.
        let mut advance = |tc| {
            if !step_char(tc, &mut prev, &mut curr) {
                return false;
            }
            std::mem::swap(&mut prev, &mut curr);
            true
        };
        let finished = if unicode_ci {
            text.chars().flat_map(char::to_lowercase).all(advance)
        } else if ascii_ci {
            text.chars().all(|tc| advance(tc.to_ascii_lowercase()))
        } else {
            text.chars().all(advance)
        };
        finished && prev[m]
    }
}

/// Knuth-Morris-Pratt over folded bytes avoids retrying a long prefix at each position.
#[cfg(feature = "full")]
pub(crate) fn contains_ascii_ci(text: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > text.len() {
        return false;
    }
    let mut prefix = vec![0usize; needle.len()];
    let mut matched = 0;
    for i in 1..needle.len() {
        if i.is_multiple_of(4096) && crate::query::regex::abort_tick(4096) {
            return false;
        }
        while matched != 0 && !needle[i].eq_ignore_ascii_case(&needle[matched]) {
            matched = prefix[matched - 1];
        }
        matched += usize::from(needle[i].eq_ignore_ascii_case(&needle[matched]));
        prefix[i] = matched;
    }
    matched = 0;
    for (i, byte) in text.iter().enumerate() {
        if i.is_multiple_of(4096) && crate::query::regex::abort_tick(4096) {
            return false;
        }
        while matched != 0 && !byte.eq_ignore_ascii_case(&needle[matched]) {
            matched = prefix[matched - 1];
        }
        matched += usize::from(byte.eq_ignore_ascii_case(&needle[matched]));
        if matched == needle.len() {
            return true;
        }
    }
    false
}

/// Configurable-escape exact SQL `LIKE`/`ILIKE` matcher.
pub fn sql_like_match_with_escape(
    text: &str,
    pattern: &str,
    case_insensitive: bool,
    escape: Option<char>,
) -> bool {
    #[cfg(feature = "full")]
    let abort = crate::query::regex::abort_tick;
    #[cfg(not(feature = "full"))]
    let abort = |_| false;
    if abort(1024) {
        return false;
    }
    LikePattern::compile(pattern, case_insensitive, escape).matches(text, abort)
}

#[cfg(test)]
mod tests {
    use super::sql_like_match_with_escape as like;

    #[test]
    fn tra118_escape_is_resolved_before_case_folding() {
        // `X` is the escape even though ILIKE folds the pattern to lowercase.
        assert!(like("a_b", "AX_B", true, Some('X')));
        assert!(!like("axb", "AX_B", true, Some('X')));
        assert!(like("A_B", "aX_b", true, Some('X')));
        // Case-sensitive LIKE keeps letter case.
        assert!(!like("A_B", "a#_b", false, Some('#')));
        assert!(like("A_B", "a#_b", true, Some('#')));
    }

    #[test]
    fn tra118_escape_literals_wildcards_and_edges() {
        assert!(like("100%", "100#%", false, Some('#')));
        assert!(!like("1000", "100#%", false, Some('#')));
        assert!(like("100%", "100#%%", false, Some('#')));
        assert!(like("100%x", "100#%%", false, Some('#')));
        assert!(like("a#b", "a##b", false, Some('#')));
        // A trailing escape is a literal escape character.
        assert!(like("a#", "a#", false, Some('#')));
        // Non-ASCII escape character.
        assert!(like("a_b", "aé_b", false, Some('é')));
        assert!(!like("axb", "aé_b", false, Some('é')));
        // No escape: backslash is an ordinary character.
        assert!(like(r"100\x", r"100\%", false, None));
        assert!(!like("100%", r"100\%", false, None));
        assert!(like("100%", r"100\%", false, Some('\\')));
        // Empty escape (`None`) keeps `_` a wildcard.
        assert!(like("axB", "a_b", true, None));
    }

    #[test]
    fn unicode_case_folding_matches_either_side() {
        assert!(like("ÄBC", "äb%", true, None));
        assert!(like("äbc", "ÄB_", true, None));
        assert!(!like("äbc", "ÄB_", false, None));
        // A word-final capital sigma folds the same way in the text and the pattern.
        assert!(like("ΟΔΟΣ_1", "ΟΔΟΣ#_1", true, Some('#')));
        assert!(like("ΟΔΟΣ", "οδοσ", true, None));
    }
}
