//! Suppressions, read from `.opensast-ignore` in the scanned repository.
//!
//! Any team adopting a SAST tool on an existing codebase has a backlog it cannot
//! fix at once. Without a way to accept known findings, the quality gate gets
//! disabled entirely and the tool stops being used — so suppression is a
//! requirement, not a convenience.
//!
//! Suppressed findings are kept and marked rather than dropped, so the backlog
//! stays visible instead of silently disappearing.

use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Matcher {
    /// Exactly one finding, by its stable fingerprint.
    Fingerprint(String),
    /// Every finding from a rule, e.g. `rule:generic.secrets.*`.
    RuleId(String),
    /// Every finding under a path, e.g. `path:tests/**`.
    Path(String),
}

#[derive(Debug, Clone, Default)]
pub struct Suppressions {
    rules: Vec<Matcher>,
}

impl Suppressions {
    pub const FILENAME: &'static str = ".opensast-ignore";

    pub fn load(root: &Path) -> Suppressions {
        match std::fs::read_to_string(root.join(Self::FILENAME)) {
            Ok(text) => Self::parse(&text),
            // No file is the normal case.
            Err(_) => Suppressions::default(),
        }
    }

    pub fn parse(text: &str) -> Suppressions {
        let mut rules = vec![];
        for raw in text.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let rule = match line.split_once(':') {
                Some(("fingerprint", v)) => Matcher::Fingerprint(v.trim().to_string()),
                Some(("rule", v)) => Matcher::RuleId(v.trim().to_string()),
                Some(("path", v)) => Matcher::Path(v.trim().to_string()),
                // A bare line is the common case: treat it as a path pattern,
                // which is what .gitignore trains people to expect.
                _ => Matcher::Path(line.to_string()),
            };
            rules.push(rule);
        }
        Suppressions { rules }
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn matches(&self, fingerprint: &str, rule_id: &str, file: &str) -> bool {
        self.rules.iter().any(|r| match r {
            Matcher::Fingerprint(fp) => fp == fingerprint,
            Matcher::RuleId(pat) => glob_match(pat, rule_id),
            Matcher::Path(pat) => glob_match(pat, file),
        })
    }
}

/// Minimal glob: `*` within a path segment, `**` across segments, `?` for one
/// character. Written here rather than pulled in as a dependency because this is
/// the only place OpenSAST needs globbing, and the semantics should be exactly
/// what the suppression file documents.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    // A bare directory prefix should match everything under it, as in gitignore.
    if let Some(prefix) = pattern.strip_suffix('/') {
        return text.starts_with(&format!("{prefix}/"));
    }
    match_here(pattern.as_bytes(), text.as_bytes())
}

fn match_here(pat: &[u8], txt: &[u8]) -> bool {
    if pat.is_empty() {
        return txt.is_empty();
    }
    match pat[0] {
        b'*' => {
            // `**` crosses `/`; a single `*` does not.
            let crosses = pat.len() > 1 && pat[1] == b'*';
            let rest = if crosses { &pat[2..] } else { &pat[1..] };
            // Skip a `/` immediately after `**` so `tests/**` matches `tests/a`.
            let rest = if crosses && rest.first() == Some(&b'/') {
                &rest[1..]
            } else {
                rest
            };
            if match_here(rest, txt) {
                return true;
            }
            for i in 0..txt.len() {
                if !crosses && txt[i] == b'/' {
                    break;
                }
                if match_here(rest, &txt[i + 1..]) {
                    return true;
                }
            }
            false
        }
        b'?' => !txt.is_empty() && txt[0] != b'/' && match_here(&pat[1..], &txt[1..]),
        c => !txt.is_empty() && txt[0] == c && match_here(&pat[1..], &txt[1..]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_star_stays_within_a_segment() {
        assert!(glob_match("src/*.py", "src/a.py"));
        assert!(!glob_match("src/*.py", "src/deep/a.py"));
    }

    #[test]
    fn double_star_crosses_segments() {
        assert!(glob_match("tests/**", "tests/a.py"));
        assert!(glob_match("tests/**", "tests/deep/nested/a.py"));
        assert!(glob_match("**/vendor/**", "a/b/vendor/x.go"));
        assert!(!glob_match("tests/**", "src/a.py"));
    }

    #[test]
    fn trailing_slash_is_a_directory_prefix() {
        assert!(glob_match("tests/", "tests/a.py"));
        assert!(!glob_match("tests/", "tests.py"));
    }

    #[test]
    fn question_mark_matches_one_char() {
        assert!(glob_match("a?.py", "ab.py"));
        assert!(!glob_match("a?.py", "abc.py"));
    }

    #[test]
    fn parses_all_three_rule_kinds() {
        let s = Suppressions::parse(
            "# backlog, see TICKET-42\n\
             fingerprint:abc123\n\
             rule:python.lang.security.*\n\
             path:tests/**\n\
             \n\
             vendor/   # bare line is a path\n",
        );
        assert_eq!(s.len(), 4);
        assert!(s.matches("abc123", "anything", "any/file.py"));
        assert!(s.matches("zzz", "python.lang.security.exec", "src/a.py"));
        assert!(s.matches("zzz", "other", "tests/test_a.py"));
        assert!(s.matches("zzz", "other", "vendor/lib.go"));
        assert!(!s.matches("zzz", "other", "src/a.py"));
    }

    #[test]
    fn comments_and_blanks_are_ignored() {
        let s = Suppressions::parse("\n  # just a comment\n\n");
        assert!(s.is_empty());
    }
}
