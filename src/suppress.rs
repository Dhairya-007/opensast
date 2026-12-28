//! Suppressions, read from `.opensast-ignore` in the scanned repository.
//!
//! Any team adopting a SAST tool on an existing codebase has a backlog it cannot
//! fix at once. Without a way to accept known findings, the quality gate gets
//! disabled entirely and the tool stops being used — so suppression is a
//! requirement, not a convenience.
//!
//! Suppressed findings are kept and marked rather than dropped, so the backlog
//! stays visible instead of silently disappearing.
//!
//! A line may end in `expires:YYYY-MM-DD`. After that date it stops matching,
//! so the finding counts against the gate again: "temporary" acceptance that
//! nobody revisits is how an accepted risk becomes a permanent one.

use std::path::Path;
use time::Date;

/// How far ahead an expiry is worth warning about.
const EXPIRY_WARNING_DAYS: i64 = 14;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Matcher {
    /// Exactly one finding, by its stable fingerprint.
    Fingerprint(String),
    /// Every finding from a rule, e.g. `rule:generic.secrets.*`.
    RuleId(String),
    /// Every finding under a path, e.g. `path:tests/**`.
    Path(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub matcher: Matcher,
    /// 1-based, for messages that point at the line to edit.
    pub line: usize,
    /// The line as written, without its comment.
    pub text: String,
    pub expires: Option<Expiry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiry {
    On(Date),
    /// `expires:` with something that is not a date. Treated as already
    /// expired: a typo must not turn a deadline into a permanent exemption.
    Invalid,
}

#[derive(Debug, Clone, Default)]
pub struct Suppressions {
    rules: Vec<Entry>,
    today: Option<Date>,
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
        Self::parse_at(text, time::OffsetDateTime::now_utc().date())
    }

    /// `parse`, with "today" fixed so expiry can be tested.
    pub fn parse_at(text: &str, today: Date) -> Suppressions {
        let mut rules = vec![];
        for (i, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            // `expires:` is a trailing word, so it never collides with a path
            // or rule pattern, which are one word each.
            let (pattern, expires) = match line.rsplit_once(char::is_whitespace) {
                Some((head, tail)) if tail.starts_with("expires:") => (
                    head.trim(),
                    Some(parse_date(&tail["expires:".len()..]).map_or(Expiry::Invalid, Expiry::On)),
                ),
                _ => (line, None),
            };
            let matcher = match pattern.split_once(':') {
                Some(("fingerprint", v)) => Matcher::Fingerprint(v.trim().to_string()),
                Some(("rule", v)) => Matcher::RuleId(v.trim().to_string()),
                Some(("path", v)) => Matcher::Path(v.trim().to_string()),
                // A bare line is the common case: treat it as a path pattern,
                // which is what .gitignore trains people to expect.
                _ => Matcher::Path(pattern.to_string()),
            };
            rules.push(Entry {
                matcher,
                line: i + 1,
                text: line.to_string(),
                expires,
            });
        }
        Suppressions {
            rules,
            today: Some(today),
        }
    }

    fn is_live(&self, e: &Entry) -> bool {
        match (e.expires, self.today) {
            (None, _) => true,
            (Some(Expiry::Invalid), _) => false,
            // The expiry date is the last day it applies.
            (Some(Expiry::On(d)), Some(today)) => today <= d,
            (Some(Expiry::On(_)), None) => true,
        }
    }

    /// Entries past their date, or with a date that could not be read. These
    /// no longer suppress anything.
    pub fn expired(&self) -> Vec<&Entry> {
        self.rules
            .iter()
            .filter(|e| e.expires.is_some() && !self.is_live(e))
            .collect()
    }

    /// Entries still live that expire within `EXPIRY_WARNING_DAYS`, with the
    /// days left.
    pub fn expiring_soon(&self) -> Vec<(&Entry, i64)> {
        let Some(today) = self.today else {
            return vec![];
        };
        self.rules
            .iter()
            .filter_map(|e| match e.expires {
                Some(Expiry::On(d)) if today <= d => {
                    let left = (d - today).whole_days();
                    (left <= EXPIRY_WARNING_DAYS).then_some((e, left))
                }
                _ => None,
            })
            .collect()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn matches(&self, fingerprint: &str, rule_id: &str, file: &str) -> bool {
        self.rules
            .iter()
            .filter(|e| self.is_live(e))
            .any(|e| match &e.matcher {
                Matcher::Fingerprint(fp) => fp == fingerprint,
                Matcher::RuleId(pat) => glob_match(pat, rule_id),
                Matcher::Path(pat) => glob_match(pat, file),
            })
    }
}

/// `YYYY-MM-DD`, strictly: a date that only nearly parses is a typo.
fn parse_date(s: &str) -> Option<Date> {
    let mut it = s.split('-');
    let (y, m, d) = (it.next()?, it.next()?, it.next()?);
    if it.next().is_some() || y.len() != 4 || m.len() != 2 || d.len() != 2 {
        return None;
    }
    let month = time::Month::try_from(m.parse::<u8>().ok()?).ok()?;
    Date::from_calendar_date(y.parse().ok()?, month, d.parse().ok()?).ok()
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

    fn day(y: i32, m: u8, d: u8) -> Date {
        Date::from_calendar_date(y, time::Month::try_from(m).unwrap(), d).unwrap()
    }

    #[test]
    fn an_expired_line_stops_suppressing() {
        let text = "rule:python.django.csrf-exempt expires:2027-03-01  # TICKET-184\n";
        // The expiry date itself is the last day it applies.
        let before = Suppressions::parse_at(text, day(2027, 3, 1));
        assert!(before.matches("x", "python.django.csrf-exempt", "a.py"));
        assert!(before.expired().is_empty());

        let after = Suppressions::parse_at(text, day(2027, 3, 2));
        assert!(!after.matches("x", "python.django.csrf-exempt", "a.py"));
        let gone = after.expired();
        assert_eq!(gone.len(), 1);
        assert_eq!(gone[0].line, 1);
        assert_eq!(
            gone[0].text,
            "rule:python.django.csrf-exempt expires:2027-03-01"
        );
    }

    #[test]
    fn a_malformed_date_counts_as_expired() {
        for bad in ["2027-3-1", "2027-02-30", "next-friday", "", "2027-03-01-01"] {
            let s =
                Suppressions::parse_at(&format!("path:tests/** expires:{bad}"), day(2026, 1, 1));
            assert!(
                !s.matches("x", "r", "tests/a.py"),
                "{bad:?} must not suppress"
            );
            assert_eq!(s.expired().len(), 1, "{bad:?}");
        }
    }

    #[test]
    fn expiry_is_warned_about_two_weeks_ahead() {
        let s = Suppressions::parse_at(
            "fingerprint:aa expires:2027-03-10\nfingerprint:bb expires:2027-06-01\nfingerprint:cc\n",
            day(2027, 3, 1),
        );
        let soon = s.expiring_soon();
        assert_eq!(soon.len(), 1);
        assert_eq!(soon[0].0.text, "fingerprint:aa expires:2027-03-10");
        assert_eq!(soon[0].1, 9);
    }

    /// The exact shapes the dashboard's Accept dialog emits (`ignoreLine` in
    /// app.js), so the line it hands over is one this parser honours.
    #[test]
    fn lines_built_by_the_dashboard_parse_as_intended() {
        let s = Suppressions::parse_at(
            "fingerprint:a1b2c3d4e5f60718 expires:2027-03-28  # Rotated and inert. TICKET-201\n\
             rule:python.django.csrf-exempt expires:2027-03-28\n\
             path:app/views.py  # No HTTP surface\n",
            day(2027, 1, 1),
        );
        assert_eq!(s.len(), 3);
        assert!(s.matches("a1b2c3d4e5f60718", "x", "y"));
        assert!(s.matches("z", "python.django.csrf-exempt", "y"));
        assert!(s.matches("z", "x", "app/views.py"));
        assert!(!s.matches("z", "x", "app/models.py"));
    }

    #[test]
    fn a_line_without_expiry_parses_as_before() {
        let s = Suppressions::parse_at("tests/**\nrule:a.b", day(2030, 1, 1));
        assert!(s.matches("x", "other", "tests/a.py"));
        assert!(s.matches("x", "a.b", "src/a.py"));
        assert!(s.expired().is_empty());
    }

    #[test]
    fn comments_and_blanks_are_ignored() {
        let s = Suppressions::parse("\n  # just a comment\n\n");
        assert!(s.is_empty());
    }
}

/// Directories that hold machine-generated output or version-control internals.
///
/// A finding inside one of these is not actionable. Scanning OpenSAST with
/// OpenSAST reported leaked credentials in `target/debug/build/.../*.rmeta` and
/// `*.rcgu.o` — its own compiled artifacts — and in `.git/objects/<sha>`, a path
/// no one can open or fix. Fifty-three of the fifty-seven findings that failed
/// the gate came from here.
///
/// These are dropped rather than marked accepted: an accepted finding is a
/// backlog item someone decided to live with, and a byte offset into a `.rlib`
/// is not that. Override with `exclude_paths` in `config.json`.
///
/// Deliberately conservative. Only directories whose contents are generated or
/// internal are listed; `dist/`, `build/` and `vendor/` are not, because any of
/// them can be hand-written source depending on the project.
pub const DEFAULT_EXCLUDED_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    "__pycache__",
    ".venv",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".gradle",
    ".terraform",
    ".next",
    ".nuxt",
    ".svelte-kit",
];

/// True when any path segment names an excluded directory.
///
/// Matched per segment, so `target/debug/x` is excluded while `src/target.rs`
/// and `my-target/main.go` are not.
pub fn is_excluded(path: &str, excluded: &[String]) -> bool {
    path.split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .any(|seg| excluded.iter().any(|e| e == seg))
}

#[cfg(test)]
mod exclude_tests {
    use super::*;

    fn defaults() -> Vec<String> {
        DEFAULT_EXCLUDED_DIRS
            .iter()
            .map(|s| s.to_string())
            .collect()
    }

    #[test]
    fn excludes_the_paths_that_failed_the_gate_on_our_own_source() {
        let d = defaults();
        for p in [
            "target/debug/build/hyper-util/out/libhyper_util.rmeta",
            "target/release/opensast",
            ".git/objects/1b/43da502a7478262ba1aef21080ce9c43b521fa",
            ".git/logs/HEAD",
            "web/node_modules/pkg/index.js",
        ] {
            assert!(is_excluded(p, &d), "should have been excluded: {p}");
        }
    }

    #[test]
    fn keeps_source_that_merely_looks_like_build_output() {
        let d = defaults();
        for p in [
            "src/target.rs",
            "my-target/main.go",
            "src/git/mod.rs",
            "app/targets.json",
            "src/docker.rs",
            "web/app.js",
        ] {
            assert!(!is_excluded(p, &d), "should have been kept: {p}");
        }
    }

    #[test]
    fn an_empty_list_excludes_nothing() {
        assert!(!is_excluded("target/debug/x", &[]));
    }
}
