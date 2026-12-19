//! What OpenSAST can actually say about each language.
//!
//! A scanner that silently analyzes less than you think is worse than one that
//! refuses: you read "0 findings" as "clean". So every language is recorded
//! with what each engine really does for it, and a scan reports in its own log
//! when something it found is only partly covered.

use crate::model::EngineId;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Depth {
    /// Analyzed as well as this engine analyzes anything.
    Full,
    /// Analyzed, but missing something a user would expect.
    Partial,
    /// Not analyzed at all.
    None,
}

impl Depth {
    pub fn as_str(&self) -> &'static str {
        match self {
            Depth::Full => "full",
            Depth::Partial => "partial",
            Depth::None => "none",
        }
    }
}

pub struct Coverage {
    pub language: &'static str,
    pub sonar: Depth,
    pub semgrep: Depth,
    /// What the user needs to know, when anything is less than full.
    pub caveat: Option<&'static str>,
}

/// Secrets and dependency scanning do not care about language: gitleaks reads
/// text, and Trivy and OSV read manifests, so all three apply everywhere.
pub fn always_covered() -> [EngineId; 3] {
    [EngineId::Gitleaks, EngineId::Trivy, EngineId::Osv]
}

pub fn table() -> Vec<Coverage> {
    // Not `use Depth::*`: that would shadow Option::None and make every
    // `caveat: None` resolve to the wrong type.
    vec![
        Coverage {
            language: "python",
            sonar: Depth::Full,
            semgrep: Depth::Full,
            caveat: None,
        },
        Coverage {
            language: "javascript",
            sonar: Depth::Full,
            semgrep: Depth::Full,
            caveat: None,
        },
        Coverage {
            language: "typescript",
            sonar: Depth::Full,
            semgrep: Depth::Full,
            caveat: None,
        },
        Coverage {
            language: "go",
            sonar: Depth::Full,
            semgrep: Depth::Full,
            caveat: None,
        },
        Coverage {
            language: "ruby",
            sonar: Depth::Full,
            semgrep: Depth::Full,
            caveat: None,
        },
        Coverage {
            language: "php",
            sonar: Depth::Full,
            semgrep: Depth::Full,
            caveat: None,
        },
        Coverage {
            language: "terraform",
            sonar: Depth::Full,
            semgrep: Depth::Full,
            caveat: None,
        },
        Coverage {
            language: "yaml",
            sonar: Depth::Full,
            semgrep: Depth::Full,
            caveat: None,
        },
        Coverage {
            language: "java",
            sonar: Depth::Partial,
            semgrep: Depth::Full,
            caveat: Some(
                "SonarQube analyzes Java from compiled classes. Build the project first \
                 (mvn compile / gradle classes) for its full Java rule set; Semgrep's rules \
                 run on the source either way.",
            ),
        },
        Coverage {
            language: "kotlin",
            sonar: Depth::Partial,
            semgrep: Depth::Partial,
            caveat: Some(
                "Same build requirement as Java for SonarQube's deeper rules. In an Android tree \
                 Semgrep also runs the mobile packs, and OpenSAST's own manifest rules check \
                 cleartext traffic, backup, debuggable builds and exported providers.",
            ),
        },
        Coverage {
            language: "scala",
            sonar: Depth::Partial,
            semgrep: Depth::Partial,
            caveat: Some("Same build requirement as Java for SonarQube's deeper rules."),
        },
        Coverage {
            language: "csharp",
            sonar: Depth::Partial,
            semgrep: Depth::Full,
            caveat: Some(
                "Full C# analysis needs SonarQube's dedicated .NET scanner run against a build. \
                 The generic scanner used here reports less than that.",
            ),
        },
        Coverage {
            language: "c",
            sonar: Depth::None,
            semgrep: Depth::Full,
            caveat: Some(
                "SonarQube Community Edition does not analyze C, C++ or Objective-C at all; \
                 that needs a paid SonarSource edition. Semgrep, gitleaks and Trivy still apply.",
            ),
        },
        Coverage {
            language: "cpp",
            sonar: Depth::None,
            semgrep: Depth::Full,
            caveat: Some(
                "SonarQube Community Edition does not analyze C, C++ or Objective-C at all; \
                 that needs a paid SonarSource edition. Semgrep, gitleaks and Trivy still apply.",
            ),
        },
        Coverage {
            language: "rust",
            sonar: Depth::None,
            semgrep: Depth::Partial,
            caveat: Some(
                "SonarQube has no Rust analyzer. Semgrep has a small Rust rule set; Trivy still \
                 reads Cargo.lock for vulnerable crates.",
            ),
        },
        Coverage {
            language: "swift",
            sonar: Depth::None,
            semgrep: Depth::Partial,
            caveat: Some(
                "SonarQube Community Edition has no Swift analyzer. In an iOS tree Semgrep also \
                 runs the mobile packs, which cover keychain misuse, ATS exceptions and insecure \
                 local storage.",
            ),
        },
        Coverage {
            language: "dart",
            sonar: Depth::None,
            semgrep: Depth::Partial,
            caveat: Some(
                "No SonarQube analyzer. Semgrep's React Native pack runs on a Flutter tree, and \
                 dependencies and secrets are covered as everywhere else.",
            ),
        },
        Coverage {
            language: "shell",
            sonar: Depth::None,
            semgrep: Depth::Full,
            caveat: Some("SonarQube has no shell analyzer; Semgrep covers shell scripts."),
        },
        Coverage {
            language: "sql",
            sonar: Depth::Partial,
            semgrep: Depth::None,
            caveat: Some("SonarQube covers T-SQL and PL/SQL; other dialects are not analyzed."),
        },
    ]
}

pub fn for_language(lang: &str) -> Option<&'static Coverage> {
    // Leaked deliberately: the table is static data built once per process.
    use std::sync::OnceLock;
    static TABLE: OnceLock<Vec<Coverage>> = OnceLock::new();
    TABLE.get_or_init(table).iter().find(|c| c.language == lang)
}

/// Lines worth putting in a scan's log for the languages actually present.
pub fn caveats_for(languages: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for lang in languages {
        if let Some(c) = for_language(lang) {
            if let Some(caveat) = c.caveat {
                out.push(format!("{lang}: {caveat}"));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn languages_with_gaps_all_explain_them() {
        for c in table() {
            if c.sonar != Depth::Full || c.semgrep != Depth::Full {
                assert!(
                    c.caveat.is_some(),
                    "{} is less than fully covered and must say why",
                    c.language
                );
            }
        }
    }

    #[test]
    fn cpp_is_reported_as_unsupported_by_community_edition() {
        let c = for_language("cpp").unwrap();
        assert_eq!(c.sonar, Depth::None);
        // Semgrep still covers it, so the scan is not useless.
        assert_eq!(c.semgrep, Depth::Full);
        assert!(c.caveat.unwrap().contains("paid"));
    }

    #[test]
    fn java_warns_about_compiled_classes() {
        let c = for_language("java").unwrap();
        assert_eq!(c.sonar, Depth::Partial);
        assert!(c.caveat.unwrap().contains("compiled classes"));
    }

    #[test]
    fn caveats_are_emitted_once_per_language_present() {
        let out = caveats_for(&[
            "python".into(),
            "java".into(),
            "cpp".into(),
            "c".into(),
            "java".into(),
        ]);
        // python is fully covered and contributes nothing.
        assert!(!out.iter().any(|l| l.starts_with("python:")));
        assert_eq!(out.iter().filter(|l| l.starts_with("java:")).count(), 1);
        assert!(out.iter().any(|l| l.starts_with("cpp:")));
    }
}
