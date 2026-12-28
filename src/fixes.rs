//! The dependency fix plan: one line per package to upgrade, instead of one
//! row per advisory.
//!
//! An outdated Django can carry two dozen CVEs. Listed one by one they read as
//! two dozen problems; they are one decision — move Django to a version that
//! fixes all of them — and that is the line this module produces.

use serde::Serialize;
use std::cmp::Ordering;
use std::collections::BTreeMap;

use crate::model::{Category, Counts, Finding, Severity};

/// One package to move, and everything moving it settles.
#[derive(Debug, Clone, Serialize)]
pub struct Upgrade {
    pub package: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ecosystem: String,
    pub from: String,
    /// The lowest version that is at or past a fix for every advisory below.
    /// `None` when no advisory on this package has a published fix.
    pub to: Option<String>,
    /// Manifests and lockfiles that pin this version.
    pub files: Vec<String>,
    /// Advisory ids this upgrade fixes, worst first.
    pub fixes: Vec<String>,
    pub counts: Counts,
    /// Advisories on this version with no published fix: the upgrade does not
    /// settle these, and saying so is the point.
    pub unfixed: Vec<String>,
    pub worst: Severity,
}

/// Plans upgrades from a scan's findings. Accepted findings are left out: the
/// plan is for what still counts.
pub fn plan(findings: &[Finding]) -> Vec<Upgrade> {
    // Keyed on what is installed, not on where: the same `requests 2.19.0` in
    // two lockfiles is one upgrade.
    let mut groups: BTreeMap<(String, String, String), Vec<&Finding>> = BTreeMap::new();
    for f in findings {
        if f.suppressed || f.category != Category::Dependency {
            continue;
        }
        let Some(p) = &f.package else { continue };
        let key = (
            p.ecosystem.to_ascii_lowercase(),
            p.name.clone(),
            p.version.clone(),
        );
        groups.entry(key).or_default().push(f);
    }

    let mut out: Vec<Upgrade> = groups
        .into_values()
        .map(|group| {
            let p = group[0].package.as_ref().expect("grouped on package");
            let mut to: Option<String> = None;
            let mut fixes: Vec<&Finding> = vec![];
            let mut unfixed = vec![];
            let mut counts = Counts::default();
            let mut files: Vec<String> = vec![];
            for f in &group {
                if !files.contains(&f.file) {
                    files.push(f.file.clone());
                }
                let fixed = &f.package.as_ref().expect("grouped on package").fixed;
                match first_fix_after(&p.version, fixed) {
                    Some(v) => {
                        counts.add(f.severity);
                        fixes.push(f);
                        if to
                            .as_deref()
                            .is_none_or(|t| compare(v, t) == Ordering::Greater)
                        {
                            to = Some(v.to_string());
                        }
                    }
                    None => unfixed.push(f.rule_id.clone()),
                }
            }
            fixes.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.rule_id.cmp(&b.rule_id)));
            let mut fix_ids: Vec<String> = vec![];
            for f in &fixes {
                if !fix_ids.contains(&f.rule_id) {
                    fix_ids.push(f.rule_id.clone());
                }
            }
            unfixed.sort();
            unfixed.dedup();
            files.sort();
            Upgrade {
                package: p.name.clone(),
                ecosystem: p.ecosystem.clone(),
                from: p.version.clone(),
                to,
                files,
                fixes: fix_ids,
                counts,
                unfixed,
                worst: group
                    .iter()
                    .map(|f| f.severity)
                    .max()
                    .unwrap_or(Severity::Info),
            }
        })
        .collect();

    // The upgrade that settles the most serious exposure first; then the one
    // that settles the most.
    out.sort_by(|a, b| {
        b.worst
            .cmp(&a.worst)
            .then(b.counts.critical.cmp(&a.counts.critical))
            .then(b.counts.high.cmp(&a.counts.high))
            .then(b.fixes.len().cmp(&a.fixes.len()))
            .then(a.package.cmp(&b.package))
    });
    out
}

/// The lowest listed fix above the installed version.
///
/// With backports there is one fix per branch: on 2.2.0, the fix for an
/// advisory patched in "2.2.28, 3.2.13" is 2.2.28 — staying on the branch is
/// the smaller move. A fix at or below the installed version is ignored, since
/// it cannot be what fixes this install.
pub fn first_fix_after<'a>(installed: &str, fixed: &'a [String]) -> Option<&'a str> {
    fixed
        .iter()
        .map(String::as_str)
        .filter(|v| compare(v, installed) == Ordering::Greater)
        .min_by(|a, b| compare(a, b))
}

/// Splits a version list as engines write it: `2.2.28, 3.2.13`, sometimes
/// with a comparison operator in front.
pub fn split_fixed(s: &str) -> Vec<String> {
    s.split([',', '|'])
        .map(|v| {
            v.trim()
                .trim_start_matches(['>', '=', '<', '~', '^', ' '])
                .trim()
        })
        .filter(|v| !v.is_empty())
        .map(String::from)
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
enum Part<'a> {
    Num(u64),
    Word(&'a str),
}

fn parts(v: &str) -> Vec<Part<'_>> {
    let v = v.trim();
    let v = v.strip_prefix(['v', 'V']).unwrap_or(v);
    // Build metadata (`+build.5`) never orders a version.
    let v = v.split('+').next().unwrap_or(v);
    let b = v.as_bytes();
    let mut out = vec![];
    let mut i = 0;
    while i < b.len() {
        let start = i;
        if b[i].is_ascii_digit() {
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            out.push(Part::Num(v[start..i].parse().unwrap_or(u64::MAX)));
        } else if b[i].is_ascii_alphabetic() {
            while i < b.len() && b[i].is_ascii_alphabetic() {
                i += 1;
            }
            out.push(Part::Word(&v[start..i]));
        } else {
            i += 1;
        }
    }
    out
}

/// Where a word sits relative to a release. Pre-releases come before the
/// release they lead to; post-releases after it.
fn word_rank(w: &str) -> i32 {
    match w.to_ascii_lowercase().as_str() {
        "dev" | "snapshot" => -4,
        "alpha" | "a" => -3,
        "beta" | "b" => -2,
        "pre" | "preview" | "rc" | "c" | "cr" => -1,
        "final" | "ga" | "release" | "r" => 0,
        "post" | "p" | "patch" | "sp" => 1,
        _ => 0,
    }
}

/// Orders versions the way most ecosystems agree on: numbers numerically,
/// trailing zeros insignificant (`1.0 == 1.0.0`), pre-releases before the
/// release (`1.0rc1 < 1.0`). It is not any one ecosystem's exact rule, and
/// does not need to be: it only picks among versions the engine already said
/// are fixes.
pub fn compare(a: &str, b: &str) -> Ordering {
    let (pa, pb) = (parts(a), parts(b));
    let n = pa.len().max(pb.len());
    for i in 0..n {
        let ord = match (pa.get(i), pb.get(i)) {
            (Some(Part::Num(x)), Some(Part::Num(y))) => x.cmp(y),
            (Some(Part::Word(x)), Some(Part::Word(y))) => word_rank(x)
                .cmp(&word_rank(y))
                .then_with(|| x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase())),
            // 1.0.1 against 1.0rc1: the release line continues, so it is later.
            (Some(Part::Num(_)), Some(Part::Word(w))) => {
                if word_rank(w) > 0 {
                    Ordering::Less
                } else {
                    Ordering::Greater
                }
            }
            (Some(Part::Word(w)), Some(Part::Num(_))) => {
                if word_rank(w) > 0 {
                    Ordering::Greater
                } else {
                    Ordering::Less
                }
            }
            (Some(Part::Num(x)), None) => x.cmp(&0),
            (None, Some(Part::Num(y))) => 0.cmp(y),
            (Some(Part::Word(w)), None) => word_rank(w).cmp(&0).then(Ordering::Less),
            (None, Some(Part::Word(w))) => 0.cmp(&word_rank(w)).then(Ordering::Greater),
            (None, None) => Ordering::Equal,
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EngineId, Package};

    #[test]
    fn versions_order_as_ecosystems_expect() {
        let lt = |a: &str, b: &str| compare(a, b) == Ordering::Less;
        assert!(lt("2.2.0", "2.2.28"));
        assert!(lt("2.2.9", "2.2.10"));
        assert!(lt("1.0rc1", "1.0"));
        assert!(lt("1.0.0-beta.2", "1.0.0"));
        assert!(lt("1.0a1", "1.0b1"));
        assert!(lt("1.0", "1.0.post1"));
        assert!(lt("1.0", "1.0.1"));
        assert!(lt("v1.9.2", "v1.10.0"));
        assert_eq!(compare("1.0", "1.0.0"), Ordering::Equal);
        assert_eq!(compare("1.2.3+build.5", "1.2.3"), Ordering::Equal);
    }

    #[test]
    fn a_backported_fix_keeps_you_on_your_branch() {
        let fixed = split_fixed("2.2.28, 3.2.13, 4.0.4");
        assert_eq!(first_fix_after("2.2.0", &fixed), Some("2.2.28"));
        assert_eq!(first_fix_after("3.2.1", &fixed), Some("3.2.13"));
        // Already past every listed fix: nothing here is this install's fix.
        assert_eq!(first_fix_after("4.1.0", &fixed), None);
    }

    #[test]
    fn operators_in_a_fixed_list_are_dropped() {
        assert_eq!(split_fixed(">= 1.2.3"), vec!["1.2.3"]);
        assert_eq!(split_fixed("1.2.3 | 2.0.1"), vec!["1.2.3", "2.0.1"]);
        assert!(split_fixed("").is_empty());
    }

    fn dep(name: &str, ver: &str, file: &str, id: &str, sev: Severity, fixed: &str) -> Finding {
        Finding {
            fingerprint: format!("{name}-{id}-{file}"),
            engine: EngineId::Trivy,
            also_reported_by: vec![],
            rule_id: id.into(),
            title: String::new(),
            description: String::new(),
            severity: sev,
            file: file.into(),
            line: 0,
            end_line: None,
            cwe: vec![],
            owasp: vec![],
            remediation: None,
            snippet: None,
            reference: None,
            suppressed: false,
            category: Category::Dependency,
            deep_link: None,
            package: Some(Package {
                name: name.into(),
                version: ver.into(),
                ecosystem: "pip".into(),
                fixed: split_fixed(fixed),
            }),
        }
    }

    #[test]
    fn one_upgrade_per_package_settles_every_advisory_it_can() {
        let findings = vec![
            dep(
                "django",
                "2.2.0",
                "requirements.txt",
                "CVE-1",
                Severity::Critical,
                "2.2.24, 3.1.12",
            ),
            dep(
                "django",
                "2.2.0",
                "requirements.txt",
                "CVE-2",
                Severity::High,
                "2.2.28, 3.2.13",
            ),
            dep(
                "django",
                "2.2.0",
                "requirements.txt",
                "CVE-3",
                Severity::Medium,
                "",
            ),
            dep(
                "requests",
                "2.19.0",
                "requirements.txt",
                "CVE-4",
                Severity::Medium,
                "2.20.0",
            ),
            dep(
                "requests",
                "2.19.0",
                "poetry.lock",
                "CVE-4",
                Severity::Medium,
                "2.20.0",
            ),
        ];
        let plan = plan(&findings);
        assert_eq!(plan.len(), 2);

        let django = &plan[0];
        assert_eq!(django.package, "django");
        assert_eq!(django.to.as_deref(), Some("2.2.28"));
        assert_eq!(django.fixes, vec!["CVE-1", "CVE-2"]);
        assert_eq!(django.unfixed, vec!["CVE-3"]);
        assert_eq!((django.counts.critical, django.counts.high), (1, 1));

        // Two lockfiles pinning the same version are one decision.
        let requests = &plan[1];
        assert_eq!(requests.to.as_deref(), Some("2.20.0"));
        assert_eq!(requests.files, vec!["poetry.lock", "requirements.txt"]);
        assert_eq!(requests.fixes, vec!["CVE-4"]);
    }

    #[test]
    fn accepted_and_non_dependency_findings_are_not_planned() {
        let mut a = dep("x", "1.0", "f", "CVE-9", Severity::High, "1.1");
        a.suppressed = true;
        let mut b = dep("y", "1.0", "f", "CVE-8", Severity::High, "1.1");
        b.category = Category::Code;
        assert!(plan(&[a, b]).is_empty());
    }

    #[test]
    fn a_package_with_no_fix_at_all_is_still_listed() {
        let plan = plan(&[dep(
            "left-pad",
            "1.0.0",
            "package-lock.json",
            "GHSA-1",
            Severity::High,
            "",
        )]);
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].to, None);
        assert_eq!(plan[0].unfixed, vec!["GHSA-1"]);
    }
}
