//! Findings by OWASP Top 10 (2021) category — the question an auditor asks.
//!
//! A finding lands in a category three ways, most specific first: an OWASP
//! tag the engine attached itself (Semgrep's `A03:2021 - Injection`), a CWE
//! in the official mapping below, or what the finding is (a vulnerable
//! dependency is A06 whatever its CWE). One finding can count in more than
//! one category, because the mapping itself puts some CWEs in two.

use serde::Serialize;

use crate::model::{Category, Counts, Finding};

pub struct Entry {
    pub id: &'static str,
    pub name: &'static str,
    pub cwes: &'static [u32],
}

/// From each category's "List of Mapped CWEs" at top10.owasp.org/2021,
/// verbatim. CWE-259 is listed under both A02 and A07 there, and so here.
pub const TOP10_2021: &[Entry] = &[
    Entry {
        id: "A01",
        name: "Broken Access Control",
        cwes: &[
            22, 23, 35, 59, 200, 201, 219, 264, 275, 276, 284, 285, 352, 359, 377, 402, 425, 441,
            497, 538, 540, 548, 552, 566, 601, 639, 651, 668, 706, 862, 863, 913, 922, 1275,
        ],
    },
    Entry {
        id: "A02",
        name: "Cryptographic Failures",
        cwes: &[
            259, 261, 296, 310, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 335,
            336, 337, 338, 340, 347, 523, 720, 757, 759, 760, 780, 818, 916,
        ],
    },
    Entry {
        id: "A03",
        name: "Injection",
        cwes: &[
            20, 74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 100,
            113, 116, 138, 184, 470, 471, 564, 610, 643, 644, 652, 917,
        ],
    },
    Entry {
        id: "A04",
        name: "Insecure Design",
        cwes: &[
            73, 183, 209, 213, 235, 256, 257, 266, 269, 280, 311, 312, 313, 316, 419, 430, 434,
            444, 451, 472, 501, 522, 525, 539, 579, 598, 602, 642, 646, 650, 653, 656, 657, 799,
            807, 840, 841, 927, 1021, 1173,
        ],
    },
    Entry {
        id: "A05",
        name: "Security Misconfiguration",
        cwes: &[
            2, 11, 13, 15, 16, 260, 315, 520, 526, 537, 541, 547, 611, 614, 756, 776, 942, 1004,
            1032, 1174,
        ],
    },
    Entry {
        id: "A06",
        name: "Vulnerable and Outdated Components",
        cwes: &[937, 1035, 1104],
    },
    Entry {
        id: "A07",
        name: "Identification and Authentication Failures",
        cwes: &[
            255, 259, 287, 288, 290, 294, 295, 297, 300, 302, 304, 306, 307, 346, 384, 521, 613,
            620, 640, 798, 940, 1216,
        ],
    },
    Entry {
        id: "A08",
        name: "Software and Data Integrity Failures",
        cwes: &[345, 353, 426, 494, 502, 565, 784, 829, 830, 915],
    },
    Entry {
        id: "A09",
        name: "Security Logging and Monitoring Failures",
        cwes: &[117, 223, 532, 778],
    },
    Entry {
        id: "A10",
        name: "Server-Side Request Forgery (SSRF)",
        cwes: &[918],
    },
];

/// The number in `CWE-78` or `CWE-95: Improper Neutralization…`.
fn cwe_number(tag: &str) -> Option<u32> {
    let rest = tag
        .trim()
        .strip_prefix("CWE-")
        .or_else(|| tag.trim().strip_prefix("cwe-"))?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

/// `A03` from `A03:2021 - Injection` or `A03:2021`. Tags from the 2017 list
/// (`A1:2017`) number differently and are left to the CWE mapping.
fn owasp_2021_id(tag: &str) -> Option<&'static str> {
    let t = tag.trim();
    let (id, year) = t.split_once(':')?;
    if !year.trim_start().starts_with("2021") {
        return None;
    }
    TOP10_2021.iter().map(|e| e.id).find(|e| *e == id.trim())
}

/// The categories a finding counts in, in Top 10 order.
pub fn categories(f: &Finding) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = f.owasp.iter().filter_map(|t| owasp_2021_id(t)).collect();
    if out.is_empty() {
        for n in f.cwe.iter().filter_map(|t| cwe_number(t)) {
            for e in TOP10_2021.iter().filter(|e| e.cwes.contains(&n)) {
                out.push(e.id);
            }
        }
    }
    match f.category {
        // Whatever the flaw inside it, shipping a known-vulnerable component
        // is what A06 is.
        Category::Dependency => out.push("A06"),
        // A committed credential is CWE-798, hard-coded credentials.
        Category::Secret if out.is_empty() => out.push("A07"),
        Category::Misconfig if out.is_empty() => out.push("A05"),
        _ => {}
    }
    out.sort();
    out.dedup();
    out
}

#[derive(Debug, Serialize)]
pub struct Row {
    pub id: &'static str,
    pub name: &'static str,
    pub counts: Counts,
}

#[derive(Debug, Serialize)]
pub struct Breakdown {
    pub rows: Vec<Row>,
    /// Live findings that fit no category: code-quality bugs, license
    /// findings, rules with no CWE. Reported so the table cannot be read as
    /// covering everything.
    pub unmapped: u32,
}

/// Live findings only: accepted risk is not what an audit is asking about.
pub fn breakdown(findings: &[Finding]) -> Breakdown {
    let mut rows: Vec<Row> = TOP10_2021
        .iter()
        .map(|e| Row {
            id: e.id,
            name: e.name,
            counts: Counts::default(),
        })
        .collect();
    let mut unmapped = 0;
    for f in findings.iter().filter(|f| !f.suppressed) {
        let cats = categories(f);
        if cats.is_empty() {
            unmapped += 1;
        }
        for c in cats {
            if let Some(r) = rows.iter_mut().find(|r| r.id == c) {
                r.counts.add(f.severity);
            }
        }
    }
    Breakdown { rows, unmapped }
}

/// Markdown table, for a ticket, a PR description or `report --format owasp`.
pub fn markdown(project: &str, findings: &[Finding]) -> String {
    let b = breakdown(findings);
    let mut s = format!(
        "## OWASP Top 10 (2021) — {project}\n\n\
         | Category | Critical | High | Medium | Low | Total |\n\
         | --- | ---: | ---: | ---: | ---: | ---: |\n"
    );
    for r in &b.rows {
        let c = &r.counts;
        let total = c.total();
        let cell = |n: u32| {
            if n == 0 {
                "·".to_string()
            } else {
                n.to_string()
            }
        };
        s.push_str(&format!(
            "| {} {} | {} | {} | {} | {} | {} |\n",
            r.id,
            r.name,
            cell(c.critical),
            cell(c.high),
            cell(c.medium),
            cell(c.low),
            if total == 0 {
                "·".to_string()
            } else {
                format!("**{total}**")
            }
        ));
    }
    s.push_str(&format!(
        "\n{} finding(s) map to no Top 10 category. A finding can count in more than one \
         row, and an empty row means no engine reported anything there — not that the \
         category was proven absent.\n",
        b.unmapped
    ));
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EngineId, Severity};

    fn finding(cwe: &[&str], owasp: &[&str], cat: Category) -> Finding {
        Finding {
            fingerprint: "x".into(),
            engine: EngineId::Semgrep,
            also_reported_by: vec![],
            rule_id: "r".into(),
            title: "t".into(),
            description: String::new(),
            severity: Severity::High,
            file: "a.py".into(),
            line: 1,
            end_line: None,
            cwe: cwe.iter().map(|s| s.to_string()).collect(),
            owasp: owasp.iter().map(|s| s.to_string()).collect(),
            remediation: None,
            snippet: None,
            reference: None,
            suppressed: false,
            category: cat,
            deep_link: None,
            package: None,
        }
    }

    #[test]
    fn an_engines_own_owasp_tag_wins() {
        let f = finding(&["CWE-79"], &["A03:2021 - Injection"], Category::Code);
        assert_eq!(categories(&f), vec!["A03"]);
    }

    #[test]
    fn a_cwe_maps_through_the_official_list() {
        let f = finding(
            &["CWE-95: Improper Neutralization of Directives in Dynamically Evaluated Code"],
            &[],
            Category::Code,
        );
        assert_eq!(categories(&f), vec!["A03"]);
        assert_eq!(
            categories(&finding(&["CWE-918"], &[], Category::Code)),
            vec!["A10"]
        );
        // The official mapping lists CWE-259 under two categories.
        assert_eq!(
            categories(&finding(&["CWE-259"], &[], Category::Code)),
            vec!["A02", "A07"]
        );
    }

    #[test]
    fn what_a_finding_is_decides_when_tags_do_not() {
        assert_eq!(
            categories(&finding(&[], &[], Category::Secret)),
            vec!["A07"]
        );
        assert_eq!(
            categories(&finding(&[], &[], Category::Misconfig)),
            vec!["A05"]
        );
        // A dependency CVE is A06, and its own CWE still counts too.
        assert_eq!(
            categories(&finding(&["CWE-89"], &[], Category::Dependency)),
            vec!["A03", "A06"]
        );
        assert!(categories(&finding(&[], &[], Category::Code)).is_empty());
    }

    #[test]
    fn a_2017_tag_falls_back_to_the_cwe() {
        let f = finding(
            &["CWE-22"],
            &["A5:2017 - Broken Access Control"],
            Category::Code,
        );
        assert_eq!(categories(&f), vec!["A01"]);
    }

    #[test]
    fn accepted_findings_are_not_in_the_audit() {
        let mut a = finding(&["CWE-79"], &[], Category::Code);
        a.suppressed = true;
        let b = finding(&[], &[], Category::Code);
        let out = breakdown(&[a, b]);
        assert_eq!(out.rows.iter().map(|r| r.counts.total()).sum::<u32>(), 0);
        assert_eq!(out.unmapped, 1);
        assert!(markdown("p", &[]).contains("| A10 Server-Side Request Forgery (SSRF) |"));
    }
}
