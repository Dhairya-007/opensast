//! Exports: SARIF for tooling, self-contained HTML for humans.

use serde_json::{json, Value};
use std::collections::BTreeMap;

use crate::model::{Finding, Scan, Severity};

/// The key OpenSAST's fingerprint is stored under in SARIF, and read back
/// from when a SARIF log is used as a `--baseline`.
pub const SARIF_FINGERPRINT: &str = "opensastFingerprint/v1";

/// SARIF 2.1.0. GitHub code scanning, GitLab and most IDEs read this, so it is
/// how OpenSAST results get in front of developers without them visiting the
/// dashboard.
pub fn sarif(scan: &Scan, findings: &[Finding]) -> Value {
    // SARIF wants each rule declared once, with results referring to it by index.
    let mut rules: Vec<Value> = vec![];
    let mut rule_index: BTreeMap<String, usize> = BTreeMap::new();

    for f in findings {
        if rule_index.contains_key(&f.rule_id) {
            continue;
        }
        rule_index.insert(f.rule_id.clone(), rules.len());
        let mut tags: Vec<String> = vec![f.engine.as_str().to_string(), "security".into()];
        tags.extend(f.cwe.iter().cloned());
        tags.extend(f.owasp.iter().cloned());
        let mut rule = json!({
            "id": f.rule_id,
            "name": f.rule_id,
            "shortDescription": { "text": f.title },
            "fullDescription": { "text": if f.description.is_empty() { &f.title } else { &f.description } },
            "defaultConfiguration": { "level": sarif_level(f.severity) },
            "properties": {
                "tags": tags,
                "security-severity": security_severity(f.severity),
            }
        });
        if let Some(url) = &f.reference {
            rule["helpUri"] = json!(url);
        }
        if let Some(fix) = &f.remediation {
            rule["help"] = json!({ "text": fix });
        }
        rules.push(rule);
    }

    let results: Vec<Value> = findings
        .iter()
        .map(|f| {
            json!({
                "ruleId": f.rule_id,
                "ruleIndex": rule_index[&f.rule_id],
                "level": sarif_level(f.severity),
                "message": { "text": message_for(f) },
                "partialFingerprints": { SARIF_FINGERPRINT: f.fingerprint },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.file },
                        "region": {
                            // SARIF regions are 1-based; a line of 0 means the
                            // finding is file-level (a manifest, for instance).
                            "startLine": f.line.max(1),
                            "endLine": f.end_line.unwrap_or(f.line).max(f.line.max(1)),
                        }
                    }
                }]
            })
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "OpenSAST",
                "informationUri": "https://github.com/Dhairya-007/opensast",
                "version": env!("CARGO_PKG_VERSION"),
                "rules": rules,
            }},
            "automationDetails": { "id": format!("opensast/{}", scan.project) },
            "results": results,
        }]
    })
}

/// SARIF has only four levels, so `critical` and `high` both map to `error`.
/// The numeric `security-severity` property preserves the distinction for tools
/// that read it.
fn sarif_level(s: Severity) -> &'static str {
    match s {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
        Severity::Info => "none",
    }
}

fn security_severity(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "9.5",
        Severity::High => "7.5",
        Severity::Medium => "5.0",
        Severity::Low => "3.0",
        Severity::Info => "1.0",
    }
}

fn message_for(f: &Finding) -> String {
    let mut m = f.title.clone();
    if !f.also_reported_by.is_empty() {
        let others: Vec<&str> = f.also_reported_by.iter().map(|e| e.as_str()).collect();
        m.push_str(&format!(" (also reported by {})", others.join(", ")));
    }
    if let Some(fix) = &f.remediation {
        m.push_str(&format!("\n\nFix: {fix}"));
    }
    m
}

pub fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// A single file you can email or attach to a ticket, with no server needed.
pub fn html(scan: &Scan, findings: &[Finding]) -> String {
    let c = &scan.counts;
    let mut rows = String::new();
    for f in findings {
        let also = if f.also_reported_by.is_empty() {
            String::new()
        } else {
            format!(
                r#"<span class="corroborated" title="Independently reported by more than one engine">+{}</span>"#,
                f.also_reported_by.len()
            )
        };
        let refs: Vec<String> = f
            .cwe
            .iter()
            .chain(f.owasp.iter())
            .map(|t| format!(r#"<span class="tag">{}</span>"#, escape(t)))
            .collect();
        rows.push_str(&format!(
            r#"<tr class="sev-{sev}">
  <td><span class="pill {sev}">{sev}</span></td>
  <td><span class="engine">{engine}</span>{also}</td>
  <td>
    <div class="title">{title}</div>
    <div class="rule">{rule}</div>
    {tags}
    {desc}
    {snippet}
    {fix}
  </td>
  <td class="loc"><code>{file}</code>{line}</td>
</tr>"#,
            sev = f.severity.as_str(),
            engine = f.engine.as_str(),
            also = also,
            title = escape(&f.title),
            rule = escape(&f.rule_id),
            tags = if refs.is_empty() {
                String::new()
            } else {
                format!(r#"<div class="tags">{}</div>"#, refs.join(""))
            },
            desc = if f.description.trim().is_empty() || f.description.trim() == f.title.trim() {
                String::new()
            } else {
                format!("<p>{}</p>", escape(f.description.trim()))
            },
            snippet = match &f.snippet {
                Some(s) if !s.trim().is_empty() => format!("<pre>{}</pre>", escape(s)),
                _ => String::new(),
            },
            fix = match &f.remediation {
                Some(s) => format!(r#"<p class="fix"><strong>Fix:</strong> {}</p>"#, escape(s)),
                None => String::new(),
            },
            file = escape(&f.file),
            line = if f.line > 0 {
                format!("<span class=\"ln\">:{}</span>", f.line)
            } else {
                String::new()
            },
        ));
    }

    let upgrades = upgrades_section(findings);
    let owasp = owasp_section(findings);
    format!(
        r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>OpenSAST report — {project}</title>
<style>
:root {{ color-scheme: light dark; --bg:#fff; --fg:#18181b; --muted:#71717a; --line:#e4e4e7; --card:#fafafa; }}
@media (prefers-color-scheme: dark) {{ :root {{ --bg:#0a0a0b; --fg:#f4f4f5; --muted:#a1a1aa; --line:#27272a; --card:#141416; }} }}
* {{ box-sizing:border-box; }}
body {{ margin:0; padding:2rem 1.5rem; background:var(--bg); color:var(--fg);
  font:15px/1.6 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif; }}
main {{ max-width:1100px; margin:0 auto; }}
h1 {{ font-size:1.5rem; margin:0 0 .25rem; }}
.meta {{ color:var(--muted); font-size:.875rem; margin-bottom:1.5rem; }}
.summary {{ display:flex; flex-wrap:wrap; gap:.75rem; margin-bottom:2rem; }}
.stat {{ border:1px solid var(--line); border-radius:10px; padding:.75rem 1rem; min-width:96px; background:var(--card); }}
.stat b {{ display:block; font-size:1.5rem; line-height:1.2; }}
.stat span {{ color:var(--muted); font-size:.75rem; text-transform:uppercase; letter-spacing:.04em; }}
table {{ width:100%; border-collapse:collapse; }}
th, td {{ text-align:left; padding:.75rem .6rem; border-top:1px solid var(--line); vertical-align:top; }}
th {{ font-size:.75rem; text-transform:uppercase; letter-spacing:.04em; color:var(--muted); border-top:0; }}
.pill {{ display:inline-block; padding:.1rem .5rem; border-radius:999px; font-size:.7rem;
  font-weight:600; text-transform:uppercase; letter-spacing:.03em; }}
.critical {{ background:#7f1d1d; color:#fee2e2; }}
.high {{ background:#9a3412; color:#ffedd5; }}
.medium {{ background:#854d0e; color:#fef9c3; }}
.low {{ background:#1e3a8a; color:#dbeafe; }}
.info {{ background:#3f3f46; color:#f4f4f5; }}
.engine {{ font-size:.75rem; color:var(--muted); font-family:ui-monospace,monospace; }}
.corroborated {{ font-size:.7rem; margin-left:.35rem; padding:.05rem .35rem; border-radius:4px;
  background:#166534; color:#dcfce7; font-weight:600; }}
.title {{ font-weight:600; }}
.rule {{ font-family:ui-monospace,monospace; font-size:.75rem; color:var(--muted); margin-top:.1rem; }}
.tags {{ margin-top:.4rem; display:flex; gap:.3rem; flex-wrap:wrap; }}
.tag {{ font-size:.7rem; border:1px solid var(--line); border-radius:4px; padding:.05rem .35rem; color:var(--muted); }}
p {{ margin:.5rem 0; color:var(--muted); font-size:.875rem; }}
.fix {{ color:var(--fg); }}
pre {{ background:var(--card); border:1px solid var(--line); border-radius:8px; padding:.6rem .75rem;
  overflow-x:auto; font-size:.8rem; margin:.5rem 0; }}
.loc code {{ font-size:.8rem; word-break:break-all; }}
.ln {{ color:var(--muted); }}
h2 {{ font-size:1.05rem; margin:2rem 0 .5rem; }}
.upgrades td {{ padding:.5rem .6rem; font-size:.875rem; }}
.upgrades code {{ font-size:.8rem; }}
.clean {{ border:1px solid var(--line); border-radius:12px; padding:2rem; text-align:center; background:var(--card); }}
</style></head>
<body><main>
<h1>{project}</h1>
<div class="meta">{total} finding{plural} · engines: {engines} · {started}{langs}</div>
<div class="summary">
  <div class="stat"><b>{crit}</b><span>Critical</span></div>
  <div class="stat"><b>{high}</b><span>High</span></div>
  <div class="stat"><b>{med}</b><span>Medium</span></div>
  <div class="stat"><b>{low}</b><span>Low</span></div>
  <div class="stat"><b>{info}</b><span>Info</span></div>
</div>
{upgrades}{owasp}{findings_h}{body}
</main></body></html>"#,
        project = escape(&scan.project),
        total = c.total(),
        plural = if c.total() == 1 { "" } else { "s" },
        engines = escape(&scan.engines.join(", ")),
        started = escape(&scan.started_at),
        langs = if scan.languages.is_empty() {
            String::new()
        } else {
            format!(" · {}", escape(&scan.languages.join(", ")))
        },
        upgrades = upgrades,
        owasp = owasp,
        findings_h = if upgrades.is_empty() && owasp.is_empty() {
            ""
        } else {
            "<h2>Findings</h2>"
        },
        crit = c.critical,
        high = c.high,
        med = c.medium,
        low = c.low,
        info = c.info,
        body = if findings.is_empty() {
            "<div class=\"clean\"><strong>No findings.</strong><p>Every engine completed and reported nothing. \
             That is a good sign, not a guarantee — check the engine list above covers the languages in this repo.</p></div>".to_string()
        } else {
            format!(
                "<table><thead><tr><th>Severity</th><th>Engine</th><th>Finding</th><th>Location</th></tr></thead><tbody>{rows}</tbody></table>"
            )
        },
    )
}

/// What the Markdown summary needs that the stored scan does not carry.
pub struct Verdict<'a> {
    pub gate: Result<(), String>,
    pub failed: &'a [String],
    /// Fingerprints that are new, when the gate counted only new findings.
    pub new: Option<&'a std::collections::HashSet<String>>,
}

impl Verdict<'_> {
    /// The verdict a stored scan recorded, for `report --format markdown`.
    pub fn from_stored(scan: &Scan) -> Verdict<'static> {
        use crate::model::ScanStatus;
        Verdict {
            gate: match scan.status {
                ScanStatus::Passed => Ok(()),
                ScanStatus::Error => Err("the scan did not finish".into()),
                _ => Err(scan
                    .message
                    .clone()
                    .map(|m| format!("quality gate failed ({m})"))
                    .unwrap_or_else(|| "quality gate failed".into())),
            },
            failed: &[],
            new: None,
        }
    }
}

/// Text from the scanned repository, made safe for a Markdown table cell.
///
/// Titles, paths and rule ids are all chosen by whoever wrote the code being
/// scanned. Unescaped, a `|` breaks the table, `<img>` renders, `[x](url)`
/// becomes a link and `@someone` notifies a stranger when the summary is
/// posted to a pull request.
pub fn md_cell(s: &str, max: usize) -> String {
    let flat: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    let cut: String = if flat.chars().count() > max {
        let mut c: String = flat.chars().take(max.saturating_sub(1)).collect();
        c.push('…');
        c
    } else {
        flat
    };
    let mut out = String::with_capacity(cut.len() + 8);
    for ch in cut.chars() {
        match ch {
            '\\' | '|' | '*' | '_' | '[' | ']' | '`' | '#' | '~' | '!' => {
                out.push('\\');
                out.push(ch);
            }
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            // A zero-width space after `@` keeps the text and loses the mention.
            '@' => out.push_str("@\u{200B}"),
            _ => out.push(ch),
        }
    }
    out
}

/// A summary for a pull request or `$GITHUB_STEP_SUMMARY`: the verdict, the
/// counts, what is new (or what is worst), and what to upgrade.
pub fn markdown(scan: &Scan, findings: &[Finding], v: &Verdict) -> String {
    const ROWS: usize = 25;
    let c = &scan.counts;
    let mut s = String::new();
    match &v.gate {
        Ok(()) => s.push_str("## OpenSAST: quality gate passed\n\n"),
        Err(reason) => {
            s.push_str("## OpenSAST: quality gate failed\n\n");
            s.push_str(&format!("> {}\n\n", md_cell(reason, 300)));
        }
    }
    s.push_str(&format!(
        "**{}** finding{} in `{}`: {} critical, {} high, {} medium, {} low, {} info",
        c.total(),
        if c.total() == 1 { "" } else { "s" },
        md_cell(&scan.project, 80).replace('`', "'"),
        c.critical,
        c.high,
        c.medium,
        c.low,
        c.info
    ));
    if let Some(new) = v.new {
        s.push_str(&format!(" — **{} new**", new.len()));
    }
    s.push_str("\n\n");
    if !v.failed.is_empty() {
        s.push_str(
            "**Incomplete:** these engines did not finish, so the counts above are short:\n\n",
        );
        for f in v.failed {
            s.push_str(&format!("- {}\n", md_cell(f, 200)));
        }
        s.push('\n');
    }

    let (heading, rows): (&str, Vec<&Finding>) = match v.new {
        Some(new) => (
            "New findings",
            findings
                .iter()
                .filter(|f| !f.suppressed && new.contains(&f.fingerprint))
                .collect(),
        ),
        None => (
            "Findings at high or above",
            findings
                .iter()
                .filter(|f| !f.suppressed && f.severity >= Severity::High)
                .collect(),
        ),
    };
    if !rows.is_empty() {
        s.push_str(&format!("### {heading}\n\n| Severity | Finding | Location | Engine |\n| --- | --- | --- | --- |\n"));
        for f in rows.iter().take(ROWS) {
            let loc = if f.line > 0 {
                format!("{}:{}", f.file, f.line)
            } else {
                f.file.clone()
            };
            let mut engines = vec![f.engine.as_str()];
            engines.extend(f.also_reported_by.iter().map(|e| e.as_str()));
            s.push_str(&format!(
                "| {} | {}<br><sub>{}</sub> | {} | {} |\n",
                f.severity.as_str(),
                md_cell(&f.title, 120),
                md_cell(&f.rule_id, 80),
                md_cell(&loc, 80),
                engines.join(", ")
            ));
        }
        if rows.len() > ROWS {
            s.push_str(&format!("\n…and {} more.\n", rows.len() - ROWS));
        }
        s.push('\n');
    }

    let plan: Vec<_> = crate::fixes::plan(findings)
        .into_iter()
        .filter(|u| u.to.is_some())
        .collect();
    if !plan.is_empty() {
        s.push_str("### Upgrades\n\n| Package | Upgrade | Fixes |\n| --- | --- | --- |\n");
        for u in plan.iter().take(10) {
            s.push_str(&format!(
                "| {} | {} → {} | {} ({} critical, {} high) |\n",
                md_cell(&u.package, 60),
                md_cell(&u.from, 30),
                md_cell(u.to.as_deref().unwrap_or(""), 30),
                u.fixes.len(),
                u.counts.critical,
                u.counts.high
            ));
        }
        if plan.len() > 10 {
            s.push_str(&format!(
                "\n…and {} more: `opensast fixes {}`.\n",
                plan.len() - 10,
                scan.id
            ));
        }
        s.push('\n');
    }
    s.push_str(&format!(
        "<sub>Scan {} · OpenSAST {}</sub>\n",
        md_cell(&scan.id, 40),
        env!("CARGO_PKG_VERSION")
    ));
    s
}

/// Findings by OWASP Top 10 (2021) category. Only shown when something maps,
/// so a clean report is not padded with ten rows of zeros.
fn owasp_section(findings: &[Finding]) -> String {
    let b = crate::owasp::breakdown(findings);
    if b.rows.iter().all(|r| r.counts.total() == 0) {
        return String::new();
    }
    let mut rows = String::new();
    for r in &b.rows {
        let c = &r.counts;
        let cell = |n: u32| {
            if n == 0 {
                "·".to_string()
            } else {
                n.to_string()
            }
        };
        rows.push_str(&format!(
            "<tr><td><code>{}</code> {}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><strong>{}</strong></td></tr>",
            r.id,
            escape(r.name),
            cell(c.critical),
            cell(c.high),
            cell(c.medium),
            cell(c.low),
            cell(c.total()),
        ));
    }
    format!(
        "<h2>OWASP Top 10 (2021)</h2><p>From each engine's own OWASP tags, then the official CWE mapping, then the kind of finding. A finding can count in more than one row; {} map to none. An empty row means nothing was reported there, not that the category was proven absent.</p>\
         <table class=\"upgrades\"><thead><tr><th>Category</th><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Total</th></tr></thead><tbody>{rows}</tbody></table>",
        b.unmapped
    )
}

/// The fix plan as a table above the findings: what to upgrade first, before
/// the advisories one by one.
fn upgrades_section(findings: &[Finding]) -> String {
    let plan: Vec<_> = crate::fixes::plan(findings)
        .into_iter()
        .filter(|u| u.to.is_some())
        .collect();
    if plan.is_empty() {
        return String::new();
    }
    let mut rows = String::new();
    for u in &plan {
        rows.push_str(&format!(
            r#"<tr><td><span class="pill {sev}">{sev}</span></td><td><strong>{pkg}</strong></td><td><code>{from}</code> → <code>{to}</code></td><td>{n}</td><td class="loc"><code>{files}</code></td></tr>"#,
            sev = u.worst.as_str(),
            pkg = escape(&u.package),
            from = escape(&u.from),
            to = escape(u.to.as_deref().unwrap_or("")),
            n = u.fixes.len(),
            files = escape(&u.files.join(", ")),
        ));
    }
    format!(
        "<h2>Upgrades</h2><p>{n} upgrade{s} that fix the dependency findings below. Each version is the lowest the engines report as fixing every advisory on that package's release line.</p>\
         <table class=\"upgrades\"><thead><tr><th>Worst</th><th>Package</th><th>Upgrade</th><th>Fixes</th><th>Where</th></tr></thead><tbody>{rows}</tbody></table>",
        n = plan.len(),
        s = if plan.len() == 1 { "" } else { "s" },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Counts, EngineId, ScanStatus};

    fn fixture() -> (Scan, Vec<Finding>) {
        let mut f = Finding {
            fingerprint: "fp1".into(),
            engine: EngineId::Semgrep,
            also_reported_by: vec![EngineId::Sonar],
            rule_id: "python.lang.security.exec".into(),
            title: "exec() of user input".into(),
            description: "Remote code execution.".into(),
            severity: Severity::Critical,
            file: "app/views.py".into(),
            line: 42,
            end_line: Some(43),
            cwe: vec!["CWE-95".into()],
            owasp: vec!["A03:2021".into()],
            remediation: Some("Do not pass user input to exec().".into()),
            snippet: Some("exec(q)".into()),
            reference: Some("https://example.test/r".into()),
            suppressed: false,
            category: crate::model::Category::Secret,
            deep_link: None,
            package: None,
        };
        f.compute_fingerprint();
        let scan = Scan {
            id: "s1".into(),
            project: "demo".into(),
            path: "/tmp/demo".into(),
            status: ScanStatus::Failed,
            started_at: "2026-01-01T00:00:00Z".into(),
            finished_at: None,
            engines: vec!["semgrep".into()],
            languages: vec!["python".into()],
            counts: Counts {
                critical: 1,
                ..Default::default()
            },
            message: None,
        };
        (scan, vec![f])
    }

    #[test]
    fn sarif_is_well_formed() {
        let (scan, findings) = fixture();
        let v = sarif(&scan, &findings);
        assert_eq!(v["version"], "2.1.0");
        let run = &v["runs"][0];
        assert_eq!(
            run["tool"]["driver"]["rules"][0]["id"],
            "python.lang.security.exec"
        );
        assert_eq!(run["results"][0]["level"], "error");
        assert_eq!(run["results"][0]["ruleIndex"], 0);
        assert_eq!(
            run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"],
            42
        );
        assert_eq!(
            run["tool"]["driver"]["rules"][0]["properties"]["security-severity"],
            "9.5"
        );
    }

    #[test]
    fn file_level_findings_get_line_one() {
        let (scan, mut findings) = fixture();
        findings[0].line = 0;
        findings[0].end_line = None;
        let v = sarif(&scan, &findings);
        let region = &v["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"];
        assert_eq!(region["startLine"], 1);
        assert_eq!(region["endLine"], 1);
    }

    #[test]
    fn html_escapes_and_reports_counts() {
        let (scan, mut findings) = fixture();
        findings[0].title = "<script>alert(1)</script>".into();
        let out = html(&scan, &findings);
        assert!(!out.contains("<script>alert(1)</script>"));
        assert!(out.contains("&lt;script&gt;"));
        assert!(out.contains("Critical"));
    }

    #[test]
    fn html_opens_with_upgrades_then_owasp_then_findings() {
        let (scan, mut findings) = fixture();
        let mut dep = findings[0].clone();
        dep.fingerprint = "dep".into();
        dep.category = crate::model::Category::Dependency;
        dep.package = Some(crate::model::Package {
            name: "django".into(),
            version: "2.2.0".into(),
            ecosystem: "pip".into(),
            fixed: vec!["2.2.28".into()],
        });
        findings.push(dep);
        let out = html(&scan, &findings);
        let at = |needle: &str| out.find(needle).unwrap_or_else(|| panic!("no {needle}"));
        assert!(at("<h2>Upgrades</h2>") < at("<h2>OWASP Top 10 (2021)</h2>"));
        assert!(at("<h2>OWASP Top 10 (2021)</h2>") < at("<h2>Findings</h2>"));
        assert!(out.contains("2.2.28"));
        // A06 for the dependency, whatever else its tags say.
        assert!(out.contains("<code>A06</code>"));
    }

    #[test]
    fn markdown_cannot_be_steered_by_the_scanned_repository() {
        let (scan, mut findings) = fixture();
        findings[0].title =
            "x | <img src=x onerror=alert(1)> [click](https://evil.test) @maintainer".into();
        findings[0].file = "a|b`c.py".into();
        let v = Verdict {
            gate: Err("quality gate failed: 1 critical finding(s), limit is 0".into()),
            failed: &[],
            new: None,
        };
        let out = markdown(&scan, &findings, &v);
        let row = out
            .lines()
            .find(|l| l.starts_with("| critical"))
            .expect("a row");
        // Exactly the five column separators of a four-column row.
        assert_eq!(row.matches(" | ").count() + 2, 5, "{row}");
        assert!(!out.contains("<img"), "{out}");
        assert!(out.contains("\\[click\\]"), "{out}");
        assert!(
            !out.contains("@maintainer"),
            "a mention must not survive: {out}"
        );
        assert!(out.contains("quality gate failed"));
    }

    #[test]
    fn markdown_lists_only_new_findings_when_scoped_to_them() {
        let (scan, mut findings) = fixture();
        let mut old = findings[0].clone();
        old.fingerprint = "old".into();
        old.title = "an old one".into();
        findings.push(old);
        let new: std::collections::HashSet<String> = [findings[0].fingerprint.clone()].into();
        let v = Verdict {
            gate: Ok(()),
            failed: &["sonar: not responding".to_string()],
            new: Some(&new),
        };
        let out = markdown(&scan, &findings, &v);
        assert!(out.contains("### New findings"));
        assert!(!out.contains("an old one"));
        assert!(out.contains("**1 new**"));
        assert!(out.contains("**Incomplete:**"));
    }

    #[test]
    fn html_has_a_clean_state() {
        let (mut scan, _) = fixture();
        scan.counts = Counts::default();
        let out = html(&scan, &[]);
        assert!(out.contains("No findings"));
    }
}
