//! Asking Claude to explain a finding.
//!
//! Off unless `ANTHROPIC_API_KEY` is set. This is the one part of OpenSAST that
//! sends anything anywhere: the finding and the lines of source it points at
//! leave the machine. For a tool whose whole premise is that analysis happens
//! locally, that has to be a decision someone makes on purpose, never a default.

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

use crate::model::Finding;

const ENDPOINT: &str = "https://api.anthropic.com/v1/messages";
const API_VERSION: &str = "2026-10-21";

/// Claude Opus 5.5. Explaining a finding is a short task, so it runs at low
/// effort rather than on a smaller model: the judgement is the whole value.
const MODEL: &str = "claude-opus-5-5";

const SYSTEM: &str = "\
You are reviewing the output of a static analysis tool for the engineer who owns the code.

Answer in three short sections, with these exact headings:

## What it means
## Whether it is likely to be real
## How to fix it

Be concrete and specific to the code you are shown. Say plainly when a finding looks like a \
false positive and why. Do not pad, do not restate the finding, and do not hedge every \
sentence. If the snippet is too small to judge, say what else you would need to see.";

/// Reads the key from the environment. `None` means the feature is off.
pub fn api_key() -> Option<String> {
    std::env::var("ANTHROPIC_API_KEY")
        .ok()
        .filter(|k| !k.trim().is_empty())
}

/// What gets sent. Built explicitly so it is reviewable, rather than
/// serializing a Finding and hoping it holds nothing it should not.
fn prompt_for(f: &Finding) -> String {
    let mut s = String::new();
    s.push_str(&format!("Engine: {}\n", f.engine.as_str()));
    s.push_str(&format!("Rule: {}\n", f.rule_id));
    s.push_str(&format!("Severity: {}\n", f.severity.as_str()));
    s.push_str(&format!("Location: {}:{}\n", f.file, f.line));
    s.push_str(&format!("Title: {}\n", f.title));
    if !f.description.is_empty() {
        s.push_str(&format!("Description: {}\n", f.description.trim()));
    }
    if !f.cwe.is_empty() {
        s.push_str(&format!("CWE: {}\n", f.cwe.join(", ")));
    }
    match &f.snippet {
        Some(code) if !code.trim().is_empty() => {
            s.push_str(&format!(
                "\nThe code it points at:\n```\n{}\n```\n",
                code.trim_end()
            ));
        }
        _ => s.push_str("\nNo source snippet was captured for this finding.\n"),
    }
    s
}

/// Asks Claude about one finding and returns the prose.
pub async fn explain(key: &str, f: &Finding) -> Result<String> {
    let body = json!({
        "model": MODEL,
        "max_tokens": 16000,
        // A short explanation does not need deep reasoning, and effort is the
        // honest lever for that rather than quietly choosing a weaker model.
        "output_config": { "effort": "low" },
        "system": SYSTEM,
        "messages": [{ "role": "user", "content": prompt_for(f) }],
    });

    let response = reqwest::Client::new()
        .post(ENDPOINT)
        .header("x-api-key", key)
        .header("anthropic-version", API_VERSION)
        .header("content-type", "application/json")
        .json(&body)
        .send()
        .await
        .context("calling the Anthropic API")?;

    let status = response.status();
    let payload: Value = response
        .json()
        .await
        .context("reading the Anthropic API response")?;

    if !status.is_success() {
        let message = payload["error"]["message"]
            .as_str()
            .unwrap_or("no message")
            .to_string();
        bail!("Anthropic API returned {status}: {message}");
    }

    // A safety classifier can decline, which arrives as a 200.
    if payload["stop_reason"].as_str() == Some("refusal") {
        bail!("Claude declined to answer this one; the finding is unchanged.");
    }

    Ok(text_of(&payload))
}

/// Joins the text blocks of a response, ignoring any other block type.
fn text_of(payload: &Value) -> String {
    payload["content"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|b| b["type"] == "text")
        .filter_map(|b| b["text"].as_str())
        .collect::<Vec<_>>()
        .join("")
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Category, EngineId, Severity};

    fn finding() -> Finding {
        Finding {
            fingerprint: "abc123".into(),
            engine: EngineId::Semgrep,
            also_reported_by: vec![],
            rule_id: "python.lang.security.audit.eval-detected".into(),
            title: "eval() on user input".into(),
            description: "Evaluating a request parameter.".into(),
            severity: Severity::High,
            file: "app.py".into(),
            line: 2,
            end_line: None,
            cwe: vec!["CWE-95".into()],
            owasp: vec![],
            remediation: None,
            snippet: None,
            reference: None,
            suppressed: false,
            category: Category::Code,
            deep_link: None,
            package: None,
        }
    }

    #[test]
    fn the_prompt_carries_what_is_needed_to_judge_a_finding() {
        let p = prompt_for(&finding());
        assert!(p.contains("semgrep"));
        assert!(p.contains("app.py:2"));
        assert!(p.contains("CWE-95"));
        // Says so plainly rather than leaving the model to guess.
        assert!(p.contains("No source snippet"));
    }

    #[test]
    fn a_snippet_is_fenced_so_the_model_can_tell_code_from_prose() {
        let mut f = finding();
        f.snippet = Some("return eval(request.args['q'])".into());
        let p = prompt_for(&f);
        assert!(p.contains("```"));
        assert!(p.contains("return eval("));
    }

    #[test]
    fn reads_only_the_text_blocks_of_a_response() {
        let payload = json!({
            "content": [
                {"type": "thinking", "thinking": ""},
                {"type": "text", "text": "## What it means\nIt is real."}
            ]
        });
        assert_eq!(text_of(&payload), "## What it means\nIt is real.");
    }

    #[test]
    fn an_empty_key_counts_as_no_key() {
        // The feature must be off, not broken, when the variable is set to "".
        std::env::set_var("ANTHROPIC_API_KEY", "   ");
        assert!(api_key().is_none());
        std::env::remove_var("ANTHROPIC_API_KEY");
    }
}
