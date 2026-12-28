//! Asking Claude to explain a finding.
//!
//! Off unless `ANTHROPIC_API_KEY` is set. This is the one part of OpenSAST that
//! sends anything anywhere: the finding and the lines of source it points at
//! leave the machine. For a tool whose whole premise is that analysis happens
//! locally, that has to be a decision someone makes on purpose, never a default.

use anthropic::types::beta::messages::{
    BetaContentBlock, BetaEffortLevel, BetaFallbacksParam, BetaJsonOutputFormat, BetaMessage,
    BetaMessageParam, BetaOutputConfig, BetaStopReason, MessageCreateParams,
};
use anthropic::Client;
use anyhow::{bail, Context, Result};
use serde_json::json;

use crate::model::Finding;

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

/// The beta that routes a refused request to another model instead of failing
/// it. `fallbacks: default` lets the server pick that model by the refusal's
/// category, so there is no model list here to keep current.
const FALLBACK_BETA: &str = "server-side-fallback-2026-07-01";

/// One request, as both modes send it: the system prompt, the finding, low
/// effort (a short judgement does not need deep reasoning, and effort is the
/// honest lever for that rather than quietly choosing a weaker model), and the
/// server-side refusal fallback.
fn request(system: &'static str, f: &Finding) -> MessageCreateParams {
    MessageCreateParams::new(MODEL, [BetaMessageParam::user(prompt_for(f))], 16000)
        .system(system)
        .add_beta(FALLBACK_BETA)
        .fallbacks(BetaFallbacksParam::Default)
}

/// Asks Claude about one finding and returns the prose.
pub async fn explain(client: &Client, f: &Finding) -> Result<String> {
    let params =
        request(SYSTEM, f).output_config(BetaOutputConfig::new().effort(BetaEffortLevel::Low));
    let message = client
        .beta()
        .messages()
        .create(params)
        .await
        .context("calling the Anthropic API")?;
    answer_text(&message)
}

/// The text of a reply, or why there is none.
///
/// A safety classifier can decline, which arrives as a 200 with
/// `stop_reason: refusal`. With the fallback on, a refusal that was rerouted
/// comes back as a `fallback` block: anything before it is the refusing
/// model's, so only what follows it is the answer.
fn answer_text(message: &BetaMessage) -> Result<String> {
    if matches!(message.stop_reason, Some(BetaStopReason::Refusal)) {
        bail!("Claude declined to answer this one; the finding is unchanged.");
    }
    let from = message
        .content
        .iter()
        .rposition(|b| b.kind() == "fallback")
        .map_or(0, |i| i + 1);
    let text: String = message.content[from..]
        .iter()
        .filter_map(|b| match b {
            BetaContentBlock::Text(t) => Some(t.text.as_str()),
            _ => None,
        })
        .collect();
    Ok(text.trim().to_string())
}

/// Builds the client from the key `api_key` found, so the feature stays off
/// unless that key was set on purpose.
pub fn client(key: &str) -> Result<Client> {
    Client::new(key).context("creating the Anthropic client")
}

// ----------------------------------------------------------------- triage --

const TRIAGE_SYSTEM: &str = "\
You are triaging the output of a static analysis tool for the engineer who owns the code. \
For the one finding you are shown, judge whether it is likely to be a real, exploitable \
problem in this code, likely a false positive, or impossible to judge from what you can \
see. Judge from the code and the rule, not from the severity the tool assigned. \
`reason` is one or two plain sentences an engineer can check: name the specific thing in \
the code that decided it. When the snippet is too small to judge, say what you would \
need to see.";

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Deserialize, serde::Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    LikelyReal,
    NeedsContext,
    LikelyFalsePositive,
}

impl Verdict {
    pub fn label(&self) -> &'static str {
        match self {
            Verdict::LikelyReal => "likely real",
            Verdict::NeedsContext => "needs context",
            Verdict::LikelyFalsePositive => "likely false positive",
        }
    }
}

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub struct Triage {
    pub verdict: Verdict,
    pub confidence: String,
    pub reason: String,
}

/// What a triage reply must be. Strict, so a reply that is not this shape is
/// an error rather than a guess.
fn triage_schema() -> serde_json::Value {
    json!({
        "type": "object",
        "properties": {
            "verdict": { "type": "string", "enum": ["likely_real", "needs_context", "likely_false_positive"] },
            "confidence": { "type": "string", "enum": ["low", "medium", "high"] },
            "reason": { "type": "string" }
        },
        "required": ["verdict", "confidence", "reason"],
        "additionalProperties": false
    })
}

/// Asks for a structured verdict on one finding.
pub async fn triage(client: &Client, f: &Finding) -> Result<Triage> {
    let params = request(TRIAGE_SYSTEM, f).output_config(
        BetaOutputConfig::new()
            .effort(BetaEffortLevel::Low)
            .format(BetaJsonOutputFormat::new(triage_schema())),
    );
    let message = client
        .beta()
        .messages()
        .create(params)
        .await
        .context("calling the Anthropic API")?;
    let text = answer_text(&message)?;
    serde_json::from_str(&text)
        .with_context(|| format!("the verdict was not the expected shape: {text}"))
}

/// Triage several findings, `parallel` at a time. A finding whose request
/// fails is reported with its error rather than dropped, so the list always
/// accounts for every finding that was sent.
pub async fn triage_all(
    client: &Client,
    findings: Vec<Finding>,
    parallel: usize,
) -> Vec<(Finding, std::result::Result<Triage, String>)> {
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(parallel.max(1)));
    let mut set = tokio::task::JoinSet::new();
    for (i, f) in findings.into_iter().enumerate() {
        let (client, slots) = (client.clone(), slots.clone());
        set.spawn(async move {
            let _permit = slots.acquire_owned().await;
            let r = triage(&client, &f).await.map_err(|e| format!("{e:#}"));
            (i, f, r)
        });
    }
    let mut out = vec![];
    while let Some(done) = set.join_next().await {
        if let Ok(row) = done {
            out.push(row);
        }
    }
    out.sort_by_key(|(i, _, _)| *i);
    let mut rows: Vec<_> = out.into_iter().map(|(_, f, r)| (f, r)).collect();
    rank(&mut rows);
    rows
}

/// Likely real first, worst first within each verdict; failures last.
pub fn rank(rows: &mut [(Finding, std::result::Result<Triage, String>)]) {
    rows.sort_by(|(fa, ra), (fb, rb)| {
        let key = |r: &std::result::Result<Triage, String>| match r {
            Ok(t) => t.verdict as u8,
            Err(_) => u8::MAX,
        };
        key(ra).cmp(&key(rb)).then(fb.severity.cmp(&fa.severity))
    });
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
    fn a_verdict_reads_from_the_structured_reply() {
        let t: Triage = serde_json::from_str(
            r#"{"verdict":"likely_false_positive","confidence":"high","reason":"q is a constant."}"#,
        )
        .unwrap();
        assert_eq!(t.verdict, Verdict::LikelyFalsePositive);
        assert!(serde_json::from_str::<Triage>(
            r#"{"verdict":"maybe","confidence":"high","reason":""}"#
        )
        .is_err());
    }

    #[test]
    fn the_schema_admits_nothing_but_the_three_fields() {
        let s = triage_schema();
        assert_eq!(s["additionalProperties"], false);
        assert_eq!(s["required"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn likely_real_comes_first_and_failures_last() {
        let mk = |sev, v: Option<Verdict>| {
            let mut f = finding();
            f.severity = sev;
            let r = match v {
                Some(verdict) => Ok(Triage {
                    verdict,
                    confidence: "high".into(),
                    reason: String::new(),
                }),
                None => Err("timed out".to_string()),
            };
            (f, r)
        };
        let mut rows = vec![
            mk(Severity::Critical, Some(Verdict::LikelyFalsePositive)),
            mk(Severity::Medium, None),
            mk(Severity::Low, Some(Verdict::LikelyReal)),
            mk(Severity::High, Some(Verdict::LikelyReal)),
            mk(Severity::High, Some(Verdict::NeedsContext)),
        ];
        rank(&mut rows);
        let order: Vec<_> = rows
            .iter()
            .map(|(f, r)| (f.severity, r.as_ref().ok().map(|t| t.verdict)))
            .collect();
        assert_eq!(
            order,
            vec![
                (Severity::High, Some(Verdict::LikelyReal)),
                (Severity::Low, Some(Verdict::LikelyReal)),
                (Severity::High, Some(Verdict::NeedsContext)),
                (Severity::Critical, Some(Verdict::LikelyFalsePositive)),
                (Severity::Medium, None),
            ]
        );
    }

    #[test]
    fn an_empty_key_counts_as_no_key() {
        // The feature must be off, not broken, when the variable is set to "".
        std::env::set_var("ANTHROPIC_API_KEY", "   ");
        assert!(api_key().is_none());
        std::env::remove_var("ANTHROPIC_API_KEY");
    }
}
