//! The pre-commit check.
//!
//! A full scan takes minutes and nobody will tolerate that on every commit, so
//! this is a deliberately narrow check: only the files being committed, only the
//! fast engines, and it blocks only on what is unambiguous.
//!
//! It reads **staged content**, not the working tree. Those differ whenever
//! someone stages a fix and then keeps editing, and it is the staged version
//! that is about to enter history.

use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use tokio::process::Command;

use crate::config::Config;
use crate::detect::Survey;
use crate::engines::{self, Engine, Gitleaks, Semgrep};
use crate::model::{Finding, Severity};

/// Files staged for commit: added, copied, modified or renamed. Deletions are
/// excluded — there is nothing left to scan.
pub async fn staged_files(repo: &Path) -> Result<Vec<String>> {
    let out = Command::new("git")
        .args([
            "diff",
            "--cached",
            "--name-only",
            "--diff-filter=ACMR",
            "-z",
        ])
        .current_dir(repo)
        .output()
        .await
        .context("running `git diff --cached`")?;
    if !out.status.success() {
        bail!(
            "git could not list staged files: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .split('\0')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect())
}

/// Materializes staged content into `dest`, preserving relative paths so that
/// reported findings point at paths the developer recognizes.
async fn export_staged(repo: &Path, files: &[String], dest: &Path) -> Result<usize> {
    let mut written = 0;
    for file in files {
        let out = Command::new("git")
            .arg("show")
            .arg(format!(":{file}"))
            .current_dir(repo)
            .output()
            .await?;
        if !out.status.success() {
            // A submodule or symlink has no blob to show; skipping is correct.
            continue;
        }
        let target = dest.join(file);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&target, &out.stdout)?;
        written += 1;
    }
    Ok(written)
}

pub struct Outcome {
    pub findings: Vec<Finding>,
    pub files_checked: usize,
    pub blocking: Vec<Finding>,
}

/// Runs the staged-content check. `threshold` is the severity at which a commit
/// is blocked.
pub async fn check(
    cfg: &Config,
    repo: &Path,
    threshold: Severity,
    include_semgrep: bool,
    log: impl Fn(&str),
) -> Result<Outcome> {
    let files = staged_files(repo).await?;
    if files.is_empty() {
        return Ok(Outcome {
            findings: vec![],
            files_checked: 0,
            blocking: vec![],
        });
    }

    let work = std::env::temp_dir().join(format!("opensast-precommit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    let src = work.join("src");
    let out_dir = work.join("out");
    std::fs::create_dir_all(&src)?;
    std::fs::create_dir_all(&out_dir)?;

    let written = export_staged(repo, &files, &src).await?;
    log(&format!("checking {written} staged file(s)"));

    // The exported tree has no .git, so gitleaks correctly checks content only.
    let survey = Survey::default();

    let mut selected: Vec<Box<dyn Engine>> = vec![Box::new(Gitleaks)];
    if include_semgrep {
        selected.push(Box::new(Semgrep));
    }

    let mut findings = vec![];
    for e in selected {
        match engines::run(e.as_ref(), cfg, &src, &out_dir, &survey).await {
            Ok((found, _)) => findings.extend(found),
            Err(err) => {
                // A broken hook must not become a reason to bypass it, but it
                // also must not block work on a tooling fault. Warn loudly.
                log(&format!(
                    "warning: {} could not run ({err}); it did not check anything",
                    e.id().as_str()
                ));
            }
        }
    }

    let _ = std::fs::remove_dir_all(&work);

    let blocking: Vec<Finding> = findings
        .iter()
        .filter(|f| f.severity >= threshold)
        .cloned()
        .collect();

    Ok(Outcome {
        findings,
        files_checked: written,
        blocking,
    })
}

/// The hook script, with `@BIN@` replaced by the absolute path of the binary
/// that installed it.
///
/// This fails **closed**: if the binary is gone, the commit is refused rather
/// than silently unchecked. Hooks live in `.git/hooks`, which is per-clone and
/// never shared, so whoever has this hook installed it deliberately — silently
/// doing nothing would be the worst outcome, since it looks exactly like a pass.
/// The bypass is one documented flag away.
const HOOK_TEMPLATE: &str = r#"#!/bin/sh
# Installed by `opensast hook install`.
#
# Checks staged content for secrets before it enters history. A committed secret
# is exposed even if a later commit removes it, so this runs here and not in CI.
#
# Skip once:  git commit --no-verify
# Remove:     opensast hook uninstall

OPENSAST="@BIN@"

if [ ! -x "$OPENSAST" ]; then
  # Fall back to PATH, in case the binary moved or was installed system-wide.
  OPENSAST="$(command -v opensast 2>/dev/null)"
fi

if [ -z "$OPENSAST" ] || [ ! -x "$OPENSAST" ]; then
  echo "opensast: the security hook is installed but the binary is missing." >&2
  echo "  expected: @BIN@" >&2
  echo "  Reinstall OpenSAST, or remove the hook with: opensast hook uninstall" >&2
  echo "  To commit without the check once: git commit --no-verify" >&2
  exit 1
fi

exec "$OPENSAST" precommit
"#;

/// The hook script with the current executable's path baked in.
pub fn hook_script() -> String {
    let bin = std::env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok())
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "opensast".to_string());
    HOOK_TEMPLATE.replace("@BIN@", &bin)
}

pub fn hook_path(repo: &Path) -> Result<PathBuf> {
    let git_dir = repo.join(".git");
    if !git_dir.exists() {
        bail!("{} is not a git repository", repo.display());
    }
    // A worktree's .git is a file pointing elsewhere.
    if git_dir.is_file() {
        let text = std::fs::read_to_string(&git_dir)?;
        let real = text
            .lines()
            .find_map(|l| l.strip_prefix("gitdir: "))
            .context("could not parse the .git file")?;
        return Ok(PathBuf::from(real.trim()).join("hooks").join("pre-commit"));
    }
    Ok(git_dir.join("hooks").join("pre-commit"))
}

pub fn install(repo: &Path, force: bool) -> Result<PathBuf> {
    let path = hook_path(repo)?;
    if path.exists() && !force {
        let existing = std::fs::read_to_string(&path).unwrap_or_default();
        if existing.contains("opensast") {
            return Ok(path);
        }
        bail!(
            "{} already exists and was not installed by OpenSAST. Inspect it, then re-run with \
             --force to replace it, or call `opensast precommit` from your own hook.",
            path.display()
        );
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&path, hook_script())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(path)
}

pub fn uninstall(repo: &Path) -> Result<bool> {
    let path = hook_path(repo)?;
    if !path.exists() {
        return Ok(false);
    }
    // Never delete someone else's hook.
    let existing = std::fs::read_to_string(&path).unwrap_or_default();
    if !existing.contains("opensast") {
        bail!(
            "{} was not installed by OpenSAST; leaving it alone",
            path.display()
        );
    }
    std::fs::remove_file(&path)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hook_fails_closed_when_the_binary_is_missing() {
        let script = hook_script();
        assert!(script.starts_with("#!/bin/sh"));
        // A security check that silently does nothing is indistinguishable from
        // a pass, which is the one outcome that must not happen.
        assert!(script.contains("exit 1"));
        assert!(!script.contains("exit 0"));
        // It still falls back to PATH before giving up.
        assert!(script.contains("command -v opensast"));
    }

    #[test]
    fn hook_bakes_in_an_absolute_binary_path() {
        let script = hook_script();
        assert!(
            !script.contains("@BIN@"),
            "template placeholder was not substituted"
        );
        assert!(script.contains("OPENSAST="));
    }

    #[test]
    fn hook_documents_the_escape_hatch() {
        assert!(hook_script().contains("--no-verify"));
    }

    #[test]
    fn rejects_a_non_repository() {
        let dir = std::env::temp_dir().join("opensast-not-a-repo");
        std::fs::create_dir_all(&dir).unwrap();
        assert!(hook_path(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
