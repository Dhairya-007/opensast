//! Reading source files for the code viewer.
//!
//! Every path here arrives from the browser, so this module exists to make one
//! guarantee: a request can only ever read a file inside the scanned directory.
//! Both components are canonicalized before comparison, which defeats `../`
//! traversal and symlinks that point outside the tree — checking the string
//! before resolving it would not.

use anyhow::{bail, Context, Result};
use std::path::{Component, Path, PathBuf};

/// Refuse anything larger; a minified bundle is not worth sending to a browser
/// and a huge file is how this endpoint would become a memory problem.
const MAX_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug)]
pub struct SourceFile {
    pub path: String,
    pub lines: Vec<String>,
    pub truncated: bool,
}

/// Resolves `relative` inside `root`, refusing anything that escapes it.
pub fn resolve(root: &Path, relative: &str) -> Result<PathBuf> {
    let rel = Path::new(relative.trim_start_matches('/'));

    // Reject the obvious cases before touching the filesystem, so a traversal
    // attempt cannot even probe for which paths exist.
    for c in rel.components() {
        match c {
            Component::Normal(_) => {}
            Component::CurDir => {}
            Component::ParentDir => bail!("path escapes the scanned directory"),
            Component::RootDir | Component::Prefix(_) => {
                bail!("only paths relative to the scanned directory are allowed")
            }
        }
    }

    let root = root.canonicalize().with_context(|| {
        format!(
            "the scanned directory {} is no longer readable",
            root.display()
        )
    })?;
    let candidate = root.join(rel);
    let resolved = candidate
        .canonicalize()
        .map_err(|_| anyhow::anyhow!("no such file in this project: {relative}"))?;

    // The real check: after resolving symlinks, is it still inside the root?
    if !resolved.starts_with(&root) {
        bail!("path escapes the scanned directory");
    }
    Ok(resolved)
}

/// Reads a file for display. Returns its lines, so the viewer can number them
/// and mark the one a finding points at.
pub fn read(root: &Path, relative: &str) -> Result<SourceFile> {
    let resolved = resolve(root, relative)?;

    let meta = std::fs::metadata(&resolved)?;
    if !meta.is_file() {
        bail!("{relative} is not a file");
    }
    if meta.len() > MAX_BYTES {
        bail!(
            "{relative} is {} MB; too large to display",
            meta.len() / 1_048_576
        );
    }

    let bytes = std::fs::read(&resolved)?;
    // A NUL byte in the first block is the usual sign of a binary file; sending
    // one to the browser produces noise, not a code view.
    if bytes.iter().take(8000).any(|b| *b == 0) {
        bail!("{relative} looks like a binary file");
    }

    let text = String::from_utf8_lossy(&bytes);
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    let truncated = lines.len() > 6000;
    if truncated {
        lines.truncate(6000);
    }

    Ok(SourceFile {
        path: relative.trim_start_matches('/').to_string(),
        lines,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("opensast-src-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("app")).unwrap();
        std::fs::write(dir.join("app/views.py"), "one\ntwo\nthree\n").unwrap();
        std::fs::write(dir.join("binary.dat"), [0x00, 0x01, 0x02]).unwrap();
        dir.canonicalize().unwrap()
    }

    #[test]
    fn reads_a_file_inside_the_root() {
        let root = fixture("reads_a_file_inside_the_root");
        let f = read(&root, "app/views.py").unwrap();
        assert_eq!(f.lines, vec!["one", "two", "three"]);
        assert_eq!(f.path, "app/views.py");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn refuses_traversal_out_of_the_root() {
        let root = fixture("refuses_traversal_out_of_the_root");
        for bad in [
            "../../../etc/passwd",
            "app/../../etc/passwd",
            "/etc/passwd",
            "..",
        ] {
            assert!(read(&root, bad).is_err(), "should refuse {bad}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn refuses_a_symlink_pointing_outside() {
        let root = fixture("refuses_a_symlink_pointing_outside");
        #[cfg(unix)]
        {
            // A path that is inside the root by name but resolves outside it is
            // exactly what a string-only check would miss.
            let link = root.join("escape");
            let _ = std::os::unix::fs::symlink("/etc", &link);
            if link.exists() {
                assert!(read(&root, "escape/passwd").is_err());
            }
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn refuses_binary_files() {
        let root = fixture("refuses_binary_files");
        let err = read(&root, "binary.dat").unwrap_err().to_string();
        assert!(err.contains("binary"), "got: {err}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_file_is_a_clear_error() {
        let root = fixture("missing_file_is_a_clear_error");
        let err = read(&root, "app/nope.py").unwrap_err().to_string();
        assert!(err.contains("no such file"), "got: {err}");
        let _ = std::fs::remove_dir_all(&root);
    }
}
