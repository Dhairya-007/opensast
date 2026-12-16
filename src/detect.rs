use std::collections::BTreeMap;
use std::path::Path;
use walkdir::WalkDir;

/// Directories that are never source and would otherwise dominate the counts
/// (and make scans crawl).
const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".nuxt",
    "bin",
    "obj",
    ".gradle",
    ".idea",
    ".mypy_cache",
    "Pods",
    "Library",
    "coverage",
    ".tox",
    "site-packages",
];

fn language_for(ext: &str) -> Option<&'static str> {
    Some(match ext {
        "java" => "java",
        "kt" | "kts" => "kotlin",
        "py" => "python",
        "js" | "jsx" | "mjs" | "cjs" => "javascript",
        "ts" | "tsx" => "typescript",
        "go" => "go",
        "rb" => "ruby",
        "php" => "php",
        "cs" => "csharp",
        "c" | "h" => "c",
        "cc" | "cpp" | "cxx" | "hpp" => "cpp",
        "rs" => "rust",
        "scala" => "scala",
        "swift" => "swift",
        "sh" | "bash" => "shell",
        "tf" => "terraform",
        "yaml" | "yml" => "yaml",
        "sql" => "sql",
        _ => return None,
    })
}

#[derive(Debug, Clone, Default)]
pub struct Survey {
    /// Language to file count, so callers can report the dominant one.
    pub languages: BTreeMap<String, usize>,
    pub files: usize,
    pub has_git: bool,
}

impl Survey {
    /// Languages ordered most files first.
    pub fn ranked(&self) -> Vec<String> {
        let mut v: Vec<_> = self.languages.iter().collect();
        v.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        v.into_iter().map(|(k, _)| k.clone()).collect()
    }
}

/// Walks the tree once and reports which languages are present. Used to skip
/// engines that cannot say anything useful about the code at hand.
pub fn survey(root: &Path) -> Survey {
    let mut s = Survey {
        has_git: root.join(".git").exists(),
        ..Default::default()
    };
    for entry in WalkDir::new(root)
        .max_depth(12)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            if e.depth() == 0 {
                return true;
            }
            if e.file_type().is_dir() && SKIP_DIRS.contains(&name.as_ref()) {
                return false;
            }
            // Hidden files other than the ones we care about are noise.
            !(name.starts_with('.') && e.file_type().is_dir())
        })
        .filter_map(|e| e.ok())
    {
        if !entry.file_type().is_file() {
            continue;
        }
        s.files += 1;
        let ext = entry
            .path()
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if let Some(lang) = language_for(&ext) {
            *s.languages.entry(lang.to_string()).or_insert(0) += 1;
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_languages_and_skips_vendor_dirs() {
        let dir = std::env::temp_dir().join(format!("opensast-detect-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::create_dir_all(dir.join("node_modules")).unwrap();
        std::fs::write(dir.join("src/a.py"), "x = 1").unwrap();
        std::fs::write(dir.join("src/b.py"), "y = 2").unwrap();
        std::fs::write(dir.join("src/c.go"), "package main").unwrap();
        std::fs::write(dir.join("node_modules/d.py"), "ignored").unwrap();

        let s = survey(&dir);
        assert_eq!(s.languages.get("python"), Some(&2));
        assert_eq!(s.languages.get("go"), Some(&1));
        assert_eq!(s.ranked().first().map(String::as_str), Some("python"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
