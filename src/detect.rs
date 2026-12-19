use std::collections::{BTreeMap, BTreeSet};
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
        "sh" | "bash" | "zsh" | "ksh" => "shell",
        "ps1" | "psm1" => "powershell",
        "tf" | "tfvars" => "terraform",
        "yaml" | "yml" => "yaml",
        "sql" => "sql",
        // Below here the engines still scan the files; naming the language is
        // what lets the survey and the dashboard say the repo was understood.
        "dart" => "dart",
        "ex" | "exs" => "elixir",
        "erl" | "hrl" => "erlang",
        "sol" => "solidity",
        "lua" => "lua",
        "pl" | "pm" => "perl",
        "r" => "r",
        "groovy" | "gradle" => "groovy",
        "clj" | "cljs" | "cljc" => "clojure",
        "hs" => "haskell",
        "zig" => "zig",
        "m" | "mm" => "objectivec",
        "vb" => "vbnet",
        "f90" | "f95" | "f03" => "fortran",
        "jl" => "julia",
        "nim" => "nim",
        "cr" => "crystal",
        "vue" => "vue",
        "svelte" => "svelte",
        "tofu" => "opentofu",
        "bicep" => "bicep",
        "json" => "json",
        "toml" => "toml",
        "xml" => "xml",
        "proto" => "protobuf",
        _ => return None,
    })
}

/// Files identified by name rather than extension.
fn language_for_name(name: &str) -> Option<&'static str> {
    Some(match name {
        "dockerfile" | "containerfile" => "dockerfile",
        "makefile" => "make",
        "jenkinsfile" => "groovy",
        "gemfile" | "rakefile" => "ruby",
        "podfile" => "ruby",
        "brewfile" => "ruby",
        _ => {
            // `Dockerfile.prod`, `dockerfile.dev` and the like.
            if name.starts_with("dockerfile.") {
                "dockerfile"
            } else {
                return None;
            }
        }
    })
}

#[derive(Debug, Clone, Default)]
pub struct Survey {
    /// Language to file count, so callers can report the dominant one.
    pub languages: BTreeMap<String, usize>,
    pub files: usize,
    pub has_git: bool,
    /// The repository ships its own Semgrep rules in `.opensast/rules`.
    pub has_custom_rules: bool,
    /// Mobile platforms the tree builds for, by marker file.
    pub mobile: BTreeSet<Mobile>,
}

/// A mobile platform, identified by the files its toolchain requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mobile {
    Android,
    Ios,
    Flutter,
    ReactNative,
}

impl Mobile {
    pub fn as_str(&self) -> &'static str {
        match self {
            Mobile::Android => "android",
            Mobile::Ios => "ios",
            Mobile::Flutter => "flutter",
            Mobile::ReactNative => "react-native",
        }
    }
}

/// The file that gives a mobile platform away. Named files only — an extension
/// is not enough, since Kotlin and Swift are both written off-device too.
fn mobile_marker(name: &str) -> Option<Mobile> {
    Some(match name {
        "androidmanifest.xml" | "gradlew" => Mobile::Android,
        "info.plist" | "podfile" | "project.pbxproj" => Mobile::Ios,
        "pubspec.yaml" | "pubspec.yml" => Mobile::Flutter,
        "metro.config.js" | "react-native.config.js" => Mobile::ReactNative,
        _ => return None,
    })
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
        // Checked directly: the walk below skips hidden directories.
        has_custom_rules: root.join(".opensast").join("rules").is_dir(),
        ..Default::default()
    };
    // No depth cap. The skip list below keeps the walk away from the directories
    // that make a tree deep for no reason, and WalkDir does not follow symlinks,
    // so there is no loop to bound. A cap only ever hid part of a monorepo.
    for entry in WalkDir::new(root)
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
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        let ext = entry
            .path()
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        // Some of the files most worth scanning have no extension at all.
        let lang = language_for_name(&name).or_else(|| language_for(&ext));
        if let Some(lang) = lang {
            *s.languages.entry(lang.to_string()).or_insert(0) += 1;
        }
        if let Some(platform) = mobile_marker(&name) {
            s.mobile.insert(platform);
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

    #[test]
    fn finds_files_below_the_old_depth_cap() {
        let dir = std::env::temp_dir().join(format!("opensast-deep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // Fifteen levels: a monorepo with vendored code gets here easily, and the
        // old max_depth(12) stopped counting before it.
        let deep = (0..15).fold(dir.clone(), |p, i| p.join(format!("l{i}")));
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("buried.py"), "x = 1").unwrap();

        let s = survey(&dir);
        assert_eq!(s.languages.get("python"), Some(&1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn names_the_languages_sonarqube_has_no_profile_for() {
        // These are scanned either way; naming them is how the survey shows the
        // repo was understood rather than silently treated as empty.
        for (ext, lang) in [
            ("dart", "dart"),
            ("ex", "elixir"),
            ("sol", "solidity"),
            ("lua", "lua"),
            ("ps1", "powershell"),
            ("gradle", "groovy"),
            ("vue", "vue"),
            ("bicep", "bicep"),
        ] {
            assert_eq!(language_for(ext), Some(lang), "extension .{ext}");
        }
        assert_eq!(language_for("unknown-extension"), None);
    }

    #[test]
    fn recognises_mobile_projects_by_their_marker_files() {
        assert_eq!(mobile_marker("androidmanifest.xml"), Some(Mobile::Android));
        assert_eq!(mobile_marker("gradlew"), Some(Mobile::Android));
        assert_eq!(mobile_marker("info.plist"), Some(Mobile::Ios));
        assert_eq!(mobile_marker("podfile"), Some(Mobile::Ios));
        assert_eq!(mobile_marker("pubspec.yaml"), Some(Mobile::Flutter));
        assert_eq!(mobile_marker("metro.config.js"), Some(Mobile::ReactNative));
        // A .kt file is not evidence: Kotlin is written for servers too.
        assert_eq!(mobile_marker("main.kt"), None);
    }

    #[test]
    fn surveys_an_android_tree_as_android() {
        let dir = std::env::temp_dir().join(format!("opensast-android-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("app/src/main")).unwrap();
        std::fs::write(dir.join("app/src/main/AndroidManifest.xml"), "<manifest/>").unwrap();
        std::fs::write(dir.join("app/src/main/Main.kt"), "fun main() {}").unwrap();

        let s = survey(&dir);
        assert!(s.mobile.contains(&Mobile::Android));
        assert!(!s.mobile.contains(&Mobile::Ios));
        assert_eq!(s.languages.get("kotlin"), Some(&1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn notices_a_repository_with_its_own_rules() {
        let dir = std::env::temp_dir().join(format!("opensast-rules-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!survey(&dir).has_custom_rules);

        std::fs::create_dir_all(dir.join(".opensast/rules")).unwrap();
        assert!(survey(&dir).has_custom_rules);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn names_files_that_have_no_extension() {
        assert_eq!(language_for_name("dockerfile"), Some("dockerfile"));
        assert_eq!(language_for_name("containerfile"), Some("dockerfile"));
        assert_eq!(language_for_name("dockerfile.prod"), Some("dockerfile"));
        assert_eq!(language_for_name("jenkinsfile"), Some("groovy"));
        assert_eq!(language_for_name("gemfile"), Some("ruby"));
        assert_eq!(language_for_name("readme"), None);
    }
}
