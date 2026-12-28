//! Scanning a built container image, and tying what is in it back to the
//! Dockerfile that put it there.
//!
//! A source scan sees `requirements.txt`; it does not see the OS packages a
//! base image brings, which is where most of an image's CVEs live. The image
//! is exported with `docker save` on the host and only the tarball is handed
//! to Trivy: mounting the Docker socket into an analyzer would give it control
//! of the host's daemon, which is root-equivalent.

use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::path::Path;

use crate::config::Config;
use crate::docker::{self, ContainerRun};
use crate::engines::Engine;
use crate::model::{fingerprint_of, Finding};

/// Rejects anything `docker` could read as something other than an image
/// reference. The reference reaches argv, never a shell, but `-v…` or
/// `--output=…` in that position is still an option to docker.
pub fn validate_ref(r: &str) -> Result<()> {
    let ok = !r.is_empty()
        && !r.starts_with('-')
        && r.len() <= 512
        && r.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | ':' | '@' | '-'));
    if !ok {
        bail!("{r:?} is not an image reference (expected something like app:1.2 or ghcr.io/org/app@sha256:…)");
    }
    Ok(())
}

/// Package managers whose arguments name packages.
const INSTALLERS: &[&str] = &[
    "apt-get install",
    "apt install",
    "apk add",
    "yum install",
    "dnf install",
    "microdnf install",
    "zypper install",
    "pip install",
    "pip3 install",
    "npm install",
    "npm i ",
    "yarn add",
    "gem install",
];

/// Words in an install command that are not packages.
const NOT_PACKAGES: &[&str] = &[
    "run", "sudo", "apt-get", "apt", "install", "apk", "add", "yum", "dnf", "microdnf", "zypper",
    "pip", "pip3", "python", "python3", "npm", "i", "yarn", "gem", "update", "upgrade", "clean",
    "all", "rm", "&&", "||",
];

/// Trivy's `Type` for operating-system package results.
const OS_TYPES: &[&str] = &[
    "alpine",
    "debian",
    "ubuntu",
    "redhat",
    "centos",
    "rocky",
    "alma",
    "amazon",
    "oracle",
    "photon",
    "suse",
    "opensuse",
    "sles",
    "wolfi",
    "chainguard",
    "mariner",
    "azurelinux",
    "cbl-mariner",
    "bottlerocket",
    "fedora",
];

/// What a Dockerfile says about where packages came from.
#[derive(Debug, Default)]
pub struct Dockerfile {
    /// As it should appear in findings: relative to the scanned tree.
    pub path: String,
    lines: Vec<String>,
    /// The final stage's `FROM`: (line, image). That stage is what ships.
    from: Option<(u32, String)>,
    /// Package name, lowercased, to the first line that installs it by name.
    installs: HashMap<String, u32>,
}

impl Dockerfile {
    pub fn parse(path: &str, text: &str) -> Dockerfile {
        let lines: Vec<String> = text.lines().map(String::from).collect();
        let mut df = Dockerfile {
            path: path.to_string(),
            ..Default::default()
        };
        // Group physical lines into instructions, following `\` continuations.
        let mut i = 0;
        while i < lines.len() {
            let start = i;
            while i < lines.len() && lines[i].trim_end().ends_with('\\') {
                i += 1;
            }
            let end = i.min(lines.len() - 1);
            i += 1;
            let first = lines[start].trim_start();
            if first.starts_with('#') || first.is_empty() {
                continue;
            }
            let keyword = first
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_uppercase();
            match keyword.as_str() {
                "FROM" => {
                    let image = first
                        .split_whitespace()
                        .skip(1)
                        .find(|t| !t.starts_with("--"))
                        .unwrap_or("")
                        .to_string();
                    df.from = Some((start as u32 + 1, image));
                }
                "RUN" => {
                    let joined = lines[start..=end].join(" ").to_ascii_lowercase();
                    if !INSTALLERS.iter().any(|k| joined.contains(k)) {
                        continue;
                    }
                    for (n, line) in lines.iter().enumerate().take(end + 1).skip(start) {
                        for token in line.split_whitespace() {
                            let t = token
                                .trim_matches(|c| matches!(c, '\\' | '"' | '\'' | ';' | '&' | '|'));
                            if t.is_empty()
                                || t.starts_with('-')
                                || t.contains('/') && !t.contains('@')
                            {
                                continue;
                            }
                            // `django==2.2`, `curl=8.1-r0`, `left-pad@1.3`, `pkg>=1`.
                            let name = t.split(['=', '<', '>', '~', '!']).next().unwrap_or(t);
                            let name = match name.rfind('@') {
                                Some(at) if at > 0 => &name[..at],
                                _ => name,
                            };
                            if name.is_empty()
                                || NOT_PACKAGES.contains(&name.to_ascii_lowercase().as_str())
                            {
                                continue;
                            }
                            df.installs
                                .entry(name.to_ascii_lowercase())
                                .or_insert(n as u32 + 1);
                        }
                    }
                }
                _ => {}
            }
        }
        df.lines = lines;
        df
    }

    fn line_text(&self, n: u32) -> Option<String> {
        self.lines.get(n as usize - 1).map(|l| l.trim().to_string())
    }
}

/// Exports `reference`, scans the tarball, and returns its findings. Pulls
/// the image first when it is not already local.
pub async fn scan(
    cfg: &Config,
    reference: &str,
    out_dir: &Path,
    dockerfile: Option<&Dockerfile>,
) -> Result<Vec<Finding>> {
    validate_ref(reference)?;
    let present = docker::docker(&["image".into(), "inspect".into(), reference.into()])
        .await?
        .ok();
    if !present {
        docker::pull(reference)
            .await
            .with_context(|| format!("{reference} is not local and could not be pulled"))?;
    }
    crate::docker::analyzer_writable(out_dir)?;
    let tar = out_dir.join("image.tar");
    let saved = docker::docker(&[
        "save".into(),
        "--output".into(),
        tar.display().to_string(),
        reference.into(),
    ])
    .await?;
    if !saved.ok() {
        bail!("docker save {reference} failed: {}", saved.stderr.trim());
    }

    let mut args: Vec<String> = vec![
        "image".into(),
        "--input".into(),
        "/out/image.tar".into(),
        "--scanners".into(),
        "vuln".into(),
        "--format".into(),
        "json".into(),
        "--output".into(),
        "/out/trivy-image.json".into(),
        "--quiet".into(),
        "--exit-code".into(),
        "0".into(),
    ];
    // Offline, the database comes from the prepared copy and nothing is fetched.
    let (network, cache, mounts) = match &cfg.offline {
        Some(off) => {
            for (k, f) in crate::offline::trivy_flags().into_iter().enumerate() {
                args.insert(1 + k, f);
            }
            (
                None,
                format!("{}/trivy", crate::offline::MOUNT),
                vec![(
                    off.join("trivy"),
                    format!("{}/trivy", crate::offline::MOUNT),
                )],
            )
        }
        // Needs to fetch its vulnerability database.
        None => (Some("bridge"), "/out/.trivy-cache".to_string(), vec![]),
    };
    if cfg.offline.is_none() {
        docker::pull(&cfg.images.trivy).await?;
    }
    let out = docker::run_scanner(ContainerRun {
        image: &cfg.images.trivy,
        // The analyzer sees the tarball and nothing of the source tree.
        source: out_dir,
        out_dir,
        args,
        network,
        env: vec![("TRIVY_CACHE_DIR".into(), cache)],
        secret_env: vec![],
        mounts,
    })
    .await?;
    // The tarball is the size of the image; it has served its purpose.
    let _ = std::fs::remove_file(&tar);
    if out.status != 0 {
        bail!(
            "trivy image exited with {}: {}",
            out.status,
            out.stderr.trim()
        );
    }
    let raw = std::fs::read_to_string(out_dir.join("trivy-image.json"))
        .context("trivy produced no image report")?;
    parse(reference, &raw, dockerfile)
}

/// Trivy's image report, made into findings that point at the Dockerfile
/// wherever the Dockerfile can say where a package came from.
pub fn parse(reference: &str, raw: &str, dockerfile: Option<&Dockerfile>) -> Result<Vec<Finding>> {
    let mut found = crate::engines::Trivy.parse(raw)?;
    // Trivy's image targets are not paths in the tree: `app:1 (alpine 3.18.6)`
    // for OS packages, `Python` for language packages. Say which image.
    let v: serde_json::Value = serde_json::from_str(raw)?;
    let mut paths: HashMap<(String, String), String> = HashMap::new();
    for res in v["Results"].as_array().into_iter().flatten() {
        for vuln in res["Vulnerabilities"].as_array().into_iter().flatten() {
            if let (Some(id), Some(pkg), Some(path)) = (
                vuln["VulnerabilityID"].as_str(),
                vuln["PkgName"].as_str(),
                vuln["PkgPath"].as_str(),
            ) {
                paths.insert((id.into(), pkg.into()), path.into());
            }
        }
    }

    for f in &mut found {
        let Some(pkg) = f.package.clone() else {
            continue;
        };
        let pkg_path = paths
            .get(&(f.rule_id.clone(), pkg.name.clone()))
            .cloned()
            .unwrap_or_default();
        let is_os = OS_TYPES.contains(&pkg.ecosystem.to_ascii_lowercase().as_str());
        f.description = if f.description.is_empty() {
            format!("In image {reference}.")
        } else {
            format!("{} (in image {reference})", f.description)
        };
        let advice = f.remediation.take().unwrap_or_default();

        let named = dockerfile.and_then(|d| {
            d.installs
                .get(&pkg.name.to_ascii_lowercase())
                .map(|n| (d, *n))
        });
        let base = dockerfile.and_then(|d| d.from.as_ref().map(|(n, img)| (d, *n, img.clone())));
        match (named, base) {
            (Some((d, n)), _) => {
                f.file = d.path.clone();
                f.line = n;
                f.snippet = d.line_text(n);
                f.remediation = Some(format!("{advice} Installed by name at {}:{n}.", d.path));
            }
            (None, Some((d, n, img))) if is_os => {
                f.file = d.path.clone();
                f.line = n;
                f.snippet = d.line_text(n);
                f.remediation = Some(format!(
                    "{advice} Not installed by name in {}, so it most likely comes with the \
                     base image `{img}` (line {n}), or as a dependency of a package installed \
                     there. Rebuilding on a newer base usually fixes it.",
                    d.path
                ));
            }
            _ => {
                f.file = if pkg_path.is_empty() {
                    format!("image:{reference}")
                } else {
                    format!("image:{reference}/{pkg_path}")
                };
                f.line = 0;
                f.remediation = Some(advice);
            }
        }
        // Identity is the package and the advisory, not the tag: the next
        // build is `app:1.3` and the same unfixed CVE is not new. The package
        // must be in it, since busybox and busybox-binsh share every CVE.
        f.fingerprint = fingerprint_of(&["image", &pkg.name, &pkg_path, &f.rule_id]);
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Category, Severity};

    /// From `trivy image --format json` (Trivy 0.69.3) on python:3.8-alpine3.18,
    /// trimmed to two advisories per result; field values are as Trivy wrote them.
    const IMAGE: &str = r#"{"SchemaVersion": 2, "ArtifactName": "python:3.8-alpine3.18", "ArtifactType": "container_image", "Results": [{"Target": "python:3.8-alpine3.18 (alpine 3.18.6)", "Class": "os-pkgs", "Type": "alpine", "Vulnerabilities": [{"VulnerabilityID": "CVE-2023-42363", "PkgName": "busybox", "InstalledVersion": "1.36.1-r5", "FixedVersion": "1.36.1-r7", "Status": "fixed", "Severity": "MEDIUM", "Title": "busybox: use-after-free in awk", "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2023-42363", "CweIDs": ["CWE-416"]}, {"VulnerabilityID": "CVE-2023-42363", "PkgName": "busybox-binsh", "InstalledVersion": "1.36.1-r5", "FixedVersion": "1.36.1-r7", "Status": "fixed", "Severity": "MEDIUM", "Title": "busybox: use-after-free in awk", "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2023-42363", "CweIDs": ["CWE-416"]}]}, {"Target": "Python", "Class": "lang-pkgs", "Type": "python-pkg", "Vulnerabilities": [{"VulnerabilityID": "CVE-2023-5752", "PkgName": "pip", "PkgPath": "usr/local/lib/python3.8/site-packages/pip-23.0.1.dist-info/METADATA", "InstalledVersion": "23.0.1", "FixedVersion": "23.3", "Status": "fixed", "Severity": "MEDIUM", "Title": "pip: Mercurial configuration injectable in repo revision when installing via pip", "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2023-5752", "CweIDs": ["CWE-77"]}, {"VulnerabilityID": "CVE-2022-40897", "PkgName": "setuptools", "PkgPath": "usr/local/lib/python3.8/site-packages/setuptools-57.5.0.dist-info/METADATA", "InstalledVersion": "57.5.0", "FixedVersion": "65.5.1", "Status": "fixed", "Severity": "HIGH", "Title": "pypa-setuptools: Regular Expression Denial of Service (ReDoS) in package_index.py", "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2022-40897", "CweIDs": ["CWE-1333"]}]}]}"#;

    const DOCKERFILE: &str = "\
# syntax=docker/dockerfile:1
FROM --platform=linux/amd64 python:3.8-alpine3.18 AS base
RUN apk add --no-cache \\
      curl \\
      busybox=1.36.1-r5
COPY . /app
RUN pip install --no-cache-dir 'setuptools==57.5.0' django==2.2.0
CMD [\"python\", \"app.py\"]
";

    #[test]
    fn refs_that_docker_would_read_as_options_are_refused() {
        for bad in [
            "",
            "-v/:/host",
            "--output=/etc/passwd",
            "app latest",
            "app;rm",
            "a\nb",
        ] {
            assert!(validate_ref(bad).is_err(), "{bad:?}");
        }
        for good in [
            "app:1.2",
            "ghcr.io/org/app@sha256:abc123",
            "localhost:5000/x/y:z",
        ] {
            assert!(validate_ref(good).is_ok(), "{good:?}");
        }
    }

    #[test]
    fn the_dockerfile_says_where_packages_came_from() {
        let d = Dockerfile::parse("Dockerfile", DOCKERFILE);
        assert_eq!(d.from, Some((2, "python:3.8-alpine3.18".into())));
        assert_eq!(d.installs.get("curl"), Some(&4));
        assert_eq!(d.installs.get("busybox"), Some(&5));
        assert_eq!(d.installs.get("setuptools"), Some(&7));
        assert_eq!(d.installs.get("django"), Some(&7));
        assert!(!d.installs.contains_key("--no-cache"));
        assert!(!d.installs.contains_key("python"), "CMD is not an install");
        assert!(!d.installs.contains_key("apk") && !d.installs.contains_key("add"));
    }

    #[test]
    fn image_findings_point_at_the_line_that_explains_them() {
        let d = Dockerfile::parse("Dockerfile", DOCKERFILE);
        let f = parse("app:1.2", IMAGE, Some(&d)).unwrap();
        assert_eq!(f.len(), 4);
        assert!(f.iter().all(|x| x.category == Category::Dependency));

        let by = |pkg: &str| {
            f.iter()
                .find(|x| x.package.as_ref().unwrap().name == pkg)
                .unwrap()
        };
        // Named in `apk add`: that line.
        assert_eq!(
            (by("busybox").file.as_str(), by("busybox").line),
            ("Dockerfile", 5)
        );
        // An OS package nothing names: the base image's FROM.
        let binsh = by("busybox-binsh");
        assert_eq!(binsh.line, 2);
        assert!(binsh
            .remediation
            .as_ref()
            .unwrap()
            .contains("python:3.8-alpine3.18"));
        // A language package named by pip: that line.
        assert_eq!(by("setuptools").line, 7);
        assert_eq!(by("setuptools").severity, Severity::High);
        // A language package nothing names stays inside the image.
        assert_eq!(
            by("pip").file,
            "image:app:1.2/usr/local/lib/python3.8/site-packages/pip-23.0.1.dist-info/METADATA"
        );
    }

    #[test]
    fn one_cve_on_two_packages_stays_two_findings_and_survives_a_retag() {
        let a = parse("app:1.2", IMAGE, None).unwrap();
        let b = parse("app:1.3", IMAGE, None).unwrap();
        let fps: std::collections::HashSet<_> = a.iter().map(|x| x.fingerprint.clone()).collect();
        assert_eq!(fps.len(), 4);
        assert_eq!(
            a.iter().map(|x| &x.fingerprint).collect::<Vec<_>>(),
            b.iter().map(|x| &x.fingerprint).collect::<Vec<_>>()
        );
        // No Dockerfile: the image itself is the location.
        assert!(a[0].file.starts_with("image:app:1.2"));
    }
}
