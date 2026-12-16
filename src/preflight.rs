//! What a machine needs before OpenSAST can scan anything, and how to say so.
//!
//! "Install Docker and retry" is not help. Someone who has never installed
//! Docker needs the command for *their* machine, and to know why a scanner
//! needs it at all.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    MacOs,
    Debian,
    Fedora,
    Arch,
    OtherLinux,
    Windows,
    Unknown,
}

impl Platform {
    pub fn detect() -> Platform {
        if cfg!(target_os = "macos") {
            return Platform::MacOs;
        }
        if cfg!(target_os = "windows") {
            return Platform::Windows;
        }
        if cfg!(target_os = "linux") {
            // /etc/os-release is the portable way to tell distributions apart.
            let release = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
            let id_line = release
                .lines()
                .find_map(|l| l.strip_prefix("ID="))
                .unwrap_or("")
                .trim_matches('"')
                .to_ascii_lowercase();
            let like = release
                .lines()
                .find_map(|l| l.strip_prefix("ID_LIKE="))
                .unwrap_or("")
                .to_ascii_lowercase();
            let both = format!("{id_line} {like}");

            if both.contains("debian") || both.contains("ubuntu") {
                return Platform::Debian;
            }
            if both.contains("fedora") || both.contains("rhel") || both.contains("centos") {
                return Platform::Fedora;
            }
            if both.contains("arch") {
                return Platform::Arch;
            }
            return Platform::OtherLinux;
        }
        Platform::Unknown
    }

    /// The command that installs Docker here, when there is a single sensible
    /// one. `None` means point at the documentation instead of guessing.
    pub fn docker_install(&self) -> Option<&'static str> {
        match self {
            Platform::MacOs => Some("brew install --cask docker"),
            Platform::Debian => {
                Some("sudo apt-get update && sudo apt-get install -y docker.io docker-compose-v2")
            }
            Platform::Fedora => Some("sudo dnf install -y docker docker-compose"),
            Platform::Arch => Some("sudo pacman -S --needed docker docker-compose"),
            _ => None,
        }
    }

    /// Installing the package is not the same as having a running daemon.
    pub fn docker_start(&self) -> Option<&'static str> {
        match self {
            Platform::MacOs => Some("open -a Docker"),
            Platform::Debian | Platform::Fedora | Platform::Arch | Platform::OtherLinux => {
                Some("sudo systemctl enable --now docker")
            }
            _ => None,
        }
    }

    /// On Linux, Docker's socket is root-owned until your user joins its group.
    pub fn docker_group_note(&self) -> Option<&'static str> {
        match self {
            Platform::Debian | Platform::Fedora | Platform::Arch | Platform::OtherLinux => Some(
                "Then add yourself to the docker group so you need not use sudo:\n    \
                 sudo usermod -aG docker \"$USER\"\n  \
                 Log out and back in for it to take effect.",
            ),
            _ => None,
        }
    }
}

/// A missing prerequisite, with the exact steps to resolve it.
pub struct Missing {
    pub what: &'static str,
    pub why: &'static str,
    pub steps: Vec<String>,
    pub docs: &'static str,
}

impl fmt::Display for Missing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{} is not available.", self.what)?;
        writeln!(f, "  {}", self.why)?;
        if !self.steps.is_empty() {
            writeln!(f, "\n  To install it:")?;
            for step in &self.steps {
                for (i, line) in step.lines().enumerate() {
                    if i == 0 {
                        writeln!(f, "    {line}")?;
                    } else {
                        writeln!(f, "    {line}")?;
                    }
                }
            }
        }
        write!(f, "\n  Full instructions: {}", self.docs)
    }
}

pub fn docker_missing(installed: bool) -> Missing {
    let p = Platform::detect();
    let mut steps = Vec::new();

    if !installed {
        match p.docker_install() {
            Some(cmd) => steps.push(cmd.to_string()),
            None => steps
                .push("Install Docker Desktop, or your distribution's docker package.".to_string()),
        }
    }
    if let Some(start) = p.docker_start() {
        steps.push(start.to_string());
    }
    if !installed {
        if let Some(note) = p.docker_group_note() {
            steps.push(note.to_string());
        }
    }

    Missing {
        what: if installed {
            "The Docker daemon"
        } else {
            "Docker"
        },
        why: if installed {
            "Docker is installed but not running. OpenSAST runs each analyzer in a container, \
             so the daemon has to be up."
        } else {
            "OpenSAST runs SonarQube and every analyzer in containers, so that you do not have \
             to install four separate toolchains yourself."
        },
        steps,
        docs: "https://docs.docker.com/get-started/get-docker/",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_this_machine() {
        let p = Platform::detect();
        assert_ne!(p, Platform::Unknown, "should recognize the host it runs on");
        if cfg!(target_os = "macos") {
            assert_eq!(p, Platform::MacOs);
        }
    }

    #[test]
    fn every_supported_platform_offers_a_command() {
        for p in [
            Platform::MacOs,
            Platform::Debian,
            Platform::Fedora,
            Platform::Arch,
        ] {
            assert!(
                p.docker_install().is_some(),
                "{p:?} needs an install command"
            );
            assert!(p.docker_start().is_some(), "{p:?} needs a start command");
        }
    }

    #[test]
    fn message_names_steps_and_documentation() {
        let m = docker_missing(false);
        let text = m.to_string();
        assert!(text.contains("To install it:"));
        assert!(text.contains("docs.docker.com"));
        // It must say why a scanner wants Docker at all.
        assert!(text.contains("containers"));
    }

    #[test]
    fn installed_but_stopped_does_not_tell_you_to_install_it_again() {
        let text = docker_missing(true).to_string();
        assert!(text.contains("not running"));
        assert!(!text.contains("brew install"));
        assert!(!text.contains("apt-get install"));
    }
}
