#!/usr/bin/env sh
# OpenSAST installer.
#
#   ./install.sh
#
# Checks what this machine is missing, tells you exactly how to fix it, builds
# OpenSAST and runs the first-time setup.
#
# It never installs anything with sudo on your behalf. It prints the command
# and asks; a script that silently runs package managers as root is not worth
# the convenience.

set -eu

BOLD=''; DIM=''; RED=''; GREEN=''; YELLOW=''; RESET=''
if [ -t 1 ]; then
  BOLD=$(printf '\033[1m'); DIM=$(printf '\033[2m'); RED=$(printf '\033[31m')
  GREEN=$(printf '\033[32m'); YELLOW=$(printf '\033[33m'); RESET=$(printf '\033[0m')
fi

say()  { printf '%s\n' "$*"; }
ok()   { printf '  %sok%s    %s\n' "$GREEN" "$RESET" "$*"; }
warn() { printf '  %swarn%s  %s\n' "$YELLOW" "$RESET" "$*"; }
bad()  { printf '  %sfail%s  %s\n' "$RED" "$RESET" "$*"; }
step() { printf '\n%s%s%s\n' "$BOLD" "$*" "$RESET"; }

have() { command -v "$1" >/dev/null 2>&1; }

# Ask before doing anything that changes the machine. Non-interactive runs
# (CI, piped input) answer no, so nothing surprising happens unattended.
confirm() {
  if [ ! -t 0 ]; then return 1; fi
  printf '  %s [y/N] ' "$1"
  read -r reply || return 1
  case "$reply" in [yY]*) return 0 ;; *) return 1 ;; esac
}

OS="$(uname -s)"
case "$OS" in
  Darwin) PLATFORM=macos ;;
  Linux)
    PLATFORM=linux
    if [ -r /etc/os-release ]; then
      # shellcheck disable=SC1091
      . /etc/os-release
      DISTRO="${ID:-unknown} ${ID_LIKE:-}"
    else
      DISTRO=unknown
    fi
    ;;
  *) PLATFORM=other ;;
esac

docker_install_cmd() {
  case "$PLATFORM" in
    macos) echo "brew install --cask docker" ;;
    linux)
      case "$DISTRO" in
        *debian*|*ubuntu*) echo "sudo apt-get update && sudo apt-get install -y docker.io docker-compose-v2" ;;
        *fedora*|*rhel*|*centos*) echo "sudo dnf install -y docker docker-compose" ;;
        *arch*) echo "sudo pacman -S --needed docker docker-compose" ;;
        *) echo "" ;;
      esac
      ;;
    *) echo "" ;;
  esac
}

docker_start_cmd() {
  case "$PLATFORM" in
    macos) echo "open -a Docker" ;;
    linux) echo "sudo systemctl enable --now docker" ;;
    *) echo "" ;;
  esac
}

say "${BOLD}OpenSAST${RESET} — automated SAST on SonarQube Community Edition"
say "${DIM}Checking what this machine needs.${RESET}"

MISSING=0

# ----------------------------------------------------------------- docker --
step "Docker"
if have docker; then
  ok "docker command found"
  if docker info >/dev/null 2>&1; then
    ok "daemon is running"
  else
    bad "Docker is installed but the daemon is not running"
    START="$(docker_start_cmd)"
    if [ -n "$START" ]; then
      say "        Start it with: ${BOLD}${START}${RESET}"
      if confirm "Run that now?"; then
        sh -c "$START" || true
        printf '  waiting for the daemon'
        i=0
        while [ "$i" -lt 45 ]; do
          if docker info >/dev/null 2>&1; then break; fi
          printf '.'; sleep 2; i=$((i + 1))
        done
        printf '\n'
        if docker info >/dev/null 2>&1; then ok "daemon is running"; else
          bad "daemon still not reachable"; MISSING=1
        fi
      else
        MISSING=1
      fi
    else
      MISSING=1
    fi
  fi
else
  bad "Docker is not installed"
  say "        OpenSAST runs SonarQube and every analyzer in containers, so you"
  say "        do not have to install four separate toolchains yourself."
  CMD="$(docker_install_cmd)"
  if [ -n "$CMD" ]; then
    say "\n        Install it with:\n          ${BOLD}${CMD}${RESET}"
    if [ "$PLATFORM" = macos ] && ! have brew; then
      say "        (Homebrew is not installed: see https://brew.sh, or install"
      say "         Docker Desktop from the link below.)"
    fi
  fi
  say "        Full instructions: https://docs.docker.com/get-started/get-docker/"
  MISSING=1
fi

# ------------------------------------------------------------------- rust --
step "Rust toolchain"
if have cargo; then
  ok "cargo $(cargo --version 2>/dev/null | awk '{print $2}')"
else
  bad "cargo not found — needed to build OpenSAST from source"
  say "        Install it with:"
  say "          ${BOLD}curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh${RESET}"
  if confirm "Install the Rust toolchain now?"; then
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path
    # shellcheck disable=SC1090
    . "$HOME/.cargo/env" 2>/dev/null || PATH="$HOME/.cargo/bin:$PATH"
    export PATH
    have cargo && ok "cargo installed" || MISSING=1
  else
    MISSING=1
  fi
fi

# -------------------------------------------------------------------- git --
step "git"
if have git; then ok "$(git --version)"; else
  bad "git not found — needed to clone repositories by URL"
  MISSING=1
fi

if [ "$MISSING" -ne 0 ]; then
  say "\n${RED}Not ready yet.${RESET} Fix the items above, then run ./install.sh again."
  exit 1
fi

# ------------------------------------------------------------------ build --
step "Building OpenSAST"
cargo build --release --locked
BIN="$(pwd)/target/release/opensast"
ok "built $BIN"

step "First-time setup"
say "${DIM}Downloads the analyzer images (about 1.5 GB) and starts SonarQube.${RESET}"
if confirm "Run setup now?"; then
  "$BIN" setup
else
  say "\nWhen you are ready:  ${BOLD}$BIN setup${RESET}"
fi

say "\n${GREEN}Done.${RESET}"
say "  Scan a repo:   ${BOLD}$BIN scan /path/to/repo${RESET}"
say "  Dashboard:     ${BOLD}$BIN serve${RESET}  then open http://127.0.0.1:7878"
say "  Pre-commit:    ${BOLD}$BIN hook install${RESET}"
say "\n  Add to your PATH:  ${DIM}sudo ln -sf \"$BIN\" /usr/local/bin/opensast${RESET}"
