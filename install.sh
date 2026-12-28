#!/usr/bin/env sh
# OpenSAST installer.
#
#   ./install.sh
#
#   ./install.sh --from-source
#
#   ./install.sh --version v0.3.0
#
# Checks what this machine is missing, tells you exactly how to fix it,
# installs OpenSAST and runs the first-time setup.
#
# By default it downloads the release binary for this platform and verifies its
# checksum, so nothing but Docker is needed. Pass --from-source to build with
# cargo instead, which is also the automatic fallback when no binary is
# published for the platform. --version installs that release rather than the
# latest, which is how a pinned CI step gets the binary it was written for.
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

REPO=Dhairya-007/opensast
FROM_SOURCE=0
NEEDS_PATH=""
VERSION="${OPENSAST_VERSION:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --from-source) FROM_SOURCE=1 ;;
    --version)
      [ $# -ge 2 ] || { printf -- '--version needs a release tag, e.g. v0.3.0\n' >&2; exit 2; }
      VERSION="$2"; shift ;;
    --version=*) VERSION="${1#--version=}" ;;
    -h|--help) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) printf 'unknown option: %s\n' "$1" >&2; exit 2 ;;
  esac
  shift
done
# The tag becomes part of a URL: accept exactly vMAJOR.MINOR.PATCH.
if [ -n "$VERSION" ]; then
  case "$VERSION" in
    v[0-9]*.[0-9]*.[0-9]*) ;;
    *) printf 'not a release tag: %s (expected e.g. v0.3.0)\n' "$VERSION" >&2; exit 2 ;;
  esac
  if printf '%s' "$VERSION" | grep -q '[^v0-9.]'; then
    printf 'not a release tag: %s (expected e.g. v0.3.0)\n' "$VERSION" >&2; exit 2
  fi
fi

# %b, not %s: the messages below use \n for spacing, and %s prints it
# literally. The first screen of a fresh install read "\nDone." for three
# releases.
say()  { printf '%b\n' "$*"; }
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

# ---------------------------------------------------------------- target --
# Which release artifact fits this machine. Empty means none is published and
# the only way in is a source build.
ARCH="$(uname -m)"
TARGET=''
case "$PLATFORM:$ARCH" in
  macos:arm64|macos:aarch64) TARGET=aarch64-apple-darwin ;;
  macos:x86_64)              TARGET=x86_64-apple-darwin ;;
  linux:x86_64|linux:amd64)  TARGET=x86_64-unknown-linux-gnu ;;
  linux:aarch64|linux:arm64) TARGET=aarch64-unknown-linux-gnu ;;
esac

if [ "$FROM_SOURCE" -eq 0 ] && [ -z "$TARGET" ]; then
  warn "no release binary for $PLATFORM/$ARCH — building from source instead"
  FROM_SOURCE=1
fi

# Verifying the download is not optional: it is a binary that will be run.
sha256_of() {
  if have sha256sum; then sha256sum "$1" | awk '{print $1}'
  elif have shasum; then shasum -a 256 "$1" | awk '{print $1}'
  else return 1
  fi
}

# --------------------------------------------------------------- install --
if [ "$FROM_SOURCE" -eq 0 ]; then
  step "Downloading OpenSAST"
  if ! have curl; then
    bad "curl not found — needed to download the release"
    MISSING=1
  fi
  if ! sha256_of /dev/null >/dev/null 2>&1; then
    bad "no sha256sum or shasum — the download cannot be verified, so it will not be used"
    MISSING=1
  fi
  if [ "$MISSING" -ne 0 ]; then
    say "\n${RED}Not ready yet.${RESET} Fix the items above, then run ./install.sh again."
    exit 1
  fi

  if [ -n "$VERSION" ]; then
    BASE="https://github.com/$REPO/releases/download/$VERSION"
  else
    BASE="https://github.com/$REPO/releases/latest/download"
  fi
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT

  curl --proto '=https' --tlsv1.2 -fsSL -o "$TMP/opensast.tar.gz" \
    "$BASE/opensast-$TARGET.tar.gz" \
    || { bad "could not download opensast-$TARGET.tar.gz"; exit 1; }
  curl --proto '=https' --tlsv1.2 -fsSL -o "$TMP/opensast.sha256" \
    "$BASE/opensast-$TARGET.sha256" \
    || { bad "could not download the checksum"; exit 1; }

  WANT="$(awk '{print $1}' "$TMP/opensast.sha256")"
  GOT="$(sha256_of "$TMP/opensast.tar.gz")"
  if [ "$WANT" != "$GOT" ]; then
    bad "checksum mismatch — refusing to install"
    say "        expected $WANT"
    say "        got      $GOT"
    exit 1
  fi
  ok "checksum verified"

  tar xzf "$TMP/opensast.tar.gz" -C "$TMP"
  chmod +x "$TMP/opensast"

  # /usr/local/bin needs root on most machines; fall back to a user directory
  # rather than asking for sudo.
  if [ -w /usr/local/bin ]; then
    DEST=/usr/local/bin
  else
    DEST="$HOME/.local/bin"
    mkdir -p "$DEST"
  fi
  mv "$TMP/opensast" "$DEST/opensast"
  BIN="$DEST/opensast"
  ok "installed $BIN ($("$BIN" --version 2>/dev/null || echo unknown))"

  case ":$PATH:" in
    *":$DEST:"*) ;;
    *)
      warn "$DEST is not on your PATH — add it, or run $BIN directly"
      # Remembered so the fix can be printed at the end, next to the other
      # commands. The warning alone told people they had a problem and not
      # how to solve it, and this is the default install path.
      NEEDS_PATH="$DEST"
      ;;
  esac
else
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
      # shellcheck disable=SC1090,SC1091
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

  step "Building OpenSAST"
  cargo build --release --locked
  BIN="$(pwd)/target/release/opensast"
  ok "built $BIN"
fi

step "First-time setup"
say "${DIM}Downloads about 7 GB of analyzer and server images, then starts${RESET}"
say "${DIM}SonarQube. Most of it is the one-off image pull; later runs reuse them.${RESET}"
if confirm "Run setup now?"; then
  "$BIN" setup
else
  # `curl ... | sh` is the route the README leads with, and `confirm` always
  # declines there because stdin is the pipe, not a terminal. Saying so stops
  # the skip reading as a failure.
  if [ ! -t 0 ]; then
    say "\n  Setup needs a terminal to ask, and this was piped from curl, so it"
    say "  has been left for you to run:"
  else
    say "\n  When you are ready:"
  fi
  say "    ${BOLD}$BIN setup${RESET}"
fi

say "\n${GREEN}Done.${RESET}"
say "  Scan a repo:   ${BOLD}$BIN scan /path/to/repo${RESET}"
say "  Dashboard:     ${BOLD}$BIN serve${RESET}  then open http://127.0.0.1:7878"
say "  Pre-commit:    ${BOLD}$BIN hook install${RESET}"
# The remedy used to print only for --from-source. That is backwards: a source
# build leaves the binary in ./target/release where nobody expects it on PATH,
# but the *default* install drops it in ~/.local/bin, which is not on PATH on a
# stock macOS or Debian account either — and that is the route the README leads
# with. Both need it.
if [ -n "$NEEDS_PATH" ]; then
  say "\n  Put it on your PATH:"
  say "    ${BOLD}echo 'export PATH=\"$NEEDS_PATH:\$PATH\"' >> ~/.zshrc && exec \$SHELL${RESET}"
  say "    ${DIM}(use ~/.bashrc for bash; or run $BIN by its full path)${RESET}"
elif [ "$FROM_SOURCE" -ne 0 ]; then
  say "\n  Put it on your PATH:  ${DIM}sudo ln -sf \"$BIN\" /usr/local/bin/opensast${RESET}"
fi
