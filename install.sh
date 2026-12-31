#!/bin/sh
# skid — one-line installer
#
#   curl -fsSL https://raw.githubusercontent.com/discoveryos/skid/main/install.sh | sh
#
# Downloads the prebuilt binary for this machine and puts it on PATH.
# If no prebuilt matches (different arch, or no release published yet) it
# falls back to building from source with cargo.
#
# Environment overrides:
#   SKID_VERSION  release to install        (default: 0.1.4)
#   SKID_URL      exact archive URL         (overrides version lookup)
#   SKID_PREFIX   install prefix            (default: /usr/local)
#   SKID_FORCE=1  reinstall even if present
#   SKID_BUILD=1  skip the download, always build from source
set -eu

REPO="discoveryos/skid"
VERSION="${SKID_VERSION:-0.1.4}"
PREFIX="${SKID_PREFIX:-/usr/local}"
DEST="$PREFIX/bin/skid"

say() { printf '%s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

# --- guardrails -----------------------------------------------------------
[ "$(uname -s)" = "Linux" ] || die "skid is a Linux package manager, not for $(uname -s)"

case "$(uname -m)" in
    x86_64 | amd64) ARCH=x86_64 ;;
    aarch64 | arm64) ARCH=aarch64 ;;
    armv7l | armv6l) ARCH=arm ;;
    *) ARCH="$(uname -m)" ;;
esac

# Reinstall when forced, and always upgrade a version that is not the one
# this script ships. (`SKID_FORCE=1 curl … | sh` sets the variable for curl
# only — the shell reading this script never sees it — so being older must
# be enough on its own.)
if [ "${SKID_FORCE:-}" != "1" ] && command -v skid >/dev/null 2>&1; then
    CUR="$(skid --version 2>/dev/null || true)"
    CUR="${CUR#skid }"
    CUR="$(printf '%s' "$CUR" | head -n 1)"
    if [ "$CUR" = "$VERSION" ]; then
        say "skid $VERSION is already installed: $(command -v skid)"
        say "set SKID_FORCE=1 to reinstall anyway, or SKID_BUILD=1 to rebuild"
        exit 0
    fi
    say "→ upgrading skid ${CUR:-unknown} → $VERSION"
fi

command -v tar >/dev/null 2>&1 || die "tar is required"

fetch() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$1" -o "$2"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$2" "$1"
    else
        die "need curl or wget to download $1"
    fi
}

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# --- 1. prebuilt ----------------------------------------------------------
URL="${SKID_URL:-https://github.com/$REPO/releases/download/v$VERSION/skid-v$VERSION-$ARCH-linux.tar.gz}"
HAVE_PREBUILT=0

if [ "${SKID_BUILD:-}" != "1" ] && fetch "$URL" "$TMP/skid.tar.gz" 2>/dev/null; then
    HAVE_PREBUILT=1
    tar -xzf "$TMP/skid.tar.gz" -C "$TMP"
    BIN="$(find "$TMP" -type f -name skid | head -n 1)"
    [ -n "$BIN" ] || die "archive did not contain a skid binary"
    chmod +x "$BIN"
    say "→ downloaded skid v$VERSION ($ARCH)"
else
    # --- 2. build from source --------------------------------------------
    command -v cargo >/dev/null 2>&1 ||
        die "no prebuilt for $ARCH v$VERSION and no cargo to build from source.
  install rust:  https://rustup.rs
  or point at an archive:  SKID_URL=... curl -fsSL .../install.sh | sh"
    command -v git >/dev/null 2>&1 || die "git is required to fetch the source"

    say "→ no prebuilt for $ARCH, building from source"
    git clone --depth 1 "https://github.com/$REPO.git" "$TMP/src"
    (cd "$TMP/src" && cargo build --release --locked)
    BIN="$TMP/src/target/release/skid"
    [ -x "$BIN" ] || die "cargo build did not produce a binary"
    say "→ built $(du -h "$BIN" | cut -f1) binary"
fi

# --- 2. place it on PATH --------------------------------------------------
# Order: the prefix if we can write it, else sudo, else ~/.local/bin.
# Every branch is a condition so a failed sudo degrades instead of aborting.
place() { # $1 = destination directory
    mkdir -p "$1" 2>/dev/null &&
        cp "$BIN" "$1/skid" 2>/dev/null &&
        chmod 0755 "$1/skid" 2>/dev/null
}

if place "$PREFIX/bin"; then
    DEST="$PREFIX/bin/skid"
elif command -v sudo >/dev/null 2>&1 &&
    sudo mkdir -p "$PREFIX/bin" &&
    sudo cp "$BIN" "$PREFIX/bin/skid" &&
    sudo chmod 0755 "$PREFIX/bin/skid"; then
    DEST="$PREFIX/bin/skid"
    say "→ installed to $DEST (sudo)"
else
    DEST="$HOME/.local/bin/skid"
    warn "$PREFIX/bin is not writable and sudo is unavailable — using $DEST"
    place "$HOME/.local/bin" || die "could not write $DEST"
    case ":$PATH:" in
        *":$HOME/.local/bin:"*) ;;
        *) warn "add $HOME/.local/bin to PATH" ;;
    esac
fi

# --- 3. verify ------------------------------------------------------------
if [ -x "$DEST" ]; then
    say "          ok $($DEST --version) → $DEST"
else
    die "installed but $DEST is not executable"
fi

say ""
say "next:"
say "  skid update-index          # clone the manifests and build the index"
say "  skid search htop           # find a package"
say "  sudo skid install htop     # install it system-wide"
