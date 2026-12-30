#!/bin/sh
# Build both prebuilt release assets: static musl, no cross toolchain.
#
#   ./release.sh          -> skid-v<ver>-x86_64-linux.tar.gz
#                            skid-v<ver>-aarch64-linux.tar.gz
#
# rust-lld does the linking, so only the rust-std component for each target
# is needed — no gcc-multilib, no cross gcc.
set -eu
cd "$(dirname "$0")"

V="$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)"
[ -n "$V" ] || { echo "error: could not read version from Cargo.toml" >&2; exit 1; }

TARGETS="x86_64-unknown-linux-musl aarch64-unknown-linux-musl"

if command -v rustup >/dev/null 2>&1; then
    rustup target add $TARGETS
else
    echo "warning: rustup not found — hoping the targets are already installed" >&2
fi

for t in $TARGETS; do
    arch="${t%%-*}"
    echo "→ building skid v$V for $t"
    RUSTFLAGS="-C linker=rust-lld" cargo build --release --target "$t"

    bin="target/$t/release/skid"
    [ -x "$bin" ] || { echo "error: $bin was not produced" >&2; exit 1; }

    rm -rf dist
    mkdir dist
    cp "$bin" dist/skid
    cp LICENSE dist/
    tar -czf "skid-v$V-$arch-linux.tar.gz" -C dist skid LICENSE
    rm -rf dist

    printf '          ok skid-v%s-%s-linux.tar.gz (%s)\n' \
        "$V" "$arch" "$(du -h "skid-v$V-$arch-linux.tar.gz" | cut -f1)"
done

echo
echo "upload both to the GitHub release, then verify with:"
echo "  curl -fsSL https://raw.githubusercontent.com/discoveryos/skid/main/install.sh | sh"
