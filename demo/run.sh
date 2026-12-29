#!/bin/sh
# demo/run.sh — generate the demo registry and walk the whole pipeline.
set -e

cd "$(dirname "$0")/.."
SKID=${SKID:-target/release/skid}

if [ ! -x "$SKID" ]; then
    echo "building skid (release)…"
    cargo build --release
fi

OUT=${1:-demo-out}
rm -rf "$OUT"
OUT=$(mkdir -p "$OUT" && cd "$OUT" && pwd)

echo
echo "== skid demo $OUT"
"$SKID" demo "$OUT"

IDX="$OUT/index.skididx"
STORE="$OUT/cache"
ENV="$OUT/env"

echo
echo "== skid install (offline)"
"$SKID" install -C "$OUT/project" --index "$IDX" --store "$STORE" --env "$ENV" --offline

echo
echo "== materialized environment"
find "$ENV" -maxdepth 2 | sort

echo
echo "== running the materialized binary"
"$ENV/bin/alpha"

echo
echo "== skid tree"
"$SKID" tree -C "$OUT/project" --index "$IDX" --store "$STORE"

echo
echo "== skid why gamma"
"$SKID" why gamma -C "$OUT/project" --index "$IDX" --store "$STORE"

echo
echo "== skid doctor"
"$SKID" doctor -C "$OUT/project" --index "$IDX" --store "$STORE" --env "$ENV"

echo
echo "== skid gc"
"$SKID" gc --store "$STORE"

echo
echo "demo complete: $OUT"
