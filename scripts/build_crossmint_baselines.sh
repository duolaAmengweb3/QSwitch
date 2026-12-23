#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/baselines/crossmint-src"
OUT="$ROOT/baselines/wasm"
mkdir -p "$OUT"

if [ ! -d "$SRC/.git" ]; then
  mkdir -p "$ROOT/baselines"
  git clone https://github.com/Crossmint/stellar-smart-account.git "$SRC"
fi

# 1. Build real Crossmint v4/ML-DSA-65 (main @ 407b7b0419dc, PR #160, soroban-sdk 30.0.0)
V4_DIR="$ROOT/baselines/crossmint-v4"
if [ ! -d "$V4_DIR" ]; then
  git -C "$SRC" worktree add --detach "$V4_DIR" 407b7b0419dc
fi
echo "[CROSSMINT V4] Building smart-account @ 407b7b0419dc..."
(cd "$V4_DIR" && stellar contract build --package smart-account)
cp "$V4_DIR/target/wasm32v1-none/release/smart_account.wasm" "$OUT/crossmint_v4_pq.wasm" 2>/dev/null \
  || cp "$V4_DIR/target/wasm32-unknown-unknown/release/smart_account.wasm" "$OUT/crossmint_v4_pq.wasm"

# 2. Build real Crossmint v2.0.0 (@ 0a07c3e56e61, soroban-sdk 22.0.10)
V2_DIR="$ROOT/baselines/crossmint-v2"
if [ ! -d "$V2_DIR" ]; then
  git -C "$SRC" worktree add --detach "$V2_DIR" 0a07c3e56e61
fi
echo "[CROSSMINT V2] Building smart-account @ 0a07c3e56e61..."
(cd "$V2_DIR" && stellar contract build --package smart-account)
cp "$V2_DIR/target/wasm32v1-none/release/smart_account.wasm" "$OUT/crossmint_v2.wasm" 2>/dev/null \
  || cp "$V2_DIR/target/wasm32-unknown-unknown/release/smart_account.wasm" "$OUT/crossmint_v2.wasm"

ls -la "$OUT"
