#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."
# wasm-bindgen needs the target_features section; strip only after binding.
CARGO_PROFILE_RELEASE_STRIP=none cargo build ${CARGO_OFFLINE:-} --release --target wasm32-unknown-unknown -p bw-ui
mkdir -p crates/bw-ui/dist
wasm-bindgen \
  --target web \
  --no-typescript \
  --out-dir crates/bw-ui/dist \
  --out-name bw_ui \
  target/wasm32-unknown-unknown/release/bw_ui.wasm
# Ensure the daemon (which embeds dist via include_str!/include_bytes!) rebuilds.
touch crates/bw-daemon/src/lib.rs
