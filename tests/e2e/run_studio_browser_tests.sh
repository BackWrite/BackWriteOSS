#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run the permanent Playwright browser regressions for Wire & AST Fence and Agents (ComfyUI).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

if [ "${BW_E2E_BUILD:-0}" = "1" ]; then
  bash crates/bw-ui/build-web.sh
  cargo build --offline -p bw-cli --bin bw
fi

BIN="${BW_BIN:-$ROOT_DIR/target/debug/bw}"
if [ ! -x "$BIN" ]; then
  echo "Missing $BIN. Run with BW_E2E_BUILD=1 to build the UI and daemon first." >&2
  exit 1
fi
case "$BIN" in
  /*) ;;
  *) BIN="$ROOT_DIR/$BIN" ;;
esac
export BW_BIN="$BIN"

exec python3 -m unittest discover -s tests/e2e -p 'test_*.py' -v
