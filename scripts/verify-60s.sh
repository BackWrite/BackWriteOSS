#!/usr/bin/env sh
# SPDX-License-Identifier: Apache-2.0
# Backwrite 60-Second Verification Kit:
# Proves 0 prod locks, 0 plaintext PII leaks (gateway + CDC), multiplayer lock safety,
# air-gapped harness execution, and @backwrite/mcp + @backwrite/sdk pass.
set -eu

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> [1/5] Core Engine, CoW Isolation, Gateway PII & Change/Release tests"
cargo test --offline -p bw-engine -p bw-cow -p bw-gateway -p bw-git --quiet

echo "==> [2/5] CDC PII Scrubbing, Multiplayer Locks/Memory & 8 Air-Gapped Harnesses"
cargo test --offline -p bw-cdc -p bw-multiplayer -p bw-harnesses --quiet

echo "==> [3/5] Live Control-Plane Daemon & Embedded UI Routes"
cargo test --offline -p bw-daemon --quiet

echo "==> [4/5] @backwrite/mcp (42 tools) & @backwrite/sdk Verification"
node --test packages/mcp/test/mcp_smoke.test.mjs packages/sdk/test/sdk.test.mjs

echo "==> [5/5] CLI Live Verification (doctor, multiplayer, harness, cdc)"
TMP_HOME="$(mktemp -d)"
trap 'rm -rf "$TMP_HOME"' EXIT
BACKWRITE_HOME="$TMP_HOME" ./target/debug/backwrite --json doctor >/dev/null
BACKWRITE_HOME="$TMP_HOME" ./target/debug/backwrite --json harness seed --table customers --count 3 >/dev/null
BACKWRITE_HOME="$TMP_HOME" ./target/debug/backwrite --json multiplayer claim --branch verify --agent claude-code --tables orders >/dev/null
BACKWRITE_HOME="$TMP_HOME" ./target/debug/backwrite --json multiplayer handoff --branch verify --from claude-code --to cursor --summary "60s verification complete" >/dev/null

echo "60-SECOND VERIFICATION KIT PASSED (0 prod locks, 0 PII leaks, MCP + SDK + Harnesses green)."
