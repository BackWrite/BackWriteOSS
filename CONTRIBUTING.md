# Contributing to Backwrite OSS

Thank you for contributing to **Backwrite** — the lightweight, zero-Docker, agent-safe database control plane.

## Core Principles

1. **Zero Docker, Zero Bloat:** Core binaries stay small, fast, and air-gap friendly.
2. **Fail-Closed Security:** Never silently allow unparseable SQL, missing integrity digests, or unchecked required agent checklists.
3. **Zero Warnings Policy:** All Rust crates (`bw-engine`, `bw-cow`, `bw-gateway`, `bw-git`, `bw-daemon`, `bw-cli`, `bw-ui`) must compile cleanly with zero warnings.
4. **Apache-2.0 + DCO:** Every source file starts with `// SPDX-License-Identifier: Apache-2.0` and every commit must include a DCO sign-off (`git commit -s`).

## Local Development Setup

### Prerequisites
- Rust stable toolchain + `wasm32-unknown-unknown` target (`rustup target add wasm32-unknown-unknown`)
- `wasm-bindgen-cli` (for building the embedded Dioxus `bw-ui` WASM bundle)
- Node.js 20+ (for `@backwrite/mcp` and `@backwrite/sdk`)
- Linux desktop preview (optional): `python3-gobject`, `gtk3`, `webkit2gtk4.1`, `python3-cairo`

### Build & Test Commands

```bash
# 1. Build embedded Studio UI (WASM + CSS)
bash crates/bw-ui/build-web.sh

# 2. Run Rust unit & integration tests
cargo test --workspace

# 3. Run format & lint gates
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# 4. Run @backwrite/mcp smoke tests
node --test packages/mcp/test/*.mjs

# 5. Build optimized release binary
cargo build --release -p bw-cli
```

## Commit & Pull Request Guidelines

- Follow **Conventional Commits**: `<type>(<scope>): <imperative summary>`
  - Examples: `feat(agents): add per-provider token revocation`, `fix(wire): enforce WHERE clause on UPDATE`
- Sign off every commit with DCO: `git commit -s`
- Include unit or integration tests for every behavioral change or bug fix.
- Do not add `.unwrap()`, `.expect()`, or `panic!()` in non-test Rust code.

## Support, Security & Contributions Contact

- **General Support & Contributions:** [support@backwrite.dev](mailto:support@backwrite.dev)
- **Security Disclosures:** [support@backwrite.dev](mailto:support@backwrite.dev)
- **GitHub Repository:** https://github.com/BackWrite/BackWriteOSS

## Repository Layout

```text
crates/
├── bw-engine/       # Zero-Docker local/air-gapped database engine launcher
├── bw-cow/          # Copy-on-Write branching, quiesce drivers, importer, snapshots
├── bw-gateway/      # Rust wire proxy, AES-256-GCM + HMAC PII, AST guardrails
├── bw-git/          # Schema diff, changesets, releases & promotion
├── bw-daemon/       # Local HTTP/SSE control plane + Agents & MCP API
├── bw-cli/          # Native CLI binary (`bw`)
└── bw-ui/           # Pure-Rust Dioxus WASM Studio UI embedded in bw-daemon
packages/
├── mcp/             # @backwrite/mcp (58 native + control-plane MCP tools)
└── sdk/             # @backwrite/sdk TypeScript client
packaging/           # Desktop launcher, .desktop entry, SVG icon, RPM spec
```
