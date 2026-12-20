<div align="center">

![Backwrite OSS — Agent-safe databases, inside your own walls](./assets/readme-hero.svg)

<br/>

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-00AA90?style=flat-square)](https://www.apache.org/licenses/LICENSE-2.0)
[![Rust: 1.80+](https://img.shields.io/badge/Rust-1.80%2B-E45826?style=flat-square)](https://www.rust-lang.org/)
[![Binary: ~20 MB](https://img.shields.io/badge/Binary-~20%20MB%20Static-0A1128?style=flat-square)](#native-zero-docker-footprint)
[![Docker: Zero](https://img.shields.io/badge/Docker-Zero%20Required-0A1128?style=flat-square)](#quickstart)
[![Engines: 8 × 3 Versions](https://img.shields.io/badge/Engines-8%20%C3%97%203%20Versions-007A67?style=flat-square)](#supported-database-engines)
[![MCP: 35+ Tools](https://img.shields.io/badge/MCP-35%2B%20Tools-00AA90?style=flat-square)](https://backwrite.dev/docs/mcp)
[![Egress: 0 Bytes](https://img.shields.io/badge/Telemetry-0%20Bytes%20Egress-007A67?style=flat-square)](#inside-your-walls)

**[Website](https://backwrite.dev)** · **[Documentation](https://backwrite.dev/docs)** · **[AST Guardrails](https://backwrite.dev/docs/guardrails)** · **[PII Masking](https://backwrite.dev/docs/masking)** · **[35+ MCP Tools](https://backwrite.dev/docs/mcp)** · **[Enterprise (`bw-ent`)](https://backwrite.dev/pricing)**

</div>

---

## Why Backwrite OSS

AI coding and operations agents break databases in two predictable ways: **destructive DDL/DML** (`DROP TABLE`, `TRUNCATE`, unguarded `DELETE`/`UPDATE`, blocking locks) and **raw customer PII leaking into LLM context windows and logs**.

**Backwrite Open Source (`BackWriteOSS`)** is a **single `~20 MB` static Rust binary**—zero Docker, zero cloud control plane, zero telemetry—that acts as a **Git-like database sandbox, wire-level PII gateway, and real-time migration control plane** in front of *any* database (Supabase, Neon, AWS RDS, Cloud SQL, or local/air-gapped instances).

- **5–15s Copy-on-Write Branching (`0ms` prod locks):** Native OS CoW (`APFS clonefile`, Linux `FICLONE` on Btrfs/XFS, ZFS clones, plus parallel `ext4` fallback) with per-engine pre-clone quiesce hooks.
- **Wire-Level `AES-256-GCM` + `HMAC-SHA256` Blind-Index:** Encrypt and mask sensitive fields in the wire stream (`<0.4 ms`) while exact-match `WHERE` lookups continue to work without exposing plaintext PII to prompts.
- **Fail-Closed SQL AST Guardrails (`<0.5 ms`):** Parses incoming SQL across 6 dialects before execution, rejecting destructive DDL and unguarded writes before they touch disk.
- **Git-Like Database Lifecycle:** `branch` → `stage` → `commit` *(with synthesized `rollback_sql`)* → `pr` *(4 automated DB CI checks)* → **real-time `promote`** back to your production database.
- **Developer-First OSS Rules:** Apache-2.0, zero time-bombs, zero phone-home, unlimited saved databases and unlimited CoW branches for solo developers.

![Backwrite Wire Guardrails — AST Reject & Wire PII Masking](./assets/readme-wire.svg)

---

## Languages & Core Architecture

![Backwrite OSS Languages & Runtime Stack](./assets/readme-stack.svg)

| Language | Role in Backwrite OSS | Key Components & Libraries |
| :--- | :--- | :--- |
| <img src="./assets/icons/lang-rust.svg" width="20" height="20" align="absmiddle" alt="Rust" /> **Rust `1.80+`** | Single static core binary, wire proxy, SQL AST guardrails, `AES-256-GCM`/`HMAC` crypto, CoW brancher, engine supervisor, Git engine, HTTP/WS daemon | `tokio`, `axum`, `rustls`, `aes-gcm`, `hkdf`, `hmac`, `zeroize`, `rusqlite`, `zstd` |
| <img src="./assets/icons/lang-typescript.svg" width="20" height="20" align="absmiddle" alt="TypeScript" /> **TypeScript** | Agent MCP server (`35+` tools), typed SDK, and embedded web UI compiled into the Rust binary | `@backwrite/mcp`, `@backwrite/sdk`, embedded Live Agent Canvas UI |
| <img src="./assets/icons/lang-sql.svg" width="20" height="20" align="absmiddle" alt="SQL" /> **SQL (6 Dialects)** | AST validation, schema catalog introspection, deterministic `SHA-256` schema diffs, and forward/rollback migration synthesis | PostgreSQL, MySQL, MariaDB, SQLite, DuckDB, ClickHouse |
| <img src="./assets/icons/lang-go.svg" width="20" height="20" align="absmiddle" alt="Go" /> **Go Sidecars** | Optional lightweight single-binary test harnesses & event bus spawned on demand | **Mailpit** (local SMTP catcher), **NATS JetStream** (multiplayer agent event bus) |
| <img src="./assets/icons/lang-c.svg" width="20" height="20" align="absmiddle" alt="C" /> **C / OS Native** | Embedded local metadata store, sub-millisecond branch locks, and zero-copy filesystem clones | Bundled **SQLite**, **Valkey 9** locks, Linux `FICLONE`, macOS `clonefile(2)` |
| <img src="./assets/icons/lang-shell.svg" width="20" height="20" align="absmiddle" alt="POSIX Shell" /> **POSIX CLI** | One-line native installer, air-gapped `--bundle` installs, structured `--json` CI workflows | `backwrite` / `bw` CLI with structured exit codes & shell completions |

### OSS Workspace Modules (10 Rust Crates + 2 TypeScript Packages)

| Module | Responsibility |
| :--- | :--- |
| `crates/bw-engine` | Zero-Docker engine catalog (8 engines × 3 pinned versions), SHA-256 verified `.tar.zst` + offline `--bundle` installer, low-RAM config generator, process supervisor |
| `crates/bw-cow` | OS-native CoW storage (`APFS`, `FICLONE`, `ZFS`, `ext4` fallback), per-engine pre-clone quiesce hooks, 4-mode external DB importer, 4-stage `Prod Reconstruct`, TTL auto-sleep |
| `crates/bw-gateway` | Wire-protocol proxy, fail-closed SQL AST guardrails (`<0.5 ms`), `AES-256-GCM` field encryption, `HKDF` + `HMAC-SHA256` blind-index rewriter, masking & local audit log |
| `crates/bw-git` | Schema & reference-data diff engine, staging area, immutable `SHA-256` commit DAG, 4-check PR pipeline (lock-risk, PII, CoW dry-run, shadow query), real-time vendor promote & revert |
| `crates/bw-cdc` | Logical replication capture (`PG WAL`, `MySQL/MariaDB binlog`, `Mongo oplog`) with wire-level PII scrubbing into Valkey & NATS JetStream |
| `crates/bw-multiplayer` | Valkey branch/table schema locks, NATS JetStream live event bus (`branch.created`, `schema.conflict`, `handoff.ready`), encrypted shared agent memory |
| `crates/bw-harnesses` | Built-in lightweight test sidecars: Mailpit SMTP, Rust Webhook Sink & Replay, SMS/OTP Catcher, Local S3 Stub, Synthetic PII Seeder, Local JWT/RLS Stub, HTTP Cassette Mocker |
| `crates/bw-trust` | Zero-trust Ed25519 signature verification, SHA-256 artifact integrity, and fail-closed offline verification primitives |
| `crates/bw-daemon` | Unified `axum` HTTP + Unix socket + WebSocket/SSE control plane serving the embedded UI and coordinating all modules |
| `crates/bw-cli` | Native CLI (`engine`, `branch`, `import`, `reconstruct`, `gateway`, `stage`, `commit`, `pr`, `harness`, `policy`, `audit`, `doctor`) |
| `packages/mcp` & `packages/sdk` | `@backwrite/mcp` (35+ native tools + multiplayer handoffs) and `@backwrite/sdk` for Claude Code, Cursor, Codex, Gemini CLI, and Copilot |

---

## Supported Database Engines

![Backwrite OSS — 8 Supported Database Engines](./assets/readme-engines.svg)

| Engine | Pinned Versions | Runtime | Default Port | Pre-Clone Quiesce & CoW Mechanics | Tier |
| :--- | :--- | :--- | :---: | :--- | :---: |
| <img src="./assets/icons/db-postgresql.svg" width="20" height="20" align="absmiddle" alt="PostgreSQL" /> **PostgreSQL** | `19`, `18`, `17` | Daemon | `5432` | `CHECKPOINT`, strip `postmaster.pid`, rebind port/socket, `wal_level=logical`, binary `COPY` import & WAL PITR | **GA** |
| <img src="./assets/icons/db-mysql.svg" width="20" height="20" align="absmiddle" alt="MySQL" /> **MySQL** | `9.7`, `8.4`, `8.0` | Daemon | `3306` | `LOCK INSTANCE FOR BACKUP` / `FTWRL`, regenerate `auto.cnf` `server_uuid`, binlog CDC & upgrade branch testing | **GA** |
| <img src="./assets/icons/db-mariadb.svg" width="20" height="20" align="absmiddle" alt="MariaDB" /> **MariaDB** | `13.1`, `11.8`, `11.4` | Daemon | `3306` | `BACKUP STAGE` quiesce, InnoDB/Aria/MyRocks CoW clone, isolated GTID/binlog coordinates | **GA** |
| <img src="./assets/icons/db-sqlite.svg" width="20" height="20" align="absmiddle" alt="SQLite" /> **SQLite** | `3.55`, `3.54`, `3.53` | Embedded | File | `PRAGMA wal_checkpoint(TRUNCATE)`, strip stale `-wal`/`-shm`, sub-second (`<1s`) CoW clone | **GA** |
| <img src="./assets/icons/db-duckdb.svg" width="20" height="20" align="absmiddle" alt="DuckDB" /> **DuckDB** | `2.0`, `1.5`, `1.4` | Embedded | File | `CHECKPOINT` + WAL truncate, zero-copy hardlink/CoW sharing of immutable Parquet/Iceberg files | **GA** |
| <img src="./assets/icons/db-valkey.svg" width="20" height="20" align="absmiddle" alt="Valkey" /> **Valkey** | `9.2`, `9.1`, `9.0` | Daemon | `6379` | `BGSAVE` / forkless snapshot, isolated RDB/AOF branches, powers multiplayer branch locks | **Data Plane GA** |
| <img src="./assets/icons/db-mongodb.svg" width="20" height="20" align="absmiddle" alt="MongoDB" /> **MongoDB** | `8.3`, `8.0`, `7.0` | Daemon | `27017` | `fsyncLock` / `fsyncUnlock`, strip `mongod.lock`, BSON path `AES-256-GCM` masking & oplog CDC | **Beta** |
| <img src="./assets/icons/db-clickhouse.svg" width="20" height="20" align="absmiddle" alt="ClickHouse" /> **ClickHouse** | `26`, `25`, `24` | Daemon | `8123` | `ALTER TABLE ... FREEZE`, zero-copy metadata/parts CoW, query-cost & runaway-scan guardrails | **Beta** |

> **External Database Import (4 Copy Modes):** Bring a working copy from **Supabase**, **Neon**, **AWS RDS**, **Cloud SQL**, or on-prem into Backwrite using `SchemaOnly`, `SelectedTables`, `BoundedSubset`, or `FullMirror`—verify with row-count + `SHA-256` checksums, test agent changes on CoW branches, and **promote back to production in real time**.

---

## Native Zero-Docker Footprint

No Docker Desktop, no 2–4 GB container VM overhead. Backwrite spawns only the native components you enable:

| Mode / Component | Idle RAM | Idle CPU | Notes |
| :--- | :---: | :---: | :--- |
| **Backwrite Core Daemon** *(Rust gateway, CoW engine, SQLite Git/PR store, embedded UI, Webhook/JWT/SMS stubs)* | **25–45 MB** | `< 1%` | Single `~15–25 MB` static binary |
| **+ Local PostgreSQL 19** *(tuned `64 MB shared_buffers`, `wal_level=logical`)* | **+80–150 MB** | `< 2%` | Auto-sleeps idle agent branches |
| **+ Local SQLite / DuckDB** *(embedded mode)* | **+5–15 MB** | `< 0.5%` | Sub-second `< 1s` CoW branches |
| **+ Valkey & NATS JetStream** *(multiplayer locks & CDC bus)* | **+25–45 MB** | `< 1%` | Spawned only when multiplayer/CDC is enabled |
| **+ Mailpit** *(local SMTP test harness)* | **+15–25 MB** | `< 0.5%` | Spawned on demand |
| **Total — Proxy Mode** *(in front of Supabase / Neon / RDS)* | **~40–70 MB** | **`< 1%`** | Zero local DB required |
| **Total — Full Local Air-Gapped Stack** | **~150–260 MB** | **`< 3%`** | ~10× lighter than Docker BaaS stacks |

---

## Quickstart

![Backwrite OSS Terminal Quickstart](./assets/readme-terminal.svg)

### 1. Install (Online or 100% Air-Gapped)

```bash
# Native binary install (Linux x86_64/arm64, macOS arm64)
curl -fsSL https://backwrite.dev/install.sh | sh

# Or install CLI + MCP server via npm
npm i -g @backwrite/cli @backwrite/mcp
```

### 2. Launch a Local Engine or Proxy an Existing Database

```bash
# Inspect all 8 engines × 3 pinned versions (24 releases)
backwrite engine catalog

# Install online or 100% offline from a signed .tar.zst bundle
backwrite engine install postgres@19
backwrite engine install postgres@17 --bundle ./pg17-linux-x64.tar.zst

# Boot a lightweight local instance (<2s boot, ~80-150 MB RAM, wal_level=logical)
backwrite engine up --name app-db --engine postgres@19 --port 5432

# Or wrap an existing Postgres / Supabase / RDS instance in Proxy Mode (~40-70 MB RAM)
backwrite proxy --upstream postgres://127.0.0.1:5432/app --listen 127.0.0.1:15432

# Switch cleanly between saved local databases (OSS 1-active-primary-engine rule)
backwrite engine switch analytics-db
```

### 3. Branch → Stage → Commit → PR → Real-Time Promote

```bash
# Create an isolated CoW branch with wire-level PII masking enabled
backwrite branch create agent-fix-42 --from main --mask-pii

# Stage auto-detected DDL diffs, commit with synthesized rollback SQL, and run 4 DB CI checks
backwrite stage --ddl
backwrite commit -m "feat: add partial index on invoices(org_id)"
backwrite pr open --checks lock,pii,dry-run,shadow

# Promote verified changes to your target database (or 1-click revert)
backwrite pr promote 1
```

---

## Works With Every AI Coding Agent (`@backwrite/mcp`)

<p>
  <img src="./assets/icons/agent-claude.svg" width="22" height="22" align="absmiddle" alt="Claude Code" /> <strong>Claude Code</strong> &nbsp;·&nbsp;
  <img src="./assets/icons/agent-cursor.svg" width="22" height="22" align="absmiddle" alt="Cursor" /> <strong>Cursor</strong> &nbsp;·&nbsp;
  <img src="./assets/icons/agent-codex.svg" width="22" height="22" align="absmiddle" alt="OpenAI Codex" /> <strong>OpenAI Codex</strong> &nbsp;·&nbsp;
  <img src="./assets/icons/agent-gemini.svg" width="22" height="22" align="absmiddle" alt="Gemini CLI" /> <strong>Gemini CLI</strong> &nbsp;·&nbsp;
  <img src="./assets/icons/agent-copilot.svg" width="22" height="22" align="absmiddle" alt="GitHub Copilot" /> <strong>GitHub Copilot</strong>
</p>

Drop into `~/.claude/mcp.json`, `.cursor/mcp.json`, or your agent's MCP config to expose **35+ native database tools** (Schema, CoW Branching, Guarded Querying, Advisors, plus Multiplayer handoffs: `claim_branch`, `broadcast_status`, `search_agent_notes`, `handoff_branch`):

```json
{
  "mcpServers": {
    "backwrite": {
      "command": "npx",
      "args": ["-y", "@backwrite/mcp", "--config", "./backwrite.toml"]
    }
  }
}
```

---

## Built-In Lightweight Test Harnesses

Test complete end-to-end agent workflows on isolated CoW branches without ever touching real users, production SMTP servers, or third-party webhooks:

| Harness | Footprint | Purpose |
| :--- | :--- | :--- |
| **Mailpit (SMTP)** | `~15–25 MB` Go binary | Catch and inspect transactional emails & magic links locally |
| **Webhook Sink & Replay** | Built-in Rust (`axum`) | Capture outbound webhooks, inspect payloads, and replay deterministically |
| **Synthetic PII Seeder** | Built-in Rust | Populate realistic fake emails, phones, and SSNs with zero production PII |
| **Local JWT / RLS Stub** | Built-in Rust | Mint local test JWT claims to verify Row-Level Security policies per branch |
| **SMS/OTP, S3 & HTTP Cassette Stubs** | Built-in Rust | Deterministic offline verification for auth flows, object writes, and external APIs |

---

## Open Source (`BackWriteOSS`) vs. Enterprise (`bw-ent`)

| Capability | Backwrite Open Source (Apache-2.0) | Backwrite Enterprise Self-Managed (`bw-ent`) |
| :--- | :--- | :--- |
| **Engine Launcher & CoW Branching** | All 8 engines × 24 pinned releases, unlimited saved DBs & CoW branches, **1 active primary engine** (`backwrite engine switch`) | **Unlimited concurrent engines & multi-node HA clusters** across VPCs & sites |
| **Workspaces & Identity** | Solo developer workspace | **Organizations, Teams, SSO (SAML 2.0 / OIDC) & SCIM 2.0** |
| **Wire PII & Permissions** | `AES-256-GCM`, `HMAC` blind-index, AST DDL guardrails, `Read-Only / Branch-Dev / Admin` roles | + **7-Layer Per-Agent RBAC**, automated PII/PHI discovery, Human-in-the-Loop approval gates |
| **External Import & Git PRs** | 4 Copy Modes + `Branch → Stage → Commit → PR → Real-Time Promote` | + Team quorum approval gates & fleet shadow query replay |
| **KMS, Audit & Air-Gapped Licensing** | Local SQLite audit log, zero telemetry, zero time-bombs | BYOK KMS/HSM (Vault Transit, AWS/GCP KMS, PKCS#11), tamper-evident audit exports, signed offline Ed25519 `.lic` |

---

## Inside Your Walls

- **Zero Telemetry by Default:** No outbound analytics, no cloud control plane, no forced update checks.
- **Memory-Safe Wire Cryptography:** All encryption keys, nonces, and plaintext buffers are wrapped in `Zeroizing<T>` and scrubbed on drop.
- **100% Air-Gapped Ready:** Pin exact versions with SHA-256 checksums and install offline using `--bundle <archive.tar.zst>`.

---

## Repository Status & License

> **Initial Public Release Notice:** This repository (`BackWrite/BackWriteOSS`) is being prepared for the public open-source code drop. Follow this repo or visit **[backwrite.dev/docs](https://backwrite.dev/docs)** for architecture documentation, CLI references, and release updates.

Licensed under the **[Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0)**.

---

## Support & Contributions

- **Guided Installation & Setup:** [GETTING_STARTED.md](./GETTING_STARTED.md)
- **Contributing Guidelines:** [CONTRIBUTING.md](./CONTRIBUTING.md)
- **Support, Security & Contributions Email:** [support@backwrite.dev](mailto:support@backwrite.dev)
