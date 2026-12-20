# Getting Started with Backwrite OSS

Backwrite is a single-binary, zero-Docker control plane for AI-safe database branching, wire-level PII masking, AST DDL guardrails, and scoped multi-agent MCP workflows.

## 1. Install Backwrite

### Fedora / RHEL / Rocky / AlmaLinux (`.rpm`)
Download the latest `backwrite-*.x86_64.rpm` from [GitHub Releases](https://github.com/BackWrite/BackWriteOSS/releases) and install:
```bash
sudo dnf install ./backwrite-*.x86_64.rpm
```

### Ubuntu / Debian (`.deb`)
```bash
sudo apt install ./backwrite_*_amd64.deb
```

### Universal Linux (AppImage or `.tar.zst`)
```bash
chmod +x Backwrite-*.AppImage
./Backwrite-*.AppImage
```

### macOS (Apple Silicon & Intel)
Download `Backwrite-macos-universal.dmg` (or `backwrite-macos-*.tar.zst`) from GitHub Releases and drag **Backwrite Studio** into `/Applications`.

### Windows (`.exe`)
Download `backwrite-windows-x86_64.exe` from GitHub Releases and add it to your `PATH`, or run directly in PowerShell:
```powershell
.\backwrite-windows-x86_64.exe daemon start --port 7432
```

### Air-Gapped / Offline Install
Backwrite makes zero telemetry or phone-home calls. To install database engines offline:
```bash
bw engine install postgres@19 --bundle ./pg19-linux-x64.tar.zst
```

## 2. Launch Backwrite Studio

- From your desktop app menu, open **Backwrite Studio**, or run:
  ```bash
  backwrite-studio
  ```
- Backwrite starts the local Rust daemon (`127.0.0.1:7432`) and opens directly on **Overview**, displaying live daemon RAM, host CPU/RAM, storage, databases, and branches.

## 3. Connect AI Coding Agents (Claude Code, Antigravity, Cursor, Codex, Gemini CLI)

1. Open **Agents & MCP** in the sidebar and click **Create Agent**.
2. Choose a Role Preset (`Reader`, `Builder`, `Reviewer`, or `Custom`), pick allowed engines/databases, branch policy (`Own CoW branches` recommended), allowed commands, schema/table rules, and required checklist items.
3. Select one or more providers (**Claude Code**, **Antigravity**, **Cursor**, **Windsurf**, **VS Code**, **Codex**, **Gemini CLI**, or **Custom MCP**) and choose **Per-provider token**.
4. Copy the generated CLI command or MCP JSON snippet and paste it into your provider:
   - **Claude Code:**
     ```bash
     claude mcp add backwrite-my-agent -- npx -y @backwrite/mcp \
       --url http://127.0.0.1:7432 \
       --token bw_agt_<your-scoped-token> \
       --provider claude-code
     ```
   - **Antigravity / Cursor / Windsurf:** paste the generated `mcpServers` JSON block.
5. As soon as your provider connects, `@backwrite/mcp` runs an automatic `backwrite_ping` handshake and the agent card flips live from `Waiting…` to **`Connected ✓`**.

## 4. Verify Safety & Checklists in 60 Seconds

- Confirm `agent_whoami` returns only the agent's permitted tools (denied tools are never exposed).
- Attempt `agent_mark_task_done` with an unchecked required checklist item — Backwrite blocks completion with `409 Conflict` listing the exact missing items and logs the event to **Audit & Provenance**.
- Open **Audit & Provenance** and click **Verify Integrity** to confirm the tamper-evident event ledger hash chain.

## 5. Support & Contributions

- Questions, bug reports, security disclosures, and contribution inquiries: **support@backwrite.dev**
- Contribution guide: see [CONTRIBUTING.md](./CONTRIBUTING.md)
- Releases & source: https://github.com/BackWrite/BackWriteOSS
