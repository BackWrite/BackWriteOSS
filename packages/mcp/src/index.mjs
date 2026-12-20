#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0

/**
 * Backwrite MCP JSON-RPC 2.0 stdio server (`@backwrite/mcp`).
 * Connects Claude Code, Antigravity, Cursor, Windsurf, VS Code, Codex, and
 * Gemini CLI to `bw-daemon` with scoped per-agent tokens and automatic handshake.
 */

import readline from "node:readline";
import { MCP_TOOLS, dispatchToolCall } from "./tools.mjs";

const CONTROL_PLANE_TOOLS = new Set([
  "backwrite_ping",
  "agent_whoami",
  "agent_list_tasks",
  "agent_get_checklist",
  "agent_check_todo",
  "agent_mark_task_done",
]);

function parseCliConfig(argv = process.argv.slice(2)) {
  let daemonUrl = process.env.BACKWRITE_URL || "http://127.0.0.1:7432";
  let authToken = process.env.BACKWRITE_AGENT_TOKEN || process.env.BACKWRITE_TOKEN || "";
  let provider = process.env.BACKWRITE_PROVIDER || "";
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--url" && argv[i + 1]) {
      daemonUrl = argv[++i];
    } else if (argv[i] === "--token" && argv[i + 1]) {
      authToken = argv[++i];
    } else if (argv[i] === "--provider" && argv[i + 1]) {
      provider = argv[++i];
    }
  }
  return { daemonUrl, authToken, provider };
}

let cachedExposedTools = null;

async function runAutomaticHandshake(config) {
  if (!config.authToken || !config.authToken.startsWith("bw_agt_")) {
    return null;
  }
  try {
    const res = await dispatchToolCall(
      "backwrite_ping",
      { provider: config.provider || "" },
      config
    );
    if (Array.isArray(res?.exposed_tools)) {
      cachedExposedTools = new Set(res.exposed_tools);
    }
    return res;
  } catch {
    return null;
  }
}

export async function handleRpcRequest(req, config = {}) {
  const id = req?.id ?? null;
  const method = req?.method;
  try {
    if (method === "initialize") {
      await runAutomaticHandshake(config);
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2024-11-05",
          capabilities: { tools: {} },
          serverInfo: { name: "@backwrite/mcp", version: "0.1.0" },
        },
      };
    }
    if (method === "ping") {
      await runAutomaticHandshake(config);
      return { jsonrpc: "2.0", id, result: {} };
    }
    if (method === "tools/list") {
      if (config.authToken?.startsWith("bw_agt_") && cachedExposedTools === null) {
        await runAutomaticHandshake(config);
      }
      const tools = cachedExposedTools
        ? MCP_TOOLS.filter((t) => CONTROL_PLANE_TOOLS.has(t.name) || cachedExposedTools.has(t.name))
        : MCP_TOOLS;
      return { jsonrpc: "2.0", id, result: { tools } };
    }
    if (method === "tools/call") {
      const toolName = req?.params?.name;
      const toolArgs = req?.params?.arguments || {};
      const data = await dispatchToolCall(toolName, toolArgs, config);
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
          isError: false,
        },
      };
    }
    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    };
  } catch (err) {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        content: [{ type: "text", text: JSON.stringify({ error: err.message }) }],
        isError: true,
      },
    };
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const cliConfig = parseCliConfig();
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const msg = JSON.parse(trimmed);
      if (msg.id === undefined) return;
      const reply = await handleRpcRequest(msg, cliConfig);
      process.stdout.write(`${JSON.stringify(reply)}\n`);
    } catch (e) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: e.message } })}\n`
      );
    }
  });
}
