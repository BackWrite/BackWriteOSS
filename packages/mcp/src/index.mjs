#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0

/**
 * Backwrite MCP JSON-RPC 2.0 stdio server (`@backwrite/mcp`).
 * Connects Claude Code, Antigravity, Cursor, Windsurf, VS Code, Codex, and
 * Gemini CLI to `bw-daemon` with scoped per-agent tokens and automatic handshake.
 */

import http from "node:http";
import crypto from "node:crypto";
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
  let httpPort = 0;
  let issuerUrl = process.env.BACKWRITE_OIDC_ISSUER || "https://auth.backwrite.dev";
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--url" && argv[i + 1]) {
      daemonUrl = argv[++i];
    } else if (argv[i] === "--token" && argv[i + 1]) {
      authToken = argv[++i];
    } else if (argv[i] === "--provider" && argv[i + 1]) {
      provider = argv[++i];
    } else if (argv[i] === "--http-port" && argv[i + 1]) {
      httpPort = Number(argv[++i]) || 0;
    } else if (argv[i] === "--issuer" && argv[i + 1]) {
      issuerUrl = argv[++i];
    }
  }
  return { daemonUrl, authToken, provider, httpPort, issuerUrl };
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
          protocolVersion: "2025-03-26",
          capabilities: { tools: {} },
          serverInfo: { name: "@backwrite/mcp", version: "0.4.0" },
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

/**
 * Starts an MCP Streamable HTTP server (`POST /mcp`, `GET /.well-known/oauth-protected-resource`,
 * `GET /health`) bound strictly to loopback by default with OAuth 2.1 / PKCE metadata.
 */
export function startStreamableHttpServer({
  host = "127.0.0.1",
  port = 0,
  config = {},
  issuerUrl = "https://auth.backwrite.dev",
} = {}) {
  const server = http.createServer(async (req, res) => {
    const urlPath = (req.url || "/").split("?")[0];
    if (req.method === "GET" && urlPath === "/health") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, transport: "streamable-http", tools: MCP_TOOLS.length }));
      return;
    }
    if (req.method === "GET" && urlPath === "/.well-known/oauth-protected-resource") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          resource: `http://${host}:${server.address()?.port ?? port}/mcp`,
          authorization_servers: [issuerUrl],
          bearer_methods_supported: ["header"],
          pkce_methods_supported: ["S256"],
          scopes_supported: ["mcp:read", "mcp:branch", "mcp:hitl"],
        })
      );
      return;
    }
    if (req.method === "POST" && urlPath === "/mcp") {
      let body = "";
      for await (const chunk of req) {
        body += chunk;
        if (body.length > 2 * 1024 * 1024) {
          res.writeHead(413, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "payload too large" }));
          return;
        }
      }
      try {
        const rpc = JSON.parse(body);
        const sessionId = req.headers["mcp-session-id"] || `mcp-${crypto.randomUUID()}`;
        const reply = await handleRpcRequest(rpc, config);
        res.writeHead(200, {
          "content-type": "application/json",
          "mcp-session-id": String(sessionId),
        });
        res.end(JSON.stringify(reply));
      } catch (e) {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: e.message } }));
      }
      return;
    }
    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "not found" }));
  });
  return new Promise((resolve) => {
    server.listen(port, host, () => resolve(server));
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const cliConfig = parseCliConfig();
  if (cliConfig.httpPort > 0) {
    startStreamableHttpServer({
      port: cliConfig.httpPort,
      config: cliConfig,
      issuerUrl: cliConfig.issuerUrl,
    });
  } else {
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
}
