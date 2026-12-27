// SPDX-License-Identifier: Apache-2.0
import test from "node:test";
import assert from "node:assert/strict";
import { startStreamableHttpServer } from "../src/index.mjs";

test("MCP Streamable HTTP serves /health, OAuth 2.1 PKCE metadata, and POST /mcp initialize", async () => {
  const server = await startStreamableHttpServer({ port: 0, issuerUrl: "https://idp.acme.com" });
  const { port } = server.address();
  try {
    const h = await fetch(`http://127.0.0.1:${port}/health`).then((r) => r.json());
    assert.equal(h.ok, true);
    assert.equal(h.transport, "streamable-http");

    const oauth = await fetch(`http://127.0.0.1:${port}/.well-known/oauth-protected-resource`).then((r) => r.json());
    assert.deepEqual(oauth.authorization_servers, ["https://idp.acme.com"]);
    assert.deepEqual(oauth.pkce_methods_supported, ["S256"]);

    const initResp = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    });
    assert.ok(initResp.headers.get("mcp-session-id"));
    const initJson = await initResp.json();
    assert.equal(initJson.result.protocolVersion, "2025-03-26");

    const listJson = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
    }).then((r) => r.json());
    const names = new Set(listJson.result.tools.map((t) => t.name));
    for (const expected of [
      "gateway_list_approvals",
      "gateway_risk_report",
      "gateway_audit_verify",
      "gateway_list_engines",
      "dba_explain_analyze",
      "dba_lint_migration_locks",
      "dba_schema_discover",
      "dba_verify_ledger",
    ]) {
      assert.ok(names.has(expected), `missing MCP tool: ${expected}`);
    }
  } finally {
    server.close();
  }
});
