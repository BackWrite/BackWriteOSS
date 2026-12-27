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
  } finally {
    server.close();
  }
});
