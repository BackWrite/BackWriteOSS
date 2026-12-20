// SPDX-License-Identifier: Apache-2.0

import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { BackwriteClient } from "../src/index.mjs";

test("@backwrite/sdk sends Bearer auth and exercises branch, CDC, multiplayer, and harness APIs", async () => {
  const seen = [];
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      seen.push({
        method: req.method,
        url: req.url,
        auth: req.headers["authorization"],
        body: body ? JSON.parse(body) : null
      });
      if (req.url === "/v1/metrics/prometheus") {
        res.writeHead(200, { "content-type": "text/plain" });
        res.end("backwrite_branches_created_total 2\n");
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, path: req.url }));
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;

  try {
    const client = new BackwriteClient({
      daemonUrl: `http://127.0.0.1:${port}`,
      authToken: "sdk_tok_123"
    });
    const h = await client.health();
    assert.equal(h.ok, true);
    await client.claimLocks({ branch: "feat/x", agent_id: "claude-code", tables: ["orders"] });
    await client.publishAgentNote({
      branch: "feat/x",
      agent_id: "claude-code",
      title: "Checked index",
      body: "No lock contention"
    });
    await client.searchAgentNotes("index", "feat/x");
    await client.harnessSeedPii("customers", 3);
    const prom = await client.prometheusMetrics();
    assert.ok(prom.includes("backwrite_branches_created_total"));
    assert.ok(seen.every((s) => s.auth === "Bearer sdk_tok_123"));
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
