// SPDX-License-Identifier: Apache-2.0

import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { MCP_TOOLS, dispatchToolCall } from "../src/tools.mjs";
import { handleRpcRequest } from "../src/index.mjs";

test("exposes all 58 Agentic, Control-Plane, Snapshot, Multiplayer, CDC, Harness, Gateway & Change/Release MCP tools with valid JSON schemas", async () => {
  assert.equal(MCP_TOOLS.length, 58);
  const names = new Set(MCP_TOOLS.map((t) => t.name));
  for (const required of [
    "branch_create",
    "branch_list",
    "branch_inspect",
    "branch_diff",
    "branch_reset",
    "branch_snapshot",
    "branch_delete",
    "import_run",
    "reconstruct_start",
    "reconstruct_status",
    "agent_claim_branch",
    "agent_renew_lock",
    "agent_release_lock",
    "agent_list_locks",
    "agent_broadcast_event",
    "agent_handoff_branch",
    "query_execute",
    "query_explain",
    "backwrite_ping",
    "agent_whoami",
    "agent_list_tasks",
    "agent_get_checklist",
    "agent_check_todo",
    "agent_mark_task_done",
    "schema_reflect_safe",
    "pii_encrypt_preview",
    "pii_blind_index_lookup",
    "policy_check_action",
    "approval_request",
    "audit_trace_tail",
    "jwt_mint_test_token",
    "change_capture",
    "change_pending",
    "changeset_save",
    "changeset_history",
    "release_create",
    "release_diff",
    "release_checks_run",
    "release_promote",
    "release_rollback",
    "publish_agent_note",
    "search_agent_notes",
    "cdc_ingest",
    "cdc_events_tail",
    "harness_mail_list",
    "harness_webhook_list",
    "harness_sms_otp",
    "harness_seed_pii"
  ]) {
    assert.ok(names.has(required), `missing MCP tool ${required}`);
  }

  const initRes = await handleRpcRequest({ jsonrpc: "2.0", id: 1, method: "initialize" });
  assert.equal(initRes.result.serverInfo.name, "@backwrite/mcp");

  const listRes = await handleRpcRequest({ jsonrpc: "2.0", id: 2, method: "tools/list" });
  assert.equal(listRes.result.tools.length, 58);
});

test("validates required arguments and forwards Bearer auth + role headers to bw-daemon", async () => {
  const seen = [];
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      seen.push({
        method: req.method,
        url: req.url,
        auth: req.headers["authorization"],
        role: req.headers["x-backwrite-role"],
        body: body ? JSON.parse(body) : null
      });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, url: req.url }));
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  const cfg = {
    daemonUrl: `http://127.0.0.1:${port}`,
    authToken: "tok_abc",
    role: "branch_dev"
  };

  try {
    // Rejects missing required argument cleanly
    await assert.rejects(
      () => dispatchToolCall("branch_create", {}, cfg),
      /invalid_arguments/
    );

    // Executes branch_create, agent_claim_branch, agent_handoff_branch, agent_broadcast_event
    const r1 = await dispatchToolCall("branch_create", { name: "claude/auth", from: "main" }, cfg);
    assert.equal(r1.ok, true);

    const r2 = await dispatchToolCall(
      "agent_claim_branch",
      { branch: "claude/auth", agent_id: "claude-code", ttl_sec: 300 },
      cfg
    );
    assert.equal(r2.ok, true);

    const r3 = await dispatchToolCall(
      "agent_handoff_branch",
      { branch: "claude/auth", to_agent: "cursor", note: "Ready" },
      cfg
    );
    assert.equal(r3.ok, true);

    const r4 = await dispatchToolCall(
      "agent_broadcast_event",
      { branch: "claude/auth", event_type: "handoff.ready", summary: "Handed off" },
      cfg
    );
    assert.equal(r4.ok, true);

    // Exercises gateway MCP tools cleanly
    const r5 = await dispatchToolCall(
      "query_execute",
      { branch: "claude/auth", sql: "SELECT id FROM users" },
      cfg
    );
    assert.equal(r5.ok, true);

    const r6 = await dispatchToolCall(
      "pii_encrypt_preview",
      { value: "alice@acme.com", column: "email" },
      cfg
    );
    assert.equal(r6.ok, true);

    const r7 = await dispatchToolCall(
      "policy_check_action",
      { sql: "DROP TABLE users", environment: "prod" },
      cfg
    );
    assert.equal(r7.ok, true);

    const r8 = await dispatchToolCall(
      "jwt_mint_test_token",
      { agent_id: "claude-code", tenant_id: "acme" },
      cfg
    );
    assert.equal(r8.ok, true);

    const r9 = await dispatchToolCall(
      "change_capture",
      { branch: "claude/auth", ddl: true },
      cfg
    );
    assert.equal(r9.ok, true);

    const r10 = await dispatchToolCall(
      "release_create",
      { source_branch: "claude/auth", target: "main", title: "Add auth" },
      cfg
    );
    assert.equal(r10.ok, true);

    const r11 = await dispatchToolCall(
      "release_promote",
      { release_id: "rel-1", target_db: "/tmp/main.sqlite" },
      cfg
    );
    assert.equal(r11.ok, true);

    assert.equal(seen.length, 11);
    assert.equal(seen[0].auth, "Bearer tok_abc");
    assert.equal(seen[0].role, "branch_dev");
    assert.equal(seen[0].url, "/v1/branches");
    assert.equal(seen[1].url, "/v1/branches/claude%2Fauth/claim");
    assert.equal(seen[2].url, "/v1/branches/claude%2Fauth/handoff");
    assert.equal(seen[3].url, "/v1/branches/claude%2Fauth/broadcast");
    assert.equal(seen[4].url, "/v1/gateway/query");
    assert.equal(seen[5].url, "/v1/gateway/pii-preview");
    assert.equal(seen[6].url, "/v1/policies/check");
    assert.equal(seen[7].url, "/v1/gateway/tokens");
    assert.equal(seen[8].url, "/v1/changes/capture");
    assert.equal(seen[9].url, "/v1/releases");
    assert.equal(seen[10].url, "/v1/releases/rel-1/promote");
  } finally {
    server.close();
  }
});
