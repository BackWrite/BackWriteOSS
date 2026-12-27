// SPDX-License-Identifier: Apache-2.0
import test from "node:test";
import assert from "node:assert/strict";
import { BackwriteClient } from "../src/index.mjs";

test("SDK mintVirtualUri encodes bw_tok_* and rejects raw passwords", () => {
  assert.throws(() =>
    BackwriteClient.mintVirtualUri({
      alias: "prod-ro",
      proxyToken: "raw_secret_pw",
    })
  );
  const uri = BackwriteClient.mintVirtualUri({
    alias: "payments-prod-ro",
    branch: "main",
    engine: "postgres",
    proxyHost: "pg-prod.bw.internal",
    proxyPort: 5432,
    agentRole: "read_only_analyst",
    proxyToken: "bw_tok_js_123",
    mode: "ro",
  });
  assert.ok(uri.startsWith("postgres://"));
  assert.ok(uri.includes("bw_tok_js_123"));
  assert.ok(uri.includes("sslmode=verify-full"));
});
