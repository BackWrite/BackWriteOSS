// SPDX-License-Identifier: Apache-2.0

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

/**
 * Authoritative catalog of Agentic, Snapshot & Multiplayer CoW MCP tools
 * backed by `bw-daemon` HTTP/SSE routes.
 */

function loadCliCredentials() {
  const home = process.env.BACKWRITE_HOME || path.join(os.homedir(), ".backwrite");
  try {
    const parsed = JSON.parse(fs.readFileSync(path.join(home, "state", "credentials.json"), "utf8"));
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch {
    return null;
  }
}

export const MCP_TOOLS = [
  // ── 10 Agentic CoW Tools (Section 10) ────────────────────────────────────
  {
    name: "branch_create",
    description: "Create an isolated Copy-on-Write database branch with measured clone timing with optional TTL and immediate multiplayer lock claim.",
    inputSchema: {
      type: "object",
      required: ["name"],
      properties: {
        instance: { type: "string", description: "Target Backwrite instance name (default: daemon default)" },
        name: { type: "string", description: "Branch name (e.g., claude/auth)" },
        from: { type: "string", description: "Parent branch name (default: main)" },
        ttl_minutes: { type: "integer", minimum: 0 },
        scope_mode: {type:"string",enum:["full-cow","schema-only","selected-with-data","selected-without-data","subset","synthetic-seed"]},
        selected_tables: {type:"array",items:{type:"string"},uniqueItems:true},
        schema_only_tables: {type:"array",items:{type:"string"},uniqueItems:true},
        keep_unselected_empty: {type:"boolean"},
        auto_fk: {type:"boolean",description:"Include foreign-key parent tables; defaults to true"},
        row_limit: {type:"integer",minimum:1},
        row_filter: {type:"string",description:"Server-validated predicate for the selected engine/tables"},
        pii_mode: {type:"string",enum:["mask-wire","scrub-clone","unmasked"]},
        ast_mode: {type:"string",enum:["strict","permissive"]},
        assigned_role: {type:"string",enum:["masked_agent","read_write","read_only"]},
      from_snapshot: { type: "string", description: "Verified snapshot ID in the target instance" },
      pinned: { type: "boolean", description: "Persist branch retention pin" },
      idle_sleep_minutes: { type: "integer", minimum: 0 },
      port: { type: "integer", minimum: 1, maximum: 65535 },
        claim_agent: { type: "string", description: "Optional agent ID to claim lock on creation" }
      }
    }
  },
  {
    name: "branch_list",
    description: "List all tracked Copy-on-Write branches and lineage metadata for an instance.",
    inputSchema: {
      type: "object",
      properties: {
        instance: { type: "string" }
      }
    }
  },
  {
    name: "branch_inspect",
    description: "Inspect a single branch (port, DSN, thin disk usage, parent, children, and active lock owner).",
    inputSchema: {
      type: "object",
      required: ["name"],
      properties: {
        instance: { type: "string" },
        name: { type: "string" }
      }
    }
  },
  {
    name: "branch_diff",
    description: "Compare two branches returning filesystem diff plus real DDL and per-table row-count deltas.",
    inputSchema: {
      type: "object",
      required: ["branch_b"],
      properties: {
        instance: { type: "string" },
        branch_a: { type: "string", description: "Base branch (default: main)" },
        branch_b: { type: "string", description: "Target branch" }
      }
    }
  },
  {
    name: "branch_reset",
    description: "Reset a non-main branch back to its parent branch or a sealed snapshot ID/tag.",
    inputSchema: {
      type: "object",
      required: ["name"],
      properties: {
        instance: { type: "string" },
        name: { type: "string" },
        to: { type: "string", description: "Optional parent branch or snapshot ID/tag" }
      }
    }
  },
  {
    name: "branch_snapshot",
    description: "Seal an immutable SHA-256 Copy-on-Write snapshot with an optional tag.",
    inputSchema: {
      type: "object",
      required: ["name"],
      properties: {
        instance: { type: "string" },
        name: { type: "string" },
        tag: { type: "string" },
        wal_coordinate: { type: "string" }
      }
    }
  },
  {
    name: "branch_delete",
    description: "Stop and delete a non-main Copy-on-Write branch and reclaim its local storage.",
    inputSchema: {
      type: "object",
      required: ["name"],
      properties: {
        instance: { type: "string" },
        name: { type: "string" },
        force: { type: "boolean" }
      }
    }
  },
  {
    name: "import_run",
    description: "Import schema and/or data from an external database URI in 4 modes (schema_only, selected_tables, bounded_subset, full_mirror).",
    inputSchema: {
      type: "object",
      required: ["source_uri", "mode"],
      properties: {
        instance: { type: "string" },
        source_uri: { type: "string" },
        mode: { type: "object", description: "Tagged ImportMode object" },
        mask_rules: { type: "object" },
        expected_sha256: { type: "string" }
      }
    }
  },
  {
    name: "reconstruct_start",
    description: "Start the asynchronous 4-stage Prod Reconstruct pipeline (returns job_id and SSE events_url).",
    inputSchema: {
      type: "object",
      required: ["target_branch"],
      properties: {
        instance: { type: "string" },
        source_branch: { type: "string" },
        source_uri: { type: "string" },
        snapshot_id: { type: "string" },
        target_branch: { type: "string" },
        target_point_in_time: { type: "string" },
        pii_columns: { type: "array", items: { type: "string" } },
        require_pii_rules: { type: "boolean" }
      }
    }
  },
  {
    name: "reconstruct_status",
    description: "Poll or stream 4-stage Prod Reconstruct events for a job_id.",
    inputSchema: {
      type: "object",
      required: ["job_id"],
      properties: {
        instance: { type: "string" },
        job_id: { type: "string" }
      }
    }
  },

  // ── 6 Multiplayer Agent Coordination Tools (Section 11) ──────────────────
  {
    name: "agent_claim_branch",
    description: "Acquire an exclusive Valkey/SQLite multiplayer write lock on a branch (and optional table scope).",
    inputSchema: {
      type: "object",
      required: ["branch", "agent_id"],
      properties: {
        instance: { type: "string" },
        branch: { type: "string" },
        agent_id: { type: "string" },
        tables: { type: "array", items: { type: "string" } },
        ttl_sec: { type: "integer", minimum: 10 }
      }
    }
  },
  {
    name: "agent_renew_lock",
    description: "Extend an active multiplayer branch write lock lease.",
    inputSchema: {
      type: "object",
      required: ["branch", "agent_id"],
      properties: {
        instance: { type: "string" },
        branch: { type: "string" },
        agent_id: { type: "string" },
        ttl_sec: { type: "integer", minimum: 10 }
      }
    }
  },
  {
    name: "agent_release_lock",
    description: "Release an active multiplayer branch write lock.",
    inputSchema: {
      type: "object",
      required: ["branch"],
      properties: {
        instance: { type: "string" },
        branch: { type: "string" },
        agent_id: { type: "string" }
      }
    }
  },
  {
    name: "agent_list_locks",
    description: "List all active unexpired multiplayer branch locks for an instance.",
    inputSchema: {
      type: "object",
      properties: {
        instance: { type: "string" }
      }
    }
  },
  {
    name: "agent_broadcast_event",
    description: "Publish a structured multiplayer lifecycle event (branch.created, schema.conflict, handoff.ready) over NATS.",
    inputSchema: {
      type: "object",
      required: ["branch", "event_type", "summary"],
      properties: {
        instance: { type: "string" },
        branch: { type: "string" },
        event_type: { type: "string" },
        actor: { type: "string" },
        summary: { type: "string" }
      }
    }
  },
  {
    name: "agent_handoff_branch",
    description: "Atomically transfer branch ownership and Valkey lock lease to another agent or teammate and broadcast handoff.ready.",
    inputSchema: {
      type: "object",
      required: ["branch", "to_agent"],
      properties: {
        instance: { type: "string" },
        branch: { type: "string" },
        to_agent: { type: "string" },
        note: { type: "string" },
        ttl_sec: { type: "integer", minimum: 10 }
      }
    }
  },
  // ── 9 Gateway, PII Crypto & 7-Layer Policy MCP Tools ──────────────────────
  {
    name: "query_execute",
    description: "Execute SQL through bw-gateway with AST guardrails, 7-layer permissions, RLS injection, and wire-level AES-256-GCM PII masking.",
    inputSchema: {
      type: "object",
      required: ["sql"],
      properties: {
        instance: { type: "string" },
        branch: { type: "string" },
        sql: { type: "string" },
        agent_id: { type: "string" },
        role: { type: "string" },
        tenant_id: { type: "string" },
        environment: { type: "string" }
      }
    }
  },
  {
    name: "query_explain",
    description: "Run an EXPLAIN query plan check through bw-gateway without mutating database state.",
    inputSchema: {
      type: "object",
      required: ["sql"],
      properties: {
        instance: { type: "string" },
        branch: { type: "string" },
        sql: { type: "string" },
        agent_id: { type: "string" },
        role: { type: "string" }
      }
    }
  },
  {
    name: "schema_reflect_safe",
    description: "Inspect branch table and column metadata with DENY_HIDDEN columns stripped for the calling agent.",
    inputSchema: {
      type: "object",
      properties: {
        instance: { type: "string" },
        branch: { type: "string" },
        agent_id: { type: "string" },
        role: { type: "string" }
      }
    }
  },
  {
    name: "pii_encrypt_preview",
    description: "Preview raw vs. AES-256-GCM (enc_v1), HMAC blind-index (bidx), MASK_READ, and SYNTHETIC_SWAP wire output.",
    inputSchema: {
      type: "object",
      required: ["value"],
      properties: {
        value: { type: "string" },
        table: { type: "string" },
        column: { type: "string" }
      }
    }
  },
  {
    name: "pii_blind_index_lookup",
    description: "Compute a deterministic HMAC-SHA256 blind-index token (bidx:) for exact-match WHERE lookups without exposing plaintext PII.",
    inputSchema: {
      type: "object",
      required: ["value"],
      properties: {
        value: { type: "string" },
        table: { type: "string" },
        column: { type: "string" }
      }
    }
  },
  {
    name: "policy_check_action",
    description: "Dry-run a SQL statement against the 7-layer gateway permissions matrix and AST guardrails.",
    inputSchema: {
      type: "object",
      required: ["sql"],
      properties: {
        agent_id: { type: "string" },
        role: { type: "string" },
        tenant_id: { type: "string" },
        environment: { type: "string" },
        engine: { type: "string" },
        sql: { type: "string" }
      }
    }
  },
  {
    name: "approval_request",
    description: "Check whether a destructive SQL action triggers a REQUIRE_APPROVAL gate and return its decision metadata.",
    inputSchema: {
      type: "object",
      required: ["sql"],
      properties: {
        agent_id: { type: "string" },
        role: { type: "string" },
        environment: { type: "string" },
        sql: { type: "string" }
      }
    }
  },
  {
    name: "audit_trace_tail",
    description: "Read recent redacted gateway audit records filtered by agent, branch, or outcome.",
    inputSchema: {
      type: "object",
      properties: {
        agent: { type: "string" },
        branch: { type: "string" },
        outcome: { type: "string" },
        limit: { type: "integer", minimum: 1, maximum: 500 }
      }
    }
  },
  {
    name: "jwt_mint_test_token",
    description: "Mint a signed local HS256 test JWT for offline Row-Level Security testing without external identity providers.",
    inputSchema: {
      type: "object",
      required: ["agent_id"],
      properties: {
        agent_id: { type: "string" },
        role: { type: "string" },
        tenant_id: { type: "string" },
        ttl_sec: { type: "integer", minimum: 10 }
      }
    }
  },
  {
    name: "change_capture",
    description: "Capture pending DDL diffs, explicit SQL migration files, or allowlisted seed-table deltas on a database branch.",
    inputSchema: {
      type: "object",
      required: ["branch"],
      properties: {
        branch: { type: "string" },
        ddl: { type: "boolean" },
        base_db: { type: "string" },
        branch_db: { type: "string" },
        table: { type: "string" },
        sql_file: { type: "string" },
        rollback_file: { type: "string" },
        allow_irreversible: { type: "boolean" }
      }
    }
  },
  {
    name: "change_pending",
    description: "List captured pending database changes on a branch and check for post-capture schema drift.",
    inputSchema: {
      type: "object",
      required: ["branch"],
      properties: {
        branch: { type: "string" },
        live_schema_hash: { type: "string" }
      }
    }
  },
  {
    name: "changeset_save",
    description: "Save captured pending database changes on a branch into an immutable SHA-256 changeset.",
    inputSchema: {
      type: "object",
      required: ["branch", "message"],
      properties: {
        branch: { type: "string" },
        message: { type: "string" },
        author: { type: "string" },
        author_type: { type: "string", enum: ["human", "agent"] },
        live_schema_hash: { type: "string" },
        allow_irreversible: { type: "boolean" }
      }
    }
  },
  {
    name: "changeset_history",
    description: "List immutable SHA-256 database changeset history filtered by branch or author.",
    inputSchema: {
      type: "object",
      properties: {
        branch: { type: "string" },
        author: { type: "string" },
        limit: { type: "integer", minimum: 1, maximum: 500 }
      }
    }
  },
  {
    name: "release_create",
    description: "Create a database release proposal targeting local main or an external production database.",
    inputSchema: {
      type: "object",
      required: ["source_branch", "target", "title"],
      properties: {
        source_branch: { type: "string" },
        target: { type: "string" },
        title: { type: "string" },
        description: { type: "string" },
        author: { type: "string" },
        base_schema_hash: { type: "string" }
      }
    }
  },
  {
    name: "release_diff",
    description: "Inspect the forward SQL, rollback SQL, and unified schema diff of a database release.",
    inputSchema: {
      type: "object",
      required: ["release_id"],
      properties: {
        release_id: { type: "string" }
      }
    }
  },
  {
    name: "release_checks_run",
    description: "Run all 4 automated database CI checks (lock_risk, pii_policy, dry_run_rollback, shadow_query) on a release.",
    inputSchema: {
      type: "object",
      required: ["release_id"],
      properties: {
        release_id: { type: "string" },
        target_db: { type: "string" },
        shadow_queries: { type: "array", items: { type: "object" } }
      }
    }
  },
  {
    name: "release_promote",
    description: "Promote a verified READY database release in real time to local main or an external vendor target.",
    inputSchema: {
      type: "object",
      required: ["release_id"],
      properties: {
        release_id: { type: "string" },
        target_db: { type: "string" },
        target_uri: { type: "string" },
        applied_by: { type: "string" }
      }
    }
  },
  {
    name: "release_rollback",
    description: "Execute verified rollback_sql on the target database for a promoted release (1-click rollback).",
    inputSchema: {
      type: "object",
      required: ["release_id"],
      properties: {
        release_id: { type: "string" },
        target_db: { type: "string" },
        target_uri: { type: "string" },
        applied_by: { type: "string" }
      }
    }
  },
  // ── Multiplayer Shared Memory, CDC & Built-In Test Harness Tools ─────────
  {
    name: "publish_agent_note",
    description: "Publish an AES-256-GCM encrypted, PII-scrubbed note to shared agent memory so teammates avoid repeating work.",
    inputSchema: {
      type: "object",
      required: ["branch", "agent_id", "title", "body"],
      properties: {
        instance: { type: "string" },
        branch: { type: "string" },
        agent_id: { type: "string" },
        title: { type: "string" },
        body: { type: "string" },
        tags: { type: "array", items: { type: "string" } }
      }
    }
  },
  {
    name: "search_agent_notes",
    description: "Semantically search shared encrypted agent memory notes without exposing raw PII.",
    inputSchema: {
      type: "object",
      required: ["query"],
      properties: {
        query: { type: "string" },
        instance: { type: "string" },
        branch: { type: "string" },
        limit: { type: "integer", minimum: 1, maximum: 100 }
      }
    }
  },
  {
    name: "cdc_ingest",
    description: "Ingest a logical-replication CDC frame through bw-gateway PII scrubbing into Valkey 8 and NATS JetStream.",
    inputSchema: {
      type: "object",
      required: ["stream_id"],
      properties: {
        stream_id: { type: "string" },
        table_name: { type: "string" },
        raw_wal_line: { type: "string" },
        coordinate: { type: "string" },
        after: { type: "object" }
      }
    }
  },
  {
    name: "cdc_events_tail",
    description: "Read recent PII-scrubbed CDC events and stream checkpoints.",
    inputSchema: {
      type: "object",
      properties: {
        stream_id: { type: "string" },
        limit: { type: "integer", minimum: 1, maximum: 500 }
      }
    }
  },
  {
    name: "harness_mail_list",
    description: "Search emails captured by the built-in Mailpit / local SMTP catcher.",
    inputSchema: {
      type: "object",
      properties: {
        branch: { type: "string" },
        q: { type: "string" },
        limit: { type: "integer", minimum: 1, maximum: 200 }
      }
    }
  },
  {
    name: "harness_webhook_list",
    description: "List outbound webhooks captured during isolated branch tests.",
    inputSchema: {
      type: "object",
      properties: {
        branch: { type: "string" },
        limit: { type: "integer", minimum: 1, maximum: 200 }
      }
    }
  },
  {
    name: "harness_sms_otp",
    description: "Fetch captured SMS/WhatsApp messages and auto-extracted verification OTP codes.",
    inputSchema: {
      type: "object",
      properties: {
        branch: { type: "string" },
        to: { type: "string" }
      }
    }
  },
  {
    name: "harness_seed_pii",
    description: "Generate deterministic synthetic RFC 2606 PII fixture rows and SQL INSERT statements.",
    inputSchema: {
      type: "object",
      required: ["table"],
      properties: {
        table: { type: "string" },
        count: { type: "integer", minimum: 1, maximum: 5000 },
        seed: { type: "string" }
      }
    }
  }
];

function requireString(args, key) {
  const val = args?.[key];
  if (typeof val !== "string" || val.trim() === "") {
    throw new Error(`invalid_arguments: missing required non-empty string '${key}'`);
  }
  return val.trim();
}

function buildHeaders(config) {
  const headers = { "content-type": "application/json" };
  if (config.authToken) {
    headers["authorization"] = `Bearer ${config.authToken}`;
  }
  if (config.role) {
    headers["x-backwrite-role"] = config.role;
  }
  if (config.enterprise) {
    headers["x-backwrite-enterprise"] = "true";
  }
  return headers;
}

async function daemonFetch(config, method, path, body = undefined) {
  const url = `${config.daemonUrl.replace(/\/$/, "")}${path}`;
  const init = { method, headers: buildHeaders(config) };
  if (body !== undefined) {
    init.body = JSON.stringify(body);
  }
  const res = await fetch(url, init);
  const text = await res.text();
  if (!res.ok) {
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { error: "http_error", message: text };
    }
    const code = parsed.error || `http_${res.status}`;
    throw new Error(`${code}: ${parsed.message || text}`);
  }
  try {
    return JSON.parse(text);
  } catch {
    return { raw: text };
  }
}

export async function dispatchToolCall(name, args = {}, config = {}) {
  const saved = loadCliCredentials();
  const cfg = {
    daemonUrl: config.daemonUrl || process.env.BACKWRITE_DAEMON_URL || saved?.daemon_url || "http://127.0.0.1:7432",
    authToken: config.authToken || process.env.BACKWRITE_DAEMON_TOKEN || saved?.token || "",
    role: config.role || process.env.BACKWRITE_AGENT_ROLE || "branch_dev",
    enterprise: Boolean(config.enterprise || process.env.BACKWRITE_ENTERPRISE === "true")
  };
  const instQuery = args.instance ? `?instance=${encodeURIComponent(args.instance)}` : "";

  switch (name) {
    case "snapshot_create":
      return daemonFetch(cfg,"POST","/v1/snapshots",{instance:args.instance,branch:requireString(args,"branch"),tag:args.tag,note:args.note,author:args.author,trigger:args.trigger || "pre-agent",pinned:Boolean(args.pinned),quiesce:true,verify:true});
    case "snapshot_inspect":
      return daemonFetch(cfg,"GET",`/v1/snapshots/${encodeURIComponent(requireString(args,"snapshot_id"))}${instQuery}`);
    case "snapshot_list":
      return daemonFetch(cfg,"GET",`/v1/snapshots${instQuery}`);
    case "snapshot_pin":
    case "snapshot_unpin":
    case "snapshot_clone":
    case "snapshot_diff":
    case "snapshot_verify":
    case "snapshot_delete": {
      const id=requireString(args,"snapshot_id");
      const action=name==="snapshot_unpin"?"pin":name.slice("snapshot_".length);
      if(action==="clone") requireString(args,"new_branch");
      if(action==="diff") requireString(args,"against");
      if(action==="delete" && requireString(args,"confirmation")!==id) throw new Error("invalid_arguments: exact snapshot ID confirmation required");
      return daemonFetch(cfg,"POST",`/v1/snapshots/${encodeURIComponent(id)}/actions`,{instance:args.instance,action,pinned:name!=="snapshot_unpin",new_branch:args.new_branch,against:args.against,against_snapshot:Boolean(args.against_snapshot),confirmation:args.confirmation});
    }
    case "pitr_restore":
      if(args.mode && args.mode!=="fork") throw new Error("invalid_arguments: agent restores use Safe Fork; protected in-place restore requires its human approval executor");
      return daemonFetch(cfg,"POST","/v1/snapshots/restore",{instance:args.instance,snapshot:requireString(args,"snapshot_id"),branch:requireString(args,"new_branch"),mode:"fork",target_kind:args.target_kind || "snapshot",coordinate:args.coordinate,execute:Boolean(args.execute)});

    case "branch_create": {
      const branchName = requireString(args, "name");
      return daemonFetch(cfg, "POST", "/v1/branches", {
        instance: args.instance,
        name: branchName,
        from: args.from,
        ttl_minutes: args.ttl_minutes,
        claim_agent: args.claim_agent,
        from_snapshot: args.from_snapshot,
        pinned: Boolean(args.pinned),
        scope_mode: args.scope_mode,
        selected_tables: args.selected_tables,
        schema_only_tables: args.schema_only_tables,
        keep_unselected_empty: args.keep_unselected_empty,
        auto_fk: args.auto_fk,
        row_limit: args.row_limit,
        row_filter: args.row_filter,
        pii_mode: args.pii_mode,
        ast_mode: args.ast_mode,
        assigned_role: args.assigned_role,
        idle_sleep_minutes: args.idle_sleep_minutes,
        port: args.port
      });
    }
    case "branch_list":
      return daemonFetch(cfg, "GET", `/v1/branches${instQuery}`);
    case "branch_inspect": {
      const branchName = requireString(args, "name");
      return daemonFetch(cfg, "GET", `/v1/branches/${encodeURIComponent(branchName)}${instQuery}`);
    }
    case "branch_diff": {
      const b = requireString(args, "branch_b");
      const params = new URLSearchParams();
      if (args.instance) params.set("instance", args.instance);
      if (args.branch_a) params.set("against", args.branch_a);
      const qs = params.toString() ? `?${params.toString()}` : "";
      return daemonFetch(cfg, "GET", `/v1/branches/${encodeURIComponent(b)}/diff${qs}`);
    }
    case "branch_reset": {
      const branchName = requireString(args, "name");
      return daemonFetch(cfg, "POST", `/v1/branches/${encodeURIComponent(branchName)}/reset`, {
        instance: args.instance,
        to: args.to
      });
    }
    case "branch_snapshot": {
      const branchName = requireString(args, "name");
      return daemonFetch(cfg, "POST", `/v1/branches/${encodeURIComponent(branchName)}/snapshot`, {
        instance: args.instance,
        tag: args.tag,
        wal_coordinate: args.wal_coordinate
      });
    }
    case "branch_delete": {
      const branchName = requireString(args, "name");
      const params = new URLSearchParams();
      if (args.instance) params.set("instance", args.instance);
      if (args.force) params.set("force", "true");
      const qs = params.toString() ? `?${params.toString()}` : "";
      return daemonFetch(cfg, "DELETE", `/v1/branches/${encodeURIComponent(branchName)}${qs}`);
    }
    case "import_run": {
      const sourceUri = requireString(args, "source_uri");
      if (!args.mode || typeof args.mode !== "object") {
        throw new Error("invalid_arguments: missing required object 'mode'");
      }
      return daemonFetch(cfg, "POST", "/v1/import", {
        instance: args.instance,
        source_uri: sourceUri,
        mode: args.mode,
        mask_rules: args.mask_rules,
        expected_sha256: args.expected_sha256
      });
    }
    case "reconstruct_start": {
      const targetBranch = requireString(args, "target_branch");
      return daemonFetch(cfg, "POST", "/v1/reconstruct", {
        instance: args.instance,
        source_branch: args.source_branch || "main",
        source_uri: args.source_uri,
        snapshot_id: args.snapshot_id,
        target_branch: targetBranch,
        target_point_in_time: args.target_point_in_time,
        pii_columns: args.pii_columns || [],
        require_pii_rules: Boolean(args.require_pii_rules)
      });
    }
    case "reconstruct_status": {
      const jobId = requireString(args, "job_id");
      return daemonFetch(cfg, "GET", `/v1/reconstruct/${encodeURIComponent(jobId)}/events${instQuery}`);
    }
    case "agent_claim_branch": {
      const branch = requireString(args, "branch");
      const agentId = requireString(args, "agent_id");
      return daemonFetch(cfg, "POST", `/v1/branches/${encodeURIComponent(branch)}/claim`, {
        instance: args.instance,
        agent_id: agentId,
        tables: args.tables || [],
        ttl_sec: args.ttl_sec
      });
    }
    case "agent_renew_lock": {
      const branch = requireString(args, "branch");
      const agentId = requireString(args, "agent_id");
      return daemonFetch(cfg, "POST", `/v1/branches/${encodeURIComponent(branch)}/renew`, {
        instance: args.instance,
        agent_id: agentId,
        ttl_sec: args.ttl_sec
      });
    }
    case "agent_release_lock": {
      const branch = requireString(args, "branch");
      return daemonFetch(cfg, "POST", `/v1/branches/${encodeURIComponent(branch)}/release`, {
        instance: args.instance,
        agent_id: args.agent_id
      });
    }
    case "agent_list_locks":
      return daemonFetch(cfg, "GET", `/v1/locks${instQuery}`);
    case "agent_broadcast_event": {
      const branch = requireString(args, "branch");
      const eventType = requireString(args, "event_type");
      const summary = requireString(args, "summary");
      return daemonFetch(cfg, "POST", `/v1/branches/${encodeURIComponent(branch)}/broadcast`, {
        instance: args.instance,
        event_type: eventType,
        actor: args.actor,
        summary
      });
    }
    case "agent_handoff_branch": {
      const branch = requireString(args, "branch");
      const toAgent = requireString(args, "to_agent");
      return daemonFetch(cfg, "POST", `/v1/branches/${encodeURIComponent(branch)}/handoff`, {
        instance: args.instance,
        to_agent: toAgent,
        note: args.note,
        ttl_sec: args.ttl_sec
      });
    }
    case "query_execute": {
      const sql = requireString(args, "sql");
      return daemonFetch(cfg, "POST", "/v1/gateway/query", {
        instance: args.instance,
        branch: args.branch || "main",
        sql,
        agent_id: args.agent_id || "claude-code",
        role: args.role || cfg.role,
        tenant_id: args.tenant_id,
        environment: args.environment
      });
    }
    case "query_explain": {
      const sql = requireString(args, "sql");
      const prefixed = /^\s*explain\b/i.test(sql) ? sql : `EXPLAIN QUERY PLAN ${sql}`;
      return daemonFetch(cfg, "POST", "/v1/gateway/query", {
        instance: args.instance,
        branch: args.branch || "main",
        sql: prefixed,
        agent_id: args.agent_id || "claude-code",
        role: args.role || cfg.role
      });
    }
    case "schema_reflect_safe": {
      return daemonFetch(cfg, "POST", "/v1/gateway/schema", {
        instance: args.instance,
        branch: args.branch || "main",
        agent_id: args.agent_id || "claude-code",
        role: args.role || cfg.role
      });
    }
    case "pii_encrypt_preview":
    case "pii_blind_index_lookup": {
      const value = requireString(args, "value");
      return daemonFetch(cfg, "POST", "/v1/gateway/pii-preview", {
        value,
        table: args.table || "users",
        column: args.column || "email"
      });
    }
    case "policy_check_action":
    case "approval_request": {
      const sql = requireString(args, "sql");
      return daemonFetch(cfg, "POST", "/v1/policies/check", {
        agent_id: args.agent_id || "claude-code",
        role: args.role || cfg.role,
        tenant_id: args.tenant_id,
        environment: args.environment || "cow_branch",
        engine: args.engine || "postgres",
        sql
      });
    }
    case "audit_trace_tail": {
      const params = new URLSearchParams();
      if (args.agent) params.set("agent", args.agent);
      if (args.branch) params.set("branch", args.branch);
      if (args.outcome) params.set("outcome", args.outcome);
      if (args.limit) params.set("limit", String(args.limit));
      const qs = params.toString() ? `?${params.toString()}` : "";
      return daemonFetch(cfg, "GET", `/v1/gateway/audit${qs}`);
    }
    case "jwt_mint_test_token": {
      const agentId = requireString(args, "agent_id");
      return daemonFetch(cfg, "POST", "/v1/gateway/tokens", {
        agent_id: agentId,
        role: args.role || cfg.role,
        tenant_id: args.tenant_id,
        ttl_sec: args.ttl_sec || 3600,
        jwt: true
      });
    }
    case "change_capture": {
      const branch = requireString(args, "branch");
      return daemonFetch(cfg, "POST", "/v1/changes/capture", {
        branch,
        ddl: args.ddl ?? true,
        base_db: args.base_db,
        branch_db: args.branch_db,
        table: args.table,
        sql_file: args.sql_file,
        rollback_file: args.rollback_file,
        allow_irreversible: Boolean(args.allow_irreversible)
      });
    }
    case "change_pending": {
      const branch = requireString(args, "branch");
      const params = new URLSearchParams({ branch });
      if (args.live_schema_hash) params.set("live_schema_hash", args.live_schema_hash);
      return daemonFetch(cfg, "GET", `/v1/changes/pending?${params.toString()}`);
    }
    case "changeset_save": {
      const branch = requireString(args, "branch");
      const message = requireString(args, "message");
      return daemonFetch(cfg, "POST", "/v1/changesets", {
        branch,
        message,
        author: args.author || "claude-code",
        author_type: args.author_type,
        live_schema_hash: args.live_schema_hash,
        allow_irreversible: Boolean(args.allow_irreversible)
      });
    }
    case "changeset_history": {
      const params = new URLSearchParams();
      if (args.branch) params.set("branch", args.branch);
      if (args.author) params.set("author", args.author);
      if (args.limit) params.set("limit", String(args.limit));
      const qs = params.toString() ? `?${params.toString()}` : "";
      return daemonFetch(cfg, "GET", `/v1/changesets${qs}`);
    }
    case "release_create": {
      const source_branch = requireString(args, "source_branch");
      const target = requireString(args, "target");
      const title = requireString(args, "title");
      return daemonFetch(cfg, "POST", "/v1/releases", {
        source_branch,
        target,
        title,
        description: args.description || "",
        author: args.author || "claude-code",
        base_schema_hash: args.base_schema_hash
      });
    }
    case "release_diff": {
      const releaseId = requireString(args, "release_id");
      return daemonFetch(cfg, "GET", `/v1/releases/${encodeURIComponent(releaseId)}/diff`);
    }
    case "release_checks_run": {
      const releaseId = requireString(args, "release_id");
      return daemonFetch(cfg, "POST", `/v1/releases/${encodeURIComponent(releaseId)}/checks`, {
        target_db: args.target_db,
        shadow_queries: args.shadow_queries || []
      });
    }
    case "release_promote": {
      const releaseId = requireString(args, "release_id");
      return daemonFetch(cfg, "POST", `/v1/releases/${encodeURIComponent(releaseId)}/promote`, {
        target_db: args.target_db,
        target_uri: args.target_uri,
        applied_by: args.applied_by || "claude-code"
      });
    }
    case "release_rollback": {
      const releaseId = requireString(args, "release_id");
      return daemonFetch(cfg, "POST", `/v1/releases/${encodeURIComponent(releaseId)}/rollback`, {
        target_db: args.target_db,
        target_uri: args.target_uri,
        applied_by: args.applied_by || "claude-code"
      });
    }
    case "publish_agent_note": {
      return daemonFetch(cfg, "POST", "/v1/multiplayer/notes", {
        instance: args.instance,
        branch: requireString(args, "branch"),
        agent_id: requireString(args, "agent_id"),
        title: requireString(args, "title"),
        body: requireString(args, "body"),
        tags: args.tags || []
      });
    }
    case "search_agent_notes": {
      const params = new URLSearchParams();
      params.set("q", requireString(args, "query"));
      if (args.instance) params.set("instance", args.instance);
      if (args.branch) params.set("branch", args.branch);
      if (args.limit) params.set("limit", String(args.limit));
      return daemonFetch(cfg, "GET", `/v1/multiplayer/notes/search?${params.toString()}`);
    }
    case "cdc_ingest": {
      return daemonFetch(cfg, "POST", "/v1/cdc/ingest", {
        stream_id: requireString(args, "stream_id"),
        table_name: args.table_name,
        raw_wal_line: args.raw_wal_line,
        coordinate: args.coordinate,
        after: args.after
      });
    }
    case "cdc_events_tail": {
      const params = new URLSearchParams();
      if (args.stream_id) params.set("stream_id", args.stream_id);
      if (args.limit) params.set("limit", String(args.limit));
      const qs = params.toString() ? `?${params.toString()}` : "";
      return daemonFetch(cfg, "GET", `/v1/cdc/events${qs}`);
    }
    case "harness_mail_list": {
      const params = new URLSearchParams();
      if (args.branch) params.set("branch", args.branch);
      if (args.q) params.set("q", args.q);
      if (args.limit) params.set("limit", String(args.limit));
      const qs = params.toString() ? `?${params.toString()}` : "";
      return daemonFetch(cfg, "GET", `/v1/harnesses/mail${qs}`);
    }
    case "harness_webhook_list": {
      const params = new URLSearchParams();
      if (args.branch) params.set("branch", args.branch);
      if (args.limit) params.set("limit", String(args.limit));
      const qs = params.toString() ? `?${params.toString()}` : "";
      return daemonFetch(cfg, "GET", `/v1/harnesses/webhooks${qs}`);
    }
    case "harness_sms_otp": {
      const params = new URLSearchParams();
      if (args.branch) params.set("branch", args.branch);
      if (args.to) params.set("to", args.to);
      const qs = params.toString() ? `?${params.toString()}` : "";
      return daemonFetch(cfg, "GET", `/v1/harnesses/sms${qs}`);
    }
    case "harness_seed_pii": {
      return daemonFetch(cfg, "POST", "/v1/harnesses/seed", {
        table: requireString(args, "table"),
        count: args.count || 5,
        seed: args.seed || "backwrite-mcp"
      });
    }
    case "backwrite_ping": {
      return daemonFetch(cfg, "POST", "/v1/mcp/agents/handshake", {
        provider: args.provider || process.env.BACKWRITE_PROVIDER || ""
      });
    }
    case "agent_whoami": {
      return daemonFetch(cfg, "GET", "/v1/mcp/agents/whoami");
    }
    case "agent_list_tasks": {
      return daemonFetch(cfg, "GET", "/v1/mcp/agents/tasks");
    }
    case "agent_get_checklist": {
      const taskId = encodeURIComponent(requireString(args, "task_id"));
      return daemonFetch(cfg, "GET", `/v1/mcp/agents/tasks/${taskId}/checklist`);
    }
    case "agent_check_todo": {
      const taskId = encodeURIComponent(requireString(args, "task_id"));
      const itemId = encodeURIComponent(requireString(args, "item_id"));
      return daemonFetch(cfg, "POST", `/v1/mcp/agents/tasks/${taskId}/checklist/${itemId}`, {
        checked: args.checked !== false,
        evidence: args.evidence || ""
      });
    }
    case "agent_mark_task_done": {
      const taskId = encodeURIComponent(requireString(args, "task_id"));
      return daemonFetch(cfg, "POST", `/v1/mcp/agents/tasks/${taskId}/done`, {});
    }
    case "gateway_list_approvals":
      return daemonFetch(daemonUrl, "GET", "/v1/gateway/approvals", null, authToken);
    case "gateway_risk_report":
      return daemonFetch(daemonUrl, "GET", "/v1/gateway/audit/risk-report", null, authToken);
    case "gateway_audit_verify":
      return daemonFetch(daemonUrl, "GET", "/v1/gateway/audit/verify", null, authToken);
    case "gateway_list_engines":
      return daemonFetch(daemonUrl, "GET", "/v1/gateway/engines", null, authToken);
    case "dba_explain_analyze":
      return daemonFetch(daemonUrl, "POST", "/v1/gateway/dba/explain", args, authToken);
    case "dba_lint_migration_locks":
      return daemonFetch(daemonUrl, "POST", "/v1/gateway/dba/lint-locks", args, authToken);
    case "dba_schema_discover":
      return daemonFetch(daemonUrl, "POST", "/v1/gateway/dba/schema-discover", args, authToken);
    case "dba_verify_ledger":
      return daemonFetch(daemonUrl, "POST", "/v1/gateway/dba/verify-ledger", args, authToken);
    default:
      throw new Error(`unknown_tool: '${name}'`);
  }
}

// Snapshot tools use the same authenticated lifecycle routes as the console.
MCP_TOOLS.push(
  {name:"snapshot_inspect",description:"Inspect persisted metadata, provenance, storage and dependencies without claiming fresh checksum verification.",inputSchema:{type:"object",required:["snapshot_id"],properties:{snapshot_id:{type:"string"},instance:{type:"string"}}}},
  {name:"snapshot_create",description:"Create and verify a real engine-quiesced snapshot before agent work.",inputSchema:{type:"object",required:["branch"],properties:{instance:{type:"string"},branch:{type:"string"},tag:{type:"string"},note:{type:"string"},author:{type:"string"},trigger:{type:"string",enum:["manual","pre-migration","pre-agent","scheduled","quiesce-fence"]},pinned:{type:"boolean"}}}},
  {name:"snapshot_list",description:"List persisted snapshots in one database, including provenance and pin state.",inputSchema:{type:"object",properties:{instance:{type:"string"}}}},
  ...["pin","unpin","clone","diff","verify","delete"].map(action=>({name:`snapshot_${action}`,description:`${action} an immutable snapshot using backend integrity, dependency and pin guards.`,inputSchema:{type:"object",required:["snapshot_id",...(action==="clone"?["new_branch"]:action==="diff"?["against"]:action==="delete"?["confirmation"]:[])],properties:{instance:{type:"string"},snapshot_id:{type:"string"},new_branch:{type:"string"},against:{type:"string"},against_snapshot:{type:"boolean"},confirmation:{type:"string"}}}})),
  {name:"pitr_restore",description:"Validate recovery coordinates or execute a verified sealed-snapshot Safe Fork. Missing replay coverage fails explicitly; no main overwrite or nearest-snapshot substitution.",inputSchema:{type:"object",required:["snapshot_id","new_branch"],properties:{instance:{type:"string"},snapshot_id:{type:"string"},new_branch:{type:"string"},target_kind:{type:"string",enum:["snapshot","time","lsn","gtid","oplog"]},coordinate:{type:"string"},execute:{type:"boolean"}}}},
  {name:"backwrite_ping",description:"Run automatic scoped agent MCP handshake, verify token identity/role, and mark this provider Connected in Backwrite Studio.",inputSchema:{type:"object",properties:{provider:{type:"string"}}}},
  {name:"agent_whoami",description:"Return the connected agent identity, provider, role, allowed databases/branches, and exposed MCP tools.",inputSchema:{type:"object",properties:{}}},
  {name:"agent_list_tasks",description:"List tasks and multi-agent chain steps assigned to this scoped agent.",inputSchema:{type:"object",properties:{}}},
  {name:"agent_get_checklist",description:"Return required and optional checklist items and verification modes for a task.",inputSchema:{type:"object",required:["task_id"],properties:{task_id:{type:"string"}}}},
  {name:"agent_check_todo",description:"Mark a checklist item complete with evidence (snapshot ID, query output, or diff). Human sign-off items cannot be self-checked.",inputSchema:{type:"object",required:["task_id","item_id"],properties:{task_id:{type:"string"},item_id:{type:"string"},checked:{type:"boolean"},evidence:{type:"string"}}}},
  {name:"agent_mark_task_done",description:"Hard gate: mark a task complete only when all required checklist items and branch safety controls pass; otherwise returns exact missing items.",inputSchema:{type:"object",required:["task_id"],properties:{task_id:{type:"string"}}}},
  {name:"gateway_list_approvals",description:"List pending and resolved human-in-the-loop (HITL) migration/write approval requests.",inputSchema:{type:"object",properties:{}}},
  {name:"gateway_risk_report",description:"Fetch the Observe-mode risk report summarizing what would have been blocked or masked across agents.",inputSchema:{type:"object",properties:{}}},
  {name:"gateway_audit_verify",description:"Verify the tamper-evident SHA-256 + Ed25519 hash chain across gateway_audit entries.",inputSchema:{type:"object",properties:{}}},
  {name:"gateway_list_engines",description:"List all engines registered in AdvancedEngineRegistry with their honest proxy_status (live-wire-proxy, beta-listener, guardrail-only) and capabilities.",inputSchema:{type:"object",properties:{}}},
  {name:"dba_explain_analyze",description:"Analyze an EXPLAIN JSON/text plan (PostgreSQL, MySQL, MongoDB, ClickHouse, DuckDB, BigQuery) for blast-radius score and rewrite suggestions.",inputSchema:{type:"object",required:["plan"],properties:{engine:{type:"string"},plan:{type:"string"}}}},
  {name:"dba_lint_migration_locks",description:"AST-backed zero-downtime migration lock linter detecting blocking DDL and generating lock-safe rewrites + inverse down-migrations.",inputSchema:{type:"object",required:["sql"],properties:{sql:{type:"string"},emit_down:{type:"boolean"}}}},
  {name:"dba_schema_discover",description:"Progressive top-K schema discovery + shard/partition folding so agents inspect 10,000+ table schemas without overflowing context.",inputSchema:{type:"object",required:["tables","query"],properties:{tables:{type:"array"},query:{type:"string"},top_k:{type:"integer"}}}},
  {name:"dba_verify_ledger",description:"Verify financial ledger invariants (debits == credits, zero negative balances, zero duplicate idempotency keys).",inputSchema:{type:"object",required:["entries"],properties:{entries:{type:"array"}}}}
);
