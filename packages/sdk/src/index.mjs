// SPDX-License-Identifier: Apache-2.0

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

/** Resolve the local CLI credentials path (`$BACKWRITE_HOME/state/credentials.json`). */
export function credentialsPath() {
  const home = process.env.BACKWRITE_HOME || path.join(os.homedir(), ".backwrite");
  return path.join(home, "state", "credentials.json");
}

/** Load registered-device credentials saved by `bw account setup|register`. */
export function loadCliCredentials(file = credentialsPath()) {
  try {
    const parsed = JSON.parse(fs.readFileSync(file, "utf8"));
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch {
    return null;
  }
}

/**
 * Zero-dependency ESM SDK for the Backwrite daemon (`bw-daemon`).
 * Uses explicit authToken when given, otherwise loads the local registered-device
 * credential file saved by the CLI.
 */
export class BackwriteClient {
  constructor({ daemonUrl, authToken, role = "branch_dev", credentialsFile } = {}) {
    const saved = credentialsFile === "" ? null : loadCliCredentials(credentialsFile || credentialsPath());
    const resolvedUrl = daemonUrl !== undefined ? daemonUrl : (saved?.daemon_url || "http://127.0.0.1:7432");
    this.daemonUrl = String(resolvedUrl).replace(/\/+$/, "");
    this.authToken = authToken !== undefined ? authToken : (saved?.token || "");
    this.role = role;
    this.credentials = saved;
  }

  async request(method, path, body) {
    const headers = { "content-type": "application/json" };
    if (this.authToken) headers["authorization"] = `Bearer ${this.authToken}`;
    if (this.role) headers["x-backwrite-role"] = this.role;
    const res = await fetch(`${this.daemonUrl}${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body)
    });
    const text = await res.text();
    let parsed = text;
    try {
      parsed = JSON.parse(text);
    } catch {
      // plain-text endpoints such as /v1/metrics/prometheus
    }
    if (!res.ok) {
      const msg = typeof parsed === "object" && parsed?.message ? parsed.message : text;
      const err = new Error(`Backwrite API ${res.status}: ${msg}`);
      err.status = res.status;
      err.body = parsed;
      throw err;
    }
    return parsed;
  }

  health() {
    return this.request("GET", "/v1/health");
  }

  authStatus() {
    return this.request("GET", "/v1/auth/status");
  }

  session() {
    return this.request("GET", "/v1/auth/session");
  }

  logout() {
    return this.request("POST", "/v1/auth/logout", {});
  }

  listDevices() {
    return this.request("GET", "/v1/auth/devices");
  }

  pendingDevices() {
    return this.request("GET", "/v1/auth/devices/requests");
  }

  approveDevice(userCode, approve = true) {
    return this.request("POST", "/v1/auth/devices/approve", { user_code: userCode, approve });
  }

  renameDevice(deviceId, name) {
    return this.request("PATCH", `/v1/auth/devices/${encodeURIComponent(deviceId)}`, { name });
  }

  revokeDevice(deviceId) {
    return this.request("POST", `/v1/auth/devices/${encodeURIComponent(deviceId)}/revoke`, {});
  }

  listRemoteRoutes() {
    return this.request("GET", "/v1/remote-access/routes");
  }

  createRemoteRoute(payload) {
    return this.request("POST", "/v1/remote-access/routes", payload);
  }

  remoteRouteAction(routeId, action) {
    return this.request("POST", `/v1/remote-access/routes/${encodeURIComponent(routeId)}/actions`, { action });
  }

  listBranches(instance) {
    const qs = instance ? `?instance=${encodeURIComponent(instance)}` : "";
    return this.request("GET", `/v1/branches${qs}`);
  }

  createBranch(payload) {
    return this.request("POST", "/v1/branches", payload);
  }

  listSnapshots(instance) {
    const query = instance ? `?instance=${encodeURIComponent(instance)}` : "";
    return this.request("GET", `/v1/snapshots${query}`);
  }

  inspectSnapshot(snapshotId, instance) {
    const query = instance ? `?instance=${encodeURIComponent(instance)}` : "";
    return this.request("GET", `/v1/snapshots/${encodeURIComponent(snapshotId)}${query}`);
  }

  createSnapshot(payload) { return this.request("POST", "/v1/snapshots", payload); }
  snapshotAction(snapshotId, payload) {
    return this.request("POST", `/v1/snapshots/${encodeURIComponent(snapshotId)}/actions`, payload);
  }
  restoreSnapshot(payload) { return this.request("POST", "/v1/snapshots/restore", payload); }

  gatewayQuery(payload) {
    return this.request("POST", "/v1/gateway/query", payload);
  }

  cdcRegisterStream(cfg) {
    return this.request("POST", "/v1/cdc/streams", cfg);
  }

  cdcIngest(payload) {
    return this.request("POST", "/v1/cdc/ingest", payload);
  }

  cdcEvents(streamId) {
    const qs = streamId ? `?stream_id=${encodeURIComponent(streamId)}` : "";
    return this.request("GET", `/v1/cdc/events${qs}`);
  }

  claimLocks(payload) {
    return this.request("POST", "/v1/multiplayer/locks/claim", payload);
  }

  handoffBranch(payload) {
    return this.request("POST", "/v1/multiplayer/handoff", payload);
  }

  publishAgentNote(payload) {
    return this.request("POST", "/v1/multiplayer/notes", payload);
  }

  searchAgentNotes(query, branch) {
    const params = new URLSearchParams({ q: query });
    if (branch) params.set("branch", branch);
    return this.request("GET", `/v1/multiplayer/notes/search?${params.toString()}`);
  }

  harnessStatus() {
    return this.request("GET", "/v1/harnesses/status");
  }

  harnessSeedPii(table, count = 5, seed = "sdk-seed") {
    return this.request("POST", "/v1/harnesses/seed", { table, count, seed });
  }

  harnessIssueJwt(payload) {
    return this.request("POST", "/v1/harnesses/jwt/issue", payload);
  }

  prometheusMetrics() {
    return this.request("GET", "/v1/metrics/prometheus");
  }

  /** Lists pending and resolved HITL migration/write approvals. */
  listApprovals() {
    return this.request("GET", "/v1/gateway/approvals");
  }

  /** Approves a pending HITL request (requires human operator token). */
  approveHitl(approvalId, note = null) {
    return this.request(
      "POST",
      `/v1/gateway/approvals/${encodeURIComponent(approvalId)}/approve`,
      { note }
    );
  }

  /** Rejects a pending HITL request (requires human operator token). */
  rejectHitl(approvalId, note = null) {
    return this.request(
      "POST",
      `/v1/gateway/approvals/${encodeURIComponent(approvalId)}/reject`,
      { note }
    );
  }

  /** Immediately revokes an agent and terminates its active proxy sockets. */
  revokeAgent(agentId, reason = null) {
    return this.request("POST", "/v1/gateway/revoke", { agent_id: agentId, reason });
  }

  /** Fetches the Observe-mode risk report JSON. */
  fetchRiskReport() {
    return this.request("GET", "/v1/gateway/audit/risk-report");
  }

  /** Builds a zero-password virtual proxy URI embedding an ephemeral `bw_tok_*` token. */
  static mintVirtualUri({
    alias,
    branch = "main",
    engine = "postgres",
    proxyHost = "127.0.0.1",
    proxyPort = 5432,
    agentRole = "read_only_analyst",
    proxyToken,
    mode = "ro",
    ttlLabel = "1h",
    requireTls = true,
  }) {
    if (!proxyToken || !proxyToken.startsWith("bw_tok_")) {
      throw new Error("proxyToken must be an ephemeral Backwrite token (bw_tok_*), never a raw DB password");
    }
    const scheme =
      engine === "valkey" || engine === "redis"
        ? requireTls
          ? "rediss"
          : "redis"
        : engine === "mongodb"
          ? "mongodb"
          : engine === "mysql" || engine === "mariadb"
            ? "mysql"
            : "postgres";
    const user = encodeURIComponent(`${agentRole}.${alias}`);
    const pass = encodeURIComponent(proxyToken);
    const params = new URLSearchParams({
      bw_mode: mode,
      bw_alias: alias,
      bw_branch: branch,
      bw_role: agentRole,
      bw_ttl: ttlLabel,
    });
    if (scheme === "postgres") {
      params.set("sslmode", requireTls ? "verify-full" : "disable");
    }
    return `${scheme}://${user}:${pass}@${proxyHost}:${proxyPort}/${encodeURIComponent(branch)}?${params.toString()}`;
  }
}
