// SPDX-License-Identifier: Apache-2.0

export interface BackwriteClientOptions {
  daemonUrl?: string;
  authToken?: string;
  role?: string;
  credentialsFile?: string;
}

export function credentialsPath(): string;
export function loadCliCredentials(file?: string): Record<string, unknown> | null;

export class BackwriteClient {
  readonly daemonUrl: string;
  readonly authToken: string;
  readonly role: string;

  constructor(options?: BackwriteClientOptions);
  request<T = unknown>(method: string, path: string, body?: unknown): Promise<T>;
  health(): Promise<{ status: string; version: string; default_instance: string; auth_enabled: boolean; setup_required: boolean }>;
  authStatus(): Promise<Record<string, unknown>>;
  session(): Promise<Record<string, unknown>>;
  logout(): Promise<Record<string, unknown>>;
  listDevices(): Promise<unknown[]>;
  pendingDevices(): Promise<unknown[]>;
  approveDevice(userCode: string, approve?: boolean): Promise<Record<string, unknown>>;
  renameDevice(deviceId: string, name: string): Promise<Record<string, unknown>>;
  revokeDevice(deviceId: string): Promise<Record<string, unknown>>;
  listRemoteRoutes(): Promise<unknown[]>;
  createRemoteRoute(payload: { name: string; service?: "studio_api"; scope?: "read_only" | "full"; instance?: string; ttl_minutes?: number }): Promise<Record<string, unknown>>;
  remoteRouteAction(routeId: string, action: "start" | "stop" | "revoke"): Promise<Record<string, unknown>>;
  listBranches(instance?: string): Promise<unknown[]>;
  createBranch(payload: { name: string; instance?: string; from?: string; from_snapshot?: string; ttl_minutes?: number; idle_sleep_minutes?: number; pinned?: boolean; port?: number; claim_agent?: string; scope_mode?: "full-cow" | "schema-only" | "selected-with-data" | "selected-without-data" | "subset" | "synthetic-seed"; selected_tables?: string[]; schema_only_tables?: string[]; keep_unselected_empty?: boolean; auto_fk?: boolean; row_limit?: number; row_filter?: string; pii_mode?: "mask-wire" | "scrub-clone" | "unmasked"; ast_mode?: "strict" | "permissive"; assigned_role?: "masked_agent" | "read_write" | "read_only" }): Promise<unknown>;
  listSnapshots(instance?: string): Promise<unknown[]>;
  inspectSnapshot(snapshotId: string, instance?: string): Promise<unknown>;
  createSnapshot(payload: { instance?: string; branch: string; tag?: string; note?: string; author?: string; trigger?: "manual" | "pre-migration" | "pre-agent" | "scheduled" | "quiesce-fence"; pinned?: boolean; verify?: boolean; quiesce?: true }): Promise<unknown>;
  snapshotAction(snapshotId: string, payload: { instance?: string; action: "pin" | "clone" | "diff" | "verify" | "delete"; pinned?: boolean; new_branch?: string; against?: string; against_snapshot?: boolean; confirmation?: string }): Promise<unknown>;
  restoreSnapshot(payload: { instance?: string; snapshot: string; branch: string; mode?: "fork" | "inplace"; target_kind?: "snapshot" | "time" | "lsn" | "gtid" | "oplog"; coordinate?: string; confirmation?: string; execute?: boolean }): Promise<unknown>;
  gatewayQuery(payload: { branch: string; sql: string; instance?: string }): Promise<unknown>;
  cdcRegisterStream(cfg: Record<string, unknown>): Promise<unknown>;
  cdcIngest(payload: Record<string, unknown>): Promise<unknown>;
  cdcEvents(streamId?: string): Promise<unknown[]>;
  claimLocks(payload: { branch: string; agent_id: string; tables?: string[]; intent?: string; ttl_sec?: number }): Promise<unknown[]>;
  handoffBranch(payload: { branch: string; from_agent: string; to_agent: string; summary: string }): Promise<unknown>;
  publishAgentNote(payload: { branch: string; agent_id: string; title: string; body: string; tags?: string[] }): Promise<unknown>;
  searchAgentNotes(query: string, branch?: string): Promise<unknown[]>;
  harnessStatus(): Promise<Record<string, unknown>>;
  harnessSeedPii(table: string, count?: number, seed?: string): Promise<Record<string, unknown>>;
  harnessIssueJwt(payload: { sub: string; role?: string; org_id?: string; tenant_id?: string; ttl_secs?: number }): Promise<Record<string, unknown>>;
  prometheusMetrics(): Promise<string>;
  listApprovals(): Promise<Record<string, unknown>>;
  approveHitl(approvalId: string, note?: string | null): Promise<Record<string, unknown>>;
  rejectHitl(approvalId: string, note?: string | null): Promise<Record<string, unknown>>;
  revokeAgent(agentId: string, reason?: string | null): Promise<Record<string, unknown>>;
  fetchRiskReport(): Promise<Record<string, unknown>>;
  static mintVirtualUri(opts: {
    alias: string;
    branch?: string;
    engine?: string;
    proxyHost?: string;
    proxyPort?: number;
    agentRole?: string;
    proxyToken: string;
    mode?: "ro" | "rw-hitl" | "observe";
    ttlLabel?: string;
    requireTls?: boolean;
  }): string;
}
