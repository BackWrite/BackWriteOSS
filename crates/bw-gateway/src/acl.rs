// SPDX-License-Identifier: Apache-2.0

//! Lock-free, pre-compiled [`AgentAclPolicy`] engine with:
//! - `globset::GlobSet` pre-compiled during `upsert` (zero regex compilation on hot path)
//! - Monotonic `policy_version` guard (rejects out-of-order / stale sync events)
//! - Atomic validate-before-swap (malformed globs never corrupt active policies)
//! - Implicit system-catalog default-deny (`pg_authid`, `pg_shadow`, `mysql.user`, `admin.system.*`, `config.*`)
//! - Action-scoped table/collection ACLs (`Read` vs. `Write` vs. `Ddl`)
//! - Default-deny `allowed_columns` + nested JSON/BSON path globs (`users.kyc.*`, `payload.card.*`)
//! - `SELECT *` protection on restricted tables
//! - `Observe` vs. `Enforce` mode + rich [`AclDecision`] for audit logs

use crate::error::{GatewayError, GatewayResult};
use chrono::{DateTime, Utc};
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

/// Implicit system catalogs denied by default even when `allowed_schemas` is empty.
const SYSTEM_CATALOG_DENY_PATTERNS: &[&str] = &[
    "pg_authid",
    "*.pg_authid",
    "pg_shadow",
    "*.pg_shadow",
    "pg_roles",
    "*.pg_roles",
    "pg_user",
    "*.pg_user",
    "mysql.user",
    "mysql.global_priv",
    "mysql.db",
    "admin.system.*",
    "system.users",
    "config.*",
];

/// Enforcement mode for an [`AgentAclPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyMode {
    /// Log violations and emit `AclAction::ObserveOnly` without blocking live traffic.
    Observe,
    /// Actively deny violations (default).
    #[default]
    Enforce,
}

/// Operation class checked against action-scoped table/collection ACLs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AclOpKind {
    Read,
    Write,
    Ddl,
}

/// Allow/deny glob pair for schemas or namespaces.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AllowDenyGlob {
    pub allowed: Vec<String>,
    pub denied: Vec<String>,
}

/// Action-scoped allow/deny globs distinguishing Read, Write, and DDL per table/collection.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ActionScopedAllowDeny {
    pub read_allowed: Vec<String>,
    pub write_allowed: Vec<String>,
    pub ddl_allowed: Vec<String>,
    pub denied: Vec<String>,
}

/// Column & nested JSON/BSON field-path ACL rules (`customers.id`, `users.kyc.*`, `payload.card.*`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ColumnAclPolicy {
    /// When non-empty, ONLY columns/paths matching this allowlist are permitted (default-deny).
    pub allowed_columns: Vec<String>,
    /// Explicitly blocked columns/paths across ALL clauses (`SELECT`, `WHERE`, `ORDER BY`, `$match`, etc.).
    pub blocked_columns: Vec<String>,
    /// Columns/paths requiring outbound masking/tokenization.
    pub masked_columns: Vec<String>,
}

/// Declarative per-agent ACL policy synced from `bw-daemon` or policy files.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentAclPolicy {
    pub agent_id: String,
    pub policy_version: u64,
    pub mode: PolicyMode,
    pub default_deny_unlisted: bool,
    pub schemas: AllowDenyGlob,
    pub tables: ActionScopedAllowDeny,
    pub collections: ActionScopedAllowDeny,
    pub columns: ColumnAclPolicy,
    pub block_select_star_on_restricted: bool,
}

impl Default for AgentAclPolicy {
    fn default() -> Self {
        Self {
            agent_id: String::new(),
            policy_version: 1,
            mode: PolicyMode::Enforce,
            default_deny_unlisted: false,
            schemas: AllowDenyGlob::default(),
            tables: ActionScopedAllowDeny::default(),
            collections: ActionScopedAllowDeny::default(),
            columns: ColumnAclPolicy::default(),
            block_select_star_on_restricted: true,
        }
    }
}

/// Final ACL action emitted by [`CompiledAgentPolicy::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AclAction {
    Allow,
    ObserveOnly,
    Deny,
}

/// Rich deterministic ACL decision for structured audit logs and Observe Mode risk reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclDecision {
    pub action: AclAction,
    pub rule_id: &'static str,
    pub matched_pattern: Option<String>,
    pub canonical_pointer: String,
    pub policy_version: u64,
    pub reason: String,
}

/// Input to [`CompiledAgentPolicy::evaluate`].
#[derive(Debug, Clone)]
pub struct AclEvalRequest {
    pub op: AclOpKind,
    /// Canonical `schema.table` or `db.collection` identifiers (normalized lowercase).
    pub objects: Vec<String>,
    /// Canonical column/field paths (`schema.table.col`, `table.col`, `col`, `collection.kyc.ssn`).
    pub columns: Vec<String>,
    /// Whether the query uses wildcard projection (`SELECT *` / `u.*`).
    pub has_select_star: bool,
    /// Whether target objects are NoSQL collections (MongoDB/Firestore/DynamoDB) vs SQL tables.
    pub is_collection: bool,
}

#[derive(Debug)]
struct CompiledGlobList {
    patterns: Vec<String>,
    set: GlobSet,
}

impl CompiledGlobList {
    fn compile(raw: &[String]) -> GatewayResult<Self> {
        let mut builder = GlobSetBuilder::new();
        let mut patterns = Vec::with_capacity(raw.len());
        for p in raw {
            let norm = normalize_ident(p);
            if norm.is_empty() {
                continue;
            }
            let glob = Glob::new(&norm).map_err(|e| {
                GatewayError::InvalidConfig(format!("invalid ACL glob pattern '{p}': {e}"))
            })?;
            builder.add(glob);
            patterns.push(norm);
        }
        let set = builder
            .build()
            .map_err(|e| GatewayError::InvalidConfig(format!("build ACL globset: {e}")))?;
        Ok(Self { patterns, set })
    }

    fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    fn first_match(&self, candidate: &str) -> Option<&str> {
        self.set
            .matches(candidate)
            .into_iter()
            .next()
            .and_then(|idx| self.patterns.get(idx).map(String::as_str))
    }
}

/// Pre-compiled, immutable [`AgentAclPolicy`] evaluated in sub-microsecond time on the hot path.
#[derive(Debug)]
pub struct CompiledAgentPolicy {
    pub raw: AgentAclPolicy,
    pub synced_at: DateTime<Utc>,
    system_deny: CompiledGlobList,
    schema_allowed: CompiledGlobList,
    schema_denied: CompiledGlobList,
    table_read: CompiledGlobList,
    table_write: CompiledGlobList,
    table_ddl: CompiledGlobList,
    table_denied: CompiledGlobList,
    coll_read: CompiledGlobList,
    coll_write: CompiledGlobList,
    coll_ddl: CompiledGlobList,
    coll_denied: CompiledGlobList,
    col_allowed: CompiledGlobList,
    col_blocked: CompiledGlobList,
    col_masked: CompiledGlobList,
}

impl CompiledAgentPolicy {
    /// Atomically validates and compiles all glob patterns before returning.
    ///
    /// # Errors
    /// Returns [`GatewayError::InvalidConfig`] if any glob pattern is malformed.
    pub fn compile(policy: AgentAclPolicy) -> GatewayResult<Self> {
        let sys_patterns: Vec<String> = SYSTEM_CATALOG_DENY_PATTERNS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        Ok(Self {
            system_deny: CompiledGlobList::compile(&sys_patterns)?,
            schema_allowed: CompiledGlobList::compile(&policy.schemas.allowed)?,
            schema_denied: CompiledGlobList::compile(&policy.schemas.denied)?,
            table_read: CompiledGlobList::compile(&policy.tables.read_allowed)?,
            table_write: CompiledGlobList::compile(&policy.tables.write_allowed)?,
            table_ddl: CompiledGlobList::compile(&policy.tables.ddl_allowed)?,
            table_denied: CompiledGlobList::compile(&policy.tables.denied)?,
            coll_read: CompiledGlobList::compile(&policy.collections.read_allowed)?,
            coll_write: CompiledGlobList::compile(&policy.collections.write_allowed)?,
            coll_ddl: CompiledGlobList::compile(&policy.collections.ddl_allowed)?,
            coll_denied: CompiledGlobList::compile(&policy.collections.denied)?,
            col_allowed: CompiledGlobList::compile(&policy.columns.allowed_columns)?,
            col_blocked: CompiledGlobList::compile(&policy.columns.blocked_columns)?,
            col_masked: CompiledGlobList::compile(&policy.columns.masked_columns)?,
            raw: policy,
            synced_at: Utc::now(),
        })
    }

    /// Evaluates `req` in strict deterministic order:
    /// 1. System-catalog default-deny
    /// 2. Explicit denylists (`denied_schemas` -> `blocked_tables`/`collections` -> `blocked_columns`)
    /// 3. `SELECT *` restriction on tables with blocked/allowlisted columns
    /// 4. Action-scoped allowlists (`Read` vs `Write` vs `Ddl`) + `allowed_columns` default-deny
    pub fn evaluate(&self, req: &AclEvalRequest) -> AclDecision {
        let ver = self.raw.policy_version;
        let mode = self.raw.mode;
        let reject = |rule_id: &'static str, pat: Option<&str>, ptr: String, reason: String| {
            AclDecision {
                action: match mode {
                    PolicyMode::Enforce => AclAction::Deny,
                    PolicyMode::Observe => AclAction::ObserveOnly,
                },
                rule_id,
                matched_pattern: pat.map(str::to_string),
                canonical_pointer: ptr,
                policy_version: ver,
                reason,
            }
        };

        let (obj_denied, obj_read, obj_write, obj_ddl) = if req.is_collection {
            (
                &self.coll_denied,
                &self.coll_read,
                &self.coll_write,
                &self.coll_ddl,
            )
        } else {
            (
                &self.table_denied,
                &self.table_read,
                &self.table_write,
                &self.table_ddl,
            )
        };

        // 1–3. Object & schema evaluation
        for raw_obj in &req.objects {
            let obj = normalize_ident(raw_obj);
            if obj.is_empty() {
                continue;
            }
            let (schema_opt, bare) = match obj.split_once('.') {
                Some((s, t)) => (Some(s), t),
                None => (None, obj.as_str()),
            };

            // Step 1: Implicit system-catalog default-deny
            if let Some(pat) = self
                .system_deny
                .first_match(&obj)
                .or_else(|| self.system_deny.first_match(bare))
            {
                return reject(
                    "acl.system_catalog_denied",
                    Some(pat),
                    obj.clone(),
                    format!("system catalog '{obj}' is denied by default"),
                );
            }

            // Step 2a: Explicit schema denylist / allowlist
            if let Some(schema) = schema_opt {
                if let Some(pat) = self.schema_denied.first_match(schema) {
                    return reject(
                        "acl.schema_denied",
                        Some(pat),
                        obj.clone(),
                        format!("schema '{schema}' is explicitly denied"),
                    );
                }
                if (!self.schema_allowed.is_empty() || self.raw.default_deny_unlisted)
                    && self.schema_allowed.first_match(schema).is_none()
                {
                    return reject(
                        "acl.schema_not_allowed",
                        None,
                        obj.clone(),
                        format!("schema '{schema}' is not in allowed_schemas"),
                    );
                }
            }

            // Step 2b: Explicit table/collection denylist (denylist always wins)
            if let Some(pat) = obj_denied
                .first_match(&obj)
                .or_else(|| obj_denied.first_match(bare))
            {
                return reject(
                    "acl.object_denied",
                    Some(pat),
                    obj.clone(),
                    format!("object '{obj}' is explicitly denied by policy"),
                );
            }

            // Step 4a: Action-scoped allowlist (`Read` vs `Write` vs `Ddl`)
            let has_any_obj_allowlist =
                !obj_read.is_empty() || !obj_write.is_empty() || !obj_ddl.is_empty();
            if has_any_obj_allowlist || self.raw.default_deny_unlisted {
                let allowed_for_op = match req.op {
                    AclOpKind::Read => {
                        obj_read.first_match(&obj).is_some()
                            || obj_read.first_match(bare).is_some()
                            || obj_write.first_match(&obj).is_some()
                            || obj_write.first_match(bare).is_some()
                    }
                    AclOpKind::Write => {
                        obj_write.first_match(&obj).is_some()
                            || obj_write.first_match(bare).is_some()
                    }
                    AclOpKind::Ddl => {
                        obj_ddl.first_match(&obj).is_some() || obj_ddl.first_match(bare).is_some()
                    }
                };
                if !allowed_for_op {
                    return reject(
                        "acl.object_op_not_allowed",
                        None,
                        obj.clone(),
                        format!("operation '{:?}' is not allowed on object '{obj}'", req.op),
                    );
                }
            }
        }

        // Step 3: `SELECT *` / `u.*` guard on restricted tables
        if req.has_select_star
            && self.raw.block_select_star_on_restricted
            && (!self.col_blocked.is_empty() || !self.col_allowed.is_empty())
        {
            let ptr = req
                .objects
                .first()
                .cloned()
                .unwrap_or_else(|| "*".to_string());
            return reject(
                "acl.select_star_blocked",
                None,
                ptr,
                "SELECT * is blocked when column allowlists or blocked_columns are active; project explicit columns"
                    .to_string(),
            );
        }

        // Step 2c & 4b: Column & nested path evaluation across ALL query clauses
        for raw_col in &req.columns {
            let col = normalize_ident(raw_col);
            if col.is_empty() {
                continue;
            }
            let bare_col = col.rsplit('.').next().unwrap_or(&col);

            // Check explicit blocked_columns (supports `col`, `table.col`, `schema.table.col`, `users.kyc.*`)
            if let Some(pat) = self
                .col_blocked
                .first_match(&col)
                .or_else(|| self.col_blocked.first_match(bare_col))
            {
                return reject(
                    "acl.column_blocked",
                    Some(pat),
                    col.clone(),
                    format!("column/field '{col}' is explicitly blocked by policy"),
                );
            }
            // Check also qualified with each target object (e.g. `users` + `kyc.ssn` -> `users.kyc.ssn`)
            for obj in &req.objects {
                let obj_n = normalize_ident(obj);
                let obj_bare = obj_n.rsplit('.').next().unwrap_or(&obj_n);
                let qual_full = format!("{obj_n}.{col}");
                let qual_bare = format!("{obj_bare}.{col}");
                if let Some(pat) = self
                    .col_blocked
                    .first_match(&qual_full)
                    .or_else(|| self.col_blocked.first_match(&qual_bare))
                {
                    return reject(
                        "acl.column_blocked",
                        Some(pat),
                        qual_full,
                        format!("column/field '{col}' on '{obj_n}' is explicitly blocked"),
                    );
                }
            }

            // Default-deny `allowed_columns` when configured
            if !self.col_allowed.is_empty() {
                let mut matched = self.col_allowed.first_match(&col).is_some()
                    || self.col_allowed.first_match(bare_col).is_some();
                if !matched {
                    for obj in &req.objects {
                        let obj_n = normalize_ident(obj);
                        let obj_bare = obj_n.rsplit('.').next().unwrap_or(&obj_n);
                        if self
                            .col_allowed
                            .first_match(&format!("{obj_n}.{col}"))
                            .is_some()
                            || self
                                .col_allowed
                                .first_match(&format!("{obj_bare}.{col}"))
                                .is_some()
                        {
                            matched = true;
                            break;
                        }
                    }
                }
                if !matched {
                    return reject(
                        "acl.column_not_allowed",
                        None,
                        col.clone(),
                        format!("column/field '{col}' is not in allowed_columns"),
                    );
                }
            }
        }

        AclDecision {
            action: AclAction::Allow,
            rule_id: "acl.allowed",
            matched_pattern: None,
            canonical_pointer: req.objects.join(","),
            policy_version: ver,
            reason: "all ACL layers passed".to_string(),
        }
    }

    /// Returns `true` if `ttl_sec > 0` and this compiled policy has not been refreshed within `ttl_sec`.
    pub fn is_stale(&self, ttl_sec: i64) -> bool {
        ttl_sec > 0 && (Utc::now() - self.synced_at).num_seconds() > ttl_sec
    }

    /// Returns `true` if any column in `columns` matches `masked_columns` (or if `columns` is empty
    /// and `masked_columns` is non-empty, forcing outbound row masking on wildcard reads).
    pub fn requires_masking(&self, columns: &[String]) -> bool {
        if self.col_masked.is_empty() {
            return false;
        }
        if columns.is_empty() {
            return true;
        }
        columns.iter().any(|raw| {
            let norm = normalize_ident(raw);
            let bare = norm.rsplit('.').next().unwrap_or(&norm);
            self.col_masked.first_match(&norm).is_some()
                || self.col_masked.first_match(bare).is_some()
        })
    }

    /// Returns `true` if this policy defines any collection-scoped ACL rules.
    pub fn has_collection_rules(&self) -> bool {
        !self.coll_denied.is_empty()
            || !self.coll_read.is_empty()
            || !self.coll_write.is_empty()
            || !self.coll_ddl.is_empty()
    }
}

/// Thread-safe, atomic-swap store of compiled per-agent ACL policies with monotonic version guard.
#[derive(Debug, Clone, Default)]
pub struct CompiledAclStore {
    inner: Arc<RwLock<HashMap<String, Arc<CompiledAgentPolicy>>>>,
}

impl CompiledAclStore {
    /// Creates an empty [`CompiledAclStore`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Atomically validates, compiles, and swaps `policy` for `policy.agent_id`.
    /// Rejects stale/out-of-order updates where `policy.policy_version <= existing.policy_version`.
    ///
    /// # Errors
    /// Returns [`GatewayError::InvalidConfig`] on malformed globs or stale `policy_version`.
    pub fn upsert(&self, policy: AgentAclPolicy) -> GatewayResult<Arc<CompiledAgentPolicy>> {
        if policy.agent_id.trim().is_empty() {
            return Err(GatewayError::InvalidConfig(
                "AgentAclPolicy.agent_id cannot be empty".into(),
            ));
        }
        // Validate and compile BEFORE acquiring write lock (atomic validate-before-swap).
        let compiled = Arc::new(CompiledAgentPolicy::compile(policy)?);
        let agent_id = compiled.raw.agent_id.clone();

        let mut guard = self
            .inner
            .write()
            .map_err(|_| GatewayError::InvalidConfig("ACL store lock poisoned".into()))?;
        if let Some(existing) = guard.get(&agent_id) {
            if compiled.raw.policy_version <= existing.raw.policy_version {
                return Err(GatewayError::InvalidConfig(format!(
                    "stale policy_version {} <= current {} for agent '{agent_id}' (rejected)",
                    compiled.raw.policy_version, existing.raw.policy_version
                )));
            }
        }
        guard.insert(agent_id, compiled.clone());
        Ok(compiled)
    }

    /// Removes and revokes an agent's compiled ACL policy.
    pub fn remove(&self, agent_id: &str) -> bool {
        self.inner
            .write()
            .ok()
            .and_then(|mut g| g.remove(agent_id))
            .is_some()
    }

    /// Lock-minimized lookup returning a cloned `Arc<CompiledAgentPolicy>` for hot-path evaluation.
    pub fn get(&self, agent_id: &str) -> Option<Arc<CompiledAgentPolicy>> {
        self.inner.read().ok().and_then(|g| g.get(agent_id).cloned())
    }

    /// Returns all agent IDs whose compiled ACL policy is older than `ttl_sec` (heartbeat/stale sync telemetry).
    pub fn stale_agents(&self, ttl_sec: i64) -> Vec<String> {
        self.inner
            .read()
            .map(|g| {
                g.iter()
                    .filter(|(_, pol)| pol.is_stale(ttl_sec))
                    .map(|(id, _)| id.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Returns the number of currently synced compiled agent ACL policies.
    pub fn len(&self) -> usize {
        self.inner.read().map(|g| g.len()).unwrap_or(0)
    }

    /// Returns `true` when no agent ACL policies are loaded.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Normalizes SQL/NoSQL identifiers (strips quotes, paired MSSQL brackets, whitespace, lowercases).
pub fn normalize_ident(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"').trim_matches('`');
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.replace(['"', '`'], "").to_ascii_lowercase()
}
