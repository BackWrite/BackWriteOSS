// SPDX-License-Identifier: Apache-2.0

//! Optional `cedar-policy` ABAC evaluator layered strictly **after** `control::evaluate()`.
//!
//! Hard AST, command, tenant, and DLP blocks always execute first: Cedar can **never**
//! allow `DROP TABLE`, `TRUNCATE`, or bypass tenant isolation.
//!
//! Policy sets are validated and compiled atomically before swapping so malformed Cedar
//! syntax never drops active production rules.

use crate::control::decision::ControlDecision;
use crate::control::ops::UniversalOp;
use crate::error::{GatewayError, GatewayResult};
use cedar_policy::{Authorizer, Context, Decision, Entities, EntityUid, PolicySet, Request};
use serde::{Deserialize, Serialize};
use std::str::FromStr;
use std::sync::{Arc, RwLock};

/// Compact ABAC request mapped onto Cedar `principal`, `action`, `resource`, and `context`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CedarEvalRequest {
    /// `Agent::"<agent_id>"`
    pub agent_id: String,
    pub role: String,
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub mtls_san: String,
    #[serde(default)]
    pub tailscale_user: String,
    #[serde(default)]
    pub tags: Vec<String>,
    /// `Action::"<UniversalOp>"`
    pub op: UniversalOp,
    /// `DataPointer::"<canonical_uri>"`
    pub resource_uri: String,
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub table: String,
    #[serde(default)]
    pub classification: String,
    #[serde(default)]
    pub resource_tenant_id: String,
    /// Context attributes
    pub hour_utc: i64,
    #[serde(default)]
    pub source_ip: String,
    /// `"observe"` or `"enforce"`
    pub mode: String,
    pub estimated_rows: i64,
    pub hitl_approved: bool,
}

/// Deterministic Cedar ABAC decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CedarAbacDecision {
    pub allowed: bool,
    pub matched_policy_ids: Vec<String>,
    pub reason: String,
}

/// Starter Cedar policy template: `read-only-analyst`.
pub const CEDAR_TEMPLATE_READ_ONLY_ANALYST: &str = r#"
permit(
    principal,
    action in [Action::"ReadPoint", Action::"ReadRange", Action::"ReadMeta"],
    resource
) when {
    principal.role == "read_only_analyst" &&
    context.estimated_rows <= 5000
};

forbid(
    principal,
    action,
    resource
) when {
    resource.classification == "restricted_pci" &&
    !context.hitl_approved
};
"#;

/// Starter Cedar policy template: `oncall-time-boxed` (business hours `08:00–18:00 UTC` + `oncall` tag).
pub const CEDAR_TEMPLATE_ONCALL_TIME_BOXED: &str = r#"
permit(
    principal,
    action in [Action::"ReadPoint", Action::"ReadRange"],
    resource
) when {
    resource.table == "ledgers" &&
    principal.tags.contains("oncall") &&
    context.hour_utc >= 8 &&
    context.hour_utc <= 18
};
"#;

/// Starter Cedar policy template: `strict-tenant-isolated`.
pub const CEDAR_TEMPLATE_STRICT_TENANT_ISOLATED: &str = r#"
permit(
    principal,
    action in [Action::"ReadPoint", Action::"ReadRange", Action::"WriteUpdateScoped"],
    resource
) when {
    principal.tenant_id != "" &&
    principal.tenant_id == resource.tenant_id
};

forbid(
    principal,
    action,
    resource
) when {
    resource.tenant_id != "" &&
    principal.tenant_id != resource.tenant_id
};
"#;

/// Resolves a built-in starter Cedar policy template by slug
/// (`"read-only-analyst"`, `"oncall-time-boxed"`, `"strict-tenant-isolated"`).
pub fn cedar_starter_template(name: &str) -> Option<&'static str> {
    match name.trim().to_ascii_lowercase().as_str() {
        "read-only-analyst" => Some(CEDAR_TEMPLATE_READ_ONLY_ANALYST),
        "oncall-time-boxed" => Some(CEDAR_TEMPLATE_ONCALL_TIME_BOXED),
        "strict-tenant-isolated" => Some(CEDAR_TEMPLATE_STRICT_TENANT_ISOLATED),
        _ => None,
    }
}

/// Thread-safe, atomic-swap `cedar-policy` ABAC evaluator.
#[derive(Clone)]
pub struct CedarAbacEngine {
    policies: Arc<RwLock<Arc<PolicySet>>>,
    authorizer: Arc<Authorizer>,
}

impl std::fmt::Debug for CedarAbacEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CedarAbacEngine").finish()
    }
}

impl Default for CedarAbacEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl CedarAbacEngine {
    /// Creates an empty [`CedarAbacEngine`] (default-deny when invoked).
    pub fn new() -> Self {
        Self {
            policies: Arc::new(RwLock::new(Arc::new(PolicySet::new()))),
            authorizer: Arc::new(Authorizer::new()),
        }
    }

    /// Compiles and loads Cedar policy source text atomically.
    ///
    /// # Errors
    /// Returns [`GatewayError::InvalidConfig`] on invalid Cedar syntax (leaving active rules untouched).
    pub fn from_cedar_str(cedar_src: &str) -> GatewayResult<Self> {
        let engine = Self::new();
        engine.reload_from_str(cedar_src)?;
        Ok(engine)
    }

    /// Validates and atomically swaps the active Cedar [`PolicySet`] without dropping live rules on error.
    ///
    /// # Errors
    /// Returns [`GatewayError::InvalidConfig`] if `cedar_src` fails to parse.
    pub fn reload_from_str(&self, cedar_src: &str) -> GatewayResult<()> {
        let parsed = PolicySet::from_str(cedar_src)
            .map_err(|e| GatewayError::InvalidConfig(format!("invalid Cedar policy syntax: {e}")))?;
        let mut guard = self
            .policies
            .write()
            .map_err(|_| GatewayError::InvalidConfig("Cedar policy lock poisoned".into()))?;
        *guard = Arc::new(parsed);
        Ok(())
    }

    /// Evaluates `req` strictly **after** `control_decision`:
    /// if `control_decision` is `ControlDecision::Block`, Cedar is bypassed and `allowed = false`
    /// is returned immediately so Cedar can never override hard AST/command/DLP safety blocks.
    ///
    /// # Errors
    /// Returns [`GatewayError::InvalidConfig`] if entity or context construction fails.
    pub fn evaluate_after_control(
        &self,
        control_decision: &ControlDecision,
        req: &CedarEvalRequest,
    ) -> GatewayResult<CedarAbacDecision> {
        if let ControlDecision::Block {
            rule_id,
            safe_error,
        } = control_decision
        {
            return Ok(CedarAbacDecision {
                allowed: false,
                matched_policy_ids: vec![(*rule_id).to_string()],
                reason: format!(
                    "hard control block [{rule_id}] takes precedence over Cedar ABAC: {safe_error}"
                ),
            });
        }
        self.evaluate(req)
    }

    /// Evaluates `req` against the currently active Cedar [`PolicySet`].
    ///
    /// # Errors
    /// Returns [`GatewayError::InvalidConfig`] if Cedar entity/context serialization fails.
    pub fn evaluate(&self, req: &CedarEvalRequest) -> GatewayResult<CedarAbacDecision> {
        let op_name = format!("{:?}", req.op);
        let principal_uid = EntityUid::from_type_name_and_id(
            "Agent"
                .parse()
                .map_err(|e| GatewayError::InvalidConfig(format!("Agent type: {e}")))?,
            req.agent_id
                .parse()
                .map_err(|e| GatewayError::InvalidConfig(format!("agent_id: {e}")))?,
        );
        let action_uid = EntityUid::from_type_name_and_id(
            "Action"
                .parse()
                .map_err(|e| GatewayError::InvalidConfig(format!("Action type: {e}")))?,
            op_name
                .parse()
                .map_err(|e| GatewayError::InvalidConfig(format!("action_id: {e}")))?,
        );
        let resource_uid = EntityUid::from_type_name_and_id(
            "DataPointer"
                .parse()
                .map_err(|e| GatewayError::InvalidConfig(format!("DataPointer type: {e}")))?,
            req.resource_uri
                .parse()
                .map_err(|e| GatewayError::InvalidConfig(format!("resource_uri: {e}")))?,
        );

        let entities_json = serde_json::json!([
            {
                "uid": { "type": "Agent", "id": req.agent_id },
                "attrs": {
                    "role": req.role,
                    "tenant_id": req.tenant_id,
                    "mtls_san": req.mtls_san,
                    "tailscale_user": req.tailscale_user,
                    "tags": req.tags,
                },
                "parents": []
            },
            {
                "uid": { "type": "DataPointer", "id": req.resource_uri },
                "attrs": {
                    "schema": req.schema,
                    "table": req.table,
                    "classification": req.classification,
                    "tenant_id": req.resource_tenant_id,
                },
                "parents": []
            }
        ]);
        let entities = Entities::from_json_value(entities_json, None)
            .map_err(|e| GatewayError::InvalidConfig(format!("build Cedar entities: {e}")))?;

        let ctx_json = serde_json::json!({
            "hour_utc": req.hour_utc,
            "source_ip": req.source_ip,
            "mode": req.mode,
            "estimated_rows": req.estimated_rows,
            "hitl_approved": req.hitl_approved,
        });
        let context = Context::from_json_value(ctx_json, None)
            .map_err(|e| GatewayError::InvalidConfig(format!("build Cedar context: {e}")))?;

        let cedar_req = Request::new(principal_uid, action_uid, resource_uid, context, None)
            .map_err(|e| GatewayError::InvalidConfig(format!("build Cedar request: {e}")))?;

        let policy_set = self
            .policies
            .read()
            .map_err(|_| GatewayError::InvalidConfig("Cedar policy lock poisoned".into()))?
            .clone();
        let resp = self
            .authorizer
            .is_authorized(&cedar_req, &policy_set, &entities);
        let matched: Vec<String> = resp
            .diagnostics()
            .reason()
            .map(ToString::to_string)
            .collect();
        let allowed = resp.decision() == Decision::Allow;
        let reason = if allowed {
            format!("Cedar ABAC permitted (policies: {})", matched.join(","))
        } else {
            format!(
                "Cedar ABAC denied (policies: {})",
                if matched.is_empty() {
                    "default-deny".to_string()
                } else {
                    matched.join(",")
                }
            )
        };
        Ok(CedarAbacDecision {
            allowed,
            matched_policy_ids: matched,
            reason,
        })
    }
}
