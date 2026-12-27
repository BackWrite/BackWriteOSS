// SPDX-License-Identifier: Apache-2.0

//! Unified core engine adapter traits (`WireAdapter`, `PolicySieve`,
//! `MaskingStream`, `BranchProvider`, and composite [`EngineAdapter`]).
//!
//! Every shipped and planned database engine implements these traits so RBAC,
//! OIDC/JIT auth, HITL approvals, egress quotas, streaming PII masking, and
//! SIEM audit logs enforce identically across SQL and NoSQL protocols.

use crate::auth::SessionContext;
use crate::crypto::ColumnPolicy;
use crate::error::GatewayResult;
use crate::policy::{PolicyDecision, PolicyRuleSet, TargetEnvironment};
use async_trait::async_trait;
use bw_engine::catalog::EngineKind;
use std::net::SocketAddr;
use tokio::sync::watch;

/// Metadata describing an inbound statement or command extracted by a [`PolicySieve`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SieveInspection {
    /// Engine family that produced this inspection.
    pub engine: EngineKind,
    /// Normalized operation verb (`SELECT`, `UPDATE`, `find`, `aggregate`, `GET`, etc.).
    pub operation: String,
    /// Target schemas or namespaces touched (normalized lowercase).
    pub schemas: Vec<String>,
    /// Target tables, collections, or key prefixes touched (normalized lowercase).
    pub objects: Vec<String>,
    /// Explicitly referenced columns or document field paths.
    pub fields: Vec<String>,
    /// Whether the operation mutates state or schema.
    pub is_write: bool,
    /// Whether the operation is destructive (`DROP`, `TRUNCATE`, `dropDatabase`, `FLUSHALL`, etc.).
    pub is_destructive: bool,
}

/// Wire-protocol network adapter accepting client connections and relaying to upstream.
#[async_trait]
pub trait WireAdapter: Send + Sync {
    /// Canonical engine family handled by this adapter.
    fn engine_kind(&self) -> EngineKind;

    /// Canonical wire protocol name (e.g., `"pgwire"`, `"mysql-wire"`, `"op-msg"`, `"resp"`).
    fn protocol_name(&self) -> &'static str;

    /// Serves client connections on `bind_addr` until `shutdown_rx` signals `true`.
    async fn serve_until_shutdown(
        &self,
        bind_addr: SocketAddr,
        shutdown_rx: watch::Receiver<bool>,
    ) -> GatewayResult<()>;
}

/// Inbound query/command parser and guardrail sieve.
pub trait PolicySieve: Send + Sync {
    /// Parses and validates an inbound wire payload before policy evaluation.
    fn inspect_inbound(&self, payload: &str) -> GatewayResult<SieveInspection>;

    /// Evaluates an inspected payload against the caller's session, environment, and rules.
    fn evaluate_sieve(
        &self,
        inspection: &SieveInspection,
        session: &SessionContext,
        environment: TargetEnvironment,
        rules: &PolicyRuleSet,
    ) -> GatewayResult<PolicyDecision>;
}

/// Streaming outbound response field-level PII/PCI masker.
pub trait MaskingStream: Send + Sync {
    /// Transforms one outbound field value according to its resolved [`ColumnPolicy`].
    fn mask_field(
        &self,
        object: &str,
        field_path: &str,
        raw_value: &str,
        policy: ColumnPolicy,
    ) -> GatewayResult<Option<String>>;
}

/// Copy-on-Write or upstream cloud branch provider hook for shadow dry-runs and isolation.
#[async_trait]
pub trait BranchProvider: Send + Sync {
    /// Creates or resolves an isolated branch identifier for `instance` from `parent_branch`.
    async fn ensure_isolated_branch(
        &self,
        instance: &str,
        parent_branch: &str,
        branch_name: &str,
    ) -> GatewayResult<String>;

    /// Drops an ephemeral branch once a dry-run or agent session completes.
    async fn drop_isolated_branch(&self, instance: &str, branch_name: &str) -> GatewayResult<()>;
}

/// Composite trait implemented by every unified Backwrite database engine adapter.
pub trait EngineAdapter: WireAdapter + PolicySieve + MaskingStream {}

impl<T> EngineAdapter for T where T: WireAdapter + PolicySieve + MaskingStream {}
