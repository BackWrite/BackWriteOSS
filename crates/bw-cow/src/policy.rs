// SPDX-License-Identifier: Apache-2.0

//! CoW Permissions & Guardrails Policy Engine covering all 11 branch, import,
//! reconstruct, and quota controls across OSS and Enterprise deployments.

use crate::config::BackwriteCowConfig;
use serde::{Deserialize, Serialize};

/// Role or actor profile evaluated against CoW permission controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PolicyRole {
    /// Solo OSS developer (full branch/import/promote access within local quotas).
    SoloOss,
    /// Read-only analyst or CI observer (cannot mutate branches or import).
    ReadOnlyAnalyst,
    /// Standard developer or AI coding agent operating on isolated branches.
    BranchDev,
    /// Workspace or platform administrator.
    Admin,
    /// Enterprise-governed AI agent (requires approval to promote to `main` and
    /// requires Stage 3 PII masking on production reconstructions).
    EnterpriseAgent,
}

/// Canonical CoW permission actions covering all 11 controls from the `bw-cow` specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CowAction {
    /// `branch:create` — Create a new isolated CoW branch.
    BranchCreate,
    /// Explicitly request a branch containing unmasked source data.
    BranchUnmasked,
    /// `branch:delete` — Delete a branch (`is_owner` distinguishes own vs. foreign branch).
    BranchDelete {
        /// `true` when the requesting actor owns the branch or its lock.
        is_owner: bool,
    },
    /// `branch:reset` — Reset a branch back to its parent or snapshot.
    BranchReset,
    /// `branch:snapshot` — Seal an immutable tagged snapshot.
    BranchSnapshot,
    /// `branch:claim_lock` — Acquire an exclusive multiplayer write lock.
    BranchClaimLock,
    /// `branch:promote_to_main` — Promote changes onto the protected `main` branch.
    BranchPromoteToMain,
    /// `import:external_source` — Pull schema/data from an external production source.
    ImportExternalSource,
    /// `reconstruct:start` — Run 4-stage `Prod Reconstruct` (`pii_masked` indicates Stage 3 enforcement).
    ReconstructStart {
        /// `true` when Stage 3 Gateway PII masking rules are active and non-empty.
        pii_masked: bool,
    },
}

impl CowAction {
    /// Returns the canonical permission slug (e.g., `"branch:create"`).
    pub const fn slug(&self) -> &'static str {
        match self {
            CowAction::BranchCreate => "branch:create",
            CowAction::BranchUnmasked => "branch:unmasked",
            CowAction::BranchDelete { .. } => "branch:delete",
            CowAction::BranchReset => "branch:reset",
            CowAction::BranchSnapshot => "branch:snapshot",
            CowAction::BranchClaimLock => "branch:claim_lock",
            CowAction::BranchPromoteToMain => "branch:promote_to_main",
            CowAction::ImportExternalSource => "import:external_source",
            CowAction::ReconstructStart { .. } => "reconstruct:start",
        }
    }
}

/// Policy evaluation verdict returned by [`CowPolicyEngine::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PolicyDecision {
    /// Action is permitted immediately.
    Allow,
    /// Action is valid but requires explicit human approval before execution (`[ENT]`).
    RequireApproval {
        /// Human-readable reason explaining why approval is required.
        reason: String,
    },
    /// Action is denied by role or guardrail policy.
    Deny {
        /// Control slug that triggered the denial.
        control: &'static str,
        /// Human-readable denial reason.
        reason: String,
    },
}

impl PolicyDecision {
    /// Returns `true` when the decision is [`PolicyDecision::Allow`].
    pub const fn is_allowed(&self) -> bool {
        matches!(self, PolicyDecision::Allow)
    }
}

/// Live resource metrics supplied to quota guardrails during policy evaluation.
#[derive(Debug, Clone, Copy, Default)]
pub struct PolicyContext {
    /// Current count of active non-`main` branches for the target instance.
    pub active_branches: usize,
    /// Total logical bytes currently consumed by non-`main` branches.
    pub branch_storage_bytes: u64,
    /// Enforce Enterprise `guard:forbid_unmasked_prod_clone` and `branch:promote_to_main` approval gates.
    pub enterprise_mode: bool,
}

/// Stateless CoW permissions and guardrail evaluator.
#[derive(Debug, Clone, Copy, Default)]
pub struct CowPolicyEngine;

impl CowPolicyEngine {
    /// Evaluates `action` for `role` against the configured `cow_cfg` quotas and
    /// live `ctx` resource usage.
    pub fn evaluate(
        role: PolicyRole,
        action: &CowAction,
        ctx: PolicyContext,
        cow_cfg: &BackwriteCowConfig,
    ) -> PolicyDecision {
        // 1. Read-only analysts cannot perform any mutating CoW action.
        if role == PolicyRole::ReadOnlyAnalyst {
            return PolicyDecision::Deny {
                control: action.slug(),
                reason: format!(
                    "role 'read_only_analyst' is not permitted to perform '{}'",
                    action.slug()
                ),
            };
        }

        match action {
            CowAction::BranchCreate => {
                // guard:max_active_branches
                if ctx.active_branches >= cow_cfg.cow.max_branches {
                    return PolicyDecision::Deny {
                        control: "guard:max_active_branches",
                        reason: format!(
                            "active branches ({}) reached max_branches limit ({})",
                            ctx.active_branches, cow_cfg.cow.max_branches
                        ),
                    };
                }
                // guard:max_branch_storage_gb
                if cow_cfg.cow.max_storage_gb > 0 {
                    let cap_bytes = cow_cfg
                        .cow
                        .max_storage_gb
                        .saturating_mul(1024 * 1024 * 1024);
                    if ctx.branch_storage_bytes >= cap_bytes {
                        return PolicyDecision::Deny {
                            control: "guard:max_branch_storage_gb",
                            reason: format!(
                                "branch storage ({} bytes) reached max_storage_gb limit ({} GiB)",
                                ctx.branch_storage_bytes, cow_cfg.cow.max_storage_gb
                            ),
                        };
                    }
                }
                PolicyDecision::Allow
            }
            CowAction::BranchDelete { is_owner } => {
                if !*is_owner && matches!(role, PolicyRole::BranchDev | PolicyRole::EnterpriseAgent)
                {
                    return PolicyDecision::Deny {
                        control: "branch:delete",
                        reason: "agents and branch developers may only delete branches they own"
                            .to_string(),
                    };
                }
                PolicyDecision::Allow
            }
            CowAction::BranchReset | CowAction::BranchSnapshot | CowAction::BranchClaimLock => {
                PolicyDecision::Allow
            }
            CowAction::BranchPromoteToMain => {
                if ctx.enterprise_mode || role == PolicyRole::EnterpriseAgent {
                    PolicyDecision::RequireApproval {
                        reason:
                            "Enterprise policy requires human approval before promoting to 'main'"
                                .to_string(),
                    }
                } else {
                    PolicyDecision::Allow
                }
            }
            CowAction::ImportExternalSource => {
                if role == PolicyRole::EnterpriseAgent {
                    PolicyDecision::RequireApproval {
                        reason: "Enterprise agents require approval before importing from external production sources".to_string(),
                    }
                } else {
                    PolicyDecision::Allow
                }
            }
            CowAction::BranchUnmasked => {
                if !matches!(role, PolicyRole::SoloOss | PolicyRole::Admin) {
                    PolicyDecision::Deny {
                        control: "branch:unmasked",
                        reason:
                            "unmasked branch creation requires workspace administrator authority"
                                .into(),
                    }
                } else if ctx.enterprise_mode {
                    PolicyDecision::RequireApproval { reason: "unmasked enterprise branch creation requires a trusted human approval executor; a request flag or role header is not approval".into() }
                } else {
                    PolicyDecision::Allow
                }
            }
            CowAction::ReconstructStart { pii_masked } => {
                let must_mask = cow_cfg.reconstruct.enforce_pii_hook
                    || ctx.enterprise_mode
                    || role == PolicyRole::EnterpriseAgent;
                if must_mask && !*pii_masked {
                    return PolicyDecision::Deny {
                        control: "guard:forbid_unmasked_prod_clone",
                        reason: "unmasked production reconstruction is forbidden; supply Stage 3 PII masking rules".to_string(),
                    };
                }
                PolicyDecision::Allow
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_all_11_cow_controls_across_oss_and_enterprise() {
        let mut cfg = BackwriteCowConfig::default();
        cfg.cow.max_branches = 2;
        cfg.cow.max_storage_gb = 1;

        let oss_ctx = PolicyContext {
            active_branches: 1,
            branch_storage_bytes: 1024,
            enterprise_mode: false,
        };

        // Solo OSS allows create, delete, reset, snapshot, claim, promote, import, masked reconstruct
        assert!(CowPolicyEngine::evaluate(
            PolicyRole::SoloOss,
            &CowAction::BranchCreate,
            oss_ctx,
            &cfg
        )
        .is_allowed());
        assert!(CowPolicyEngine::evaluate(
            PolicyRole::SoloOss,
            &CowAction::BranchReset,
            oss_ctx,
            &cfg
        )
        .is_allowed());
        assert!(CowPolicyEngine::evaluate(
            PolicyRole::SoloOss,
            &CowAction::BranchSnapshot,
            oss_ctx,
            &cfg
        )
        .is_allowed());
        assert!(CowPolicyEngine::evaluate(
            PolicyRole::SoloOss,
            &CowAction::BranchClaimLock,
            oss_ctx,
            &cfg
        )
        .is_allowed());
        assert!(CowPolicyEngine::evaluate(
            PolicyRole::SoloOss,
            &CowAction::BranchPromoteToMain,
            oss_ctx,
            &cfg
        )
        .is_allowed());
        assert!(CowPolicyEngine::evaluate(
            PolicyRole::SoloOss,
            &CowAction::ImportExternalSource,
            oss_ctx,
            &cfg
        )
        .is_allowed());
        assert!(CowPolicyEngine::evaluate(
            PolicyRole::SoloOss,
            &CowAction::ReconstructStart { pii_masked: true },
            oss_ctx,
            &cfg
        )
        .is_allowed());

        // guard:max_active_branches
        let at_branch_cap = PolicyContext {
            active_branches: 2,
            ..oss_ctx
        };
        assert!(matches!(
            CowPolicyEngine::evaluate(
                PolicyRole::SoloOss,
                &CowAction::BranchCreate,
                at_branch_cap,
                &cfg
            ),
            PolicyDecision::Deny {
                control: "guard:max_active_branches",
                ..
            }
        ));

        // guard:max_branch_storage_gb
        let at_storage_cap = PolicyContext {
            branch_storage_bytes: 2 * 1024 * 1024 * 1024,
            ..oss_ctx
        };
        assert!(matches!(
            CowPolicyEngine::evaluate(
                PolicyRole::SoloOss,
                &CowAction::BranchCreate,
                at_storage_cap,
                &cfg
            ),
            PolicyDecision::Deny {
                control: "guard:max_branch_storage_gb",
                ..
            }
        ));

        // guard:forbid_unmasked_prod_clone
        assert!(matches!(
            CowPolicyEngine::evaluate(
                PolicyRole::EnterpriseAgent,
                &CowAction::ReconstructStart { pii_masked: false },
                PolicyContext {
                    enterprise_mode: true,
                    ..oss_ctx
                },
                &cfg
            ),
            PolicyDecision::Deny {
                control: "guard:forbid_unmasked_prod_clone",
                ..
            }
        ));

        // Enterprise promote_to_main requires human approval
        assert!(matches!(
            CowPolicyEngine::evaluate(
                PolicyRole::EnterpriseAgent,
                &CowAction::BranchPromoteToMain,
                PolicyContext {
                    enterprise_mode: true,
                    ..oss_ctx
                },
                &cfg
            ),
            PolicyDecision::RequireApproval { .. }
        ));

        // Non-owner branch delete denied for BranchDev, allowed for Admin
        assert!(matches!(
            CowPolicyEngine::evaluate(
                PolicyRole::BranchDev,
                &CowAction::BranchDelete { is_owner: false },
                oss_ctx,
                &cfg
            ),
            PolicyDecision::Deny {
                control: "branch:delete",
                ..
            }
        ));
        assert!(CowPolicyEngine::evaluate(
            PolicyRole::Admin,
            &CowAction::BranchDelete { is_owner: false },
            oss_ctx,
            &cfg
        )
        .is_allowed());

        // Read-only analyst denied everywhere
        assert!(matches!(
            CowPolicyEngine::evaluate(
                PolicyRole::ReadOnlyAnalyst,
                &CowAction::BranchCreate,
                oss_ctx,
                &cfg
            ),
            PolicyDecision::Deny { .. }
        ));
    }
}

#[cfg(test)]
mod unmasked_branch_policy_tests {
    use super::*;
    #[test]
    fn unmasked_selection_requires_server_authority_and_enterprise_approval() {
        let config = BackwriteCowConfig::default();
        let ordinary = PolicyContext::default();
        for role in [
            PolicyRole::BranchDev,
            PolicyRole::EnterpriseAgent,
            PolicyRole::ReadOnlyAnalyst,
        ] {
            assert!(matches!(
                CowPolicyEngine::evaluate(role, &CowAction::BranchUnmasked, ordinary, &config),
                PolicyDecision::Deny { .. }
            ));
        }
        assert!(CowPolicyEngine::evaluate(
            PolicyRole::SoloOss,
            &CowAction::BranchUnmasked,
            ordinary,
            &config
        )
        .is_allowed());
        assert!(matches!(
            CowPolicyEngine::evaluate(
                PolicyRole::Admin,
                &CowAction::BranchUnmasked,
                PolicyContext {
                    enterprise_mode: true,
                    ..ordinary
                },
                &config
            ),
            PolicyDecision::RequireApproval { .. }
        ));
    }
}
