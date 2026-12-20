// SPDX-License-Identifier: Apache-2.0

//! Typed errors returned by `bw-gateway` with deterministic CLI exit-code mapping.

use thiserror::Error;

/// Convenience result alias for `bw-gateway` operations.
pub type GatewayResult<T> = Result<T, GatewayError>;

/// Structured, fail-closed error surface for the Backwrite wire gateway.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum GatewayError {
    /// Invalid configuration, policy syntax, or port range.
    #[error("invalid gateway configuration: {0}")]
    InvalidConfig(String),

    /// Missing, expired, revoked, or invalid agent proxy token or JWT.
    #[error("authentication failed: {0}")]
    AuthFailed(String),

    /// Query or action explicitly denied by the 7-layer permissions matrix.
    #[error("policy denied ({layer}): {reason}")]
    PolicyDenied {
        /// Evaluation layer that blocked the action (e.g., `"environment"`, `"table"`, `"ast_guard"`).
        layer: &'static str,
        /// Human-readable reason safe for agent/user output (never contains PII).
        reason: String,
    },

    /// Action requires human-in-the-loop approval before execution (Enterprise gate).
    #[error("approval required: {reason}")]
    ApprovalRequired {
        /// Pending approval identifier (`apr-...`).
        approval_id: String,
        /// Reason approval was triggered.
        reason: String,
    },

    /// Incoming SQL could not be parsed safely, contained obfuscation, or violated AST guardrails.
    #[error("SQL guardrail rejected query: {0}")]
    SqlGuardrailRejected(String),

    /// Cryptographic encryption, decryption, tag verification, or key-derivation failure.
    #[error("cryptographic error: {0}")]
    Crypto(String),

    /// Agent exceeded QPS, concurrency, row/byte exfiltration quota, or tripped circuit breaker.
    #[error("rate limit or circuit breaker tripped: {0}")]
    RateLimited(String),

    /// Wire protocol framing, oversized packet, or upstream engine communication failure.
    #[error("wire protocol error ({protocol}): {detail}")]
    WireProtocol {
        /// Protocol identifier (e.g., `"postgres"`, `"mysql"`, `"resp"`, `"clickhouse"`).
        protocol: &'static str,
        /// Redacted diagnostic detail.
        detail: String,
    },

    /// Embedded SQLite / audit store failure.
    #[error("gateway storage error ({context}): {detail}")]
    Storage {
        /// Short operation context.
        context: String,
        /// Underlying SQLite error string.
        detail: String,
    },

    /// TLS certificate or handshake configuration error.
    #[error("TLS error: {0}")]
    Tls(String),

    /// Filesystem or network I/O failure.
    #[error("I/O error ({context}): {source}")]
    Io {
        /// Short operation context.
        context: String,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// JSON/YAML/TOML serialization failure.
    #[error("serialization error ({context}): {detail}")]
    Serialization {
        /// Short operation context.
        context: String,
        /// Underlying parser/serializer detail.
        detail: String,
    },
}

impl GatewayError {
    /// Builds a typed [`GatewayError::Io`].
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    /// Builds a typed [`GatewayError::Storage`].
    pub fn storage(context: impl Into<String>, err: impl std::fmt::Display) -> Self {
        Self::Storage {
            context: context.into(),
            detail: err.to_string(),
        }
    }

    /// Builds a typed [`GatewayError::Serialization`].
    pub fn serialization(context: impl Into<String>, err: impl std::fmt::Display) -> Self {
        Self::Serialization {
            context: context.into(),
            detail: err.to_string(),
        }
    }

    /// Maps this error to a deterministic CLI process exit code:
    /// - `2`: configuration / validation / SQL guardrail rejection
    /// - `3`: authentication / policy denied / approval required
    /// - `4`: rate limited / circuit breaker tripped
    /// - `6`: cryptographic integrity / tamper error
    /// - `1`: wire protocol / storage / I/O error
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::InvalidConfig(_) | Self::SqlGuardrailRejected(_) => 2,
            Self::AuthFailed(_) | Self::PolicyDenied { .. } | Self::ApprovalRequired { .. } => 3,
            Self::RateLimited(_) => 4,
            Self::Crypto(_) => 6,
            Self::WireProtocol { .. }
            | Self::Storage { .. }
            | Self::Tls(_)
            | Self::Io { .. }
            | Self::Serialization { .. } => 1,
        }
    }
}
