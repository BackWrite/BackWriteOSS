// SPDX-License-Identifier: Apache-2.0

//! Typed error hierarchy for `bw-engine`.
//!
//! Callers can match on specific error variants (unknown engine, missing version,
//! checksum mismatch, port conflict, single-primary OSS guard) without parsing strings.

use std::path::PathBuf;
use thiserror::Error;

/// Result alias for `bw-engine` operations.
pub type EngineResult<T> = std::result::Result<T, EngineError>;

/// Structured errors returned by [`crate::EngineManager`] and its submodules.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum EngineError {
    /// Caller passed an empty engine specifier.
    #[error("empty engine specifier; expected e.g. 'postgres@19' or 'sqlite@3.55'")]
    EmptySpec,

    /// Caller passed a specifier with `@version` but no engine name (e.g., `"@19"`).
    #[error("missing engine name before '@' in specifier '{0}'; expected e.g. 'postgres@19'")]
    MissingEngine(String),

    /// Caller passed a trailing `@` with no version (e.g., `"postgres@"`).
    #[error("missing version after '@' for engine '{engine}'; available versions: {available}")]
    MissingVersion {
        /// Canonical engine name.
        engine: &'static str,
        /// Comma-separated list of supported pinned versions.
        available: String,
    },

    /// Engine name is not in the supported catalog.
    #[error(
        "unknown engine '{0}'; supported engines: postgres, mysql, mariadb, sqlite, duckdb, valkey, mongodb, clickhouse"
    )]
    UnknownEngine(String),

    /// Version channel is not pinned for the requested engine.
    #[error(
        "unsupported version '{version}' for {engine}; available pinned versions: {available}"
    )]
    UnsupportedVersion {
        /// Canonical engine name.
        engine: &'static str,
        /// Requested version string.
        version: String,
        /// Comma-separated list of supported pinned versions.
        available: String,
    },

    /// Host OS/architecture is not supported by portable binary bundles.
    #[error(
        "unsupported host platform '{os}/{arch}'; supported targets: linux-x64, linux-arm64, darwin-arm64"
    )]
    UnsupportedPlatform {
        /// Operating system name (`std::env::consts::OS`).
        os: &'static str,
        /// CPU architecture (`std::env::consts::ARCH`).
        arch: &'static str,
    },

    /// Mirror URL failed validation. Stored URL is always redacted so embedded
    /// credentials never leak into error messages or logs.
    #[error("insecure or invalid mirror URL '{redacted_url}': {reason}")]
    InsecureMirrorUrl {
        /// Redacted URL string (userinfo stripped).
        redacted_url: String,
        /// Explanation of why the URL was rejected.
        reason: &'static str,
    },

    /// Archive lacked both a pinned catalog SHA-256 and a caller-supplied `--sha256`
    /// while `allow_unverified` was `false` (fails closed before executing any binary).
    #[error(
        "refusing to install unverified artifact for {spec} ({platform}): no pinned SHA-256 digest in catalog and no --sha256 provided. Supply `--sha256 <hex>` or pass `--allow-unverified` explicitly for local development."
    )]
    MissingChecksum {
        /// Canonical `engine@version` spec.
        spec: String,
        /// Target platform slug.
        platform: String,
    },

    /// Archive SHA-256 digest did not match the expected digest.
    #[error("SHA-256 mismatch for {spec}: expected {expected}, got {actual}")]
    ChecksumMismatch {
        /// Canonical `engine@version` spec.
        spec: String,
        /// Expected lowercase hex digest.
        expected: String,
        /// Computed lowercase hex digest.
        actual: String,
    },

    /// Detached Ed25519 signature or CycloneDX SBOM check failed before extraction.
    #[error("bundle signature or SBOM verification failed for {spec}: {reason}")]
    SignatureVerificationFailed {
        /// Canonical `engine@version` spec.
        spec: String,
        /// Failure detail.
        reason: String,
    },

    /// Organization or engine policy rejected the requested engine, version, or extension.
    #[error("engine policy denied '{action}': {reason}")]
    PolicyDenied {
        /// Denied action or engine specifier.
        action: String,
        /// Policy explanation.
        reason: String,
    },

    /// Offline bundle file could not be found on disk.
    #[error("offline bundle not found: {}", path.display())]
    BundleNotFound {
        /// Missing file path.
        path: PathBuf,
    },

    /// Downloaded archive exceeded the safety size limit.
    #[error("archive for {spec} exceeds maximum allowed size ({max_bytes} bytes)")]
    ArchiveTooLarge {
        /// Canonical `engine@version` spec.
        spec: String,
        /// Configured byte cap.
        max_bytes: u64,
    },

    /// Archive contained a path traversal (`..`) or absolute path entry.
    #[error("unsafe archive entry path rejected: '{path}'")]
    UnsafeArchivePath {
        /// Offending archive member path.
        path: String,
    },

    /// Expected cached binary was missing from `~/.backwrite/engines/<engine>/<version>/bin`.
    #[error(
        "cached binary '{}' not found for {spec}; run `backwrite engine install {spec}` first",
        path.display()
    )]
    MissingBinary {
        /// Canonical `engine@version` spec.
        spec: String,
        /// Missing binary path.
        path: PathBuf,
    },

    /// Binary `--version` output or live server banner did not match the exact pinned build.
    #[error(
        "exact-version mismatch for {spec} ({stage}): expected '{expected}', got '{reported}'"
    )]
    VersionMismatch {
        /// Canonical `engine@version` spec.
        spec: String,
        /// Verification stage (`"binary --version"` or `"live server handshake"`).
        stage: &'static str,
        /// Expected exact version string.
        expected: String,
        /// Actual reported version string.
        reported: String,
    },

    /// Instance name failed boundary validation.
    #[error("invalid instance name '{0}': use 1–63 ASCII letters, digits, '-' or '_'")]
    InvalidInstanceName(String),

    /// Instance directory or `instance.json` does not exist.
    #[error(
        "instance '{name}' not found; create it with `backwrite engine up --name {name} --engine postgres@19`"
    )]
    InstanceNotFound {
        /// Requested instance name.
        name: String,
    },

    /// Target localhost TCP port is already bound by another process.
    #[error(
        "port {port} on 127.0.0.1 is already in use; pass `--port <free-port>` or `--auto-port`, or stop the process holding port {port}"
    )]
    PortInUse {
        /// Conflicting port number.
        port: u16,
    },

    /// Solo OSS mode allows one active primary database engine at a time.
    #[error(
        "OSS solo mode runs 1 active primary database engine at a time; '{active_name}' ({active_spec}) is currently running on port {active_port}.\nRun `backwrite engine switch {requested_name}` to switch cleanly, or upgrade to Backwrite Enterprise for unlimited concurrent clusters."
    )]
    SinglePrimaryActive {
        /// Currently running primary instance name.
        active_name: String,
        /// Currently running engine spec.
        active_spec: String,
        /// Port of the currently running engine.
        active_port: u16,
        /// Name of the instance the caller attempted to start.
        requested_name: String,
    },

    /// Refused to remove a running instance without `--force`.
    #[error(
        "instance '{name}' is currently running; stop it with `backwrite engine down {name}` or pass `--force`"
    )]
    InstanceRunning {
        /// Running instance name.
        name: String,
    },

    /// Subprocess execution or startup readiness failed.
    #[error("{context}: {detail}")]
    ProcessFailure {
        /// Operation that failed.
        context: String,
        /// Detailed stderr or status message.
        detail: String,
    },

    /// HTTP download or network failure.
    #[error("network error downloading '{url}': {detail}")]
    Network {
        /// Target URL.
        url: String,
        /// Error detail.
        detail: String,
    },

    /// Underlying filesystem I/O error.
    #[error("I/O error ({context}): {source}")]
    Io {
        /// Context describing the failing I/O step.
        context: String,
        /// Source OS error.
        #[source]
        source: std::io::Error,
    },

    /// JSON serialization or deserialization failure.
    #[error("JSON error ({context}): {source}")]
    Json {
        /// Context describing the failing JSON payload.
        context: String,
        /// Source `serde_json` error.
        #[source]
        source: serde_json::Error,
    },
}

impl EngineError {
    /// Wraps a `std::io::Error` with an operation context string.
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    /// Wraps a `serde_json::Error` with an operation context string.
    pub fn json(context: impl Into<String>, source: serde_json::Error) -> Self {
        Self::Json {
            context: context.into(),
            source,
        }
    }
}
