// SPDX-License-Identifier: Apache-2.0

//! Catalog of supported database engines, pinned releases, URL-parsed mirror
//! policy, and two-mode (channel vs. exact-build) version matching.
//!
//! # Engine-Specific Verification Contracts
//! - **Archive integrity (all daemon engines):** Verify the `.tar.zst` SHA-256
//!   digest before unpacking or executing any binary.
//! - **Exact build check (`ExactBuild`):** Execute `<binary> --version` in staging
//!   and match the primary version token against `full_version` (e.g., `19.1`).
//! - **Runtime readiness & version check:**
//!   - Daemon engines (`PostgreSQL`, `MySQL`, `MariaDB`, `Valkey`, `ClickHouse`,
//!     `MongoDB`) perform a native protocol handshake / server version query.
//!   - Embedded engines (`SQLite`, `DuckDB`) verify their initialized local
//!     database file header and runtime metadata with zero background daemon.

use crate::drivers::{driver_for, EngineCapabilities};
use crate::error::{EngineError, EngineResult};
use serde::{Deserialize, Serialize};
use std::fmt;
use url::{Host, Url};

/// Default HTTPS release mirror used when no custom mirror is configured.
pub const DEFAULT_MIRROR_BASE: &str = "https://releases.backwrite.dev/engines";

/// Supported local and data-plane database engines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum EngineKind {
    /// PostgreSQL relational engine.
    Postgres,
    /// MySQL relational engine.
    Mysql,
    /// MariaDB relational engine.
    Mariadb,
    /// Embedded SQLite engine.
    Sqlite,
    /// Embedded DuckDB analytical engine.
    Duckdb,
    /// Valkey in-memory store (multiplayer locks and branch cache).
    Valkey,
    /// MongoDB document engine.
    Mongodb,
    /// ClickHouse analytical engine.
    Clickhouse,
}

impl EngineKind {
    /// Every supported engine in canonical display order.
    pub const ALL: [EngineKind; 8] = [
        EngineKind::Postgres,
        EngineKind::Mysql,
        EngineKind::Mariadb,
        EngineKind::Sqlite,
        EngineKind::Duckdb,
        EngineKind::Valkey,
        EngineKind::Mongodb,
        EngineKind::Clickhouse,
    ];

    /// Returns the canonical lowercase engine identifier (e.g., `"postgres"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            EngineKind::Postgres => "postgres",
            EngineKind::Mysql => "mysql",
            EngineKind::Mariadb => "mariadb",
            EngineKind::Sqlite => "sqlite",
            EngineKind::Duckdb => "duckdb",
            EngineKind::Valkey => "valkey",
            EngineKind::Mongodb => "mongodb",
            EngineKind::Clickhouse => "clickhouse",
        }
    }

    /// Returns the human-readable engine name.
    pub const fn display_name(self) -> &'static str {
        match self {
            EngineKind::Postgres => "PostgreSQL",
            EngineKind::Mysql => "MySQL",
            EngineKind::Mariadb => "MariaDB",
            EngineKind::Sqlite => "SQLite",
            EngineKind::Duckdb => "DuckDB",
            EngineKind::Valkey => "Valkey",
            EngineKind::Mongodb => "MongoDB",
            EngineKind::Clickhouse => "ClickHouse",
        }
    }

    /// Returns the upstream default localhost TCP port (`0` for embedded engines).
    ///
    /// - MySQL and MariaDB both use upstream port `3306`; the port allocator
    ///   resolves collisions cleanly when multiple instances are saved.
    /// - ClickHouse uses `8123` (HTTP SQL interface) rather than `9000` (native TCP)
    ///   so readiness probes and HTTP proxies share one port.
    pub const fn default_port(self) -> u16 {
        match self {
            EngineKind::Postgres => 5432,
            EngineKind::Mysql | EngineKind::Mariadb => 3306,
            EngineKind::Sqlite | EngineKind::Duckdb => 0,
            EngineKind::Valkey => 6379,
            EngineKind::Mongodb => 27017,
            EngineKind::Clickhouse => 8123,
        }
    }

    /// Returns whether this engine runs as a supervised daemon or an embedded file store.
    pub const fn runtime_mode(self) -> RuntimeMode {
        match self {
            EngineKind::Postgres
            | EngineKind::Mysql
            | EngineKind::Mariadb
            | EngineKind::Valkey
            | EngineKind::Mongodb
            | EngineKind::Clickhouse => RuntimeMode::Daemon,
            EngineKind::Sqlite | EngineKind::Duckdb => RuntimeMode::Embedded,
        }
    }

    /// Returns the support maturity tier for this engine family.
    pub const fn support_tier(self) -> SupportTier {
        match self {
            EngineKind::Postgres
            | EngineKind::Mysql
            | EngineKind::Mariadb
            | EngineKind::Sqlite
            | EngineKind::Duckdb => SupportTier::Ga,
            EngineKind::Valkey => SupportTier::DataPlaneGa,
            EngineKind::Mongodb | EngineKind::Clickhouse => SupportTier::Beta,
        }
    }

    /// Returns the binary executable name invoked with `--version` for binary verification.
    pub const fn version_binary(self) -> &'static str {
        match self {
            EngineKind::Postgres => "postgres",
            EngineKind::Mysql => "mysqld",
            EngineKind::Mariadb => "mariadbd",
            EngineKind::Sqlite => "sqlite3",
            EngineKind::Duckdb => "duckdb",
            EngineKind::Valkey => "valkey-server",
            EngineKind::Mongodb => "mongod",
            EngineKind::Clickhouse => "clickhouse-server",
        }
    }

    /// Returns `true` if this engine counts toward the single-active-primary-engine
    /// limit in solo OSS mode. Sidecar data-plane daemons (Valkey) and embedded
    /// file engines (SQLite, DuckDB) do not block primary database work.
    pub const fn is_primary_daemon(self) -> bool {
        match self {
            EngineKind::Postgres
            | EngineKind::Mysql
            | EngineKind::Mariadb
            | EngineKind::Mongodb
            | EngineKind::Clickhouse => true,
            EngineKind::Sqlite | EngineKind::Duckdb | EngineKind::Valkey => false,
        }
    }

    /// Parses an exact engine name or unambiguous spelling alias (e.g., `"pg"` for PostgreSQL).
    ///
    /// Distinct database forks (`redis`, `libsql`) are intentionally not aliased so
    /// callers never silently receive a different engine than requested.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "postgres" | "postgresql" | "pg" => Some(EngineKind::Postgres),
            "mysql" => Some(EngineKind::Mysql),
            "mariadb" | "maria" => Some(EngineKind::Mariadb),
            "sqlite" | "sqlite3" => Some(EngineKind::Sqlite),
            "duckdb" | "duck" => Some(EngineKind::Duckdb),
            "valkey" => Some(EngineKind::Valkey),
            "mongodb" | "mongo" => Some(EngineKind::Mongodb),
            "clickhouse" | "ch" => Some(EngineKind::Clickhouse),
            _ => None,
        }
    }

    /// Parses an engine name including wire-compatible protocol aliases (`"redis"` -> `Valkey`).
    pub fn parse_wire_alias(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "redis" => Some(EngineKind::Valkey),
            _ => Self::parse(raw),
        }
    }
}

impl fmt::Display for EngineKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Execution model used by an engine on the local machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum RuntimeMode {
    /// Supervised native OS process (`tokio::process`), requiring zero Docker.
    Daemon,
    /// File-backed embedded runtime with no background daemon.
    Embedded,
}

impl fmt::Display for RuntimeMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RuntimeMode::Daemon => f.write_str("daemon"),
            RuntimeMode::Embedded => f.write_str("embedded"),
        }
    }
}

/// Maturity tier displayed in CLI tables and studio UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SupportTier {
    /// Production-ready launch core.
    Ga,
    /// Production-ready data-plane component.
    DataPlaneGa,
    /// Available for early testing.
    Beta,
}

impl fmt::Display for SupportTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SupportTier::Ga => f.write_str("GA"),
            SupportTier::DataPlaneGa => f.write_str("Data-Plane GA"),
            SupportTier::Beta => f.write_str("Beta"),
        }
    }
}

/// Supported host OS and CPU architecture triples for portable binary bundles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum PlatformTarget {
    /// Linux x86_64 (`linux-x64`).
    #[serde(rename = "linux-x64")]
    LinuxX86_64,
    /// Linux ARM64 (`linux-arm64`).
    #[serde(rename = "linux-arm64")]
    LinuxAarch64,
    /// macOS Intel (`darwin-x64`).
    #[serde(rename = "darwin-x64")]
    MacosX86_64,
    /// macOS Apple Silicon (`darwin-arm64`).
    #[serde(rename = "darwin-arm64")]
    MacosAarch64,
    /// Windows x86_64 (`windows-x64`).
    #[serde(rename = "windows-x64")]
    WindowsX86_64,
    /// Windows ARM64 (`windows-arm64`).
    #[serde(rename = "windows-arm64")]
    WindowsAarch64,
}

impl PlatformTarget {
    /// All supported host targets.
    pub const ALL: [PlatformTarget; 6] = [
        PlatformTarget::LinuxX86_64,
        PlatformTarget::LinuxAarch64,
        PlatformTarget::MacosX86_64,
        PlatformTarget::MacosAarch64,
        PlatformTarget::WindowsX86_64,
        PlatformTarget::WindowsAarch64,
    ];

    /// Detects the current host platform target.
    ///
    /// # Errors
    /// Returns [`EngineError::UnsupportedPlatform`] if the current OS/arch is unsupported.
    pub fn current() -> EngineResult<Self> {
        match (std::env::consts::OS, std::env::consts::ARCH) {
            ("linux", "x86_64") => Ok(Self::LinuxX86_64),
            ("linux", "aarch64") => Ok(Self::LinuxAarch64),
            ("macos", "x86_64") => Ok(Self::MacosX86_64),
            ("macos", "aarch64") => Ok(Self::MacosAarch64),
            ("windows", "x86_64") => Ok(Self::WindowsX86_64),
            ("windows", "aarch64") => Ok(Self::WindowsAarch64),
            (os, arch) => Err(EngineError::UnsupportedPlatform { os, arch }),
        }
    }

    /// Returns the short target slug used in archive filenames and JSON payloads.
    pub const fn slug(self) -> &'static str {
        match self {
            Self::LinuxX86_64 => "linux-x64",
            Self::LinuxAarch64 => "linux-arm64",
            Self::MacosX86_64 => "darwin-x64",
            Self::MacosAarch64 => "darwin-arm64",
            Self::WindowsX86_64 => "windows-x64",
            Self::WindowsAarch64 => "windows-arm64",
        }
    }

    /// Parses a platform slug (`linux-x64`, `windows-x64`, `darwin-arm64`, etc.).
    pub fn from_slug(slug: &str) -> Option<Self> {
        match slug.trim().to_ascii_lowercase().as_str() {
            "linux-x64" | "linux-x86_64" => Some(Self::LinuxX86_64),
            "linux-arm64" | "linux-aarch64" => Some(Self::LinuxAarch64),
            "darwin-x64" | "macos-x64" | "macos-x86_64" => Some(Self::MacosX86_64),
            "darwin-arm64" | "macos-arm64" | "macos-aarch64" => Some(Self::MacosAarch64),
            "windows-x64" | "win-x64" | "win32-x64" | "x86_64-pc-windows-msvc" => {
                Some(Self::WindowsX86_64)
            }
            "windows-arm64" | "win-arm64" => Some(Self::WindowsAarch64),
            _ => None,
        }
    }
}

pub use bw_trust::{PlatformMatrix, PlatformStatus};

impl EngineKind {
    /// Looks up the release status for `(engine, platform)` from the single-source-of-truth
    /// `crates/bw-trust/platform-matrix.json`.
    pub fn platform_status(self, platform: PlatformTarget) -> PlatformStatus {
        PlatformMatrix::embedded().status(self.as_str(), platform.slug())
    }
}

impl fmt::Display for PlatformTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.slug())
    }
}

/// Validated release mirror URL configuration.
///
/// Uses full RFC 3986 parsing via the `url` crate: rejects empty hosts,
/// embedded userinfo (`user:pass@`), query strings, fragments, and non-HTTPS
/// schemes. Plain `http://` is permitted **only** for loopback hosts
/// (`localhost`, `127.0.0.1`, `::1`) when `allow_loopback_http` is `true`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorConfig {
    base_url: String,
}

impl MirrorConfig {
    /// Parses and validates a mirror base URL.
    ///
    /// # Errors
    /// Returns [`EngineError::InsecureMirrorUrl`] (with credentials redacted) if
    /// parsing fails, the URL contains userinfo/query/fragment, or uses plain
    /// `http://` without loopback opt-in.
    pub fn new(raw_url: impl Into<String>, allow_loopback_http: bool) -> EngineResult<Self> {
        let raw = raw_url.into();
        let trimmed = raw.trim();
        let parsed = Url::parse(trimmed).map_err(|_| EngineError::InsecureMirrorUrl {
            redacted_url: redact_url_for_error(trimmed),
            reason: "malformed URL",
        })?;

        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(EngineError::InsecureMirrorUrl {
                redacted_url: redact_url_for_error(trimmed),
                reason: "embedded credentials (userinfo) are forbidden in mirror URLs",
            });
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(EngineError::InsecureMirrorUrl {
                redacted_url: redact_url_for_error(trimmed),
                reason: "query parameters and fragments are forbidden in mirror base URLs",
            });
        }
        let Some(host) = parsed.host() else {
            return Err(EngineError::InsecureMirrorUrl {
                redacted_url: redact_url_for_error(trimmed),
                reason: "mirror URL must include a non-empty hostname",
            });
        };

        match parsed.scheme() {
            "https" => {}
            "http" => {
                if !allow_loopback_http {
                    return Err(EngineError::InsecureMirrorUrl {
                        redacted_url: redact_url_for_error(trimmed),
                        reason: "plain http:// mirrors are rejected; use https:// or an offline --bundle",
                    });
                }
                if !is_loopback_host(&host) {
                    return Err(EngineError::InsecureMirrorUrl {
                        redacted_url: redact_url_for_error(trimmed),
                        reason: "http:// is only permitted for loopback hosts (localhost, 127.0.0.1, ::1)",
                    });
                }
            }
            _ => {
                return Err(EngineError::InsecureMirrorUrl {
                    redacted_url: redact_url_for_error(trimmed),
                    reason: "mirror URL scheme must be https://",
                });
            }
        }

        let normalized = parsed.as_str().trim_end_matches('/').to_string();
        Ok(Self {
            base_url: normalized,
        })
    }

    /// Reads `BACKWRITE_BUNDLE_MIRROR` and validates it (callers should construct
    /// once at startup and inject it into [`crate::EngineManager`]).
    ///
    /// # Errors
    /// Returns [`EngineError::InsecureMirrorUrl`] if `BACKWRITE_BUNDLE_MIRROR` is invalid.
    pub fn from_env() -> EngineResult<Self> {
        match std::env::var("BACKWRITE_BUNDLE_MIRROR") {
            Ok(raw) => Self::new(raw, true),
            Err(_) => Self::new(DEFAULT_MIRROR_BASE, false),
        }
    }

    /// Returns the normalized mirror base URL without a trailing slash.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }
}

impl Default for MirrorConfig {
    fn default() -> Self {
        Self {
            base_url: DEFAULT_MIRROR_BASE.to_string(),
        }
    }
}

fn is_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(d) => d.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(ip) => ip.is_loopback(),
        Host::Ipv6(ip) => ip.is_loopback(),
    }
}

/// Strips any `user:pass@` segment before storing a URL in an error message.
fn redact_url_for_error(raw: &str) -> String {
    if let Ok(mut parsed) = Url::parse(raw) {
        if !parsed.username().is_empty() || parsed.password().is_some() {
            let _ = parsed.set_username("redacted");
            let _ = parsed.set_password(None);
        }
        return parsed.to_string();
    }
    if let Some((scheme, rest)) = raw.split_once("://") {
        if let Some((_, after_at)) = rest.split_once('@') {
            return format!("{scheme}://redacted@{after_at}");
        }
    }
    raw.to_string()
}

/// Explicit per-target SHA-256 digest table (eliminating positional index coupling).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TargetDigests {
    /// SHA-256 hex digest for `linux-x64`.
    pub linux_x64: Option<&'static str>,
    /// SHA-256 hex digest for `linux-arm64`.
    pub linux_arm64: Option<&'static str>,
    /// SHA-256 hex digest for `darwin-arm64`.
    pub darwin_x64: Option<&'static str>,
    pub darwin_arm64: Option<&'static str>,
    pub windows_x64: Option<&'static str>,
    pub windows_arm64: Option<&'static str>,
}

impl TargetDigests {
    /// Empty digest table (causes installs to fail closed until populated by
    /// `cargo xtask gen-catalog` or supplied via `--sha256`).
    pub const UNSET: Self = Self {
        linux_x64: None,
        linux_arm64: None,
        darwin_x64: None,
        darwin_arm64: None,
        windows_x64: None,
        windows_arm64: None,
    };

    /// Looks up the pinned SHA-256 digest for `platform` via an exhaustive match.
    pub const fn get(&self, platform: PlatformTarget) -> Option<&'static str> {
        match platform {
            PlatformTarget::LinuxX86_64 => self.linux_x64,
            PlatformTarget::LinuxAarch64 => self.linux_arm64,
            PlatformTarget::MacosX86_64 => self.darwin_x64,
            PlatformTarget::MacosAarch64 => self.darwin_arm64,
            PlatformTarget::WindowsX86_64 => self.windows_x64,
            PlatformTarget::WindowsAarch64 => self.windows_arm64,
        }
    }
}

/// Per-platform release artifact coordinates resolved from an [`EngineRelease`].
#[derive(Debug, Clone, Serialize)]
pub struct PlatformArtifact {
    /// Target OS/architecture.
    pub platform: PlatformTarget,
    /// Validated mirror URL for the stripped `.tar.zst` archive (HTTPS in production,
    /// or loopback HTTP only when explicitly enabled for local tests).
    pub url: String,
    /// Pinned SHA-256 hex digest from the catalog, if published.
    pub sha256: Option<&'static str>,
}

/// Stable JSON view type for serializing catalog entries to CLI and UI consumers.
///
/// Keeps derived metadata (`mode`, `tier`, `default_port`, `capabilities`) present
/// in the wire schema while [`EngineRelease`] maintains a single source of truth.
#[derive(Debug, Clone, Serialize)]
pub struct CatalogEntryView {
    /// Canonical `engine@version` specifier.
    pub spec: String,
    /// Engine family.
    pub engine: EngineKind,
    /// Short pinned channel (e.g., `"19"`).
    pub version: &'static str,
    /// Exact patch release (e.g., `"19.1"`).
    pub full_version: &'static str,
    /// Whether this release is selected by default.
    pub is_default: bool,
    /// Whether upstream designates this release line as LTS.
    pub upstream_lts: bool,
    /// Runtime execution model (`daemon` or `embedded`).
    pub mode: RuntimeMode,
    /// Maturity tier.
    pub tier: SupportTier,
    /// Upstream default TCP port (`0` for embedded engines).
    pub default_port: u16,
    /// Expected idle RAM envelope in MB.
    pub idle_ram_mb: &'static str,
    /// Upstream provenance summary.
    pub upstream_source: &'static str,
    /// Operational summary.
    pub notes: &'static str,
    /// Declared engine capability matrix.
    pub capabilities: EngineCapabilities,
    /// Whether this release is currently cached on the local machine.
    pub cached: bool,
}

/// One pinned engine release entry in the catalog.
///
/// Runtime mode, default port, and support tier are derived from [`EngineKind`]
/// so there is a single source of truth that cannot drift. Use
/// [`EngineRelease::to_view`] when serializing to JSON.
#[derive(Debug, Clone)]
pub struct EngineRelease {
    /// Engine family.
    pub engine: EngineKind,
    /// Short pinned channel (e.g., `"19"`, `"8.4"`, `"3.55"`).
    pub version: &'static str,
    /// Exact patch release packaged inside the bundle (e.g., `"19.1"`, `"8.4.5"`).
    pub full_version: &'static str,
    /// Whether this release is selected when no `@version` suffix is supplied.
    pub is_default: bool,
    /// Whether upstream explicitly designates this release line as LTS.
    pub upstream_lts: bool,
    /// Expected idle RAM envelope in MB.
    pub idle_ram_mb: &'static str,
    /// Upstream provenance note shown in catalog listings.
    pub upstream_source: &'static str,
    /// Short operational summary.
    pub notes: &'static str,
    /// Pinned SHA-256 digests keyed by [`PlatformTarget`].
    pub digests: TargetDigests,
}

impl EngineRelease {
    /// Returns the canonical `engine@version` specifier (e.g., `"postgres@19"`).
    pub fn spec(&self) -> String {
        format!("{}@{}", self.engine.as_str(), self.version)
    }

    /// Returns the execution mode derived from [`EngineKind::runtime_mode`].
    pub const fn mode(&self) -> RuntimeMode {
        self.engine.runtime_mode()
    }

    /// Returns the upstream default localhost port derived from [`EngineKind::default_port`].
    pub const fn default_port(&self) -> u16 {
        self.engine.default_port()
    }

    /// Returns the support tier derived from [`EngineKind::support_tier`].
    pub const fn tier(&self) -> SupportTier {
        self.engine.support_tier()
    }

    /// Builds a [`VersionExpectation`] binding both channel and exact patch release.
    pub fn version_expectation(&self) -> VersionExpectation {
        VersionExpectation {
            channel: self.version.to_string(),
            exact_version: self.full_version.to_string(),
        }
    }

    /// Resolves the platform-specific download URL and pinned SHA-256 digest using
    /// the injected [`MirrorConfig`].
    pub fn artifact_for(
        &self,
        platform: PlatformTarget,
        mirror: &MirrorConfig,
    ) -> PlatformArtifact {
        let url = format!(
            "{}/{}/{}/{}-{}-{}.tar.zst",
            mirror.base_url(),
            self.engine.as_str(),
            self.version,
            self.engine.as_str(),
            self.full_version,
            platform.slug()
        );
        PlatformArtifact {
            platform,
            url,
            sha256: self.digests.get(platform),
        }
    }

    /// Produces a stable JSON-serializable view including all derived metadata.
    pub fn to_view(&self, cached: bool) -> CatalogEntryView {
        CatalogEntryView {
            spec: self.spec(),
            engine: self.engine,
            version: self.version,
            full_version: self.full_version,
            is_default: self.is_default,
            upstream_lts: self.upstream_lts,
            mode: self.mode(),
            tier: self.tier(),
            default_port: self.default_port(),
            idle_ram_mb: self.idle_ram_mb,
            upstream_source: self.upstream_source,
            notes: self.notes,
            capabilities: driver_for(self.engine).capabilities(),
            cached,
        }
    }
}

/// Authoritative pinned release catalog (3 pinned versions per supported engine).
pub const CATALOG: &[EngineRelease] = &[
    // ── PostgreSQL (19, 18, 17; PostgreSQL has no upstream LTS designation) ─
    EngineRelease {
        engine: EngineKind::Postgres,
        version: "19",
        full_version: "19.0",
        is_default: true,
        upstream_lts: false,
        idle_ram_mb: "80-150",
        upstream_source: "postgresql.org stripped portable build",
        notes: "64MB shared_buffers, wal_level=logical, pgvector preloaded",
        digests: TargetDigests::UNSET,
    },
    EngineRelease {
        engine: EngineKind::Postgres,
        version: "18",
        full_version: "18.3",
        is_default: false,
        upstream_lts: false,
        idle_ram_mb: "80-150",
        upstream_source: "postgresql.org stripped portable build",
        notes: "Previous major; CoW upgrade testing (18 -> 19)",
        digests: TargetDigests::UNSET,
    },
    EngineRelease {
        engine: EngineKind::Postgres,
        version: "17",
        full_version: "17.7",
        is_default: false,
        upstream_lts: false,
        idle_ram_mb: "80-150",
        upstream_source: "postgresql.org stripped portable build",
        notes: "Production baseline; CoW upgrade testing (17 -> 19)",
        digests: TargetDigests::UNSET,
    },
    // ── MySQL (9.7 LTS, 8.4 LTS, 8.0) ───────────────────────────────────────
    EngineRelease {
        engine: EngineKind::Mysql,
        version: "9.7",
        full_version: "9.7.4",
        is_default: true,
        upstream_lts: true,
        idle_ram_mb: "90-160",
        upstream_source: "dev.mysql.com stripped binary tarball",
        notes: "LTS; 64M InnoDB buffer pool, binlog_format=ROW",
        digests: TargetDigests::UNSET,
    },
    EngineRelease {
        engine: EngineKind::Mysql,
        version: "8.4",
        full_version: "8.4.5",
        is_default: false,
        upstream_lts: true,
        idle_ram_mb: "90-160",
        upstream_source: "dev.mysql.com stripped binary tarball",
        notes: "Enterprise LTS; 64M InnoDB buffer pool, binlog_format=ROW",
        digests: TargetDigests::UNSET,
    },
    EngineRelease {
        engine: EngineKind::Mysql,
        version: "8.0",
        full_version: "8.0.42",
        is_default: false,
        upstream_lts: false,
        idle_ram_mb: "90-160",
        upstream_source: "dev.mysql.com stripped binary tarball",
        notes: "Legacy migration target (8.0 -> 8.4 -> 9.7)",
        digests: TargetDigests::UNSET,
    },
    // ── MariaDB (13.1.2 stable, 11.8 LTS, 11.4 LTS) ─────────────────────────
    EngineRelease {
        engine: EngineKind::Mariadb,
        version: "13.1",
        full_version: "13.1.2",
        is_default: true,
        upstream_lts: false,
        idle_ram_mb: "80-140",
        upstream_source: "downloads.mariadb.org binary tarball",
        notes: "Stable release; InnoDB/MyRocks support, atomic DDL",
        digests: TargetDigests::UNSET,
    },
    EngineRelease {
        engine: EngineKind::Mariadb,
        version: "11.8",
        full_version: "11.8.3",
        is_default: false,
        upstream_lts: true,
        idle_ram_mb: "80-140",
        upstream_source: "downloads.mariadb.org binary tarball",
        notes: "Long-term support release",
        digests: TargetDigests::UNSET,
    },
    EngineRelease {
        engine: EngineKind::Mariadb,
        version: "11.4",
        full_version: "11.4.8",
        is_default: false,
        upstream_lts: true,
        idle_ram_mb: "80-140",
        upstream_source: "downloads.mariadb.org binary tarball",
        notes: "Previous LTS release",
        digests: TargetDigests::UNSET,
    },
    // ── SQLite (3.55, 3.54, 3.53) ───────────────────────────────────────────
    EngineRelease {
        engine: EngineKind::Sqlite,
        version: "3.55",
        full_version: "3.55.0",
        is_default: true,
        upstream_lts: false,
        idle_ram_mb: "5-15",
        upstream_source: "sqlite.org release archive",
        notes: "Embedded runtime; zero daemon, <1s file CoW, WAL mode",
        digests: TargetDigests::UNSET,
    },
    EngineRelease {
        engine: EngineKind::Sqlite,
        version: "3.54",
        full_version: "3.54.1",
        is_default: false,
        upstream_lts: false,
        idle_ram_mb: "5-15",
        upstream_source: "sqlite.org release archive",
        notes: "Previous embedded release",
        digests: TargetDigests::UNSET,
    },
    EngineRelease {
        engine: EngineKind::Sqlite,
        version: "3.53",
        full_version: "3.53.2",
        is_default: false,
        upstream_lts: false,
        idle_ram_mb: "5-15",
        upstream_source: "sqlite.org release archive",
        notes: "Compatibility baseline",
        digests: TargetDigests::UNSET,
    },
    // ── DuckDB (2.0 LTS, 1.5, 1.4 LTS) ──────────────────────────────────────
    EngineRelease {
        engine: EngineKind::Duckdb,
        version: "2.0",
        full_version: "2.0.1",
        is_default: true,
        upstream_lts: true,
        idle_ram_mb: "5-15",
        upstream_source: "duckdb/duckdb GitHub Releases",
        notes: "LTS embedded OLAP; zero daemon, instant Parquet/file CoW",
        digests: TargetDigests::UNSET,
    },
    EngineRelease {
        engine: EngineKind::Duckdb,
        version: "1.5",
        full_version: "1.5.2",
        is_default: false,
        upstream_lts: false,
        idle_ram_mb: "5-15",
        upstream_source: "duckdb/duckdb GitHub Releases",
        notes: "Analytical engine release",
        digests: TargetDigests::UNSET,
    },
    EngineRelease {
        engine: EngineKind::Duckdb,
        version: "1.4",
        full_version: "1.4.4",
        is_default: false,
        upstream_lts: true,
        idle_ram_mb: "5-15",
        upstream_source: "duckdb/duckdb GitHub Releases",
        notes: "LTS compatibility baseline",
        digests: TargetDigests::UNSET,
    },
    // ── Valkey (9.2.2, 9.1.2, 9.0.4) ────────────────────────────────────────
    EngineRelease {
        engine: EngineKind::Valkey,
        version: "9.2",
        full_version: "9.2.2",
        is_default: true,
        upstream_lts: false,
        idle_ram_mb: "15-30",
        upstream_source: "valkey-io/valkey release build",
        notes: "Native valkey-server (~15MB); forkless snapshots, ACLs, locks",
        digests: TargetDigests::UNSET,
    },
    EngineRelease {
        engine: EngineKind::Valkey,
        version: "9.1",
        full_version: "9.1.2",
        is_default: false,
        upstream_lts: false,
        idle_ram_mb: "15-30",
        upstream_source: "valkey-io/valkey release build",
        notes: "Valkey 9.1 series",
        digests: TargetDigests::UNSET,
    },
    EngineRelease {
        engine: EngineKind::Valkey,
        version: "9.0",
        full_version: "9.0.4",
        is_default: false,
        upstream_lts: false,
        idle_ram_mb: "15-30",
        upstream_source: "valkey-io/valkey release build",
        notes: "Valkey 9.0 series (Valkey 8.1 protocol compatible)",
        digests: TargetDigests::UNSET,
    },
    // ── MongoDB (8.3.13, 8.0.10, 7.0.20; no upstream LTS designation) ───────
    EngineRelease {
        engine: EngineKind::Mongodb,
        version: "8.3",
        full_version: "8.3.13",
        is_default: true,
        upstream_lts: false,
        idle_ram_mb: "120-220",
        upstream_source: "fastdl.mongodb.org community archive",
        notes: "Native mongod, WiredTiger CoW data dir + oplog CDC",
        digests: TargetDigests::UNSET,
    },
    EngineRelease {
        engine: EngineKind::Mongodb,
        version: "8.0",
        full_version: "8.0.10",
        is_default: false,
        upstream_lts: false,
        idle_ram_mb: "120-220",
        upstream_source: "fastdl.mongodb.org community archive",
        notes: "MongoDB 8.0 release line",
        digests: TargetDigests::UNSET,
    },
    EngineRelease {
        engine: EngineKind::Mongodb,
        version: "7.0",
        full_version: "7.0.20",
        is_default: false,
        upstream_lts: false,
        idle_ram_mb: "120-220",
        upstream_source: "fastdl.mongodb.org community archive",
        notes: "MongoDB 7.0 legacy baseline",
        digests: TargetDigests::UNSET,
    },
    // ── ClickHouse (26.10.1, 25.8.6 LTS, 24.8.14 LTS) ───────────────────────
    EngineRelease {
        engine: EngineKind::Clickhouse,
        version: "26.10",
        full_version: "26.10.33.35",
        is_default: true,
        upstream_lts: false,
        idle_ram_mb: "150-280",
        upstream_source: "ClickHouse/ClickHouse static release",
        notes: "Single static clickhouse-server binary, isolated local data path",
        digests: TargetDigests::UNSET,
    },
    EngineRelease {
        engine: EngineKind::Clickhouse,
        version: "25.8",
        full_version: "25.8.33.6",
        is_default: false,
        upstream_lts: true,
        idle_ram_mb: "150-280",
        upstream_source: "ClickHouse/ClickHouse static release",
        notes: "ClickHouse 25.x LTS release",
        digests: TargetDigests::UNSET,
    },
    EngineRelease {
        engine: EngineKind::Clickhouse,
        version: "24.8",
        full_version: "24.8.14.39",
        is_default: false,
        upstream_lts: true,
        idle_ram_mb: "150-280",
        upstream_source: "ClickHouse/ClickHouse static release",
        notes: "ClickHouse 24.x LTS release",
        digests: TargetDigests::UNSET,
    },
];

/// Returns all registered catalog entries.
pub fn list_catalog() -> &'static [EngineRelease] {
    CATALOG
}

/// Returns all pinned versions registered for `engine`.
pub fn versions_for(engine: EngineKind) -> Vec<&'static EngineRelease> {
    CATALOG.iter().filter(|r| r.engine == engine).collect()
}

/// Resolves an `engine` or `engine@version` specifier (e.g., `"postgres@19"` or `"postgres@19.1"`).
///
/// # Errors
/// Returns [`EngineError::EmptySpec`], [`EngineError::MissingEngine`],
/// [`EngineError::MissingVersion`], [`EngineError::UnknownEngine`], or
/// [`EngineError::UnsupportedVersion`] on invalid input.
pub fn resolve_spec(spec: &str) -> EngineResult<&'static EngineRelease> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(EngineError::EmptySpec);
    }
    let (engine_part, version_part) = match trimmed.split_once('@') {
        Some((e, v)) => (e.trim(), Some(v.trim())),
        None => (trimmed, None),
    };
    if engine_part.is_empty() {
        return Err(EngineError::MissingEngine(trimmed.to_string()));
    }
    let engine = EngineKind::parse(engine_part)
        .ok_or_else(|| EngineError::UnknownEngine(engine_part.to_string()))?;

    match version_part {
        Some("") => {
            let avail: Vec<&str> = versions_for(engine).iter().map(|r| r.version).collect();
            Err(EngineError::MissingVersion {
                engine: engine.as_str(),
                available: avail.join(", "),
            })
        }
        Some(ver) => CATALOG
            .iter()
            .find(|r| r.engine == engine && (r.version == ver || r.full_version == ver))
            .ok_or_else(|| {
                let avail: Vec<&str> = versions_for(engine).iter().map(|r| r.version).collect();
                EngineError::UnsupportedVersion {
                    engine: engine.as_str(),
                    version: ver.to_string(),
                    available: avail.join(", "),
                }
            }),
        None => CATALOG
            .iter()
            .find(|r| r.engine == engine && r.is_default)
            .ok_or_else(|| EngineError::UnsupportedVersion {
                engine: engine.as_str(),
                version: "default".to_string(),
                available: String::new(),
            }),
    }
}

/// Strictness mode for version banner verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionMatchMode {
    /// Matches the major/minor channel (e.g., `"19"` matches `"19.1"`).
    Channel,
    /// Matches the exact pinned build version (e.g., `"19.1"` matches `"19.1"` or
    /// `"19.1-MariaDB"`, and rejects `"19.0"` or `"19.9"`).
    ExactBuild,
}

/// Expected version metadata for a pinned engine release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionExpectation {
    /// Release channel (e.g., `"19"`, `"8.4"`).
    pub channel: String,
    /// Exact packaged build version (e.g., `"19.1"`, `"8.4.5"`).
    pub exact_version: String,
}

impl VersionExpectation {
    /// Checks `output` against this expectation using the requested [`VersionMatchMode`].
    pub fn matches(&self, output: &str, mode: VersionMatchMode) -> bool {
        match mode {
            VersionMatchMode::Channel => version_matches_channel(output, &self.channel),
            VersionMatchMode::ExactBuild => version_matches_exact(output, &self.exact_version),
        }
    }
}

/// Extracts the primary numeric version token from the first non-empty lines of
/// `output` and checks whether it belongs to `expected_channel` (e.g., `"19"`).
pub fn version_matches_channel(output: &str, expected_channel: &str) -> bool {
    let expected = expected_channel.trim().trim_end_matches('.');
    if expected.is_empty() {
        return false;
    }
    let Some(primary) = extract_primary_version_token(output) else {
        return false;
    };
    let needle_dot = format!("{expected}.");
    primary == expected || primary.starts_with(&needle_dot)
}

/// Extracts the primary numeric version token from `output` and checks whether it
/// matches the **exact** pinned build `expected_full_version` (e.g., `"19.1"` or
/// `"8.4.5"`), rejecting sibling patch levels such as `"19.0"` or `"19.9"`.
pub fn version_matches_exact(output: &str, expected_full_version: &str) -> bool {
    let expected = expected_full_version.trim().trim_end_matches('.');
    if expected.is_empty() {
        return false;
    }
    let Some(primary) = extract_primary_version_token(output) else {
        return false;
    };
    if primary == expected {
        return true;
    }
    // Allow minor 4th-component vendor build numbers (e.g., `9.7.4.1` matching `9.7.4`)
    // without allowing a different patch level (`9.7.5` or `19.9`).
    let fourth_segment = format!("{expected}.");
    primary.starts_with(&fourth_segment)
}

/// Scans up to the first 5 non-empty lines of `output` (skipping leading warning
/// lines) and returns the **first** dot-separated numeric version token found.
///
/// Anchoring to the first version token prevents trailing compiler or library
/// versions (such as `"postgres (PostgreSQL) 17.7 built with gcc 19.2"`) from
/// matching as the database version.
fn extract_primary_version_token(output: &str) -> Option<&str> {
    for line in output
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(5)
    {
        for raw_token in line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.')) {
            let token = raw_token
                .trim_start_matches(['v', 'V'])
                .trim_end_matches('.');
            if is_semver_like(token) {
                return Some(token);
            }
        }
    }
    None
}

fn is_semver_like(s: &str) -> bool {
    let mut parts = s.split('.');
    let Some(major) = parts.next() else {
        return false;
    };
    let Some(minor) = parts.next() else {
        return false;
    };
    !major.is_empty()
        && !minor.is_empty()
        && major.chars().all(|c| c.is_ascii_digit())
        && minor.chars().all(|c| c.is_ascii_digit())
        && parts.all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn engine_kind_all_contains_every_variant_exhaustively() {
        let all: HashSet<EngineKind> = EngineKind::ALL.into_iter().collect();
        assert_eq!(all.len(), EngineKind::ALL.len(), "no duplicates in ALL");
        // Exhaustive match forces compile failure if a variant is added without updating ALL.
        for kind in &EngineKind::ALL {
            let expected = match kind {
                EngineKind::Postgres => EngineKind::Postgres,
                EngineKind::Mysql => EngineKind::Mysql,
                EngineKind::Mariadb => EngineKind::Mariadb,
                EngineKind::Sqlite => EngineKind::Sqlite,
                EngineKind::Duckdb => EngineKind::Duckdb,
                EngineKind::Valkey => EngineKind::Valkey,
                EngineKind::Mongodb => EngineKind::Mongodb,
                EngineKind::Clickhouse => EngineKind::Clickhouse,
            };
            assert!(all.contains(&expected));
            assert_eq!(EngineKind::parse(kind.as_str()), Some(*kind));
        }
    }

    #[test]
    fn catalog_invariants_uniqueness_digests_and_version_consistency() {
        assert!(MirrorConfig::new(DEFAULT_MIRROR_BASE, false).is_ok());
        let mirror = MirrorConfig::default();

        let mut seen_channels = HashSet::new();
        let mut seen_full = HashSet::new();

        for kind in EngineKind::ALL {
            let entries = versions_for(kind);
            assert_eq!(entries.len(), 3);
            assert_eq!(entries.iter().filter(|e| e.is_default).count(), 1);
            for entry in entries {
                // Every full_version starts with `<version>.` and matches both channel & exact modes.
                let prefix = format!("{}.", entry.version);
                assert!(
                    entry.full_version.starts_with(&prefix),
                    "{} full_version '{}' must start with '{}'",
                    entry.spec(),
                    entry.full_version,
                    prefix
                );
                assert!(version_matches_channel(entry.full_version, entry.version));
                assert!(version_matches_exact(
                    entry.full_version,
                    entry.full_version
                ));

                // No duplicate (engine, version) or ambiguous channel == full_version.
                assert!(seen_channels.insert((entry.engine, entry.version)));
                assert!(seen_full.insert((entry.engine, entry.full_version)));

                // Verify stable CatalogEntryView JSON keeps derived metadata.
                let view = entry.to_view(false);
                let json = serde_json::to_value(&view).unwrap();
                assert!(json.get("mode").is_some());
                assert!(json.get("tier").is_some());
                assert!(json.get("default_port").is_some());
                assert!(json.get("capabilities").is_some());

                for target in PlatformTarget::ALL {
                    let art = entry.artifact_for(target, &mirror);
                    assert!(art.url.starts_with("https://"));
                    assert!(art.url.ends_with(".tar.zst"));
                    if let Some(hex_digest) = art.sha256 {
                        assert_eq!(hex_digest.len(), 64);
                        assert!(hex_digest
                            .chars()
                            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
                    }
                }
            }
        }
        // Ensure no channel collides with any entry's full_version for the same engine.
        for (engine, ver) in &seen_channels {
            assert!(!seen_full.contains(&(*engine, *ver)));
        }
    }

    #[test]
    fn resolve_spec_handles_pinned_full_default_and_typed_errors() {
        assert_eq!(resolve_spec("postgres@19").unwrap().full_version, "19.0");
        assert_eq!(resolve_spec("postgres@19.0").unwrap().version, "19");
        assert_eq!(resolve_spec("pg").unwrap().version, "19");
        assert_eq!(resolve_spec("mysql@8.4").unwrap().version, "8.4");
        assert_eq!(resolve_spec("mariadb@13.1").unwrap().full_version, "13.1.2");

        assert!(matches!(resolve_spec(""), Err(EngineError::EmptySpec)));
        assert!(matches!(resolve_spec("   "), Err(EngineError::EmptySpec)));
        assert!(matches!(
            resolve_spec("@19"),
            Err(EngineError::MissingEngine(_))
        ));
        assert!(matches!(
            resolve_spec("postgres@"),
            Err(EngineError::MissingVersion {
                engine: "postgres",
                ..
            })
        ));
        assert!(matches!(
            resolve_spec("postgres@14"),
            Err(EngineError::UnsupportedVersion { .. })
        ));
        assert!(matches!(
            resolve_spec("redis@9.2"),
            Err(EngineError::UnknownEngine(_))
        ));
        assert!(matches!(
            resolve_spec("libsql@3.55"),
            Err(EngineError::UnknownEngine(_))
        ));
    }

    #[test]
    fn exact_build_matcher_distinguishes_patch_levels_and_real_banners() {
        // Real captured-style banners across all 8 engines (including trailing period & warning line).
        let fixtures = [
            ("postgres (PostgreSQL) 19.1", "19", "19.1"),
            (
                "mysqld  Ver 8.4.5 for Linux on x86_64 (MySQL Community Server).",
                "8.4",
                "8.4.5",
            ),
            (
                "mariadbd  Ver 13.1.2-MariaDB for debian-linux-gnu on x86_64",
                "13.1",
                "13.1.2",
            ),
            ("3.55.0 2026-12-01 12:00:00 abcdef", "3.55", "3.55.0"),
            ("v2.0.1 1a2b3c4d", "2.0", "2.0.1"),
            (
                "Valkey server v=9.2.2 sha=00000000:0 malloc=jemalloc-5.3.0",
                "9.2",
                "9.2.2",
            ),
            ("db version v8.3.13\nBuild Info: {}", "8.3", "8.3.13"),
            (
                "WARNING: locale not set\nClickHouse server version 26.10.1.42.",
                "26.10",
                "26.10.1",
            ),
        ];
        for (banner, channel, exact) in fixtures {
            assert!(
                version_matches_channel(banner, channel),
                "channel {channel} should match '{banner}'"
            );
            assert!(
                version_matches_exact(banner, exact),
                "exact {exact} should match '{banner}'"
            );
        }

        // ExactBuild MUST reject sibling patch versions even in the same major channel!
        assert!(version_matches_channel("postgres (PostgreSQL) 19.9", "19"));
        assert!(!version_matches_exact("postgres (PostgreSQL) 19.9", "19.1"));
        assert!(!version_matches_exact("postgres (PostgreSQL) 19.0", "19.1"));

        // Leading warning + trailing compiler version must NOT falsely match.
        assert!(!version_matches_channel(
            "postgres (PostgreSQL) 17.7 built with gcc 19.2",
            "19"
        ));
        assert!(!version_matches_exact(
            "postgres (PostgreSQL) 17.7 built with gcc 19.1",
            "19.1"
        ));
    }

    #[test]
    fn mirror_config_url_validation_and_credential_redaction() {
        assert!(MirrorConfig::new("https://mirror.internal/engines/", false).is_ok());
        assert!(MirrorConfig::new("HTTPS://MIRROR.INTERNAL/engines", false).is_ok());
        assert!(MirrorConfig::new("http://127.0.0.1:8080/engines", true).is_ok());
        assert!(MirrorConfig::new("http://localhost:8080/engines", true).is_ok());
        assert!(MirrorConfig::new("http://[::1]:8080/engines", true).is_ok());

        // Reject plain HTTP on non-loopback even if allow_loopback_http is true.
        assert!(matches!(
            MirrorConfig::new("http://mirror.internal/engines", true),
            Err(EngineError::InsecureMirrorUrl { .. })
        ));
        // Reject plain HTTP on loopback when allow_loopback_http is false.
        assert!(matches!(
            MirrorConfig::new("http://127.0.0.1:8080/engines", false),
            Err(EngineError::InsecureMirrorUrl { .. })
        ));
        // Reject empty host, spaces, query strings, fragments, and userinfo.
        for bad in [
            "https://",
            "https://mirror.internal/engines?token=abc",
            "https://mirror.internal/engines#frag",
            "https://mirror with spaces/engines",
            "ftp://mirror.internal/engines",
        ] {
            assert!(
                matches!(
                    MirrorConfig::new(bad, false),
                    Err(EngineError::InsecureMirrorUrl { .. })
                ),
                "expected rejection for '{bad}'"
            );
        }

        // Credentials must NEVER appear in the error message!
        let err = MirrorConfig::new("https://admin:supersecret@mirror.internal/engines", false)
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            !msg.contains("supersecret"),
            "secret leaked in error: {msg}"
        );
        assert!(msg.contains("redacted"), "expected redacted URL in: {msg}");
    }

    #[test]
    fn platform_target_serializes_with_canonical_slugs() {
        assert_eq!(
            serde_json::to_string(&PlatformTarget::LinuxX86_64).unwrap(),
            "\"linux-x64\""
        );
        assert_eq!(
            serde_json::to_string(&PlatformTarget::LinuxAarch64).unwrap(),
            "\"linux-arm64\""
        );
        assert_eq!(
            serde_json::to_string(&PlatformTarget::MacosAarch64).unwrap(),
            "\"darwin-arm64\""
        );
    }
}
