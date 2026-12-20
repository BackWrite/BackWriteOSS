// SPDX-License-Identifier: Apache-2.0

//! CoW configuration schema (`backwrite.toml`) and human duration parser.

use crate::error::{CowError, CowResult};
use crate::storage::CowBackendPreference;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Top-level `backwrite.toml` CoW configuration.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BackwriteCowConfig {
    /// Core Copy-on-Write storage, port range, and guard quotas (`[cow]`).
    #[serde(default)]
    pub cow: CowSection,
    /// External database importer defaults (`[import]`).
    #[serde(default)]
    pub import: ImportSection,
    /// 4-stage `Prod Reconstruct` defaults (`[reconstruct]`).
    #[serde(default)]
    pub reconstruct: ReconstructSection,
    /// Multiplayer Valkey lock and NATS event bus coordinates (`[multiplayer]`).
    #[serde(default)]
    pub multiplayer: MultiplayerSection,
}

/// `[cow]` configuration section.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CowSection {
    /// Storage backend preference (`auto | apfs | reflink | zfs | fallback`).
    #[serde(default)]
    pub backend: CowBackendPreference,
    /// Optional base directory override for branch storage (`~/.backwrite/branches`).
    #[serde(default)]
    pub base_dir: Option<String>,
    /// Optional `"start-end"` port range string (e.g., `"5500-5999"`), taking precedence
    /// over `port_range_start` / `port_range_end` when set.
    #[serde(default)]
    pub port_range: Option<String>,
    /// Inclusive lower bound of the branch TCP port allocator (default: `5500`).
    #[serde(default = "default_port_start")]
    pub port_range_start: u16,
    /// Inclusive upper bound of the branch TCP port allocator (default: `5999`).
    #[serde(default = "default_port_end")]
    pub port_range_end: u16,
    /// Maximum concurrent non-`main` branches per instance (default: `50`).
    #[serde(default = "default_max_branches")]
    pub max_branches: usize,
    /// Maximum total CoW branch storage cap in GiB (default: `50`).
    #[serde(default = "default_max_storage_gb")]
    pub max_storage_gb: u64,
    /// Idle duration before auto-sleeping a branch (default: `"15m"`).
    #[serde(default = "default_idle_sleep")]
    pub idle_sleep_after: String,
    /// Default branch expiration TTL (default: `"24h"`).
    #[serde(default = "default_ttl")]
    pub default_ttl: String,
    /// Pre-clone quiesce timeout in milliseconds (default: `5000`).
    #[serde(default = "default_quiesce_timeout_ms")]
    pub quiesce_timeout_ms: u64,
    /// Strip volatile engine PID/socket/UUID lockfiles on clone (default: `true`).
    #[serde(default = "default_true")]
    pub strip_lockfiles: bool,
}

impl Default for CowSection {
    fn default() -> Self {
        Self {
            backend: CowBackendPreference::Auto,
            base_dir: None,
            port_range: Some("5500-5999".to_string()),
            port_range_start: default_port_start(),
            port_range_end: default_port_end(),
            max_branches: default_max_branches(),
            max_storage_gb: default_max_storage_gb(),
            idle_sleep_after: default_idle_sleep(),
            default_ttl: default_ttl(),
            quiesce_timeout_ms: default_quiesce_timeout_ms(),
            strip_lockfiles: true,
        }
    }
}

impl CowSection {
    /// Resolves the effective `(start, end)` inclusive port range from `port_range`
    /// (`"5500-5999"`) or explicit `port_range_start` / `port_range_end` fields.
    ///
    /// # Errors
    /// Returns [`CowError::InvalidConfig`] if `port_range` is malformed or `start > end`.
    pub fn effective_port_range(&self) -> CowResult<(u16, u16)> {
        let (start, end) = if let Some(ref raw) = self.port_range {
            let (a, b) = raw.trim().split_once('-').ok_or_else(|| {
                CowError::InvalidConfig(format!(
                    "port_range '{raw}' must be formatted as '<start>-<end>' (e.g., '5500-5999')"
                ))
            })?;
            let s = a.trim().parse::<u16>().map_err(|_| {
                CowError::InvalidConfig(format!("invalid port_range start in '{raw}'"))
            })?;
            let e = b.trim().parse::<u16>().map_err(|_| {
                CowError::InvalidConfig(format!("invalid port_range end in '{raw}'"))
            })?;
            (s, e)
        } else {
            (self.port_range_start, self.port_range_end)
        };
        if start == 0 || start > end {
            return Err(CowError::InvalidConfig(format!(
                "invalid port range {start}-{end}"
            )));
        }
        Ok((start, end))
    }
}

/// `[import]` configuration section.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportSection {
    /// Parallel worker count for streaming `FullMirror` imports (default: `4`).
    #[serde(default = "default_parallel_workers")]
    pub parallel_workers: u8,
    /// Row batch size for streaming inserts (default: `50000`).
    #[serde(default = "default_batch_rows")]
    pub batch_rows: u64,
    /// Verify SHA-256 checksums across imported files (default: `true`).
    #[serde(default = "default_true")]
    pub verify_checksums: bool,
    /// Resolve foreign-key parent dependencies during bounded subset imports (default: `true`).
    #[serde(default = "default_true")]
    pub resolve_fk_dependencies: bool,
    /// Prefer routing production imports through a read replica when available (`[ENT]`).
    #[serde(default = "default_true")]
    pub prefer_read_replica: bool,
    /// Automatically flag sensitive PII/PHI columns during import (`[ENT]`).
    #[serde(default = "default_true")]
    pub auto_pii_discovery: bool,
}

impl Default for ImportSection {
    fn default() -> Self {
        Self {
            parallel_workers: default_parallel_workers(),
            batch_rows: default_batch_rows(),
            verify_checksums: true,
            resolve_fk_dependencies: true,
            prefer_read_replica: true,
            auto_pii_discovery: true,
        }
    }
}

/// `[reconstruct]` configuration section.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconstructSection {
    /// Emit structured JSON/broadcast stage events during reconstruction (default: `true`).
    #[serde(default = "default_true")]
    pub emit_stage_events: bool,
    /// Require Stage 3 Gateway PII masking hook on production reconstructions (default: `true`).
    #[serde(default = "default_true")]
    pub enforce_pii_hook: bool,
    /// Automatically freeze reconstructed branch as an immutable Golden Branch (`[ENT]`).
    #[serde(default)]
    pub freeze_as_golden: bool,
}

impl Default for ReconstructSection {
    fn default() -> Self {
        Self {
            emit_stage_events: true,
            enforce_pii_hook: true,
            freeze_as_golden: false,
        }
    }
}

/// `[multiplayer]` configuration section.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiplayerSection {
    /// Optional Valkey URL for distributed multiplayer branch locks.
    #[serde(default = "default_valkey_url")]
    pub valkey_url: String,
    /// Optional NATS JetStream URL for branch lifecycle event broadcasts.
    #[serde(default = "default_nats_url")]
    pub nats_url: String,
    /// Default branch lock lease TTL in seconds (default: `900` = 15 minutes).
    #[serde(default = "default_lock_ttl_sec")]
    pub default_lock_ttl_sec: u64,
}

impl Default for MultiplayerSection {
    fn default() -> Self {
        Self {
            valkey_url: default_valkey_url(),
            nats_url: default_nats_url(),
            default_lock_ttl_sec: default_lock_ttl_sec(),
        }
    }
}

impl BackwriteCowConfig {
    /// Loads `<bw_home>/backwrite.toml` if present, applies `BACKWRITE_*` environment
    /// variable overrides, and validates all ranges and durations.
    ///
    /// # Errors
    /// Returns [`CowError::InvalidConfig`] if `backwrite.toml` or env overrides fail validation.
    pub fn load_or_default(bw_home: &Path) -> CowResult<Self> {
        let path = bw_home.join("backwrite.toml");
        let mut cfg = if !path.exists() {
            Self::default()
        } else {
            let raw = fs::read_to_string(&path)
                .map_err(|e| CowError::io(format!("read {}", path.display()), e))?;
            toml::from_str::<Self>(&raw)
                .map_err(|e| CowError::InvalidConfig(format!("parse backwrite.toml: {e}")))?
        };
        cfg.apply_env_overrides()?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Applies explicit `BACKWRITE_*` environment variable overrides on top of file defaults.
    ///
    /// # Errors
    /// Returns [`CowError::InvalidConfig`] if an override value cannot be parsed.
    pub fn apply_env_overrides(&mut self) -> CowResult<()> {
        if let Ok(v) = std::env::var("BACKWRITE_COW_BACKEND") {
            let parsed = match v.trim().to_ascii_lowercase().as_str() {
                "auto" => CowBackendPreference::Auto,
                "apfs" => CowBackendPreference::Apfs,
                "reflink" => CowBackendPreference::Reflink,
                "zfs" => CowBackendPreference::Zfs,
                "fallback" => CowBackendPreference::Fallback,
                other => {
                    return Err(CowError::InvalidConfig(format!(
                        "invalid BACKWRITE_COW_BACKEND '{other}'"
                    )));
                }
            };
            self.cow.backend = parsed;
        }
        if let Ok(v) = std::env::var("BACKWRITE_COW_PORT_RANGE") {
            if !v.trim().is_empty() {
                self.cow.port_range = Some(v.trim().to_string());
            }
        }
        if let Ok(v) = std::env::var("BACKWRITE_COW_MAX_BRANCHES") {
            self.cow.max_branches = v.trim().parse::<usize>().map_err(|_| {
                CowError::InvalidConfig(format!("invalid BACKWRITE_COW_MAX_BRANCHES '{v}'"))
            })?;
        }
        if let Ok(v) = std::env::var("BACKWRITE_COW_MAX_STORAGE_GB") {
            self.cow.max_storage_gb = v.trim().parse::<u64>().map_err(|_| {
                CowError::InvalidConfig(format!("invalid BACKWRITE_COW_MAX_STORAGE_GB '{v}'"))
            })?;
        }
        if let Ok(v) = std::env::var("BACKWRITE_VALKEY_URL") {
            if !v.trim().is_empty() {
                self.multiplayer.valkey_url = v.trim().to_string();
            }
        }
        if let Ok(v) = std::env::var("BACKWRITE_NATS_URL") {
            if !v.trim().is_empty() {
                self.multiplayer.nats_url = v.trim().to_string();
            }
        }
        Ok(())
    }

    /// Validates port bounds, duration strings, and worker limits.
    ///
    /// # Errors
    /// Returns [`CowError::InvalidConfig`] if any configured setting is out of bounds.
    pub fn validate(&self) -> CowResult<()> {
        let _ = self.cow.effective_port_range()?;
        let _ = parse_duration_minutes(&self.cow.idle_sleep_after)?;
        let _ = parse_duration_minutes(&self.cow.default_ttl)?;
        if !(1..=16).contains(&self.import.parallel_workers) {
            return Err(CowError::InvalidConfig(format!(
                "import.parallel_workers must be 1..=16 (got {})",
                self.import.parallel_workers
            )));
        }
        Ok(())
    }

    /// Returns parsed `cow.idle_sleep_after` in minutes.
    ///
    /// # Errors
    /// Returns [`CowError::InvalidConfig`] if the configured duration is invalid.
    pub fn idle_sleep_minutes(&self) -> CowResult<u32> {
        parse_duration_minutes(&self.cow.idle_sleep_after)
    }

    /// Returns parsed `cow.default_ttl` in minutes.
    ///
    /// # Errors
    /// Returns [`CowError::InvalidConfig`] if the configured duration is invalid.
    pub fn default_ttl_minutes(&self) -> CowResult<u32> {
        parse_duration_minutes(&self.cow.default_ttl)
    }
}

/// Parses human durations such as `"15m"`, `"2h"`, `"24h"`, `"7d"`, or plain minute
/// integers (`"30"`, `"0"`) into whole minutes.
///
/// # Errors
/// Returns [`CowError::InvalidConfig`] on malformed or overflowing values.
pub fn parse_duration_minutes(raw: &str) -> CowResult<u32> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err(CowError::InvalidConfig(
            "duration cannot be empty (examples: '15m', '2h', '24h', '0')".to_string(),
        ));
    }
    if let Some(num) = trimmed.strip_suffix('m') {
        return num
            .parse::<u32>()
            .map_err(|_| CowError::InvalidConfig(format!("invalid minute duration '{raw}'")));
    }
    if let Some(num) = trimmed.strip_suffix('h') {
        let hours = num
            .parse::<u32>()
            .map_err(|_| CowError::InvalidConfig(format!("invalid hour duration '{raw}'")))?;
        return hours
            .checked_mul(60)
            .ok_or_else(|| CowError::InvalidConfig(format!("duration '{raw}' overflows")));
    }
    if let Some(num) = trimmed.strip_suffix('d') {
        let days = num
            .parse::<u32>()
            .map_err(|_| CowError::InvalidConfig(format!("invalid day duration '{raw}'")))?;
        return days
            .checked_mul(24 * 60)
            .ok_or_else(|| CowError::InvalidConfig(format!("duration '{raw}' overflows")));
    }
    trimmed.parse::<u32>().map_err(|_| {
        CowError::InvalidConfig(format!(
            "invalid duration '{raw}'; use e.g. '15m', '2h', '24h'"
        ))
    })
}

const fn default_port_start() -> u16 {
    5500
}
const fn default_port_end() -> u16 {
    5999
}
const fn default_max_branches() -> usize {
    50
}
const fn default_max_storage_gb() -> u64 {
    50
}
fn default_idle_sleep() -> String {
    "15m".to_string()
}
fn default_ttl() -> String {
    "24h".to_string()
}
const fn default_quiesce_timeout_ms() -> u64 {
    5_000
}
const fn default_parallel_workers() -> u8 {
    4
}
const fn default_batch_rows() -> u64 {
    50_000
}
const fn default_true() -> bool {
    true
}
fn default_valkey_url() -> String {
    String::new()
}
fn default_nats_url() -> String {
    "nats://127.0.0.1:4222".to_string()
}
const fn default_lock_ttl_sec() -> u64 {
    900
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_backwrite_toml_and_human_durations() {
        assert_eq!(parse_duration_minutes("15m").unwrap(), 15);
        assert_eq!(parse_duration_minutes("2h").unwrap(), 120);
        assert_eq!(parse_duration_minutes("24h").unwrap(), 1440);
        assert_eq!(parse_duration_minutes("7d").unwrap(), 10_080);
        assert_eq!(parse_duration_minutes("0").unwrap(), 0);
        assert!(parse_duration_minutes("bad").is_err());

        let tmp = tempfile::tempdir().unwrap();
        fs::write(
            tmp.path().join("backwrite.toml"),
            "[cow]\nbackend = \"reflink\"\nbase_dir = \"/tmp/bw-branches\"\nport_range = \"5600-5700\"\nmax_branches = 10\nmax_storage_gb = 25\nidle_sleep_after = \"30m\"\ndefault_ttl = \"12h\"\n",
        )
        .unwrap();
        let cfg = BackwriteCowConfig::load_or_default(tmp.path()).unwrap();
        assert_eq!(cfg.cow.backend, CowBackendPreference::Reflink);
        assert_eq!(cfg.cow.base_dir.as_deref(), Some("/tmp/bw-branches"));
        assert_eq!(cfg.cow.effective_port_range().unwrap(), (5600, 5700));
        assert_eq!(cfg.cow.max_branches, 10);
        assert_eq!(cfg.cow.max_storage_gb, 25);
        assert_eq!(cfg.idle_sleep_minutes().unwrap(), 30);
        assert_eq!(cfg.default_ttl_minutes().unwrap(), 720);
        assert_eq!(BackwriteCowConfig::default().cow.max_branches, 50);
    }
}
