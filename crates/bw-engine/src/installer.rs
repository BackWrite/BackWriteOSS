// SPDX-License-Identifier: Apache-2.0

//! Portable `.tar.zst` engine installer with fail-closed SHA-256 verification,
//! path-traversal defense, offline `--bundle` support, and atomic cache promotion.
//!
//! Security invariants:
//! - Never executes any unpacked binary (`--version`) before verifying its archive
//!   SHA-256 digest (fails closed unless `--allow-unverified` is explicitly set).
//! - Rejects plain `http://` mirror URLs unless explicitly allowed via [`MirrorConfig`].
//! - Bounds download size and network/subprocess timeouts.
//! - Never falls back to OS packages (`apt`/`brew`) or `$PATH`.

use crate::catalog::{
    version_matches_exact, EngineRelease, MirrorConfig, PlatformStatus, PlatformTarget, RuntimeMode,
};
use crate::error::{EngineError, EngineResult};
use chrono::{DateTime, Utc};
use flate2::read::DeflateDecoder;
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sha3::Sha3_256;
use std::fs::{self, File};
use std::io::{BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::process::Command;
use tracing::info;

const RECEIPT_FILE: &str = ".backwrite-installed.json";
pub(crate) const MAX_BUNDLE_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB cap covers large upstream engines
#[cfg(windows)]
const VERSION_PROBE_TIMEOUT_SECS: u64 = 30;
#[cfg(not(windows))]
const VERSION_PROBE_TIMEOUT_SECS: u64 = 10;

/// Durable installation receipt stored inside `~/.backwrite/engines/<engine>/<version>/`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallReceipt {
    /// Engine identifier.
    pub engine: String,
    /// Pinned channel (e.g., `"19"`).
    pub version: String,
    /// Full patch release string.
    pub full_version: String,
    /// Host platform slug (e.g., `"linux-x64"`).
    pub platform: PlatformTarget,
    /// Execution mode (`daemon` or `embedded`).
    pub mode: RuntimeMode,
    /// Provenance (`bundle:<path>`, `embedded:builtin`, or mirror URL).
    pub source: String,
    /// Verified lowercase hex SHA-256 digest of the installed archive.
    pub sha256: String,
    /// Verified lowercase hex SHA3-256 digest for official SQLite archives.
    #[serde(default)]
    pub sha3_256: Option<String>,
    /// Output captured from post-unpack `<binary> --version` verification.
    pub verified_binary_version: String,
    /// `true` when an Ed25519 detached bundle signature was cryptographically verified.
    #[serde(default)]
    pub signature_verified: bool,
    /// `true` when a CycloneDX 1.5 SBOM matching the archive SHA-256 was verified.
    #[serde(default)]
    pub sbom_verified: bool,
    /// `true` when the runtime was downloaded directly from the official upstream
    /// host and verified against the upstream checksum sidecar.
    #[serde(default)]
    pub direct_download: bool,
    /// UTC timestamp when the engine entered the local cache.
    pub installed_at: DateTime<Utc>,
}

/// Stage progress emitted while resolving, downloading, verifying and configuring an engine.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstallProgress {
    pub stage: String,
    pub pct: u8,
    pub message: String,
}

impl InstallProgress {
    pub fn new(stage: &str, pct: u8, message: impl Into<String>) -> Self {
        Self {
            stage: stage.to_string(),
            pct: pct.min(100),
            message: message.into(),
        }
    }
}

/// Callback invoked with live installation progress.
pub type ProgressCallback = Arc<dyn Fn(InstallProgress) + Send + Sync>;

/// Options controlling how an engine release is installed.
#[derive(Clone, Default)]
pub struct InstallOptions {
    /// Local `.tar.zst` bundle path for 100% air-gapped installation (zero network calls).
    pub bundle_path: Option<PathBuf>,
    /// Expected hex SHA-256 checksum enforced prior to extraction and execution.
    pub expected_sha256: Option<String>,
    /// Optional hex-encoded Ed25519 detached signature over the archive SHA-256 hex digest.
    pub signature_hex: Option<String>,
    /// Optional hex-encoded 32-byte Ed25519 public key used to verify `signature_hex`.
    pub public_key_hex: Option<String>,
    /// Optional path to a CycloneDX 1.5 JSON SBOM file verified against the archive SHA-256.
    pub sbom_path: Option<PathBuf>,
    /// Explicitly opt out of fail-closed SHA-256 enforcement when installing an
    /// unsigned local development bundle. Defaults to `false`.
    pub allow_unverified: bool,
    /// Re-install even if this version is already cached locally.
    pub force: bool,
    /// Optional live progress sink for UI status and byte progress.
    pub progress: Option<ProgressCallback>,
}

impl std::fmt::Debug for InstallOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstallOptions")
            .field("bundle_path", &self.bundle_path)
            .field("allow_unverified", &self.allow_unverified)
            .field("force", &self.force)
            .field("has_progress", &self.progress.is_some())
            .finish()
    }
}

impl InstallOptions {
    /// Emits one progress update when a callback is configured.
    pub fn emit_progress(&self, stage: &str, pct: u8, message: impl Into<String>) {
        if let Some(progress) = &self.progress {
            progress(InstallProgress::new(stage, pct, message));
        }
    }
}

/// CycloneDX 1.5 Software Bill of Materials metadata attached to portable engine bundles.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleSbom {
    /// Standard CycloneDX BOM format marker (`"CycloneDX"`).
    #[serde(rename = "bomFormat")]
    pub bom_format: String,
    /// Specification version (`"1.5"`).
    #[serde(rename = "specVersion")]
    pub spec_version: String,
    /// Canonical engine specifier (`engine@version`).
    pub component_name: String,
    /// Exact pinned upstream release version.
    pub component_version: String,
    /// Target OS/architecture slug.
    pub platform: String,
    /// Lowercase hex SHA-256 digest of the `.tar.zst` archive.
    pub sha256: String,
    /// Upstream license identifier (SPDX expression).
    pub license: String,
    /// UTC generation timestamp.
    pub generated_at: DateTime<Utc>,
}

/// Generates a deterministic CycloneDX 1.5 SBOM document for an engine bundle.
pub fn generate_bundle_sbom(
    release: &EngineRelease,
    platform: PlatformTarget,
    sha256_hex: &str,
) -> BundleSbom {
    let license = match release.engine {
        crate::catalog::EngineKind::Postgres => "PostgreSQL",
        crate::catalog::EngineKind::Mysql | crate::catalog::EngineKind::Mariadb => "GPL-2.0-only",
        crate::catalog::EngineKind::Sqlite => "blessing",
        crate::catalog::EngineKind::Duckdb => "MIT",
        crate::catalog::EngineKind::Valkey => "BSD-3-Clause",
        crate::catalog::EngineKind::Mongodb => "SSPL-1.0",
        crate::catalog::EngineKind::Clickhouse => "Apache-2.0",
    };
    BundleSbom {
        bom_format: "CycloneDX".to_string(),
        spec_version: "1.5".to_string(),
        component_name: release.spec(),
        component_version: release.full_version.to_string(),
        platform: platform.slug().to_string(),
        sha256: sha256_hex.trim().to_ascii_lowercase(),
        license: license.to_string(),
        generated_at: Utc::now(),
    }
}

/// Signs a lowercase hex SHA-256 archive digest with an Ed25519 PKCS#8 private key.
///
/// # Errors
/// Returns [`EngineError::SignatureVerificationFailed`] if the key bytes are invalid.
pub fn sign_bundle_digest_ed25519(
    pkcs8_private_key: &[u8],
    sha256_hex: &str,
) -> EngineResult<(String, String)> {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8_private_key).map_err(|_| {
        EngineError::SignatureVerificationFailed {
            spec: "bundle".to_string(),
            reason: "invalid Ed25519 PKCS#8 private key".to_string(),
        }
    })?;
    let normalized = sha256_hex.trim().to_ascii_lowercase();
    let sig = kp.sign(normalized.as_bytes());
    Ok((
        hex::encode(sig.as_ref()),
        hex::encode(kp.public_key().as_ref()),
    ))
}

/// Verifies a detached Ed25519 signature over `sha256_hex` before extracting any bundle.
///
/// # Errors
/// Returns [`EngineError::SignatureVerificationFailed`] if key/signature decoding or
/// cryptographic verification fails.
pub fn verify_ed25519_bundle_signature(
    spec: &str,
    public_key_hex: &str,
    signature_hex: &str,
    sha256_hex: &str,
) -> EngineResult<()> {
    let pub_bytes = hex::decode(public_key_hex.trim()).map_err(|e| {
        EngineError::SignatureVerificationFailed {
            spec: spec.to_string(),
            reason: format!("invalid Ed25519 public key hex: {e}"),
        }
    })?;
    let sig_bytes = hex::decode(signature_hex.trim()).map_err(|e| {
        EngineError::SignatureVerificationFailed {
            spec: spec.to_string(),
            reason: format!("invalid Ed25519 signature hex: {e}"),
        }
    })?;
    let normalized = sha256_hex.trim().to_ascii_lowercase();
    let peer = ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &pub_bytes);
    peer.verify(normalized.as_bytes(), &sig_bytes).map_err(|_| {
        EngineError::SignatureVerificationFailed {
            spec: spec.to_string(),
            reason: "Ed25519 signature does not match archive SHA-256 digest".to_string(),
        }
    })
}

/// Verifies that a CycloneDX 1.5 SBOM file matches the release and computed archive SHA-256.
///
/// # Errors
/// Returns [`EngineError::SignatureVerificationFailed`] on malformed JSON or digest mismatch.
pub fn verify_bundle_sbom(
    sbom_path: &Path,
    release: &EngineRelease,
    actual_sha256: &str,
) -> EngineResult<BundleSbom> {
    let raw =
        fs::read_to_string(sbom_path).map_err(|e| EngineError::SignatureVerificationFailed {
            spec: release.spec(),
            reason: format!("cannot read SBOM {}: {e}", sbom_path.display()),
        })?;
    let sbom: BundleSbom =
        serde_json::from_str(&raw).map_err(|e| EngineError::SignatureVerificationFailed {
            spec: release.spec(),
            reason: format!("invalid CycloneDX SBOM JSON: {e}"),
        })?;
    if sbom.bom_format != "CycloneDX" {
        return Err(EngineError::SignatureVerificationFailed {
            spec: release.spec(),
            reason: format!("expected bomFormat 'CycloneDX', got '{}'", sbom.bom_format),
        });
    }
    if !sbom.sha256.eq_ignore_ascii_case(actual_sha256) {
        return Err(EngineError::SignatureVerificationFailed {
            spec: release.spec(),
            reason: format!(
                "SBOM sha256 '{}' does not match archive '{}'",
                sbom.sha256, actual_sha256
            ),
        });
    }
    if sbom.component_version != release.full_version {
        return Err(EngineError::SignatureVerificationFailed {
            spec: release.spec(),
            reason: format!(
                "SBOM component_version '{}' does not match pinned '{}'",
                sbom.component_version, release.full_version
            ),
        });
    }
    Ok(sbom)
}

/// Metadata returned after [`install_engine`] succeeds.
#[derive(Debug, Clone)]
pub struct InstalledEngine {
    /// Root cache directory (`~/.backwrite/engines/<engine>/<version>`).
    pub root_dir: PathBuf,
    /// Directory containing verified engine binaries.
    pub bin_dir: PathBuf,
    /// Durable install receipt.
    pub receipt: InstallReceipt,
    /// `true` when served directly from cache without extraction or network I/O.
    pub from_cache: bool,
}

/// Returns the cache directory for a given engine release.
pub fn engine_cache_dir(bw_home: &Path, release: &EngineRelease) -> PathBuf {
    bw_home
        .join("engines")
        .join(release.engine.as_str())
        .join(release.version)
}

/// Reads an existing cached installation receipt if present and valid.
pub fn read_receipt(bw_home: &Path, release: &EngineRelease) -> Option<InstalledEngine> {
    let root_dir = engine_cache_dir(bw_home, release);
    let receipt_path = root_dir.join(RECEIPT_FILE);
    let raw = fs::read_to_string(&receipt_path).ok()?;
    let receipt: InstallReceipt = serde_json::from_str(&raw).ok()?;
    if receipt.engine != release.engine.as_str()
        || receipt.version != release.version
        || receipt.full_version != release.full_version
        || receipt.mode != release.mode()
        || receipt.platform != PlatformTarget::current().ok()?
    {
        return None;
    }
    let bin_dir = resolve_bin_dir(&root_dir);
    let signed_archive = receipt.signature_verified
        && receipt.sbom_verified
        && receipt.sha256.len() == 64
        && receipt.sha256.bytes().all(|byte| byte.is_ascii_hexdigit());
    let sqlite_bin = bin_dir.join(format!("sqlite3{}", std::env::consts::EXE_SUFFIX));
    if release.engine == crate::catalog::EngineKind::Sqlite
        && ((receipt.sha3_256.is_none() && !signed_archive) || !sqlite_bin.is_file())
    {
        return None;
    }
    Some(InstalledEngine {
        root_dir,
        bin_dir,
        receipt,
        from_cache: true,
    })
}

/// Requires a cache backed by the current vendor-signed manifest; never downloads or weakens trust.
///
/// # Errors
/// Rejects missing, mismatched or unauthenticated caches.
pub fn require_verified_cached(
    bw_home: &Path,
    release: &EngineRelease,
) -> EngineResult<InstalledEngine> {
    crate::install_cache::recover(&engine_cache_dir(bw_home, release))?;
    if let Some(cached) = read_receipt(bw_home, release) {
        let verified_receipt = !cached.receipt.sha256.is_empty()
            && (cached.receipt.direct_download
                || (cached.receipt.signature_verified && cached.receipt.sbom_verified));
        if verified_receipt {
            return Ok(cached);
        }
    }
    let artifact = crate::release_trust::artifact(bw_home, release, &InstallOptions::default())?
        .ok_or_else(|| EngineError::PolicyDenied {
            action: "release_trust".into(),
            reason: "authenticated artifact required".into(),
        })?;
    let cached = read_receipt(bw_home, release).ok_or_else(|| EngineError::MissingBinary {
        spec: release.spec(),
        path: engine_cache_dir(bw_home, release),
    })?;
    if cached.receipt.sha256 != artifact.sha256
        || !cached.receipt.signature_verified
        || !cached.receipt.sbom_verified
    {
        return Err(EngineError::PolicyDenied {
            action: "release_trust".into(),
            reason: "cached runtime is not backed by the current authenticated manifest".into(),
        });
    }
    Ok(cached)
}

/// Installs an exact pinned engine release into `<bw_home>/engines/<engine>/<version>/`.
///
/// # Errors
/// Fails closed if the archive lacks a verified SHA-256 digest (unless
/// `opts.allow_unverified` is `true`), if SHA-256 verification fails, if the archive
/// contains unsafe paths, or if `<binary> --version` mismatches `release.full_version`.
pub async fn install_engine(
    bw_home: &Path,
    release: &EngineRelease,
    mirror: &MirrorConfig,
    opts: &InstallOptions,
) -> EngineResult<InstalledEngine> {
    crate::install_cache::recover(&engine_cache_dir(bw_home, release))?;
    opts.emit_progress("resolving", 3, format!("Resolving {}...", release.spec()));
    let platform = PlatformTarget::current()?;
    let platform_status = release.engine.platform_status(platform);
    let official_sqlite =
        release.engine == crate::catalog::EngineKind::Sqlite && opts.bundle_path.is_none();
    let use_local_manifest = opts.bundle_path.is_some()
        || opts.allow_unverified
        || std::env::var_os("BW_ENGINE_MANIFEST").is_some();
    let verified_artifact = if use_local_manifest {
        crate::release_trust::artifact(bw_home, release, opts)?
    } else {
        crate::release_trust::live_artifact_for_platform(mirror, release, platform).await?
    };
    if !opts.force {
        if let Some(cached) = read_receipt(bw_home, release) {
            if let Some(verified) = &verified_artifact {
                if cached.receipt.sha256 != verified.sha256
                    || !cached.receipt.signature_verified
                    || !cached.receipt.sbom_verified
                {
                    return Err(EngineError::PolicyDenied {action:"release_trust".into(),reason:"cached runtime is not backed by the current authenticated manifest; reinstall from verified artifacts".into()});
                }
            }
            info!(spec = %release.spec(), path = %cached.root_dir.display(), "using cached engine");
            return Ok(cached);
        }
    }

    let catalog_artifact = release.artifact_for(platform, mirror);
    let bundle_url = match &verified_artifact {
        Some(artifact) => crate::release_trust::archive_url(mirror, artifact)?,
        None => catalog_artifact.url.clone(),
    };
    let verified_sbom_url = verified_artifact
        .as_ref()
        .map(|artifact| crate::release_trust::sbom_url(mirror, artifact))
        .transpose()?;
    let target_dir = engine_cache_dir(bw_home, release);
    if let Some(parent) = target_dir.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| EngineError::io(format!("create {}", parent.display()), e))?;
    }

    if verified_artifact.is_none() {
        // Checksum-verified official upstream fallback for `UpstreamVerified` targets
        // (e.g. Windows/macOS/Linux-arm64 before mirror publication) or explicit local dev.
        if official_sqlite {
            return install_sqlite_runtime(&target_dir, release, platform, opts).await;
        }
        if opts.bundle_path.is_none()
            && (opts.allow_unverified || platform_status == PlatformStatus::UpstreamVerified)
        {
            return crate::upstream::install_direct_upstream(bw_home, release, opts).await;
        }
    }

    // Resolve expected digest BEFORE downloading or unpacking anything (fail closed).
    let expected = opts
        .expected_sha256
        .as_deref()
        .or_else(|| {
            verified_artifact
                .as_ref()
                .map(|value| value.sha256.as_str())
        })
        .or(catalog_artifact.sha256)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    if expected.is_none() && !opts.allow_unverified {
        return Err(EngineError::MissingChecksum {
            spec: release.spec(),
            platform: platform.slug().to_string(),
        });
    }

    // Determine source: offline `--bundle` (zero network) vs validated HTTPS mirror.
    let (archive_path, source_desc, _temp_guard) = if let Some(bundle) = &opts.bundle_path {
        if !bundle.exists() {
            return Err(EngineError::BundleNotFound {
                path: bundle.clone(),
            });
        }
        (
            bundle.clone(),
            format!("bundle:{}", bundle.display()),
            None::<tempfile::TempDir>,
        )
    } else {
        let tmp = tempfile::tempdir().map_err(|e| EngineError::io("create download tempdir", e))?;
        let dest = tmp.path().join("bundle.tar.zst");
        opts.emit_progress(
            "downloading",
            5,
            format!("Downloading {}...", release.spec()),
        );
        download_bundle_with_progress(
            &bundle_url,
            &release.spec(),
            &dest,
            opts.progress.as_ref(),
            "downloading",
            5,
            62,
        )
        .await?;
        (dest, bundle_url.clone(), Some(tmp))
    };

    if let Some(verified) = &verified_artifact {
        if opts.bundle_path.is_none() && opts.sbom_path.is_none() {
            let sbom = archive_path.with_file_name(format!("{}.cdx.json", verified.filename));
            let sbom_url =
                verified_sbom_url
                    .as_deref()
                    .ok_or_else(|| EngineError::PolicyDenied {
                        action: "release_trust".into(),
                        reason: "verified manifest did not resolve an SBOM URL".into(),
                    })?;
            opts.emit_progress("verifying", 64, "Downloading signed SBOM...");
            download_bundle(sbom_url, &release.spec(), &sbom).await?;
        }
        opts.emit_progress("verifying", 67, "Verifying archive SHA-256 and SBOM...");
        crate::release_trust::verify_archive(&archive_path, verified, opts.sbom_path.as_deref())?;
    }
    // Stage 1: Verify archive SHA-256, optional Ed25519 signature, and optional CycloneDX SBOM
    // BEFORE unpacking or executing any binary.
    opts.emit_progress("verifying", 69, "Verifying archive SHA-256...");
    let actual_sha256 = compute_sha256_file(&archive_path)?;
    if let Some(exp) = expected {
        if actual_sha256 != exp {
            return Err(EngineError::ChecksumMismatch {
                spec: release.spec(),
                expected: exp,
                actual: actual_sha256,
            });
        }
    }
    let signature_verified = match (&opts.signature_hex, &opts.public_key_hex) {
        (Some(sig), Some(pk)) => {
            verify_ed25519_bundle_signature(&release.spec(), pk, sig, &actual_sha256)?;
            true
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err(EngineError::SignatureVerificationFailed {
                spec: release.spec(),
                reason: "both signature_hex and public_key_hex must be supplied together"
                    .to_string(),
            });
        }
        (None, None) => verified_artifact.is_some(),
    };
    let sbom_verified = if verified_artifact.is_some() {
        true
    } else if let Some(ref sbom_path) = opts.sbom_path {
        let _ = verify_bundle_sbom(sbom_path, release, &actual_sha256)?;
        true
    } else {
        false
    };

    // Unpack into an atomic sibling staging directory so failed installs never pollute cache.
    let staging_owner = tempfile::Builder::new()
        .prefix(".engine-staging-")
        .tempdir_in(target_dir.parent().ok_or_else(|| {
            EngineError::io(
                "engine cache parent",
                std::io::Error::other("missing parent"),
            )
        })?)
        .map_err(|e| EngineError::io("reserve unique engine staging", e))?;
    let stage_dir = staging_owner.path().to_path_buf();
    if stage_dir.exists() {
        fs::remove_dir_all(&stage_dir)
            .map_err(|e| EngineError::io("clean previous staging dir", e))?;
    }
    fs::create_dir_all(&stage_dir).map_err(|e| EngineError::io("create staging dir", e))?;

    opts.emit_progress("verifying", 73, "Unpacking verified engine runtime...");
    let archive_format_source = if opts.bundle_path.is_some() {
        opts.bundle_path
            .as_ref()
            .and_then(|path| path.file_name())
            .and_then(|name| name.to_str())
            .unwrap_or("bundle.tar.zst")
            .to_string()
    } else {
        bundle_url.clone()
    };
    if let Err(err) = crate::upstream::unpack_verified_runtime(
        &archive_path,
        &archive_format_source,
        release,
        &stage_dir,
    ) {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(err);
    }

    if let Some(relpath) = verified_artifact
        .as_ref()
        .and_then(|artifact| artifact.binary_relpath.as_deref())
    {
        let relative = Path::new(relpath);
        if relpath.is_empty()
            || relative.is_absolute()
            || relative
                .components()
                .any(|component| !matches!(component, std::path::Component::Normal(_)))
        {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(EngineError::PolicyDenied {
                action: "release_trust".into(),
                reason: "manifest binary_relpath must be a safe relative path".into(),
            });
        }
        let declared = stage_dir.join(relative);
        if !declared.is_file() {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(EngineError::MissingBinary {
                spec: release.spec(),
                path: declared,
            });
        }
    }

    // Stage 2: Execute `<binary> --version` ONLY AFTER SHA-256 verification passed.
    let staged_bin_dir = resolve_bin_dir(&stage_dir);
    opts.emit_progress("verifying", 77, "Verifying engine binary version...");
    let verified_binary_version = match verify_unpacked_binary(&staged_bin_dir, release).await {
        Ok(ver) => ver,
        Err(err) => {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(err);
        }
    };

    let receipt = InstallReceipt {
        engine: release.engine.as_str().to_string(),
        version: release.version.to_string(),
        full_version: release.full_version.to_string(),
        platform,
        mode: release.mode(),
        source: source_desc,
        sha256: actual_sha256,
        sha3_256: None,
        verified_binary_version,
        signature_verified,
        sbom_verified,
        direct_download: false,
        installed_at: Utc::now(),
    };
    write_receipt_atomic(&stage_dir, &receipt)?;

    crate::install_cache::publish(&stage_dir, &target_dir)?;

    let bin_dir = resolve_bin_dir(&target_dir);
    info!(
        spec = %release.spec(),
        sha256 = %receipt.sha256,
        version = %receipt.verified_binary_version,
        path = %target_dir.display(),
        "engine verified and installed"
    );

    Ok(InstalledEngine {
        root_dir: target_dir,
        bin_dir,
        receipt,
        from_cache: false,
    })
}

/// Runs `<binary> --version` with a strict timeout inside the staging directory
/// and verifies that the primary version token matches `release.full_version` exactly.
pub(crate) async fn verify_unpacked_binary(
    bin_dir: &Path,
    release: &EngineRelease,
) -> EngineResult<String> {
    let bin_name = release.engine.version_binary();
    let bin_path = {
        let host_bin = bin_dir.join(format!("{bin_name}{}", std::env::consts::EXE_SUFFIX));
        if host_bin.exists() {
            host_bin
        } else {
            bin_dir.join(bin_name)
        }
    };
    if !bin_path.exists() {
        return Err(EngineError::MissingBinary {
            spec: release.spec(),
            path: bin_path,
        });
    }

    let max_probe_tries: usize = if cfg!(windows) { 2 } else { 1 };
    let mut last_timeout = false;
    let mut out_opt = None;

    for probe_try in 0..max_probe_tries {
        let mut probe = Command::new(&bin_path);
        probe
            .arg("--version")
            .current_dir(bin_dir)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        crate::drivers::apply_runtime_env(&mut probe, bin_dir);

        let result = tokio::time::timeout(Duration::from_secs(VERSION_PROBE_TIMEOUT_SECS), async {
            // A concurrent fork can briefly inherit an unpacker's writable fd.
            // Retry only ETXTBSY; preserve every other execution/version failure.
            for attempt in 0..=20 {
                let result = probe.output().await;
                #[cfg(unix)]
                if attempt < 20
                    && matches!(&result, Err(error) if error.raw_os_error() == Some(libc::ETXTBSY))
                {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
                #[cfg(not(unix))]
                let _ = attempt;
                return result;
            }
            unreachable!("bounded probe loop always returns")
        })
        .await;

        match result {
            Ok(Ok(output)) => {
                out_opt = Some(output);
                break;
            }
            Ok(Err(e)) => {
                return Err(EngineError::io(
                    format!("execute {}", bin_path.display()),
                    e,
                ));
            }
            Err(_) => {
                last_timeout = true;
                if probe_try + 1 < max_probe_tries {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        }
    }

    let Some(out) = out_opt else {
        let detail = if last_timeout {
            format!("timed out after {VERSION_PROBE_TIMEOUT_SECS}s")
        } else {
            "version probe produced no output".to_string()
        };
        return Err(EngineError::ProcessFailure {
            context: format!("{} --version", bin_path.display()),
            detail,
        });
    };

    let combined = format!(
        "{} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let trimmed = combined.trim().to_string();

    if !out.status.success() {
        return Err(EngineError::ProcessFailure {
            context: format!("{} --version", bin_path.display()),
            detail: format!("exited with {}: {trimmed}", out.status),
        });
    }

    if !version_matches_exact(&trimmed, release.full_version) {
        return Err(EngineError::VersionMismatch {
            spec: release.spec(),
            stage: "binary --version",
            expected: release.full_version.to_string(),
            reported: trimmed,
        });
    }

    Ok(trimmed)
}

#[derive(Debug, Clone, Copy)]
struct SqliteArchiveSpec {
    url: &'static str,
    size: u64,
    sha3_256: &'static str,
}

fn sqlite_archive_spec(
    release: &EngineRelease,
    platform: PlatformTarget,
) -> EngineResult<SqliteArchiveSpec> {
    let spec = match (release.full_version, platform) {
        ("3.55.0", PlatformTarget::LinuxX86_64) => Some(SqliteArchiveSpec {
            url: "https://sqlite.org/2026/sqlite-tools-linux-x64-3550000.zip",
            size: 2_782_892,
            sha3_256: "e719dd809f30c717a08802d24005ad1d37db02815622c0500ec175342c1b52f8",
        }),
        ("3.55.0", PlatformTarget::MacosAarch64) => Some(SqliteArchiveSpec {
            url: "https://sqlite.org/2026/sqlite-tools-osx-arm64-3550000.zip",
            size: 2_890_564,
            sha3_256: "0317daee1cd64cae4f4e2dd7b973ee5a1a2cb1cbdd070bfc8e14b86be36a0510",
        }),
        ("3.55.0", PlatformTarget::MacosX86_64) => Some(SqliteArchiveSpec {
            url: "https://sqlite.org/2026/sqlite-tools-osx-x64-3550000.zip",
            size: 3_038_231,
            sha3_256: "33dcccff02e5f94fdc3e716e73e065a6fc8905c584c1f5ebc07382a8dce2dbb2",
        }),
        ("3.55.0", PlatformTarget::WindowsX86_64 | PlatformTarget::WindowsAarch64) => {
            Some(SqliteArchiveSpec {
                url: "https://sqlite.org/2026/sqlite-tools-win-x64-3550000.zip",
                size: 4_676_892,
                sha3_256: "44f171f4e6a60b71f07863c30047862cf0a0d0dc980e9db2c11bb14ed447d890",
            })
        }
        ("3.54.1", PlatformTarget::LinuxX86_64) => Some(SqliteArchiveSpec {
            url: "https://sqlite.org/2026/sqlite-tools-linux-x64-3540100.zip",
            size: 4_324_601,
            sha3_256: "555635de98534d87a67ee2e6e1b0d79f494b1b33b223477d3e7a8ea0c66e416f",
        }),
        ("3.54.1", PlatformTarget::MacosAarch64) => Some(SqliteArchiveSpec {
            url: "https://sqlite.org/2026/sqlite-tools-osx-arm64-3540100.zip",
            size: 4_538_997,
            sha3_256: "a3106c6db3b50ec9ef4fde4edfafe7504179e9bfd7e0816a280b29c4d56a2e7b",
        }),
        ("3.53.2", PlatformTarget::LinuxX86_64) => Some(SqliteArchiveSpec {
            url: "https://sqlite.org/2026/sqlite-tools-linux-x64-3530200.zip",
            size: 4_262_741,
            sha3_256: "d4fdefa87d439713a376cb83cfa214853ccb946bfd67ba6edec40169d5348b62",
        }),
        ("3.53.2", PlatformTarget::MacosAarch64) => Some(SqliteArchiveSpec {
            url: "https://sqlite.org/2026/sqlite-tools-osx-arm64-3530200.zip",
            size: 4_488_420,
            sha3_256: "7f72fb37af470a8c20004835c2655de4811d29c3866429c16bd1586cfa0a3408",
        }),
        _ => None,
    };
    spec.ok_or_else(|| EngineError::PolicyDenied {
        action: "sqlite_runtime".into(),
        reason: format!(
            "no pinned official SQLite tools archive for {} on {}",
            release.full_version,
            platform.slug()
        ),
    })
}

fn verify_sqlite_archive(
    archive_path: &Path,
    release: &EngineRelease,
    archive: &SqliteArchiveSpec,
) -> EngineResult<String> {
    let actual_size = fs::metadata(archive_path)
        .map_err(|e| EngineError::io("stat SQLite archive", e))?
        .len();
    if actual_size != archive.size {
        return Err(EngineError::PolicyDenied {
            action: "sqlite_runtime".into(),
            reason: format!(
                "official SQLite archive size mismatch: expected {}, got {}",
                archive.size, actual_size
            ),
        });
    }
    let actual_sha3 = compute_sha3_256_file(archive_path)?;
    if actual_sha3 != archive.sha3_256 {
        return Err(EngineError::ChecksumMismatch {
            spec: release.spec(),
            expected: archive.sha3_256.to_string(),
            actual: actual_sha3,
        });
    }
    Ok(actual_sha3)
}

async fn install_sqlite_runtime(
    target_dir: &Path,
    release: &EngineRelease,
    platform: PlatformTarget,
    opts: &InstallOptions,
) -> EngineResult<InstalledEngine> {
    let archive_spec = sqlite_archive_spec(release, platform)?;
    let tmp =
        tempfile::tempdir().map_err(|e| EngineError::io("create SQLite download tempdir", e))?;
    let archive_path = tmp.path().join("sqlite-tools.zip");
    opts.emit_progress("downloading", 5, "Downloading official SQLite archive...");
    download_bundle_with_progress(
        archive_spec.url,
        &release.spec(),
        &archive_path,
        opts.progress.as_ref(),
        "downloading",
        5,
        60,
    )
    .await?;

    opts.emit_progress(
        "verifying",
        68,
        "Verifying official SQLite archive digest...",
    );
    let actual_sha3 = verify_sqlite_archive(&archive_path, release, &archive_spec)?;
    let actual_sha256 = compute_sha256_file(&archive_path)?;

    let parent = target_dir.parent().ok_or_else(|| {
        EngineError::io(
            "engine cache parent",
            std::io::Error::other("missing parent"),
        )
    })?;
    fs::create_dir_all(parent).map_err(|e| EngineError::io("create engine cache parent", e))?;
    let staging_owner = tempfile::Builder::new()
        .prefix(".engine-staging-")
        .tempdir_in(parent)
        .map_err(|e| EngineError::io("reserve unique engine staging", e))?;
    let stage_dir = staging_owner.path().to_path_buf();
    if stage_dir.exists() {
        fs::remove_dir_all(&stage_dir)
            .map_err(|e| EngineError::io("clean previous staging dir", e))?;
    }
    let stage_bin_dir = stage_dir.join("bin");
    fs::create_dir_all(&stage_bin_dir)
        .map_err(|e| EngineError::io("create SQLite staging bin dir", e))?;

    opts.emit_progress("verifying", 73, "Unpacking verified SQLite runtime...");
    if let Err(err) = extract_sqlite_zip_safe(&archive_path, &stage_bin_dir) {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(err);
    }
    opts.emit_progress("verifying", 77, "Verifying SQLite binary version...");
    let verified_binary_version = match verify_unpacked_binary(&stage_bin_dir, release).await {
        Ok(ver) => ver,
        Err(err) => {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(err);
        }
    };

    let receipt = InstallReceipt {
        engine: release.engine.as_str().to_string(),
        version: release.version.to_string(),
        full_version: release.full_version.to_string(),
        platform,
        mode: RuntimeMode::Embedded,
        source: archive_spec.url.to_string(),
        sha256: actual_sha256,
        sha3_256: Some(actual_sha3),
        verified_binary_version,
        signature_verified: false,
        sbom_verified: false,
        direct_download: true,
        installed_at: Utc::now(),
    };
    write_receipt_atomic(&stage_dir, &receipt)?;

    crate::install_cache::publish(&stage_dir, target_dir)?;

    let bin_dir = resolve_bin_dir(target_dir);
    info!(
        spec = %release.spec(),
        sha3_256 = %receipt.sha3_256.as_deref().unwrap_or(""),
        version = %receipt.verified_binary_version,
        path = %target_dir.display(),
        "official SQLite runtime verified and installed"
    );
    Ok(InstalledEngine {
        root_dir: target_dir.to_path_buf(),
        bin_dir,
        receipt,
        from_cache: false,
    })
}

fn compute_sha3_256_file(path: &Path) -> EngineResult<String> {
    let file =
        File::open(path).map_err(|e| EngineError::io(format!("open {}", path.display()), e))?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha3_256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| EngineError::io(format!("read {}", path.display()), e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn extract_sqlite_zip_safe(archive_path: &Path, dest_bin_dir: &Path) -> EngineResult<PathBuf> {
    const MAX_SQLITE_BINARY_BYTES: usize = 64 * 1024 * 1024;
    let bytes = fs::read(archive_path)
        .map_err(|e| EngineError::io(format!("read {}", archive_path.display()), e))?;
    if bytes.len() < 22 {
        return Err(EngineError::ProcessFailure {
            context: "extract sqlite3".into(),
            detail: "SQLite archive is too small".into(),
        });
    }
    let search_start = bytes.len().saturating_sub(22 + 65_535);
    let mut eocd = None;
    for pos in (search_start..=bytes.len() - 22).rev() {
        if bytes[pos..pos + 4] == [0x50, 0x4b, 0x05, 0x06] {
            eocd = Some(pos);
            break;
        }
    }
    let eocd = eocd.ok_or_else(|| EngineError::ProcessFailure {
        context: "extract sqlite3".into(),
        detail: "SQLite archive has no ZIP end-of-central-directory record".into(),
    })?;
    let total_entries = le_u16(&bytes, eocd + 10).unwrap_or(0) as usize;
    let cd_size = le_u32(&bytes, eocd + 12).unwrap_or(0) as usize;
    let cd_offset = le_u32(&bytes, eocd + 16).unwrap_or(0) as usize;
    if total_entries == 0
        || cd_offset
            .checked_add(cd_size)
            .map(|end| end > bytes.len())
            .unwrap_or(true)
    {
        return Err(EngineError::ProcessFailure {
            context: "extract sqlite3".into(),
            detail: "SQLite archive central directory is invalid".into(),
        });
    }

    let mut pos = cd_offset;
    let mut sqlite3_bytes: Option<Vec<u8>> = None;
    for _ in 0..total_entries {
        if pos
            .checked_add(46)
            .map(|end| end > bytes.len())
            .unwrap_or(true)
            || bytes[pos..pos + 4] != [0x50, 0x4b, 0x01, 0x02]
        {
            return Err(EngineError::ProcessFailure {
                context: "extract sqlite3".into(),
                detail: "SQLite archive central directory entry is corrupt".into(),
            });
        }
        let method = le_u16(&bytes, pos + 10).unwrap_or(0);
        let compressed_size = le_u32(&bytes, pos + 20).unwrap_or(0) as usize;
        let uncompressed_size = le_u32(&bytes, pos + 24).unwrap_or(0) as usize;
        let name_len = le_u16(&bytes, pos + 28).unwrap_or(0) as usize;
        let extra_len = le_u16(&bytes, pos + 30).unwrap_or(0) as usize;
        let comment_len = le_u16(&bytes, pos + 32).unwrap_or(0) as usize;
        let local_offset = le_u32(&bytes, pos + 42).unwrap_or(0) as usize;
        let name_start = pos + 46;
        let name_end =
            name_start
                .checked_add(name_len)
                .ok_or_else(|| EngineError::ProcessFailure {
                    context: "extract sqlite3".into(),
                    detail: "SQLite archive entry name length overflow".into(),
                })?;
        let name_bytes =
            bytes
                .get(name_start..name_end)
                .ok_or_else(|| EngineError::ProcessFailure {
                    context: "extract sqlite3".into(),
                    detail: "SQLite archive entry name is truncated".into(),
                })?;
        let name = String::from_utf8_lossy(name_bytes);
        let rel_path = Path::new(name.as_ref());
        if rel_path.is_absolute()
            || rel_path.components().any(|component| {
                matches!(
                    component,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            return Err(EngineError::UnsafeArchivePath {
                path: name.into_owned(),
            });
        }
        let expected_sqlite = crate::drivers::platform_bin_name("sqlite3");
        let entry_file_name = rel_path.file_name().and_then(|value| value.to_str());
        if entry_file_name == Some(expected_sqlite.as_str()) || entry_file_name == Some("sqlite3") {
            if uncompressed_size > MAX_SQLITE_BINARY_BYTES {
                return Err(EngineError::ArchiveTooLarge {
                    spec: "sqlite3".into(),
                    max_bytes: MAX_SQLITE_BINARY_BYTES as u64,
                });
            }
            if local_offset
                .checked_add(30)
                .map(|end| end > bytes.len())
                .unwrap_or(true)
                || bytes[local_offset..local_offset + 4] != [0x50, 0x4b, 0x03, 0x04]
            {
                return Err(EngineError::ProcessFailure {
                    context: "extract sqlite3".into(),
                    detail: "SQLite archive local header is corrupt".into(),
                });
            }
            let local_name_len = le_u16(&bytes, local_offset + 26).unwrap_or(0) as usize;
            let local_extra_len = le_u16(&bytes, local_offset + 28).unwrap_or(0) as usize;
            let data_start = local_offset
                .checked_add(30)
                .and_then(|value| value.checked_add(local_name_len))
                .and_then(|value| value.checked_add(local_extra_len))
                .ok_or_else(|| EngineError::ProcessFailure {
                    context: "extract sqlite3".into(),
                    detail: "SQLite archive data offset overflow".into(),
                })?;
            let data_end = data_start.checked_add(compressed_size).ok_or_else(|| {
                EngineError::ProcessFailure {
                    context: "extract sqlite3".into(),
                    detail: "SQLite archive compressed size overflow".into(),
                }
            })?;
            let compressed =
                bytes
                    .get(data_start..data_end)
                    .ok_or_else(|| EngineError::ProcessFailure {
                        context: "extract sqlite3".into(),
                        detail: "SQLite archive entry data is truncated".into(),
                    })?;
            let mut out = Vec::with_capacity(uncompressed_size.min(MAX_SQLITE_BINARY_BYTES));
            match method {
                0 => out.extend_from_slice(compressed),
                8 => {
                    let decoder = DeflateDecoder::new(compressed);
                    let mut limited = decoder.take((MAX_SQLITE_BINARY_BYTES as u64) + 1);
                    limited.read_to_end(&mut out).map_err(|e| {
                        EngineError::io("decompress sqlite3 from official archive", e)
                    })?;
                }
                other => {
                    return Err(EngineError::ProcessFailure {
                        context: "extract sqlite3".into(),
                        detail: format!("unsupported ZIP compression method {other}"),
                    });
                }
            }
            if out.len() > MAX_SQLITE_BINARY_BYTES {
                return Err(EngineError::ArchiveTooLarge {
                    spec: "sqlite3".into(),
                    max_bytes: MAX_SQLITE_BINARY_BYTES as u64,
                });
            }
            if uncompressed_size != 0 && out.len() != uncompressed_size {
                return Err(EngineError::ProcessFailure {
                    context: "extract sqlite3".into(),
                    detail: format!(
                        "sqlite3 size mismatch: expected {uncompressed_size}, got {}",
                        out.len()
                    ),
                });
            }
            sqlite3_bytes = Some(out);
        }
        pos = pos
            .checked_add(46)
            .and_then(|value| value.checked_add(name_len))
            .and_then(|value| value.checked_add(extra_len))
            .and_then(|value| value.checked_add(comment_len))
            .ok_or_else(|| EngineError::ProcessFailure {
                context: "extract sqlite3".into(),
                detail: "SQLite archive central directory offset overflow".into(),
            })?;
    }

    let sqlite3 = sqlite3_bytes.ok_or_else(|| EngineError::ProcessFailure {
        context: "extract sqlite3".into(),
        detail: "official SQLite archive does not contain sqlite3".into(),
    })?;
    let out_path = dest_bin_dir.join(crate::drivers::platform_bin_name("sqlite3"));
    fs::write(&out_path, &sqlite3)
        .map_err(|e| EngineError::io(format!("write {}", out_path.display()), e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&out_path, fs::Permissions::from_mode(0o755))
            .map_err(|e| EngineError::io(format!("chmod 0755 {}", out_path.display()), e))?;
    }
    Ok(out_path)
}

pub(crate) async fn download_bundle(url: &str, spec: &str, dest: &Path) -> EngineResult<()> {
    download_bundle_with_progress(url, spec, dest, None, "downloading", 0, 0).await
}

pub(crate) async fn download_bundle_with_progress(
    url: &str,
    spec: &str,
    dest: &Path,
    progress: Option<&ProgressCallback>,
    stage: &str,
    start_pct: u8,
    end_pct: u8,
) -> EngineResult<()> {
    info!(url, "downloading engine archive");
    let client = reqwest::Client::builder()
        .user_agent("backwrite-engine/0.1")
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(600))
        .build()
        .map_err(|e| EngineError::Network {
            url: url.to_string(),
            detail: e.to_string(),
        })?;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| EngineError::Network {
            url: url.to_string(),
            detail: format!(
                "{e}. For offline installs, pass --bundle <path.tar.zst> --sha256 <hex>"
            ),
        })?;
    if !resp.status().is_success() {
        return Err(EngineError::Network {
            url: url.to_string(),
            detail: format!("HTTP {}", resp.status()),
        });
    }
    let total_bytes = resp.content_length();

    let mut file = File::create(dest)
        .map_err(|e| EngineError::io(format!("create staging file {}", dest.display()), e))?;
    let mut stream = resp.bytes_stream();
    let mut written: u64 = 0;
    let mut last_emit: Option<Instant> = None;
    let mut last_emit_pct: u8 = 0;
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|e| EngineError::Network {
            url: url.to_string(),
            detail: e.to_string(),
        })?;
        written = written.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        if written > MAX_BUNDLE_BYTES {
            return Err(EngineError::ArchiveTooLarge {
                spec: spec.to_string(),
                max_bytes: MAX_BUNDLE_BYTES,
            });
        }
        file.write_all(&bytes)
            .map_err(|e| EngineError::io("write downloaded chunk", e))?;
        if let Some(callback) = progress {
            let fraction = total_bytes
                .filter(|total| *total > 0)
                .map(|total| (written as f64 / total as f64).clamp(0.0, 1.0))
                .unwrap_or(0.0);
            let overall_pct =
                start_pct + ((end_pct.saturating_sub(start_pct)) as f64 * fraction).round() as u8;
            let now = Instant::now();
            let due = last_emit
                .map(|last| now.duration_since(last) >= Duration::from_millis(150))
                .unwrap_or(true);
            if due || overall_pct != last_emit_pct {
                let percent = (fraction * 100.0).round() as u8;
                let message = match total_bytes.filter(|total| *total > 0) {
                    Some(total) => format!(
                        "Downloading {spec} {percent}% ({:.1} MB / {:.1} MB)",
                        written as f64 / 1_048_576.0,
                        total as f64 / 1_048_576.0
                    ),
                    None => format!(
                        "Downloading {spec} ({:.1} MB)",
                        written as f64 / 1_048_576.0
                    ),
                };
                callback(InstallProgress::new(stage, overall_pct, message));
                last_emit = Some(now);
                last_emit_pct = overall_pct;
            }
        }
    }
    file.flush()
        .map_err(|e| EngineError::io("flush downloaded bundle", e))?;
    if let Some(callback) = progress {
        let final_pct = if end_pct > 0 { end_pct } else { start_pct };
        callback(InstallProgress::new(
            stage,
            final_pct,
            format!("Downloaded {spec} ({:.1} MB)", written as f64 / 1_048_576.0),
        ));
    }
    Ok(())
}

/// Computes the lowercase hex SHA-256 digest of a file using streaming 64 KiB chunks.
///
/// # Errors
/// Returns [`EngineError::Io`] if the file cannot be read.
pub fn compute_sha256_file(path: &Path) -> EngineResult<String> {
    let file =
        File::open(path).map_err(|e| EngineError::io(format!("open {}", path.display()), e))?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| EngineError::io(format!("read {}", path.display()), e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Safely decompresses and unpacks a `.tar.zst` archive into `dest`, rejecting
/// any path-traversal (`..`) or absolute-path archive entries.
///
/// # Errors
/// Returns [`EngineError::UnsafeArchivePath`] on path traversal or [`EngineError::Io`]
/// on corrupt archive streams.
pub fn unpack_tar_zst_safe(archive_path: &Path, dest: &Path) -> EngineResult<()> {
    let file = File::open(archive_path)
        .map_err(|e| EngineError::io(format!("open archive {}", archive_path.display()), e))?;
    let decoder = zstd::stream::read::Decoder::new(BufReader::new(file))
        .map_err(|e| EngineError::io("init zstd decoder", e))?;
    let mut archive = tar::Archive::new(decoder);

    let entries = archive
        .entries()
        .map_err(|e| EngineError::io("read tar entries", e))?;
    for entry in entries {
        let mut entry = entry.map_err(|e| EngineError::io("read tar entry", e))?;
        let rel_path = entry
            .path()
            .map_err(|e| EngineError::io("decode tar path", e))?
            .into_owned();
        if rel_path.is_absolute()
            || rel_path.components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            return Err(EngineError::UnsafeArchivePath {
                path: rel_path.display().to_string(),
            });
        }
        let out_path = dest.join(&rel_path);
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| EngineError::io(format!("create {}", parent.display()), e))?;
        }
        entry
            .unpack(&out_path)
            .map_err(|e| EngineError::io(format!("unpack {}", rel_path.display()), e))?;
    }
    Ok(())
}

/// Writes `content` atomically (temp file + rename) with `0o600` permissions on Unix.
pub(crate) fn write_file_atomic(path: &Path, content: &[u8]) -> EngineResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| EngineError::io(format!("create {}", parent.display()), e))?;
    }
    let tmp_path = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp_path, content)
        .map_err(|e| EngineError::io(format!("write {}", tmp_path.display()), e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| EngineError::io(format!("chmod 0600 {}", tmp_path.display()), e))?;
    }
    fs::rename(&tmp_path, path).map_err(|e| {
        EngineError::io(
            format!("rename {} -> {}", tmp_path.display(), path.display()),
            e,
        )
    })?;
    Ok(())
}

pub(crate) fn write_receipt_atomic(dir: &Path, receipt: &InstallReceipt) -> EngineResult<()> {
    let json = serde_json::to_vec_pretty(receipt)
        .map_err(|e| EngineError::json("serialize install receipt", e))?;
    write_file_atomic(&dir.join(RECEIPT_FILE), &json)
}

pub(crate) fn resolve_bin_dir(root_dir: &Path) -> PathBuf {
    let nested = root_dir.join("bin");
    if nested.exists() {
        nested
    } else {
        root_dir.to_path_buf()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::resolve_spec;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn version_probe_retries_transient_text_file_busy() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let binary = tmp.path().join("postgres");
        fs::write(&binary, b"#!/bin/sh\necho 'postgres (PostgreSQL) 19.0'\n").unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
        let writer = fs::OpenOptions::new().write(true).open(&binary).unwrap();
        let release_writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            drop(writer);
        });
        let release = resolve_spec("postgres@19").unwrap();
        let result = verify_unpacked_binary(tmp.path(), release).await;
        release_writer.join().unwrap();
        assert!(result.is_ok(), "transient executable lock: {result:?}");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn version_probe_rejects_persistent_text_file_busy() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let binary = tmp.path().join("postgres");
        fs::write(&binary, b"#!/bin/sh\necho 'postgres (PostgreSQL) 19.0'\n").unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
        let _writer = fs::OpenOptions::new().write(true).open(&binary).unwrap();
        let release = resolve_spec("postgres@19").unwrap();
        assert!(matches!(verify_unpacked_binary(tmp.path(), release).await,
            Err(EngineError::Io { source, .. }) if source.raw_os_error() == Some(libc::ETXTBSY)));
    }

    #[test]
    fn official_sqlite_archive_requires_pinned_size_and_sha3() {
        let tmp = tempfile::tempdir().unwrap();
        let archive_path = tmp.path().join("sqlite.zip");
        fs::write(&archive_path, b"abc").unwrap();
        let release = resolve_spec("sqlite@3.55").unwrap();
        let spec = SqliteArchiveSpec {
            url: "https://sqlite.org/test-fixture.zip",
            size: 3,
            sha3_256: "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
        };
        assert_eq!(
            verify_sqlite_archive(&archive_path, release, &spec).unwrap(),
            spec.sha3_256
        );
        fs::write(&archive_path, b"abd").unwrap();
        assert!(matches!(
            verify_sqlite_archive(&archive_path, release, &spec),
            Err(EngineError::ChecksumMismatch { .. })
        ));
        fs::write(&archive_path, b"abcd").unwrap();
        assert!(matches!(
            verify_sqlite_archive(&archive_path, release, &spec),
            Err(EngineError::PolicyDenied { .. })
        ));
    }

    // A minimal one-entry ZIP, independent of a ZIP library or network access.
    fn sqlite_test_zip(name: &str, payload: &[u8], method: u16, size: u32) -> Vec<u8> {
        let mut zip = vec![0_u8; 30];
        zip[..4].copy_from_slice(b"PK\x03\x04");
        zip[8..10].copy_from_slice(&method.to_le_bytes());
        zip[18..22].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        zip[22..26].copy_from_slice(&size.to_le_bytes());
        zip[26..28].copy_from_slice(&(name.len() as u16).to_le_bytes());
        zip.extend_from_slice(name.as_bytes());
        zip.extend_from_slice(payload);
        let cd_offset = zip.len() as u32;
        let mut central = vec![0_u8; 46];
        central[..4].copy_from_slice(b"PK\x01\x02");
        central[10..12].copy_from_slice(&method.to_le_bytes());
        central[20..24].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        central[24..28].copy_from_slice(&size.to_le_bytes());
        central[28..30].copy_from_slice(&(name.len() as u16).to_le_bytes());
        zip.extend_from_slice(&central);
        zip.extend_from_slice(name.as_bytes());
        let cd_size = zip.len() as u32 - cd_offset;
        let mut end = vec![0_u8; 22];
        end[..4].copy_from_slice(b"PK\x05\x06");
        end[8..10].copy_from_slice(&1_u16.to_le_bytes());
        end[10..12].copy_from_slice(&1_u16.to_le_bytes());
        end[12..16].copy_from_slice(&cd_size.to_le_bytes());
        end[16..20].copy_from_slice(&cd_offset.to_le_bytes());
        zip.extend_from_slice(&end);
        zip
    }

    #[test]
    fn sqlite_zip_extracts_stored_and_deflated_binary_only() {
        use flate2::{write::DeflateEncoder, Compression};
        use std::io::Write;
        let payload = b"sqlite binary fixture";
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(payload).unwrap();
        let compressed = encoder.finish().unwrap();
        for (method, bytes) in [(0, payload.as_slice()), (8, compressed.as_slice())] {
            let tmp = tempfile::tempdir().unwrap();
            let archive = tmp.path().join("sqlite.zip");
            let dest = tmp.path().join("bin");
            fs::create_dir(&dest).unwrap();
            fs::write(
                &archive,
                sqlite_test_zip("tools/sqlite3", bytes, method, payload.len() as u32),
            )
            .unwrap();
            let binary = extract_sqlite_zip_safe(&archive, &dest).unwrap();
            assert_eq!(binary, dest.join("sqlite3"));
            assert_eq!(fs::read(&binary).unwrap(), payload);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    fs::metadata(binary).unwrap().permissions().mode() & 0o777,
                    0o755
                );
            }
        }
    }

    #[test]
    fn sqlite_zip_rejects_unsafe_missing_oversized_or_unsupported_entries() {
        for (name, method, size) in [
            ("../sqlite3", 0, 1),
            ("/sqlite3", 0, 1),
            ("tools/sqldiff", 0, 1),
            ("sqlite3", 12, 1),
            ("sqlite3", 0, 64 * 1024 * 1024 + 1),
            ("sqlite3", 0, 2),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let archive = tmp.path().join("sqlite.zip");
            let dest = tmp.path().join("bin");
            fs::create_dir(&dest).unwrap();
            fs::write(&archive, sqlite_test_zip(name, b"x", method, size)).unwrap();
            assert!(
                extract_sqlite_zip_safe(&archive, &dest).is_err(),
                "{name}, {method}, {size}"
            );
            assert_eq!(fs::read_dir(&dest).unwrap().count(), 0);
            assert!(!tmp.path().join("sqlite3").exists());
        }
    }

    #[test]
    fn sqlite_zip_rejects_truncated_and_corrupt_directory() {
        let good = sqlite_test_zip("sqlite3", b"x", 0, 1);
        let tmp = tempfile::tempdir().unwrap();
        let archive = tmp.path().join("sqlite.zip");
        for len in [0, 21, good.len() - 1] {
            fs::write(&archive, &good[..len]).unwrap();
            assert!(extract_sqlite_zip_safe(&archive, tmp.path()).is_err());
        }
        let mut corrupt = good;
        let cd = le_u32(&corrupt, corrupt.len() - 6).unwrap() as usize;
        corrupt[cd] = 0;
        fs::write(&archive, corrupt).unwrap();
        assert!(extract_sqlite_zip_safe(&archive, tmp.path()).is_err());
        assert!(!tmp.path().join("sqlite3").exists());
    }

    fn build_test_tar_zst(dest: &Path, entry_name: &str, payload: &[u8]) -> String {
        let out = File::create(dest).unwrap();
        let encoder = zstd::stream::write::Encoder::new(out, 3).unwrap();
        let mut tar_builder = tar::Builder::new(encoder);
        let mut header = tar::Header::new_gnu();
        header.set_size(payload.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        tar_builder
            .append_data(&mut header, entry_name, payload)
            .unwrap();
        let encoder = tar_builder.into_inner().unwrap();
        encoder.finish().unwrap();
        compute_sha256_file(dest).unwrap()
    }

    #[tokio::test]
    async fn fails_closed_when_checksum_missing_before_executing_binary() {
        let tmp = tempfile::tempdir().unwrap();
        let bw_home = tmp.path().join("bw_home");
        let pg19 = resolve_spec("postgres@19").unwrap();
        let mirror = MirrorConfig::default();

        // A bundle that would create a side-effect file if executed.
        let marker = tmp.path().join("should_never_run");
        let bundle = tmp.path().join("unverified.tar.zst");
        let script = format!(
            "#!/bin/sh\ntouch '{}'\necho 'postgres 19.0'\n",
            marker.display()
        );
        let _sha = build_test_tar_zst(&bundle, "bin/postgres", script.as_bytes());

        let err = install_engine(
            &bw_home,
            pg19,
            &mirror,
            &InstallOptions {
                bundle_path: Some(bundle),
                expected_sha256: None,
                allow_unverified: false,
                force: false,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            EngineError::PolicyDenied { action, .. } if action == "release_trust"
        ));
        assert!(!marker.exists(), "unverified binary must NEVER be executed");
    }

    #[tokio::test]
    async fn offline_bundle_enforces_sha256_and_exact_build_version_check() {
        let tmp = tempfile::tempdir().unwrap();
        let bw_home = tmp.path().join("bw_home");
        let pg19 = resolve_spec("postgres@19").unwrap();
        let mirror = MirrorConfig::default();

        let good_bundle = tmp.path().join("pg19-good.tar.zst");
        let good_sha = build_test_tar_zst(
            &good_bundle,
            "bin/postgres",
            b"#!/bin/sh\necho 'postgres (PostgreSQL) 19.0'\n",
        );

        // Tampered SHA-256 rejected before cache touch (even in local unverified-manifest mode).
        let bad = install_engine(
            &bw_home,
            pg19,
            &mirror,
            &InstallOptions {
                bundle_path: Some(good_bundle.clone()),
                expected_sha256: Some("0".repeat(64)),
                allow_unverified: true,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(bad, EngineError::ChecksumMismatch { .. }));
        assert!(!engine_cache_dir(&bw_home, pg19).exists());

        // Trailing compiler version ("17.7 built with gcc 19.1") ignored cleanly.
        let compiler_bundle = tmp.path().join("pg17-gcc19.tar.zst");
        let compiler_sha = build_test_tar_zst(
            &compiler_bundle,
            "bin/postgres",
            b"#!/bin/sh\necho 'postgres (PostgreSQL) 17.7 built with gcc 19.1'\n",
        );
        let mismatch = install_engine(
            &bw_home,
            pg19,
            &mirror,
            &InstallOptions {
                bundle_path: Some(compiler_bundle),
                expected_sha256: Some(compiler_sha),
                allow_unverified: true,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(mismatch, EngineError::VersionMismatch { .. }),
            "unexpected installer error: {mismatch:?}"
        );
        assert!(!engine_cache_dir(&bw_home, pg19).exists());

        // Sibling patch release (19.9 when 19.1 is pinned) MUST be rejected by ExactBuild.
        let sibling_bundle = tmp.path().join("pg19-9.tar.zst");
        let sibling_sha = build_test_tar_zst(
            &sibling_bundle,
            "bin/postgres",
            b"#!/bin/sh\necho 'postgres (PostgreSQL) 19.9'\n",
        );
        let sibling_err = install_engine(
            &bw_home,
            pg19,
            &mirror,
            &InstallOptions {
                bundle_path: Some(sibling_bundle),
                expected_sha256: Some(sibling_sha),
                allow_unverified: true,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(sibling_err, EngineError::VersionMismatch { .. }),
            "unexpected sibling-version installer error: {sibling_err:?}"
        );
        assert!(!engine_cache_dir(&bw_home, pg19).exists());

        // Valid SHA-256 + exact pinned version succeeds and caches.
        let installed = install_engine(
            &bw_home,
            pg19,
            &mirror,
            &InstallOptions {
                bundle_path: Some(good_bundle),
                expected_sha256: Some(good_sha.clone()),
                allow_unverified: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(!installed.from_cache);
        assert_eq!(installed.receipt.sha256, good_sha);

        let cached = install_engine(
            &bw_home,
            pg19,
            &mirror,
            &InstallOptions {
                allow_unverified: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(cached.from_cache);
    }

    #[tokio::test]
    async fn ed25519_detached_signature_and_cyclonedx_sbom_fail_closed_before_unpack() {
        let tmp = tempfile::tempdir().unwrap();
        let bw_home = tmp.path().join("bw_home");
        let pg19 = resolve_spec("postgres@19").unwrap();
        let mirror = MirrorConfig::default();

        let bundle = tmp.path().join("pg19-signed.tar.zst");
        let sha = build_test_tar_zst(
            &bundle,
            "bin/postgres",
            b"#!/bin/sh\necho 'postgres (PostgreSQL) 19.0'\n",
        );

        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let (sig_hex, pub_hex) = sign_bundle_digest_ed25519(pkcs8.as_ref(), &sha).unwrap();

        let sbom = generate_bundle_sbom(pg19, PlatformTarget::current().unwrap(), &sha);
        let sbom_path = tmp.path().join("pg19.cdx.json");
        fs::write(&sbom_path, serde_json::to_string_pretty(&sbom).unwrap()).unwrap();

        // Tampered signature must fail closed before unpacking.
        let bad_sig = install_engine(
            &bw_home,
            pg19,
            &mirror,
            &InstallOptions {
                bundle_path: Some(bundle.clone()),
                expected_sha256: Some(sha.clone()),
                signature_hex: Some("00".repeat(64)),
                public_key_hex: Some(pub_hex.clone()),
                sbom_path: Some(sbom_path.clone()),
                allow_unverified: true,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(
            bad_sig,
            EngineError::SignatureVerificationFailed { .. }
        ));
        assert!(!engine_cache_dir(&bw_home, pg19).exists());

        // Valid Ed25519 signature + matching CycloneDX 1.5 SBOM succeeds.
        let ok = install_engine(
            &bw_home,
            pg19,
            &mirror,
            &InstallOptions {
                bundle_path: Some(bundle),
                expected_sha256: Some(sha),
                signature_hex: Some(sig_hex),
                public_key_hex: Some(pub_hex),
                sbom_path: Some(sbom_path),
                allow_unverified: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(ok.receipt.signature_verified);
        assert!(ok.receipt.sbom_verified);
    }
}

#[cfg(test)]
mod signed_sqlite_receipt_tests {
    use super::*;
    #[test]
    fn signed_archive_receipts_do_not_require_legacy_official_zip_sha3_field() {
        let home = tempfile::tempdir().unwrap();
        let release = crate::catalog::resolve_spec("sqlite@3.55").unwrap();
        let root = engine_cache_dir(home.path(), release);
        fs::create_dir_all(root.join("bin")).unwrap();
        // This tests receipt parsing only; the marker is never a runtime or executed.
        fs::write(root.join("bin/sqlite3"), b"receipt-presence-marker").unwrap();
        let mut receipt = serde_json::json!({"engine":"sqlite","version":release.version,"full_version":release.full_version,"platform":PlatformTarget::current().unwrap(),"mode":release.mode(),"source":"receipt-model-test","sha256":"a".repeat(64),"sha3_256":null,"verified_binary_version":"not executed by receipt model test","signature_verified":true,"sbom_verified":true,"direct_download":false,"installed_at":Utc::now()});
        fs::write(
            root.join(RECEIPT_FILE),
            serde_json::to_vec(&receipt).unwrap(),
        )
        .unwrap();
        assert!(read_receipt(home.path(), release).is_some());
        receipt["sbom_verified"] = serde_json::json!(false);
        fs::write(
            root.join(RECEIPT_FILE),
            serde_json::to_vec(&receipt).unwrap(),
        )
        .unwrap();
        assert!(read_receipt(home.path(), release).is_none());
        receipt["sha3_256"] = serde_json::json!("legacy-official-archive-digest");
        fs::write(
            root.join(RECEIPT_FILE),
            serde_json::to_vec(&receipt).unwrap(),
        )
        .unwrap();
        assert!(read_receipt(home.path(), release).is_some());
        fs::remove_file(root.join("bin/sqlite3")).unwrap();
        assert!(read_receipt(home.path(), release).is_none());
    }
}
