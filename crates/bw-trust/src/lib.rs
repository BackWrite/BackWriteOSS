// SPDX-License-Identifier: Apache-2.0
//! Runtime-only pinned Ed25519 verification. Signing belongs exclusively to release tooling.
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufReader, Read},
    path::Path,
    sync::OnceLock,
};

#[derive(Debug, thiserror::Error)]
pub enum TrustError {
    #[error("trust verification failed: {0}")]
    Invalid(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}
pub type Result<T> = std::result::Result<T, TrustError>;
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicKey {
    pub key_id: String,
    pub ed25519_hex: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeySet {
    pub keys: Vec<PublicKey>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetachedSignature {
    pub key_id: String,
    pub signature_hex: String,
}

impl KeySet {
    pub fn pinned() -> Result<Self> {
        let keys: Self = serde_json::from_str(include_str!("../release-public.json"))?;
        keys.validate()?;
        Ok(keys)
    }
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
    pub fn validate(&self) -> Result<()> {
        let mut ids = std::collections::HashSet::new();
        for key in &self.keys {
            if key.key_id.is_empty() || !ids.insert(&key.key_id) {
                return Err(TrustError::Invalid("empty/duplicate key ID".into()));
            }
            let bytes = hex::decode(&key.ed25519_hex)
                .map_err(|_| TrustError::Invalid("invalid public key encoding".into()))?;
            let raw: [u8; 32] = bytes
                .try_into()
                .map_err(|_| TrustError::Invalid("public key must contain 32 bytes".into()))?;
            VerifyingKey::from_bytes(&raw)
                .map_err(|_| TrustError::Invalid("invalid public key".into()))?;
        }
        Ok(())
    }
    pub fn verify(&self, bytes: &[u8], signature: &DetachedSignature) -> Result<()> {
        self.validate()?;
        let key = self
            .keys
            .iter()
            .find(|key| key.key_id == signature.key_id)
            .ok_or_else(|| {
                TrustError::Invalid(format!(
                    "untrusted signing key '{}'; rebuild with vendor-approved public keyset",
                    signature.key_id
                ))
            })?;
        let raw: [u8; 32] = hex::decode(&key.ed25519_hex)
            .map_err(|_| TrustError::Invalid("invalid public key".into()))?
            .try_into()
            .map_err(|_| TrustError::Invalid("invalid public key size".into()))?;
        let signature_bytes = hex::decode(&signature.signature_hex)
            .map_err(|_| TrustError::Invalid("invalid signature encoding".into()))?;
        let sig = Signature::from_slice(&signature_bytes)
            .map_err(|_| TrustError::Invalid("invalid signature size".into()))?;
        VerifyingKey::from_bytes(&raw)
            .map_err(|_| TrustError::Invalid("invalid public key".into()))?
            .verify_strict(bytes, &sig)
            .map_err(|_| TrustError::Invalid("Ed25519 signature mismatch".into()))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub engine: String,
    pub channel: String,
    pub full_version: String,
    pub platform: String,
    pub filename: String,
    pub sha256: String,
    pub size: u64,
    pub upstream_url: String,
    pub sbom_sha256: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub sbom_url: Option<String>,
    #[serde(default)]
    pub binary_relpath: Option<String>,
    /// Platform release status (`"ga"`, `"upstream_verified"`, `"pending"`, `"unsupported"`).
    /// Omitted in schema v1 manifests implies `"ga"`.
    #[serde(default)]
    pub status: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: u32,
    pub artifacts: Vec<Artifact>,
}
impl Manifest {
    /// Verifies detached Ed25519 signature over exact manifest bytes in memory.
    pub fn verify_bytes(
        manifest_bytes: &[u8],
        signature_bytes: &[u8],
        keys: &KeySet,
    ) -> Result<Self> {
        if manifest_bytes.len() > 16 * 1024 * 1024 {
            return Err(TrustError::Invalid(
                "manifest document exceeds size bound".into(),
            ));
        }
        if signature_bytes.len() > 4096 {
            return Err(TrustError::Invalid(
                "detached signature exceeds size bound".into(),
            ));
        }
        let detached: DetachedSignature = serde_json::from_slice(signature_bytes)?;
        keys.verify(manifest_bytes, &detached)?;
        let value: Self = serde_json::from_slice(manifest_bytes)?;
        value.validate()?;
        Ok(value)
    }
    pub fn verify_file(manifest: &Path, signature: &Path, keys: &KeySet) -> Result<Self> {
        let raw = read_bounded(manifest, 16 * 1024 * 1024)?;
        let signature = read_bounded(signature, 4096)?;
        Self::verify_bytes(&raw, &signature, keys)
    }
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != 1 {
            return Err(TrustError::Invalid("unsupported manifest schema".into()));
        }
        let mut artifacts = std::collections::HashSet::new();
        for entry in &self.artifacts {
            if !artifacts.insert((&entry.engine, &entry.channel, &entry.platform))
                || entry.full_version.is_empty()
                || entry.sha256.len() != 64
                || !entry
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                || entry.size == 0
                || entry.filename.is_empty()
                || Path::new(&entry.filename)
                    .file_name()
                    .and_then(|s| s.to_str())
                    != Some(&entry.filename)
                || entry.filename.contains('/')
                || entry.filename.contains('\\')
            {
                return Err(TrustError::Invalid(
                    "duplicate, incomplete, or unsafe artifact metadata".into(),
                ));
            }
        }
        Ok(())
    }
    /// Lists all platform slugs present in this manifest for `(engine, channel)`.
    pub fn available_platforms(&self, engine: &str, channel: &str) -> Vec<&str> {
        self.artifacts
            .iter()
            .filter(|a| a.engine == engine && a.channel == channel)
            .map(|a| a.platform.as_str())
            .collect()
    }

    pub fn find(&self, engine: &str, channel: &str, platform: &str) -> Result<&Artifact> {
        self.artifacts
            .iter()
            .find(|a| a.engine == engine && a.channel == channel && a.platform == platform)
            .ok_or_else(|| {
                let found = self.available_platforms(engine, channel);
                let found_list = if found.is_empty() {
                    "none".to_string()
                } else {
                    found.join(", ")
                };
                TrustError::Invalid(format!(
                    "artifact missing: {engine}@{channel} (missing: {platform}; found in manifest: [{found_list}])"
                ))
            })
    }

    /// Validates this manifest against the single-source-of-truth [`PlatformMatrix`].
    ///
    /// When `platform_filter` is `Some(slug)`, only entries for that host platform are checked
    /// (ideal for local dev); when `None`, every `ga` entry in the full matrix is enforced.
    pub fn verify_against_matrix(
        &self,
        matrix: &PlatformMatrix,
        platform_filter: Option<&str>,
    ) -> MatrixVerificationReport {
        let mut report = MatrixVerificationReport::default();
        for (engine, entry) in &matrix.engines {
            for channel in &entry.channels {
                for (platform, &status) in &entry.platforms {
                    if let Some(filter) = platform_filter {
                        if platform != filter {
                            continue;
                        }
                    }
                    match status {
                        PlatformStatus::Ga => match self.find(engine, channel, platform) {
                            Ok(artifact) if artifact.sbom_sha256.is_some() => {
                                report
                                    .verified_ga
                                    .push(format!("{engine}@{channel} ({platform})"));
                            }
                            Ok(_) => {
                                report.failures.push(format!(
                                    "{engine}@{channel} ({platform}): GA artifact missing signed sbom_sha256"
                                ));
                            }
                            Err(err) => {
                                report.failures.push(err.to_string());
                            }
                        },
                        PlatformStatus::UpstreamVerified
                        | PlatformStatus::Pending
                        | PlatformStatus::Unsupported => {
                            if self.find(engine, channel, platform).is_ok() {
                                report.verified_ga.push(format!(
                                    "{engine}@{channel} ({platform}) [mirror-override]"
                                ));
                            } else {
                                report.skipped.push(format!(
                                    "{engine}@{channel} ({platform}) [status={}]",
                                    status.as_str()
                                ));
                            }
                        }
                    }
                }
            }
        }
        report
    }
}

/// Release support status for an `(engine, platform)` coordinate in `platform-matrix.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlatformStatus {
    /// Published and Ed25519-signed in Backwrite's release manifest. Hard-fails `release_trust` if missing.
    Ga,
    /// Uses signed Backwrite mirror if present; otherwise downloads from official upstream with checksum verification.
    UpstreamVerified,
    /// Planned target not yet published; skipped with notice in `release_trust` matrix checks.
    Pending,
    /// Upstream does not ship a native runtime binary for this OS/architecture.
    Unsupported,
}

impl PlatformStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ga => "ga",
            Self::UpstreamVerified => "upstream_verified",
            Self::Pending => "pending",
            Self::Unsupported => "unsupported",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngineMatrixEntry {
    pub channels: Vec<String>,
    pub platforms: BTreeMap<String, PlatformStatus>,
}

/// Single-source-of-truth platform release matrix (`crates/bw-trust/platform-matrix.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformMatrix {
    pub schema_version: u32,
    pub platforms: Vec<String>,
    pub engines: BTreeMap<String, EngineMatrixEntry>,
}

impl PlatformMatrix {
    /// Returns the embedded single-source-of-truth platform matrix.
    pub fn embedded() -> &'static Self {
        static MATRIX: OnceLock<PlatformMatrix> = OnceLock::new();
        MATRIX.get_or_init(|| {
            serde_json::from_str(include_str!("../platform-matrix.json"))
                .expect("embedded crates/bw-trust/platform-matrix.json must be valid JSON")
        })
    }

    /// Loads and validates a platform matrix file from disk.
    pub fn from_file(path: &Path) -> Result<Self> {
        let bytes = read_bounded(path, 2 * 1024 * 1024)?;
        let matrix: Self = serde_json::from_slice(&bytes)?;
        if matrix.schema_version != 1 {
            return Err(TrustError::Invalid(format!(
                "unsupported platform matrix schema_version {}",
                matrix.schema_version
            )));
        }
        Ok(matrix)
    }

    /// Looks up the declared [`PlatformStatus`] for `(engine, platform)`.
    /// Defaults to [`PlatformStatus::Pending`] if an entry is omitted.
    pub fn status(&self, engine: &str, platform: &str) -> PlatformStatus {
        self.engines
            .get(engine)
            .and_then(|entry| entry.platforms.get(platform).copied())
            .unwrap_or(PlatformStatus::Pending)
    }

    /// Lists all platforms declared for `engine` with status `Ga` or `UpstreamVerified`.
    pub fn runnable_platforms(&self, engine: &str) -> Vec<&str> {
        self.engines
            .get(engine)
            .map(|entry| {
                entry
                    .platforms
                    .iter()
                    .filter(|(_, status)| {
                        matches!(
                            status,
                            PlatformStatus::Ga | PlatformStatus::UpstreamVerified
                        )
                    })
                    .map(|(p, _)| p.as_str())
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Outcome of validating a signed [`Manifest`] against a [`PlatformMatrix`].
#[derive(Debug, Default, Clone)]
pub struct MatrixVerificationReport {
    pub verified_ga: Vec<String>,
    pub skipped: Vec<String>,
    pub failures: Vec<String>,
}

impl MatrixVerificationReport {
    pub fn is_ok(&self) -> bool {
        self.failures.is_empty()
    }
}
pub fn verify_archive(path: &Path, artifact: &Artifact) -> Result<()> {
    let file = File::open(path)?;
    if file.metadata()?.len() != artifact.size {
        return Err(TrustError::Invalid("bundle length mismatch".into()));
    }
    let mut input = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    if hex::encode(hasher.finalize()) != artifact.sha256 {
        return Err(TrustError::Invalid("bundle SHA-256 mismatch".into()));
    }
    Ok(())
}
pub fn read_bounded(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    let mut value = Vec::new();
    File::open(path)?
        .take(maximum as u64 + 1)
        .read_to_end(&mut value)?;
    if value.len() > maximum {
        return Err(TrustError::Invalid(
            "trust document exceeds size bound".into(),
        ));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    #[test]
    fn valid_signature_passes_but_tampering_and_key_substitution_fail() {
        let signer = SigningKey::from_bytes(&[17; 32]);
        let keys = KeySet {
            keys: vec![PublicKey {
                key_id: "fixture".into(),
                ed25519_hex: hex::encode(signer.verifying_key().to_bytes()),
            }],
        };
        let data = b"authenticated manifest bytes";
        let signature = DetachedSignature {
            key_id: "fixture".into(),
            signature_hex: hex::encode(signer.sign(data).to_bytes()),
        };
        assert!(keys.verify(data, &signature).is_ok());
        assert!(keys.verify(b"changed manifest bytes", &signature).is_err());
        let replacement = KeySet {
            keys: vec![PublicKey {
                key_id: "fixture".into(),
                ed25519_hex: hex::encode(
                    SigningKey::from_bytes(&[18; 32]).verifying_key().to_bytes(),
                ),
            }],
        };
        assert!(replacement.verify(data, &signature).is_err());
    }
    #[test]
    fn unknown_keys_and_incomplete_manifests_fail_closed() {
        let keys = KeySet { keys: vec![] };
        assert!(keys.is_empty());
        assert!(keys
            .verify(
                b"manifest",
                &DetachedSignature {
                    key_id: "unknown".into(),
                    signature_hex: "00".repeat(64)
                }
            )
            .is_err());
        let manifest = Manifest {
            schema_version: 1,
            artifacts: vec![Artifact {
                engine: "postgres".into(),
                channel: "19".into(),
                full_version: "19.1".into(),
                platform: "linux-x64".into(),
                filename: "../bad.tar.zst".into(),
                sha256: "00".repeat(32),
                size: 1,
                upstream_url: "https://example.invalid".into(),
                sbom_sha256: None,
                url: None,
                sbom_url: None,
                binary_relpath: None,
                status: None,
            }],
        };
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn embedded_matrix_enforces_ga_and_skips_non_ga_with_actionable_diagnostics() {
        let matrix = PlatformMatrix::embedded();
        assert_eq!(matrix.schema_version, 1);
        assert_eq!(matrix.platforms.len(), 6);
        assert_eq!(matrix.status("postgres", "linux-x64"), PlatformStatus::Ga);
        assert_eq!(
            matrix.status("postgres", "windows-x64"),
            PlatformStatus::UpstreamVerified
        );
        assert_eq!(
            matrix.status("valkey", "windows-x64"),
            PlatformStatus::Unsupported
        );

        let manifest = Manifest {
            schema_version: 1,
            artifacts: vec![Artifact {
                engine: "postgres".into(),
                channel: "19".into(),
                full_version: "19.0".into(),
                platform: "linux-x64".into(),
                filename: "postgres-19.0-linux-x64.tar.zst".into(),
                sha256: "00".repeat(32),
                size: 1,
                upstream_url: "https://example.invalid".into(),
                sbom_sha256: Some("11".repeat(32)),
                url: None,
                sbom_url: None,
                binary_relpath: None,
                status: Some("ga".into()),
            }],
        };
        let err = manifest
            .find("postgres", "19", "windows-x64")
            .unwrap_err()
            .to_string();
        assert!(err.contains("missing: windows-x64"), "{err}");
        assert!(err.contains("found in manifest: [linux-x64]"), "{err}");

        let win_report = manifest.verify_against_matrix(matrix, Some("windows-x64"));
        assert!(
            win_report.is_ok(),
            "windows-x64 has no GA entries yet: {:?}",
            win_report.failures
        );
        assert!(!win_report.skipped.is_empty());

        let linux_report = manifest.verify_against_matrix(matrix, Some("linux-x64"));
        assert!(!linux_report.is_ok());
        assert_eq!(linux_report.verified_ga.len(), 1);
    }
}
