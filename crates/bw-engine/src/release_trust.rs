// SPDX-License-Identifier: Apache-2.0
//! Mandatory vendor provenance for downloaded/offline runtime artifacts, independent of caller-supplied public keys.
use crate::{
    catalog::{EngineRelease, MirrorConfig, PlatformStatus, PlatformTarget},
    error::{EngineError, EngineResult},
    installer::{BundleSbom, InstallOptions},
};
use futures::StreamExt;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::Duration;

const MANIFEST_MAX_BYTES: usize = 16 * 1024 * 1024;
const SIGNATURE_MAX_BYTES: usize = 4096;

fn denied(error: impl std::fmt::Display) -> EngineError {
    EngineError::PolicyDenied {
        action: "release_trust".into(),
        reason: error.to_string(),
    }
}

fn format_missing_artifact(
    manifest: &bw_trust::Manifest,
    manifest_source: &str,
    release: &EngineRelease,
    platform: PlatformTarget,
    status: PlatformStatus,
) -> String {
    let found = manifest.available_platforms(release.engine.as_str(), release.version);
    let found_list = if found.is_empty() {
        "none".to_string()
    } else {
        found.join(", ")
    };
    let expected_filename = format!(
        "{}-{}-{}.tar.zst",
        release.engine.as_str(),
        release.full_version,
        platform.slug()
    );
    format!(
        "artifact missing: {}@{} (status: {}; missing: {}; found: [{}]; expected: {}; manifest: {})",
        release.engine.as_str(),
        release.version,
        status.as_str(),
        platform.slug(),
        found_list,
        expected_filename,
        manifest_source,
    )
}

fn find_artifact(
    manifest: &bw_trust::Manifest,
    manifest_source: &str,
    release: &EngineRelease,
    platform: PlatformTarget,
) -> EngineResult<bw_trust::Artifact> {
    let status = release.engine.platform_status(platform);
    let artifact = manifest
        .find(release.engine.as_str(), release.version, platform.slug())
        .map_err(|_| {
            denied(format_missing_artifact(
                manifest,
                manifest_source,
                release,
                platform,
                status,
            ))
        })?;
    if artifact.full_version != release.full_version {
        return Err(denied(format!(
            "authenticated manifest ({manifest_source}) reports {} for {}@{} ({}), expected {}",
            artifact.full_version,
            release.engine.as_str(),
            release.version,
            platform.slug(),
            release.full_version
        )));
    }
    if artifact.sbom_sha256.is_none() {
        return Err(denied(format!(
            "production runtime artifact {}@{} ({}) has no signed SBOM digest in {manifest_source}",
            release.engine.as_str(),
            release.version,
            platform.slug()
        )));
    }
    Ok(artifact.clone())
}

fn validate_artifact_url(raw: &str) -> EngineResult<()> {
    let parsed = url::Url::parse(raw).map_err(|_| denied("manifest artifact URL is invalid"))?;
    let local = parsed
        .host_str()
        .is_some_and(|host| matches!(host, "127.0.0.1" | "localhost" | "::1"));
    if parsed.scheme() == "https" || (parsed.scheme() == "http" && local) {
        return Ok(());
    }
    Err(denied(
        "manifest artifact URL must use https:// (or http:// loopback for local tests)",
    ))
}

/// Returns the authenticated archive URL from the manifest entry, falling back
/// to the configured mirror base URL plus the pinned filename.
pub(crate) fn archive_url(
    mirror: &MirrorConfig,
    artifact: &bw_trust::Artifact,
) -> EngineResult<String> {
    let url = artifact.url.clone().unwrap_or_else(|| {
        format!(
            "{}/{}",
            mirror.base_url().trim_end_matches('/'),
            artifact.filename
        )
    });
    validate_artifact_url(&url)?;
    Ok(url)
}

/// Returns the authenticated SBOM URL from the manifest entry, falling back to
/// the configured release host with a `.cdx.json` suffix.
pub(crate) fn sbom_url(
    mirror: &MirrorConfig,
    artifact: &bw_trust::Artifact,
) -> EngineResult<String> {
    let url = match &artifact.sbom_url {
        Some(url) => url.clone(),
        None => format!(
            "{}/{}.cdx.json",
            mirror.base_url().trim_end_matches('/'),
            artifact.filename
        ),
    };
    validate_artifact_url(&url)?;
    Ok(url)
}

fn local_manifest_path(home: &Path, opts: &InstallOptions) -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("BW_ENGINE_MANIFEST").map(PathBuf::from) {
        return Some(path);
    }
    opts.bundle_path.as_ref().map(|bundle| {
        bundle
            .parent()
            .map(|dir| dir.join("manifest.json"))
            .unwrap_or_else(|| home.join("engines").join("manifest.json"))
    })
}

/// Verifies an explicit local manifest (`BW_ENGINE_MANIFEST` or next to `--bundle`).
pub(crate) fn artifact(
    home: &Path,
    release: &EngineRelease,
    opts: &InstallOptions,
) -> EngineResult<Option<bw_trust::Artifact>> {
    if opts.allow_unverified {
        return Ok(None);
    }
    let manifest = local_manifest_path(home, opts).ok_or_else(|| {
        denied(
            "no local manifest override is set; online installs fetch the signed release manifest in memory",
        )
    })?;
    let signature = manifest.with_file_name(format!(
        "{}.sig",
        manifest
            .file_name()
            .and_then(|v| v.to_str())
            .unwrap_or("manifest.json")
    ));
    require_release_file(&manifest, "signed engine manifest")?;
    require_release_file(&signature, "detached manifest signature")?;
    let verified = bw_trust::Manifest::verify_file(
        &manifest,
        &signature,
        &bw_trust::KeySet::pinned().map_err(denied)?,
    )
    .map_err(denied)?;
    let platform = PlatformTarget::current()?;
    Ok(Some(find_artifact(
        &verified,
        &manifest.display().to_string(),
        release,
        platform,
    )?))
}

async fn fetch_bounded(url: &str, maximum: usize) -> EngineResult<Vec<u8>> {
    let client = reqwest::Client::builder()
        .user_agent("backwrite-engine/0.1")
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(45))
        .build()
        .map_err(|e| EngineError::Network {
            url: url.to_string(),
            detail: e.to_string(),
        })?;
    let response = client
        .get(url)
        .header("Cache-Control", "no-store")
        .header("Pragma", "no-cache")
        .send()
        .await
        .map_err(|e| EngineError::Network {
            url: url.to_string(),
            detail: e.to_string(),
        })?;
    if !response.status().is_success() {
        return Err(EngineError::Network {
            url: url.to_string(),
            detail: format!("HTTP {}", response.status()),
        });
    }
    let mut stream = response.bytes_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| EngineError::Network {
            url: url.to_string(),
            detail: e.to_string(),
        })?;
        if bytes.len().saturating_add(chunk.len()) > maximum {
            return Err(EngineError::PolicyDenied {
                action: "release_trust".into(),
                reason: format!("release metadata exceeds size bound: {url}"),
            });
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

/// Fetches `manifest.json` and `manifest.json.sig` over HTTPS in memory and
/// verifies the detached Ed25519 signature with the pinned vendor key set.
pub(crate) async fn fetch_verified_manifest(
    base_url: &str,
    keys: &bw_trust::KeySet,
) -> EngineResult<bw_trust::Manifest> {
    if keys.is_empty() {
        return Err(denied("no embedded release verification key is pinned"));
    }
    let manifest_url = format!("{}/manifest.json", base_url.trim_end_matches('/'));
    let signature_url = format!("{manifest_url}.sig");
    let manifest_bytes = fetch_bounded(&manifest_url, MANIFEST_MAX_BYTES).await?;
    let signature_bytes = fetch_bounded(&signature_url, SIGNATURE_MAX_BYTES).await?;
    bw_trust::Manifest::verify_bytes(&manifest_bytes, &signature_bytes, keys).map_err(denied)
}

#[cfg(test)]
async fn live_artifact_with_keys(
    mirror: &MirrorConfig,
    release: &EngineRelease,
    keys: &bw_trust::KeySet,
) -> EngineResult<bw_trust::Artifact> {
    if keys.is_empty() {
        return Err(denied(
            "no embedded release verification key is pinned; refusing online install",
        ));
    }
    let manifest_source = format!("{}/manifest.json", mirror.base_url().trim_end_matches('/'));
    let manifest = fetch_verified_manifest(mirror.base_url(), keys).await?;
    let platform = PlatformTarget::current()?;
    find_artifact(&manifest, &manifest_source, release, platform)
}

/// Resolves the exact artifact from the live signed manifest fetched from the
/// configured release host, respecting the single-source-of-truth [`PlatformStatus`] matrix:
/// - `Ga`: hard-fails closed if the artifact is missing from the signed manifest.
/// - `UpstreamVerified`: uses the signed mirror artifact when present; otherwise returns
///   `Ok(None)` so the installer uses checksum-verified official upstream downloads.
/// - `Pending` / `Unsupported`: hard-fails with an actionable status & platform diagnostic.
pub(crate) async fn live_artifact_for_platform(
    mirror: &MirrorConfig,
    release: &EngineRelease,
    platform: PlatformTarget,
) -> EngineResult<Option<bw_trust::Artifact>> {
    let status = release.engine.platform_status(platform);
    if status == PlatformStatus::Unsupported {
        return Err(denied(format!(
            "{}@{} is unsupported on {} (no native upstream runtime binary for this OS)",
            release.engine.as_str(),
            release.version,
            platform.slug()
        )));
    }
    let keys = bw_trust::KeySet::pinned().map_err(denied)?;
    if keys.is_empty() {
        return Err(denied(
            "no embedded release verification key is pinned; refusing online install",
        ));
    }
    let manifest_source = format!("{}/manifest.json", mirror.base_url().trim_end_matches('/'));
    let manifest = fetch_verified_manifest(mirror.base_url(), &keys).await?;
    match find_artifact(&manifest, &manifest_source, release, platform) {
        Ok(artifact) => Ok(Some(artifact)),
        Err(err) => match status {
            PlatformStatus::UpstreamVerified => {
                tracing::info!(
                    engine = release.engine.as_str(),
                    version = release.version,
                    platform = platform.slug(),
                    "signed mirror does not yet publish this platform; falling back to checksum-verified official upstream"
                );
                Ok(None)
            }
            PlatformStatus::Ga | PlatformStatus::Pending | PlatformStatus::Unsupported => Err(err),
        },
    }
}

/// Resolves the exact artifact from the live signed manifest fetched from the
/// configured release host. Fails closed on missing keys, transport errors,
/// bad signatures, or a missing/unsupported release coordinate.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) async fn live_artifact(
    mirror: &MirrorConfig,
    release: &EngineRelease,
) -> EngineResult<bw_trust::Artifact> {
    let keys = bw_trust::KeySet::pinned().map_err(denied)?;
    live_artifact_with_keys(mirror, release, &keys).await
}

pub(crate) fn verify_archive(
    archive: &Path,
    artifact: &bw_trust::Artifact,
    explicit_sbom: Option<&Path>,
) -> EngineResult<()> {
    bw_trust::verify_archive(archive, artifact).map_err(denied)?;
    let sbom = explicit_sbom
        .map(Path::to_path_buf)
        .unwrap_or_else(|| archive.with_file_name(format!("{}.cdx.json", artifact.filename)));
    let bytes = bw_trust::read_bounded(&sbom, 8 * 1024 * 1024).map_err(denied)?;
    if artifact.sbom_sha256.as_deref() != Some(hex::encode(Sha256::digest(&bytes)).as_str()) {
        return Err(denied(
            "SBOM SHA-256 differs from the authenticated release manifest",
        ));
    }
    let document: BundleSbom = serde_json::from_slice(&bytes).map_err(denied)?;
    if document.bom_format != "CycloneDX"
        || document.component_name != format!("{}@{}", artifact.engine, artifact.channel)
        || document.component_version != artifact.full_version
        || document.platform != artifact.platform
        || document.sha256 != artifact.sha256
    {
        return Err(denied(
            "SBOM component, platform, version or archive digest mismatch",
        ));
    }
    Ok(())
}

fn require_release_file(path: &Path, kind: &str) -> EngineResult<()> {
    match std::fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(()),
        Ok(_) => Err(denied(format!(
            "{kind} is not a regular file: {}",
            path.display()
        ))),
        Err(error) => Err(denied(format!(
            "cannot load {kind} at '{}': {error}. Set BW_ENGINE_MANIFEST or place manifest.json and manifest.json.sig next to --bundle. A trusted engine archive and its authenticated SBOM are required; no verification was bypassed",
            path.display()
        ))),
    }
}

#[cfg(test)]
mod release_resource_tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn missing_manifest_has_actionable_path_and_preserves_trust() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("manifest.json");
        let error = require_release_file(&path, "signed engine manifest")
            .unwrap_err()
            .to_string();
        assert!(error.contains("BW_ENGINE_MANIFEST"));
        assert!(error.contains("manifest.json.sig"));
        assert!(error.contains(&path.display().to_string()));
        assert!(!path.exists());
        assert!(require_release_file(dir.path(), "signed engine manifest").is_err());
        std::fs::write(&path, b"not a signed manifest").unwrap();
        assert!(require_release_file(&path, "signed engine manifest").is_ok());
        // Existence is not authentication: callers still run Manifest::verify_bytes.
    }

    fn fixture_manifest_and_sig() -> (Vec<u8>, Vec<u8>, bw_trust::KeySet) {
        let platform = PlatformTarget::current().unwrap().slug();
        let filename = format!("postgres-19.0-{platform}.tar.zst");
        let manifest_bytes = serde_json::to_vec(&serde_json::json!({
            "schema_version": 1,
            "artifacts": [{
                "engine": "postgres",
                "channel": "19",
                "full_version": "19.0",
                "platform": platform,
                "filename": filename,
                "sha256": "00".repeat(32),
                "size": 1,
                "upstream_url": "https://example.invalid/postgres",
                "sbom_sha256": "11".repeat(32),
                "url": format!("http://127.0.0.1:1/postgres-19.0-{platform}.tar.zst"),
                "sbom_url": format!("http://127.0.0.1:1/postgres-19.0-{platform}.tar.zst.cdx.json"),
                "binary_relpath": "bin/postgres"
            }]
        }))
        .unwrap();
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let key_id = "fixture".to_string();
        let keys = bw_trust::KeySet {
            keys: vec![bw_trust::PublicKey {
                key_id: key_id.clone(),
                ed25519_hex: hex::encode(keypair.public_key().as_ref()),
            }],
        };
        let signature = bw_trust::DetachedSignature {
            key_id,
            signature_hex: hex::encode(keypair.sign(&manifest_bytes)),
        };
        (
            manifest_bytes,
            serde_json::to_vec(&signature).unwrap(),
            keys,
        )
    }

    async fn serve_manifest_once(manifest: Vec<u8>, signature: Vec<u8>) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]);
                let first = request.lines().next().unwrap_or_default();
                let no_store = request
                    .to_ascii_lowercase()
                    .contains("cache-control: no-store");
                let (status, body) = if !no_store {
                    ("400 Bad Request", b"missing no-store".to_vec())
                } else if first.starts_with("GET /manifest.json.sig ") {
                    ("200 OK", signature.clone())
                } else if first.starts_with("GET /manifest.json ") {
                    ("200 OK", manifest.clone())
                } else {
                    ("404 Not Found", b"missing".to_vec())
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&body).await;
                let _ = stream.shutdown().await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn live_manifest_is_fetched_in_memory_with_no_store_and_verified() {
        let (manifest, signature, keys) = fixture_manifest_and_sig();
        let addr = serve_manifest_once(manifest.clone(), signature.clone()).await;
        let verified = fetch_verified_manifest(&format!("http://{addr}"), &keys)
            .await
            .expect("verified live manifest");
        let release = crate::catalog::resolve_spec("postgres@19").unwrap();
        let artifact = find_artifact(
            &verified,
            "test-manifest.json",
            release,
            PlatformTarget::current().unwrap(),
        )
        .unwrap();
        let platform = PlatformTarget::current().unwrap().slug();
        assert_eq!(artifact.engine, "postgres");
        assert_eq!(artifact.full_version, "19.0");
        assert_eq!(
            archive_url(&MirrorConfig::default(), &artifact).unwrap(),
            format!("http://127.0.0.1:1/postgres-19.0-{platform}.tar.zst")
        );
        assert_eq!(
            sbom_url(&MirrorConfig::default(), &artifact).unwrap(),
            format!("http://127.0.0.1:1/postgres-19.0-{platform}.tar.zst.cdx.json")
        );
        assert_eq!(artifact.binary_relpath.as_deref(), Some("bin/postgres"));
    }

    #[tokio::test]
    async fn live_manifest_rejects_tampered_bytes_and_unknown_keys() {
        let (manifest, signature, keys) = fixture_manifest_and_sig();
        let mut tampered = manifest.clone();
        tampered[0] = b'{';
        let addr = serve_manifest_once(b"tampered manifest".to_vec(), signature).await;
        let error = fetch_verified_manifest(&format!("http://{addr}"), &keys)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("signature"));
        let empty = bw_trust::KeySet { keys: vec![] };
        assert!(fetch_verified_manifest(&format!("http://{addr}"), &empty)
            .await
            .is_err());
        let _ = manifest;
    }

    #[tokio::test]
    async fn live_artifact_rejects_empty_keyset_before_network_and_resolves_verified_manifest() {
        let release = crate::catalog::resolve_spec("postgres@19").unwrap();
        let mirror = MirrorConfig::default();
        let empty = bw_trust::KeySet { keys: vec![] };
        let error = live_artifact_with_keys(&mirror, release, &empty)
            .await
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("no embedded release verification key"));

        let (manifest, signature, keys) = fixture_manifest_and_sig();
        let addr = serve_manifest_once(manifest, signature).await;
        let mirror = MirrorConfig::new(format!("http://{addr}"), true).unwrap();
        let artifact = live_artifact_with_keys(&mirror, release, &keys)
            .await
            .expect("verified live artifact");
        let expected_filename = format!(
            "postgres-19.0-{}.tar.zst",
            PlatformTarget::current().unwrap().slug()
        );
        assert_eq!(artifact.filename, expected_filename);
        let expected_sbom = "11".repeat(32);
        assert_eq!(
            artifact.sbom_sha256.as_deref(),
            Some(expected_sbom.as_str())
        );
    }

    #[test]
    fn manifest_artifact_urls_reject_insecure_schemes() {
        let artifact = bw_trust::Artifact {
            engine: "postgres".into(),
            channel: "19".into(),
            full_version: "19.0".into(),
            platform: "linux-x64".into(),
            filename: "postgres-19.0-linux-x64.tar.zst".into(),
            sha256: "00".repeat(32),
            size: 1,
            upstream_url: "https://example.invalid/postgres".into(),
            sbom_sha256: Some("11".repeat(32)),
            url: Some("http://example.invalid/postgres.tar.zst".into()),
            sbom_url: None,
            binary_relpath: None,
            status: None,
        };
        let mirror = MirrorConfig::default();
        assert!(archive_url(&mirror, &artifact).is_err());
        let sbom = bw_trust::Artifact {
            url: None,
            sbom_url: Some("ftp://example.invalid/postgres.cdx.json".into()),
            ..artifact
        };
        assert!(sbom_url(&mirror, &sbom).is_err());
        let fallback = bw_trust::Artifact {
            sbom_url: None,
            ..sbom
        };
        assert_eq!(
            sbom_url(&mirror, &fallback).unwrap(),
            "https://releases.backwrite.dev/engines/postgres-19.0-linux-x64.tar.zst.cdx.json"
        );
    }
}
