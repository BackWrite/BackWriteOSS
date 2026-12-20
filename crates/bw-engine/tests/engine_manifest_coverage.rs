// SPDX-License-Identifier: Apache-2.0

//! Ensures the repository's signed release manifest covers every catalogued
//! engine and version with an authenticated SBOM digest.

use bw_engine::catalog::{list_catalog, PlatformTarget};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

#[test]
fn signed_manifest_covers_every_catalog_engine_and_version() {
    let release_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../release/engines");
    if !release_dir.join("manifest.json").exists()
        || PlatformTarget::current().ok() != Some(PlatformTarget::LinuxX86_64)
    {
        // Standalone OSS checkouts and non-x86_64 runners do not vendor the parent monorepo's signed engine mirror.
        return;
    }
    let manifest_bytes =
        fs::read(release_dir.join("manifest.json")).expect("read release manifest");
    let signature_bytes =
        fs::read(release_dir.join("manifest.json.sig")).expect("read release manifest signature");
    let manifest = bw_trust::Manifest::verify_bytes(
        &manifest_bytes,
        &signature_bytes,
        &bw_trust::KeySet::pinned().expect("pinned release key"),
    )
    .expect("release manifest signature verifies with the pinned key");

    assert_eq!(
        PlatformTarget::current().unwrap(),
        PlatformTarget::LinuxX86_64
    );
    for release in list_catalog() {
        let entry = manifest
            .find(release.engine.as_str(), release.version, "linux-x64")
            .unwrap_or_else(|error| panic!("signed manifest missing {}\n{error}", release.spec()));
        assert_eq!(
            entry.full_version,
            release.full_version,
            "manifest version mismatch for {}",
            release.spec()
        );
        assert_eq!(entry.platform, "linux-x64");
        assert!(entry.size > 0);
        assert_eq!(entry.sha256.len(), 64);
        assert!(
            entry
                .url
                .as_deref()
                .is_some_and(|url| url.starts_with("https://")),
            "manifest URL for {} must use HTTPS",
            release.spec()
        );
        let expected_binary = if release.engine == bw_engine::catalog::EngineKind::Clickhouse {
            "bin/clickhouse"
        } else {
            ""
        };
        let expected_binary = if expected_binary.is_empty() {
            format!("bin/{}", release.engine.version_binary())
        } else {
            expected_binary.to_string()
        };
        assert_eq!(
            entry.binary_relpath.as_deref(),
            Some(expected_binary.as_str()),
            "binary_relpath mismatch for {}",
            release.spec()
        );
        let sbom_path = release_dir.join(format!("{}.cdx.json", entry.filename));
        let sbom = fs::read(&sbom_path)
            .unwrap_or_else(|error| panic!("read SBOM {}: {error}", sbom_path.display()));
        let sbom_sha = hex::encode(Sha256::digest(&sbom));
        assert_eq!(
            entry.sbom_sha256.as_deref(),
            Some(sbom_sha.as_str()),
            "SBOM digest mismatch for {}",
            release.spec()
        );
    }
}
