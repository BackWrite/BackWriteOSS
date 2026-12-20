// SPDX-License-Identifier: Apache-2.0

//! Deterministic catalog checksum manifest generator (`cargo xtask gen-catalog`).
//!
//! Scans a directory of `.tar.zst` engine bundles, computes streaming SHA-256
//! digests, and emits a reproducible JSON manifest matching `bw-engine`'s catalog.

use anyhow::{bail, Result};
use bw_engine::catalog::{
    list_catalog, version_matches_channel, version_matches_exact, versions_for, EngineKind,
    MirrorConfig, PlatformTarget, RuntimeMode, DEFAULT_MIRROR_BASE,
};
use bw_engine::installer::compute_sha256_file;
use serde::Serialize;
use std::collections::HashSet;
use std::fs;
use std::path::Path;

#[derive(Debug, Serialize)]
struct ManifestArtifact {
    platform: PlatformTarget,
    filename: String,
    sha256: Option<String>,
}

#[derive(Debug, Serialize)]
struct ManifestEntry {
    spec: String,
    engine: String,
    version: String,
    full_version: String,
    artifacts: Vec<ManifestArtifact>,
}

/// Scans `bundles_dir` for matching `<engine>-<full_version>-<platform>.tar.zst`
/// files and outputs a deterministic SHA-256 manifest.
///
/// # Errors
/// Returns an error if a matching bundle cannot be hashed or output cannot be written.
pub fn run(bundles_dir: &Path, out: Option<&Path>) -> Result<()> {
    let mut entries = Vec::new();
    for release in list_catalog() {
        let mut artifacts = Vec::new();
        for target in PlatformTarget::ALL {
            let filename = format!(
                "{}-{}-{}.tar.zst",
                release.engine.as_str(),
                release.full_version,
                target.slug()
            );
            let candidate = bundles_dir.join(&filename);
            let sha256 = if candidate.exists() {
                Some(compute_sha256_file(&candidate)?)
            } else {
                None
            };
            artifacts.push(ManifestArtifact {
                platform: target,
                filename,
                sha256,
            });
        }
        entries.push(ManifestEntry {
            spec: release.spec(),
            engine: release.engine.as_str().to_string(),
            version: release.version.to_string(),
            full_version: release.full_version.to_string(),
            artifacts,
        });
    }

    let rendered = serde_json::to_string_pretty(&entries)?;
    match out {
        Some(path) => {
            fs::write(path, format!("{rendered}\n"))?;
            println!("xtask: wrote catalog manifest to {}", path.display());
        }
        None => println!("{rendered}"),
    }
    Ok(())
}

/// Audits all catalog structural invariants and digest validity.
///
/// When `require_digests` is `true` (used by release CI), fails with a non-zero
/// exit code if any daemon engine artifact has an unset (`None`) SHA-256 digest.
///
/// # Errors
/// Returns an error if any catalog invariant fails or a required digest is missing.
pub fn verify(require_digests: bool) -> Result<()> {
    let mirror = MirrorConfig::new(DEFAULT_MIRROR_BASE, false)?;
    let mut seen_channels = HashSet::new();
    let mut seen_full = HashSet::new();
    let mut daemon_artifacts_total = 0usize;
    let mut daemon_digests_populated = 0usize;
    let mut missing_specs = Vec::new();

    for kind in EngineKind::ALL {
        let entries = versions_for(kind);
        if entries.is_empty() {
            bail!("engine '{kind}' has zero catalog entries");
        }
        let defaults = entries.iter().filter(|e| e.is_default).count();
        if defaults != 1 {
            bail!("engine '{kind}' must have exactly 1 default entry (found {defaults})");
        }
        for entry in entries {
            let prefix = format!("{}.", entry.version);
            if !entry.full_version.starts_with(&prefix) {
                bail!(
                    "{}: full_version '{}' must start with '{}'",
                    entry.spec(),
                    entry.full_version,
                    prefix
                );
            }
            if !version_matches_channel(entry.full_version, entry.version)
                || !version_matches_exact(entry.full_version, entry.full_version)
            {
                bail!(
                    "{}: version matcher failed self-consistency on '{}'",
                    entry.spec(),
                    entry.full_version
                );
            }
            if !seen_channels.insert((entry.engine, entry.version)) {
                bail!("duplicate catalog channel '{}'", entry.spec());
            }
            if !seen_full.insert((entry.engine, entry.full_version)) {
                bail!(
                    "duplicate catalog full_version '{}@{}'",
                    entry.engine,
                    entry.full_version
                );
            }

            for target in PlatformTarget::ALL {
                let art = entry.artifact_for(target, &mirror);
                if let Some(digest) = art.sha256 {
                    if digest.len() != 64
                        || !digest
                            .chars()
                            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                    {
                        bail!(
                            "{} ({}): invalid SHA-256 digest '{}'",
                            entry.spec(),
                            target,
                            digest
                        );
                    }
                    if entry.mode() == RuntimeMode::Daemon {
                        daemon_digests_populated += 1;
                    }
                } else if entry.mode() == RuntimeMode::Daemon {
                    missing_specs.push(format!("{} ({target})", entry.spec()));
                }
                if entry.mode() == RuntimeMode::Daemon {
                    daemon_artifacts_total += 1;
                }
            }
        }
    }

    for (engine, ver) in &seen_channels {
        if seen_full.contains(&(*engine, *ver)) {
            bail!("ambiguous catalog lookup: {engine} channel '{ver}' equals another full_version");
        }
    }

    println!(
        "xtask: catalog invariants OK ({} engines, {} releases, {}/{} daemon SHA-256 digests populated)",
        EngineKind::ALL.len(),
        list_catalog().len(),
        daemon_digests_populated,
        daemon_artifacts_total
    );

    if require_digests && !missing_specs.is_empty() {
        bail!(
            "release digest gate failed: {} daemon artifact(s) have unset SHA-256 digests (e.g. {})",
            missing_specs.len(),
            missing_specs
                .iter()
                .take(5)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    Ok(())
}

/// Packages a local binary directory into a deterministic `.tar.zst` bundle together
/// with its SHA-256 digest, Ed25519 detached signature, public key, and CycloneDX 1.5 SBOM.
///
/// # Errors
/// Returns an error if the engine spec is invalid, the source directory does not exist,
/// or archive/signing fails.
pub fn build_local_bundle(spec: &str, src_dir: &Path, out_dir: &Path) -> Result<()> {
    let release = bw_engine::catalog::resolve_spec(spec)?;
    let platform = PlatformTarget::current()?;
    if !src_dir.is_dir() {
        bail!(
            "source binary directory does not exist: {}",
            src_dir.display()
        );
    }
    fs::create_dir_all(out_dir)?;

    let stem = format!(
        "{}-{}-{}",
        release.engine,
        release.full_version,
        platform.slug()
    );
    let archive_path = out_dir.join(format!("{stem}.tar.zst"));
    {
        let file = fs::File::create(&archive_path)?;
        let enc = zstd::stream::Encoder::new(file, 3)?;
        let mut tar_builder = tar::Builder::new(enc);
        tar_builder.append_dir_all(".", src_dir)?;
        let enc = tar_builder.into_inner()?;
        enc.finish()?;
    }

    let sha256 = compute_sha256_file(&archive_path)?;
    fs::write(
        out_dir.join(format!("{stem}.sha256")),
        format!("{sha256}\n"),
    )?;

    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| anyhow::anyhow!("failed to generate Ed25519 bundle keypair"))?;
    let (sig_hex, pub_hex) =
        bw_engine::installer::sign_bundle_digest_ed25519(pkcs8.as_ref(), &sha256)?;
    fs::write(out_dir.join(format!("{stem}.sig")), format!("{sig_hex}\n"))?;
    fs::write(out_dir.join(format!("{stem}.pub")), format!("{pub_hex}\n"))?;

    let sbom = bw_engine::installer::generate_bundle_sbom(release, platform, &sha256);
    fs::write(
        out_dir.join(format!("{stem}.cdx.json")),
        serde_json::to_string_pretty(&sbom)?,
    )?;

    println!(
        "xtask: built air-gapped bundle {} (sha256={sha256}, signed=ed25519, sbom=CycloneDX-1.5)",
        archive_path.display()
    );
    Ok(())
}
