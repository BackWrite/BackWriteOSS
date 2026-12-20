// SPDX-License-Identifier: Apache-2.0
use anyhow::{anyhow, Result};
use clap::Subcommand;
use std::path::PathBuf;

#[derive(Debug, Subcommand)]
pub enum TrustCommands {
    /// Verify a bundle against its vendor-signed manifest and embedded public keyset.
    VerifyBundle {
        bundle: PathBuf,
        #[arg(long)]
        manifest: Option<PathBuf>,
        #[arg(long)]
        signature: Option<PathBuf>,
    },
}
pub fn run(command: TrustCommands) -> Result<()> {
    match command {
        TrustCommands::VerifyBundle {
            bundle,
            manifest,
            signature,
        } => {
            let manifest = manifest.unwrap_or_else(|| {
                bundle
                    .parent()
                    .unwrap_or_else(|| std::path::Path::new("."))
                    .join("manifest.json")
            });
            let signature = signature.unwrap_or_else(|| {
                manifest.with_file_name(format!(
                    "{}.sig",
                    manifest
                        .file_name()
                        .and_then(|v| v.to_str())
                        .unwrap_or("manifest.json")
                ))
            });
            let verified = bw_trust::Manifest::verify_file(
                &manifest,
                &signature,
                &bw_trust::KeySet::pinned()?,
            )?;
            let filename = bundle
                .file_name()
                .and_then(|v| v.to_str())
                .ok_or_else(|| anyhow!("invalid bundle filename"))?;
            let artifact = verified
                .artifacts
                .iter()
                .find(|value| value.filename == filename)
                .ok_or_else(|| anyhow!("bundle is absent from the authenticated manifest"))?;
            bw_trust::verify_archive(&bundle, artifact)?;
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &serde_json::json!({"verified":true,"artifact":artifact})
                )?
            );
            Ok(())
        }
    }
}
