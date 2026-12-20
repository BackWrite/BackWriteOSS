// SPDX-License-Identifier: Apache-2.0

//! `backwrite backup create|verify|restore|manifest`.

use anyhow::{Context, Result};
use bw_backup::{archive_path, create_full, create_incremental, read_manifest, restore, verify};
use clap::{Args, Subcommand};
use std::path::PathBuf;

/// Subcommands under `backwrite backup`.
#[derive(Subcommand, Debug)]
pub enum BackupCommands {
    /// Create a full or incremental zstd backup.
    Create(CreateArgs),
    /// Check every archived file against its SHA-256.
    Verify(ArchiveArgs),
    /// Verify and extract a backup.
    Restore(RestoreArgs),
    /// Print an archive manifest.
    Manifest(ArchiveArgs),
    /// Restore a base archive followed by incremental archives.
    RestoreChain(RestoreChainArgs),
}

/// Backup creation settings.
#[derive(Args, Debug)]
pub struct CreateArgs {
    /// Directory to back up.
    #[arg(long)]
    pub source: PathBuf,
    /// Directory that receives the archive.
    #[arg(long)]
    pub dest: PathBuf,
    /// Base archive for an incremental backup.
    #[arg(long)]
    pub base: Option<PathBuf>,
}

/// One archive.
#[derive(Args, Debug)]
pub struct ArchiveArgs {
    /// Archive path.
    #[arg(long)]
    pub archive: PathBuf,
}

/// Chain restore settings.
#[derive(Args, Debug)]
pub struct RestoreChainArgs {
    /// Base archive first, then each incremental archive in order.
    #[arg(long = "archive", required = true)]
    pub archives: Vec<PathBuf>,
    /// Empty directory that receives the files.
    #[arg(long)]
    pub dest: PathBuf,
}

/// Restore settings.
#[derive(Args, Debug)]
pub struct RestoreArgs {
    /// Archive path.
    #[arg(long)]
    pub archive: PathBuf,
    /// Empty directory that receives the files.
    #[arg(long)]
    pub dest: PathBuf,
}

/// Runs one backup subcommand.
///
/// # Errors
/// Returns an error when the archive cannot be written, verified or restored.
pub fn handle_backup(json: bool, action: BackupCommands) -> Result<()> {
    match action {
        BackupCommands::Create(args) => {
            let manifest = match &args.base {
                Some(base) => {
                    let base_manifest =
                        verify(base).with_context(|| format!("read base {}", base.display()))?;
                    let name =
                        format!("bk-inc-{}", chrono::Utc::now().format("%Y%m%dT%H%M%S%.3fZ"));
                    create_incremental(
                        &args.source,
                        &archive_path(&args.dest, &name),
                        &base_manifest,
                    )?
                }
                None => {
                    let id = format!("bk-{}", chrono::Utc::now().format("%Y%m%dT%H%M%S%.3fZ"));
                    create_full(&args.source, &archive_path(&args.dest, &id))?
                }
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&manifest)?);
            } else {
                println!(
                    "{} {} files, base={}",
                    manifest.id,
                    manifest.files.len(),
                    manifest.base.as_deref().unwrap_or("-")
                );
            }
        }
        BackupCommands::Verify(ArchiveArgs { archive }) => {
            let manifest = verify(&archive)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&manifest)?);
            } else {
                println!(
                    "verified {} files in {}",
                    manifest.files.len(),
                    archive.display()
                );
            }
        }
        BackupCommands::Restore(RestoreArgs { archive, dest }) => {
            let manifest = restore(&archive, &dest)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&manifest)?);
            } else {
                println!(
                    "restored {} files to {}",
                    manifest.files.len(),
                    dest.display()
                );
            }
        }
        BackupCommands::RestoreChain(args) => {
            let manifest = bw_backup::restore_chain(&args.archives, &args.dest)?;
            println!(
                "restored chain of {} archives to {}",
                args.archives.len(),
                args.dest.display()
            );
            let _ = manifest;
        }
        BackupCommands::Manifest(ArchiveArgs { archive }) => {
            let manifest = read_manifest(&archive)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&manifest)?);
            } else {
                println!(
                    "{} {} {} files",
                    manifest.id,
                    match manifest.kind {
                        bw_backup::BackupKind::Full => "full",
                        bw_backup::BackupKind::Incremental => "incremental",
                    },
                    manifest.files.len()
                );
            }
        }
    }
    Ok(())
}
