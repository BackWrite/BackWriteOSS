// SPDX-License-Identifier: Apache-2.0

//! `backwrite upgrade precheck|canary|apply|rollback`.

use anyhow::{Context, Result};
use bw_upgrade::{apply, canary, precheck, rollback, Engine, Request};
use clap::{Args, Subcommand};
use std::path::PathBuf;

/// Subcommands under `backwrite upgrade`.
#[derive(Subcommand, Debug)]
pub enum UpgradeCommands {
    /// Check versions, marker files, locks and free space.
    Precheck(UpgradeArgs),
    /// Copy the data directory and start the target server on the copy.
    Canary(UpgradeArgs),
    /// Promote the canary copy and keep the old directory as a backup.
    Apply(UpgradeArgs),
    /// Restore the backup from the last apply.
    Rollback(RollbackArgs),
}

/// Upgrade settings.
#[derive(Args, Debug)]
pub struct UpgradeArgs {
    /// Engine: `postgres`, `mysql`, `mariadb` or `mongo`.
    #[arg(long)]
    pub engine: String,
    /// Live data directory.
    #[arg(long)]
    pub data_dir: PathBuf,
    /// Current server binary directory.
    #[arg(long)]
    pub old_bin: PathBuf,
    /// Target server binary directory.
    #[arg(long)]
    pub new_bin: PathBuf,
    /// Working directory for the canary copy and state.
    #[arg(long)]
    pub work_dir: PathBuf,
    /// Port for the canary server.
    #[arg(long, default_value_t = 5599)]
    pub port: u16,
}

/// Rollback settings.
#[derive(Args, Debug)]
pub struct RollbackArgs {
    /// Working directory that holds `upgrade-state.json`.
    #[arg(long)]
    pub work_dir: PathBuf,
}

fn request(args: UpgradeArgs) -> Result<Request> {
    let engine =
        Engine::parse(&args.engine).with_context(|| format!("unknown engine {}", args.engine))?;
    Ok(Request {
        engine,
        data_dir: args.data_dir,
        old_bin: args.old_bin,
        new_bin: args.new_bin,
        work_dir: args.work_dir,
        port: args.port,
    })
}

/// Runs one upgrade subcommand.
///
/// # Errors
/// Returns an error when a check fails, the server does not start, or the swap
/// fails.
pub fn handle_upgrade(json: bool, action: UpgradeCommands) -> Result<()> {
    match action {
        UpgradeCommands::Precheck(args) => {
            let report = precheck(&request(args)?)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "ok: {} -> {} with {} free bytes",
                    report.from.major, report.to.major, report.free_bytes
                );
                for check in report.checks {
                    println!("  {check}");
                }
            }
        }
        UpgradeCommands::Canary(args) => {
            let result = canary(&request(args)?)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                println!(
                    "canary started {}.{}.{} at {}",
                    result.version.major,
                    result.version.minor,
                    result.version.patch,
                    result.data_dir.display()
                );
            }
        }
        UpgradeCommands::Apply(args) => {
            let backup = apply(&request(args)?)?;
            println!("promoted canary; backup at {}", backup.display());
        }
        UpgradeCommands::Rollback(RollbackArgs { work_dir }) => {
            rollback(&work_dir)?;
            println!("rolled back {}", work_dir.display());
        }
    }
    Ok(())
}
