// SPDX-License-Identifier: Apache-2.0
//! CLI callers for the same sealed snapshot lifecycle used by Studio and MCP.
use anyhow::{bail, Result};
use bw_cow::CowManager;
use clap::{Args, Subcommand};
use serde_json::json;
use std::path::Path;

#[derive(Args, Debug)]
pub struct SnapshotArgs {
    #[arg(long, global = true, default_value = "app-db")]
    instance: String,
    #[command(subcommand)]
    action: SnapshotCommand,
}
#[derive(Subcommand, Debug)]
enum SnapshotCommand {
    /// Capture and verify an engine-consistent immutable snapshot.
    Create {
        #[arg(long, default_value = "main")]
        branch: String,
        #[arg(long)]
        tag: Option<String>,
        #[arg(long)]
        pin: bool,
    },
    /// List durable snapshot metadata, provenance, dependencies and measured storage.
    Ls,
    /// Inspect one snapshot by ID or tag within the selected database.
    Inspect { snapshot: String },
    /// Verify the sealed tree hash and captured runtime identity without rewriting evidence.
    Verify { snapshot: String },
    /// Protect a snapshot from deletion and retention.
    Pin { snapshot: String },
    /// Explicitly release snapshot deletion protection without deleting its data.
    Unpin { snapshot: String },
    /// Restore a sealed snapshot as a new isolated branch (Safe Fork, not log PITR).
    #[command(alias = "restore")]
    Clone { snapshot: String, name: String },
    /// Compare sealed content with another snapshot or a live branch.
    Diff {
        snapshot: String,
        against: String,
        #[arg(long)]
        against_snapshot: bool,
    },
    /// Delete an unpinned snapshot with no dependent branches; exact ID confirmation required.
    #[command(alias = "delete")]
    Rm {
        snapshot: String,
        #[arg(long)]
        confirmation: String,
    },
}

pub async fn handle_snapshot(home: &Path, as_json: bool, args: SnapshotArgs) -> Result<()> {
    let cow = CowManager::open(home)?;
    let instance = &args.instance;
    let result = match args.action {
        SnapshotCommand::Create { branch, tag, pin } => {
            let mut snapshot = cow.create_snapshot(instance, &branch, tag, None).await?;
            cow.store().set_snapshot_annotations(instance, &snapshot.snapshot_id, &json!({"trigger":"manual","quiesce":"engine-native","recorded_at":chrono::Utc::now()}))?;
            if pin {
                snapshot = cow.pin_snapshot(instance, &snapshot.snapshot_id)?;
            }
            json!({"verification":cow.verify_snapshot(instance,&snapshot.snapshot_id)?,"snapshot":snapshot})
        }
        SnapshotCommand::Ls => json!(cow.snapshot_catalog(instance)?),
        SnapshotCommand::Inspect { snapshot } => cow.inspect_snapshot(instance, &snapshot)?,
        SnapshotCommand::Verify { snapshot } => cow.verify_snapshot(instance, &snapshot)?,
        SnapshotCommand::Pin { snapshot } => json!(cow.pin_snapshot(instance, &snapshot)?),
        SnapshotCommand::Unpin { snapshot } => json!(cow.unpin_snapshot(instance, &snapshot)?),
        SnapshotCommand::Clone { snapshot, name } => {
            cow.verify_snapshot(instance, &snapshot)?;
            let branch = cow.clone_snapshot(instance, &snapshot, &name).await?;
            if let Err(error) = cow.wake_branch(instance, &branch.name).await {
                let _ = cow.delete_branch(instance, &branch.name, true).await;
                return Err(error.into());
            }
            json!(branch)
        }
        SnapshotCommand::Diff {
            snapshot,
            against,
            against_snapshot,
        } => cow.compare_snapshots(instance, &snapshot, &against, against_snapshot)?,
        SnapshotCommand::Rm {
            snapshot,
            confirmation,
        } => {
            let record = cow
                .store()
                .get_snapshot(instance, &snapshot)?
                .ok_or_else(|| anyhow::anyhow!("snapshot not found in selected database"))?;
            if confirmation != record.snapshot_id {
                bail!("type the exact snapshot ID with --confirmation to authorize deletion");
            }
            cow.delete_snapshot(instance, &record.snapshot_id)?
        }
    };
    if !as_json {
        println!("backwrite: snapshot operation completed for '{instance}'");
    }
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    #[test]
    fn snapshot_cli_requires_deletion_confirmation_and_scopes_instance() {
        assert!(crate::Cli::try_parse_from(["bw", "snapshot", "rm", "snap-test"]).is_err());
        let parsed = crate::Cli::try_parse_from([
            "bw",
            "snapshot",
            "rm",
            "snap-test",
            "--confirmation",
            "snap-test",
            "--instance",
            "analytics_test",
        ])
        .unwrap();
        let Some(crate::Commands::Snapshot(args)) = parsed.command else {
            panic!("snapshot namespace");
        };
        assert_eq!(args.instance, "analytics_test");
        assert!(
            matches!(args.action,SnapshotCommand::Rm{snapshot,confirmation} if snapshot=="snap-test" && confirmation=="snap-test")
        );
        let inspected =
            crate::Cli::try_parse_from(["bw", "snapshot", "inspect", "snap-test"]).unwrap();
        let Some(crate::Commands::Snapshot(args)) = inspected.command else {
            panic!("snapshot namespace");
        };
        assert!(matches!(args.action, SnapshotCommand::Inspect{snapshot} if snapshot=="snap-test"));
        let parsed =
            crate::Cli::try_parse_from(["bw", "snapshot", "restore", "snap-test", "restored"])
                .unwrap();
        let Some(crate::Commands::Snapshot(args)) = parsed.command else {
            panic!("snapshot namespace");
        };
        assert!(matches!(args.action, SnapshotCommand::Clone { .. }));
    }
}
