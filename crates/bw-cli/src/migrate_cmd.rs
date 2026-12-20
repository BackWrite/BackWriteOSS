// SPDX-License-Identifier: Apache-2.0

//! `backwrite migrate plan|dry-run|apply|rollback|verify`.

use anyhow::{Context, Result};
use bw_migrate::{
    apply, dry_run, fingerprint, plan, rollback, verify, Ledger, MigrationSet, PlanState, Target,
};
use clap::{Args, Subcommand};
use std::path::{Path, PathBuf};

/// Subcommands under `backwrite migrate`.
#[derive(Subcommand, Debug)]
pub enum MigrateCommands {
    /// Show pending, applied and changed migrations.
    Plan(Common),
    /// Run pending migrations against a copy or shadow branch.
    DryRun {
        #[command(flatten)]
        common: Common,
        /// Directory for the exercise copy.
        #[arg(long)]
        scratch: Option<PathBuf>,
    },
    /// Apply pending migrations to the target.
    Apply(Common),
    /// Roll back the newest applied migrations.
    Rollback {
        #[command(flatten)]
        common: Common,
        /// How many migrations to roll back.
        #[arg(long, default_value_t = 1)]
        count: usize,
    },
    /// Compare the ledger with the migration files.
    Verify {
        /// Directory holding the migrations.
        #[arg(long, default_value = "migrations")]
        dir: PathBuf,
        /// Ledger path (default `<home>/state/migrations.sqlite`).
        #[arg(long)]
        ledger: Option<PathBuf>,
    },
}

/// Target and location flags shared by the runner subcommands.
#[derive(Args, Debug)]
pub struct Common {
    /// Directory holding `<id>_<name>.up.sql` files.
    #[arg(long, default_value = "migrations")]
    pub dir: PathBuf,
    /// Target: `sqlite:/path`, `duckdb:/path`, `postgres://...`, `mysql://user:pass@host:port/db`.
    #[arg(long)]
    pub target: String,
    /// Ledger path (default `<home>/state/migrations.sqlite`).
    #[arg(long)]
    pub ledger: Option<PathBuf>,
}

/// Parses a target string into a [`Target`].
///
/// # Errors
/// Returns an error for an unknown scheme or a bad server URI.
pub fn parse_target(raw: &str) -> Result<Target> {
    if let Some(path) = raw.strip_prefix("sqlite:") {
        return Ok(Target::Sqlite(PathBuf::from(path)));
    }
    if let Some(path) = raw.strip_prefix("duckdb:") {
        return Ok(Target::DuckDb(PathBuf::from(path)));
    }
    if raw.starts_with("postgres://") {
        return Ok(Target::Postgres(raw.to_string()));
    }
    for (scheme, client) in [("mysql://", "mysql"), ("mariadb://", "mariadb")] {
        if let Some(rest) = raw.strip_prefix(scheme) {
            let (creds, host_part) = rest
                .rsplit_once('@')
                .context("server URI needs user@host")?;
            let (user, password) = creds.split_once(':').unwrap_or((creds, ""));
            let (host_port, database) = host_part
                .split_once('/')
                .context("server URI needs /database")?;
            let (host, port) = match host_port.split_once(':') {
                Some((h, p)) => (h.to_string(), p.parse::<u16>().context("bad port")?),
                None => (host_port.to_string(), 3306),
            };
            return Ok(Target::Server {
                client: client.to_string(),
                host,
                user: user.to_string(),
                password: password.to_string(),
                port,
                database: database.to_string(),
            });
        }
    }
    anyhow::bail!("unsupported target '{raw}'")
}

fn ledger_path(home: &Path, explicit: Option<PathBuf>) -> PathBuf {
    explicit.unwrap_or_else(|| home.join("state/migrations.sqlite"))
}

fn state_label(state: PlanState) -> &'static str {
    match state {
        PlanState::Pending => "pending",
        PlanState::Applied => "applied",
        PlanState::ChecksumChanged => "changed",
    }
}

/// Runs one migrate subcommand.
///
/// # Errors
/// Returns an error when the target, the files or the ledger fail.
pub async fn handle_migrate(home: &Path, json: bool, action: MigrateCommands) -> Result<()> {
    match action {
        MigrateCommands::Plan(common) => {
            let set = MigrationSet::load(&common.dir)?;
            let ledger = Ledger::open(&ledger_path(home, common.ledger))?;
            let entries = plan(&set, &ledger)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&entries)?);
            } else {
                println!("{:<8} {:<24} {:<10}", "ID", "NAME", "STATE");
                for entry in &entries {
                    println!(
                        "{:<8} {:<24} {:<10}",
                        entry.id,
                        entry.name,
                        state_label(entry.state)
                    );
                }
            }
        }
        MigrateCommands::DryRun { common, scratch } => {
            let set = MigrationSet::load(&common.dir)?;
            let ledger = Ledger::open(&ledger_path(home, common.ledger))?;
            let target = parse_target(&common.target)?;
            let scratch = scratch.unwrap_or_else(|| home.join("state/migrate-scratch"));
            std::fs::create_dir_all(&scratch)?;
            let report = dry_run(&target, &set, &ledger, &scratch)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "dry run: {} migration(s) would apply, clean = {}",
                    report.would_apply.len(),
                    report.executed_cleanly
                );
                for id in &report.would_apply {
                    println!("  would apply {id}");
                }
                if let Some(cleanup) = &report.cleanup {
                    println!("  cleanup: {cleanup}");
                }
            }
        }
        MigrateCommands::Apply(common) => {
            let set = MigrationSet::load(&common.dir)?;
            let ledger = Ledger::open(&ledger_path(home, common.ledger))?;
            let target = parse_target(&common.target)?;
            let report = apply(&target, &set, &ledger)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "applied {} migration(s), skipped {}, fingerprint {} -> {}",
                    report.applied.len(),
                    report.skipped.len(),
                    &report.fingerprint_before[..12.min(report.fingerprint_before.len())],
                    &report.fingerprint_after[..12.min(report.fingerprint_after.len())]
                );
                for id in &report.applied {
                    println!("  applied {id}");
                }
            }
        }
        MigrateCommands::Rollback { common, count } => {
            let set = MigrationSet::load(&common.dir)?;
            let ledger = Ledger::open(&ledger_path(home, common.ledger))?;
            let target = parse_target(&common.target)?;
            let rolled = rollback(&target, &set, &ledger, count)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rolled)?);
            } else {
                println!("rolled back {} migration(s)", rolled.len());
                for id in &rolled {
                    println!("  rolled back {id}");
                }
            }
            println!("fingerprint {}", fingerprint(&ledger)?);
        }
        MigrateCommands::Verify { dir, ledger } => {
            let set = MigrationSet::load(&dir)?;
            let ledger = Ledger::open(&ledger_path(home, ledger))?;
            let report = verify(&set, &ledger)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else if report.clean {
                println!("verify: no drift");
            } else {
                println!("verify: drift detected");
                for id in &report.missing_files {
                    println!("  missing file {id}");
                }
                for id in &report.changed_files {
                    println!("  changed file {id}");
                }
                for id in &report.missing_rollback {
                    println!("  missing rollback {id}");
                }
            }
            if !report.clean {
                anyhow::bail!("migration drift detected");
            }
        }
    }
    Ok(())
}
