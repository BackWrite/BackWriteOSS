// SPDX-License-Identifier: Apache-2.0

//! CLI handlers for `backwrite branch`, `backwrite import`, and `backwrite reconstruct`.

use anyhow::Result;
use bw_cow::branch::format_branch_tree;
use bw_cow::importer::{ImportMode, MaskRulesConfig};
use bw_cow::quiesce::cow_profile_for;
use bw_cow::reconstruct::ReconstructRequest;
use bw_cow::{parse_duration_minutes, CowManager, CreateBranchOptions, PruneOptions};
use bw_engine::catalog::EngineKind;
use chrono::Utc;
use clap::{Args, Subcommand, ValueEnum};
use std::path::{Path, PathBuf};

/// Branch creation settings shared with Studio and the authenticated daemon API.
#[derive(Args, Debug)]
pub struct BranchSafetyArgs {
    #[arg(long, alias="scope", default_value="full-cow", value_parser=["full-cow","schema-only","selected-with-data","selected-without-data","subset","synthetic-seed"])]
    scope_mode: String,
    #[arg(long = "table", value_delimiter = ',')]
    selected_tables: Vec<String>,
    #[arg(long = "schema-only-table", value_delimiter = ',')]
    schema_only_tables: Vec<String>,
    #[arg(long)]
    keep_unselected_empty: bool,
    #[arg(long)]
    no_auto_fk: bool,
    #[arg(long)]
    row_limit: Option<u64>,
    #[arg(long = "where")]
    row_filter: Option<String>,
    #[arg(long, default_value="mask-wire", value_parser=["mask-wire","scrub-clone","unmasked"])]
    pii_mode: String,
    #[arg(long, default_value="strict", value_parser=["strict","permissive"])]
    ast_mode: String,
    #[arg(long, default_value="masked_agent", value_parser=["masked_agent","read_write","read_only"])]
    assigned_role: String,
    #[arg(long)]
    idle_sleep_minutes: Option<u32>,
    #[arg(long)]
    pinned: bool,
}
impl BranchSafetyArgs {
    fn into_policy(self) -> Result<bw_cow::BranchSafetyPolicy> {
        Ok(bw_cow::BranchSafetyPolicy {
            scope_mode: bw_cow::BranchScopeMode::parse(&self.scope_mode)
                .ok_or_else(|| anyhow::anyhow!("invalid branch scope"))?,
            selected_tables: self.selected_tables,
            schema_only_tables: self.schema_only_tables,
            keep_unselected_empty: self.keep_unselected_empty,
            auto_fk: !self.no_auto_fk,
            row_limit: self.row_limit,
            row_filter: self.row_filter,
            pii_mode: bw_cow::BranchPiiMode::parse(&self.pii_mode)
                .ok_or_else(|| anyhow::anyhow!("invalid PII mode"))?,
            ast_mode: bw_cow::BranchAstMode::parse(&self.ast_mode)
                .ok_or_else(|| anyhow::anyhow!("invalid AST mode"))?,
            assigned_role: bw_cow::BranchAssignedRole::parse(&self.assigned_role)
                .ok_or_else(|| anyhow::anyhow!("invalid branch role"))?,
            ..Default::default()
        })
    }
}

/// Subcommands under `backwrite branch`.
#[derive(Subcommand, Debug)]
pub enum BranchCommands {
    /// Create an isolated Copy-on-Write branch with measured cloning with live quiesce, port allocation, and config rebinding.
    Create {
        /// New branch name (e.g., `claude/auth`).
        name: String,

        /// Owning local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,

        /// Parent branch name (default: `main`).
        #[arg(long = "from", alias = "parent", default_value = "main")]
        parent: String,

        /// Optional immutable snapshot ID or tag to clone from instead of a live branch.
        #[arg(long)]
        from_snapshot: Option<String>,

        /// Optional target same-engine release for cross-version CoW upgrade testing (e.g., `postgres@19`).
        #[arg(long)]
        upgrade_to: Option<String>,

        /// Optional explicit localhost TCP port.
        #[arg(long)]
        port: Option<u16>,

        /// Optional expiration TTL (e.g., `2h`, `24h`, `30m`, `0`).
        #[arg(long)]
        ttl: Option<String>,

        /// Optional agent ID to immediately claim a multiplayer write lock on this branch.
        #[arg(long)]
        claim: Option<String>,
        #[command(flatten)]
        safety: BranchSafetyArgs,
    },

    /// List all tracked Copy-on-Write branches and lineage for an instance.
    Ls {
        /// Owning local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,

        /// Render branches as an ASCII lineage tree (`main -> feat-a -> fix-b`).
        #[arg(long)]
        tree: bool,
    },

    /// Inspect one branch (port, DSN, thin disk usage, parent, children, and active lock owner).
    Inspect {
        /// Branch name to inspect.
        name: String,

        /// Owning local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,
    },

    /// Compute a structural file-level diff between two branches (`branch_a` -> `branch_b`).
    Diff {
        /// Base branch name (e.g., `main`).
        branch_a: String,

        /// Target branch name (defaults to comparing `main` against `branch_a` when omitted).
        branch_b: Option<String>,

        /// Owning local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,
    },

    /// Reset a non-`main` branch back to its parent branch or a tagged snapshot.
    Reset {
        /// Target branch name.
        name: String,

        /// Owning local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,

        /// Optional parent branch name, snapshot ID, or snapshot tag to reset to.
        #[arg(long = "to", alias = "from-snapshot")]
        to: Option<String>,
    },

    /// Seal an immutable Copy-on-Write snapshot with a SHA-256 content hash and optional `--tag`.
    Snapshot {
        /// Source branch to snapshot (default: `main`).
        #[arg(default_value = "main")]
        branch: String,

        /// Owning local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,

        /// Optional human-friendly snapshot tag (e.g., `pre-billing-migration`).
        #[arg(long)]
        tag: Option<String>,

        /// Optional WAL LSN, binlog, or oplog coordinate recorded alongside the snapshot.
        #[arg(long)]
        wal: Option<String>,
    },

    /// Reseal a legacy capture into a new snapshot using a separately authorized signed runtime attestation.
    ResealSnapshot {
        snapshot: String,
        #[arg(long, default_value = "app-db")]
        instance: String,
        #[arg(long)]
        attestation: std::path::PathBuf,
        #[arg(long)]
        signature: std::path::PathBuf,
        #[arg(long)]
        tag: Option<String>,
    },
    /// Encrypt actual PII cells in a verified running MySQL/MariaDB branch.
    ScrubPii {
        /// Non-main branch name; the branch must already be started.
        name: String,
        /// Owning local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,
        /// Database/schema inside the isolated branch.
        #[arg(long)]
        database: String,
        /// Declared table.column rules; repeat for multiple fields.
        #[arg(long = "column", required = true)]
        columns: Vec<String>,
    },

    /// Restore a branch or snapshot to a point in time.
    Restore {
        /// Source branch name or snapshot ID/tag.
        source: String,

        /// New branch that will hold the restored state.
        #[arg(long)]
        target: String,

        /// Owning local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,

        /// Wall-clock stop point in RFC 3339 (e.g. `2026-12-14T10:30:00Z`).
        #[arg(long = "to-time")]
        to_time: Option<String>,

        /// PostgreSQL WAL location (e.g. `0/16B3748`).
        #[arg(long = "to-lsn")]
        to_lsn: Option<String>,

        /// MySQL or MariaDB GTID set.
        #[arg(long = "to-gtid")]
        to_gtid: Option<String>,

        /// MongoDB oplog timestamp (`secs:inc`).
        #[arg(long = "to-oplog")]
        to_oplog: Option<String>,

        /// Directory with the engine recovery binaries (`postgres`, `mariadbd`, `mongod`).
        #[arg(long)]
        bin_dir: Option<PathBuf>,

        /// WAL archive (PostgreSQL) or binary-log directory (MySQL/MariaDB).
        #[arg(long)]
        archive_dir: Option<PathBuf>,

        /// `mongodump --oplog` directory for MongoDB.
        #[arg(long)]
        dump_dir: Option<PathBuf>,

        /// Query run against the recovered engine to prove the restored state.
        #[arg(long)]
        verify_sql: Option<String>,
    },

    /// List sealed immutable snapshots for an instance.
    Snapshots {
        /// Owning local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,
    },

    /// Start an isolated Copy-on-Write branch side-by-side with `main`.
    Start {
        /// Branch name to start.
        name: String,

        /// Owning local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,
    },

    /// Gracefully stop a running Copy-on-Write branch process.
    Stop {
        /// Branch name to stop.
        name: String,

        /// Owning local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,
    },

    /// Put a branch into `SLEEPING` state (stopping its process cleanly).
    Sleep {
        /// Branch name to sleep.
        name: String,

        /// Owning local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,
    },

    /// Wake a `SLEEPING` branch back up and print its connection URI.
    Wake {
        /// Branch name to wake.
        name: String,

        /// Owning local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,
    },

    /// Show live running status, PID, and connection URI for one branch.
    Status {
        /// Branch name to inspect.
        name: String,

        /// Owning local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,
    },

    /// Stop idle branches whose activity exceeded `idle_sleep_after` and mark them `SLEEPING`.
    Sweep {
        /// Owning local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,
    },

    /// Reap idle and/or TTL-expired branches cleanly.
    Prune {
        /// Owning local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,

        /// Prune only `SLEEPING` idle branches.
        #[arg(long)]
        idle: bool,

        /// Prune only TTL-expired branches.
        #[arg(long)]
        expired: bool,
    },

    /// Stop (if running) and delete a non-`main` Copy-on-Write branch and its local storage.
    Rm {
        /// Branch name to remove.
        name: String,

        /// Owning local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,

        /// Delete even if child branches reference this parent or branch is `FROZEN`.
        #[arg(short, long)]
        force: bool,
    },

    /// Acquire an exclusive multiplayer write lock on a branch (and optional table list).
    Claim {
        /// Branch name to claim.
        name: String,

        /// Owning local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,

        /// Agent or teammate identifier (e.g., `claude-code`, `cursor`).
        #[arg(long)]
        agent: String,

        /// Optional comma-separated table scope.
        #[arg(long, value_delimiter = ',')]
        tables: Vec<String>,

        /// Optional lock lease TTL in seconds (default from `backwrite.toml`: 900s).
        #[arg(long)]
        ttl_sec: Option<u64>,
    },

    /// Renew (extend) an active multiplayer write lock lease held by an agent.
    Renew {
        /// Branch name to renew.
        name: String,

        /// Owning local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,

        /// Agent or teammate identifier currently holding the lock.
        #[arg(long)]
        agent: String,

        /// Extended lease TTL in seconds (default from `backwrite.toml`: 900s).
        #[arg(long)]
        ttl_sec: Option<u64>,
    },

    /// Release an active multiplayer write lock on a branch.
    Release {
        /// Branch name to unlock.
        name: String,

        /// Owning local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,

        /// Optional caller agent ID checked against current lock owner.
        #[arg(long)]
        agent: Option<String>,
    },

    /// Atomically hand off branch lock ownership to another agent or teammate.
    Handoff {
        /// Branch name to hand off.
        name: String,

        /// Owning local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,

        /// Recipient agent or teammate ID.
        #[arg(long = "to")]
        to_agent: String,

        /// Optional handoff note recorded on the lease.
        #[arg(long)]
        note: Option<String>,
    },

    /// Broadcast a multiplayer event (`branch.created`, `schema.conflict`, `handoff.ready`) over NATS.
    Broadcast {
        /// Target branch name.
        name: String,

        /// Owning local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,

        /// Event type slug (e.g., `schema.conflict`, `migration.passed`, `handoff.ready`).
        #[arg(long = "event")]
        event_type: String,

        /// Actor or agent ID emitting this event.
        #[arg(long, default_value = "local")]
        actor: String,

        /// Short human-readable summary.
        #[arg(long)]
        summary: String,
    },

    /// List all active multiplayer branch locks for an instance.
    Locks {
        /// Owning local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,
    },

    /// Execute a SQL query or statement directly against an isolated branch (`SQLite`, live `PostgreSQL`, or live `ClickHouse`).
    #[command(alias = "sql")]
    Exec {
        /// Target branch name (e.g., `main` or `claude/auth`).
        name: String,

        /// Owning local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,

        /// SQL query or statement to execute on this branch.
        #[arg(long)]
        sql: String,
    },

    /// Display database-specific CoW quiesce and sanitization mechanics across all 8 engines.
    Mechanics {
        /// Optional filter by engine name (e.g., `postgres`, `mysql`, `sqlite`).
        #[arg(long)]
        engine: Option<String>,
    },
}

/// CLI selector for the 4 external DB import copy modes.
#[derive(ValueEnum, Debug, Clone, Copy)]
pub enum CliImportMode {
    /// DDL, indexes, constraints, RLS, and functions with 0 rows.
    SchemaOnly,
    /// Allowlisted/excluded tables (with optional row data).
    #[value(alias = "tables")]
    SelectedTables,
    /// Bounded row subset with optional WHERE filter, recency window, and PII masking.
    #[value(alias = "subset")]
    BoundedSubset,
    /// Full schema and data mirror with parallel streaming and SHA-256 verification.
    #[value(alias = "full")]
    FullMirror,
}

/// Shared 4-mode copy flags for `backwrite import plan` and `backwrite import run`.
#[derive(Args, Debug, Clone)]
pub struct ImportModeArgs {
    /// Copy mode (`schema-only`, `selected-tables`/`tables`, `bounded-subset`/`subset`, `full-mirror`/`full`).
    #[arg(long, value_enum, default_value_t = CliImportMode::SchemaOnly)]
    pub mode: CliImportMode,

    /// Comma-separated table include list for `selected-tables` mode.
    #[arg(long, alias = "include", value_delimiter = ',')]
    pub tables: Vec<String>,

    /// Comma-separated table exclude list for `selected-tables` mode.
    #[arg(long, value_delimiter = ',')]
    pub exclude: Vec<String>,

    /// Include row data when using `selected-tables` mode.
    #[arg(long)]
    pub include_data: bool,

    /// Safe `WHERE` filter predicate for `bounded-subset` mode.
    #[arg(long = "where", alias = "filter-where")]
    pub filter_where: Option<String>,

    /// Rolling recency window in days for `bounded-subset` mode.
    #[arg(long)]
    pub since_days: Option<u32>,

    /// Maximum rows per table for `bounded-subset` mode.
    #[arg(long = "limit", alias = "row-limit", default_value_t = 5_000)]
    pub row_limit: u64,

    /// Mask detected PII columns (`email`, `ssn`, `phone`, etc.) in `bounded-subset` mode.
    #[arg(long, default_value_t = true)]
    pub mask_pii: bool,

    /// Parallel stream worker count (`1..=16`) for `full-mirror` mode.
    #[arg(long, default_value_t = 4)]
    pub parallel_streams: u8,
}

impl ImportModeArgs {
    fn into_import_mode(self) -> ImportMode {
        match self.mode {
            CliImportMode::SchemaOnly => ImportMode::SchemaOnly,
            CliImportMode::SelectedTables => ImportMode::SelectedTables {
                tables: self.tables,
                exclude: self.exclude,
                include_data: self.include_data,
            },
            CliImportMode::BoundedSubset => ImportMode::BoundedSubset {
                filter_where: self.filter_where,
                since_days: self.since_days,
                row_limit: self.row_limit,
                mask_pii: self.mask_pii,
            },
            CliImportMode::FullMirror => ImportMode::FullMirror {
                parallel_streams: self.parallel_streams,
                verify_checksums: true,
            },
        }
    }
}

/// Subcommands under `backwrite import`.
#[derive(Subcommand, Debug)]
pub enum ImportCommands {
    /// Validate an external database URI (Supabase, Neon, RDS, Cloud SQL, on-prem) and emit a credential-redacted import plan.
    Plan {
        /// Target local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,

        /// External database URI (credentials are automatically redacted from output and metadata).
        #[arg(long)]
        source: String,

        /// Copy mode options.
        #[command(flatten)]
        copy: ImportModeArgs,
    },

    /// Execute a real 4-mode import from PostgreSQL (`postgres://`), SQLite (`file://*.sqlite`), or local directory (`file://<dir>`).
    Run {
        /// Target local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,

        /// Source URI (`postgres://...`, `file:///path/to/prod.sqlite`, or `file:///path/to/dir`).
        #[arg(long)]
        source: String,

        /// Copy mode options.
        #[command(flatten)]
        copy: ImportModeArgs,

        /// Optional JSON column masking rules file (`{"columns": {"users.email": "hash"}}`).
        #[arg(long)]
        mask_config: Option<PathBuf>,

        /// Optional expected SHA-256 checksum enforced across the imported tree.
        #[arg(long)]
        sha256: Option<String>,
    },
}

/// Subcommands under `backwrite reconstruct`.
#[derive(Subcommand, Debug)]
pub enum ReconstructCommands {
    /// Execute the 4-stage `Prod Reconstruct` pipeline (`WAL Fetch -> CoW Mount -> Gateway PII Pass -> Ready`).
    Run {
        /// Owning local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,

        /// Target reconstructed branch name (e.g., `reconstruct/eval-1`).
        #[arg(long)]
        branch: String,

        /// Source branch (default: `main`).
        #[arg(long, default_value = "main")]
        from: String,

        /// Optional external source URI (`postgres://...`, `file:///.../prod.sqlite`, or snapshot dir).
        #[arg(long)]
        source: Option<String>,

        /// Optional immutable snapshot ID or tag to reconstruct from.
        #[arg(long)]
        snapshot: Option<String>,

        /// Optional point-in-time WAL LSN or ISO timestamp target (configures PG `recovery.signal`).
        #[arg(long = "at-lsn", alias = "at-time", alias = "pit")]
        pit: Option<String>,

        /// Sensitive columns enforced during Stage 3 (`Gateway PII Pass`), repeatable or comma-separated.
        #[arg(long = "pii-col", value_delimiter = ',')]
        pii_cols: Vec<String>,

        /// Fail closed in Stage 3 if no `--pii-col` rules are provided.
        #[arg(long = "masked", alias = "require-pii-rules")]
        require_pii_rules: bool,

        /// Expiration TTL in minutes.
        #[arg(long, default_value_t = 30)]
        ttl: u32,
    },

    /// Display recorded 4-stage `Prod Reconstruct` trace events (`status` / `traces`).
    #[command(alias = "traces")]
    Status {
        /// Owning local Backwrite instance.
        #[arg(long, default_value = "app-db")]
        instance: String,

        /// Optional filter by specific run ID (e.g., `rec-a1b2c3d4e5f6`).
        #[arg(long)]
        run_id: Option<String>,

        /// Stream new stage events until the run completes (`ready_verified` or `failed`).
        #[arg(long)]
        watch: bool,
    },
}

/// Dispatches `backwrite branch ...` subcommands.
///
/// # Errors
/// Returns an error if the CoW metadata store, runtime supervisor, or filesystem fails.
pub async fn handle_branch(bw_home: &Path, json: bool, action: BranchCommands) -> Result<()> {
    match action {
        BranchCommands::Mechanics { engine } => {
            let filter = match engine.as_deref() {
                Some(raw) => Some(
                    EngineKind::parse(raw)
                        .ok_or_else(|| anyhow::anyhow!("unknown engine '{raw}'"))?,
                ),
                None => None,
            };
            let mut profiles = Vec::new();
            for kind in EngineKind::ALL
                .into_iter()
                .filter(|k| filter.is_none_or(|f| f == *k))
            {
                profiles.push(cow_profile_for(kind)?);
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&profiles)?);
            } else {
                println!("{:<12} {:<30} MECHANICS", "ENGINE", "QUIESCE PROTOCOL");
                println!("{}", "-".repeat(108));
                for p in profiles {
                    println!(
                        "{:<12} {:<30} {}",
                        p.engine.as_str(),
                        format!("{:?}", p.quiesce),
                        p.mechanics_summary
                    );
                }
            }
            return Ok(());
        }
        other => {
            let cow = CowManager::open(bw_home)?;
            match other {
                BranchCommands::Create {
                    name,
                    instance,
                    parent,
                    from_snapshot,
                    upgrade_to,
                    port,
                    ttl,
                    claim,
                    safety,
                } => {
                    let ttl_minutes = ttl.as_deref().map(parse_duration_minutes).transpose()?;
                    let idle_sleep_minutes = safety.idle_sleep_minutes;
                    let pinned = safety.pinned;
                    let policy = safety.into_policy()?;
                    let rec = cow
                        .create_branch(&CreateBranchOptions {
                            instance,
                            name,
                            parent,
                            from_snapshot,
                            upgrade_to,
                            port,
                            idle_sleep_minutes,
                            ttl_minutes,
                            claim_agent: claim,
                            safety: policy,
                        })
                        .await?;
                    if let Err(error) = cow.wake_branch(&rec.instance, &rec.name).await {
                        let _ = cow.delete_branch(&rec.instance, &rec.name, true).await;
                        return Err(error.into());
                    }
                    if pinned {
                        cow.set_branch_retention(&rec.instance, &rec.name, 0, Some(true))?;
                    }
                    if json {
                        println!("{}", serde_json::to_string_pretty(&rec)?);
                    } else {
                        println!(
                            "backwrite: created branch '{}' [{}] on '{}' ({}@{}, port={}, state={})",
                            rec.name, rec.branch_id, rec.instance, rec.engine, rec.version, rec.port, rec.state
                        );
                        if let Some(stats) = &rec.clone_stats {
                            println!(
                                "  cow:      {} ({} files: {} reflinked, {} hardlinked, {} copied, {} skipped in {}ms)",
                                stats.backend,
                                stats.files_total,
                                stats.files_reflinked,
                                stats.files_hardlinked,
                                stats.files_copied,
                                stats.files_skipped,
                                stats.duration_ms
                            );
                        }
                        println!("  data_dir: {}", rec.data_dir);
                    }
                }
                BranchCommands::Ls { instance, tree } => {
                    let list = cow.list_branches(&instance)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&list)?);
                    } else if tree {
                        print!("{}", format_branch_tree(&list));
                    } else {
                        println!(
                            "{:<22} {:<16} {:<10} {:<8} {:<10} DATA_DIR",
                            "BRANCH", "PARENT", "STATE", "PORT", "TTL(m)"
                        );
                        println!("{}", "-".repeat(100));
                        for b in list {
                            let port = if b.port == 0 {
                                "-".to_string()
                            } else {
                                b.port.to_string()
                            };
                            println!(
                                "{:<22} {:<16} {:<10} {:<8} {:<10} {}",
                                b.name,
                                b.parent_branch.as_deref().unwrap_or("-"),
                                b.state,
                                port,
                                b.ttl_minutes,
                                b.data_dir
                            );
                        }
                    }
                }
                BranchCommands::Inspect { name, instance } => {
                    let info = cow.inspect_branch(&instance, &name)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&info)?);
                    } else {
                        println!(
                            "Branch '{}' [{}] ({}@{})",
                            info.branch.name,
                            info.branch.branch_id,
                            info.branch.engine,
                            info.branch.full_version
                        );
                        println!("  state:      {}", info.branch.state);
                        println!(
                            "  parent:     {}",
                            info.branch.parent_branch.as_deref().unwrap_or("-")
                        );
                        println!("  port:       {}", info.branch.port);
                        println!("  dsn:        {}", info.dsn);
                        println!(
                            "  disk:       {} B apparent / {} B allocated ({} files)",
                            info.disk_usage.apparent_bytes,
                            info.disk_usage.allocated_bytes,
                            info.disk_usage.file_count
                        );
                        println!(
                            "  lock_owner: {}",
                            info.active_lock
                                .as_ref()
                                .map(|l| format!("{} (expires {})", l.agent_id, l.expires_at))
                                .unwrap_or_else(|| "unlocked".to_string())
                        );
                        if !info.children.is_empty() {
                            println!("  children:   {}", info.children.join(", "));
                        }
                    }
                }
                BranchCommands::Diff {
                    branch_a,
                    branch_b,
                    instance,
                } => {
                    let (base, target) = match branch_b {
                        Some(b) => (branch_a, b),
                        None => ("main".to_string(), branch_a),
                    };
                    let diff = cow.diff_branches_live(&instance, &base, &target).await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&diff)?);
                    } else {
                        println!(
                            "Branch diff '{}' -> '{}' (files: added={}, modified={}, removed={}, unchanged={})",
                            base,
                            target,
                            diff.file_diff.added.len(),
                            diff.file_diff.modified.len(),
                            diff.file_diff.removed.len(),
                            diff.file_diff.unchanged_count
                        );
                        for p in &diff.file_diff.added {
                            println!("  + {p}");
                        }
                        for p in &diff.file_diff.modified {
                            println!("  ~ {p}");
                        }
                        for p in &diff.file_diff.removed {
                            println!("  - {p}");
                        }
                        if let Some(ref sdiff) = diff.schema_diff {
                            println!(
                                "Schema & Row Diff (tables: +{} / ~{} / -{}, row deltas={}):",
                                sdiff.added_tables.len(),
                                sdiff.ddl_changed_tables.len(),
                                sdiff.removed_tables.len(),
                                sdiff.row_count_deltas.len()
                            );
                            for t in &sdiff.added_tables {
                                println!("  + TABLE {t}");
                            }
                            for t in &sdiff.ddl_changed_tables {
                                println!("  ~ TABLE {t} (DDL changed)");
                            }
                            for t in &sdiff.removed_tables {
                                println!("  - TABLE {t}");
                            }
                            for r in &sdiff.row_count_deltas {
                                let sign = if r.delta >= 0 { "+" } else { "" };
                                println!(
                                    "  Δ ROWS  {}: {} -> {} ({sign}{})",
                                    r.table, r.rows_before, r.rows_after, r.delta
                                );
                            }
                        }
                    }
                }
                BranchCommands::Reset { name, instance, to } => {
                    let rec = cow.reset_branch(&instance, &name, to.as_deref()).await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&rec)?);
                    } else {
                        println!(
                            "backwrite: reset branch '{}' on '{}' cleanly.",
                            rec.name, rec.instance
                        );
                    }
                }
                BranchCommands::Snapshot {
                    branch,
                    instance,
                    tag,
                    wal,
                } => {
                    let snap = cow.create_snapshot(&instance, &branch, tag, wal).await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&snap)?);
                    } else {
                        let tag_str = snap
                            .tag
                            .as_deref()
                            .map(|t| format!(" (tag={t})"))
                            .unwrap_or_default();
                        println!(
                            "backwrite: sealed snapshot '{}'{} from '{}/{}'",
                            snap.snapshot_id, tag_str, snap.instance, snap.source_branch
                        );
                        println!("  sha256: {}", snap.tree_sha256);
                        if let Some(ref coord) = snap.wal_coordinate {
                            println!("  wal:    {coord}");
                        }
                    }
                }
                BranchCommands::ResealSnapshot {
                    snapshot,
                    instance,
                    attestation,
                    signature,
                    tag,
                } => {
                    let home = bw_home.to_path_buf();
                    let record = tokio::task::spawn_blocking(move || {
                        let config = bw_cow::BackwriteCowConfig::load_or_default(&home)?;
                        let store = bw_cow::LineageStore::open(&home)?;
                        bw_cow::legacy_snapshot::reseal(
                            &home,
                            &store,
                            &config,
                            &instance,
                            &snapshot,
                            &attestation,
                            &signature,
                            tag,
                        )
                    })
                    .await??;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&record)?);
                    } else {
                        println!("backwrite: resealed legacy capture as '{}' (original retained)\n  sha256: {}", record.snapshot_id, record.tree_sha256);
                    }
                }
                BranchCommands::ScrubPii {
                    name,
                    instance,
                    database,
                    columns,
                } => {
                    let cells = cow
                        .scrub_mysql_branch(&instance, &name, &database, &columns)
                        .await?;
                    if json {
                        println!(
                            "{}",
                            serde_json::json!({"instance":instance,"branch":name,"database":database,"cells_encrypted":cells})
                        );
                    } else {
                        println!("backwrite: encrypted {cells} actual PII cell(s) on '{instance}/{name}'");
                    }
                }
                BranchCommands::Restore {
                    source,
                    target,
                    instance,
                    to_time,
                    to_lsn,
                    to_gtid,
                    to_oplog,
                    bin_dir,
                    archive_dir,
                    dump_dir,
                    verify_sql,
                } => {
                    let engine = match cow.list_snapshots(&instance)?.into_iter().find(|s| {
                        s.snapshot_id == source || s.tag.as_deref() == Some(source.as_str())
                    }) {
                        Some(snap) => snap.engine,
                        None => cow.inspect_branch(&instance, &source)?.branch.engine,
                    };
                    let time = match to_time.as_deref() {
                        Some(raw) => Some(bw_cow::PitrTarget::to_time_from_rfc3339(raw)?),
                        None => None,
                    };
                    let mut spec =
                        bw_cow::PitrTarget::new(engine, time, to_lsn, to_gtid, to_oplog)?;
                    if let Some(bin_dir) = bin_dir {
                        spec.runtime = Some(bw_cow::PitrRuntime {
                            bin_dir,
                            archive_dir,
                            dump_dir,
                            verify_sql,
                            verify_database: None,
                        });
                    }
                    let outcome = cow
                        .restore_point_in_time(&instance, &source, &target, &spec)
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&outcome)?);
                    } else if let Some(branch) = &outcome.branch {
                        println!(
                            "backwrite: restored '{instance}/{}' from '{source}' with {} file(s)",
                            branch.name,
                            outcome.copied.len()
                        );
                    } else {
                        println!("backwrite: restored '{instance}/{target}' from '{source}'");
                    }
                    if let Some(execution) = &outcome.execution {
                        println!(
                            "  engine:   {} on port {} (promoted={}, {}ms)",
                            execution.engine,
                            execution.port,
                            execution.promoted,
                            execution.elapsed_ms
                        );
                        if let Some(value) = &execution.verify_value {
                            println!("  verified: {value}");
                        }
                    }
                }
                BranchCommands::Snapshots { instance } => {
                    let snaps = cow.list_snapshots(&instance)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&snaps)?);
                    } else if snaps.is_empty() {
                        println!("No snapshots sealed yet for '{instance}'.");
                    } else {
                        println!(
                            "{:<20} {:<16} {:<16} {:<18} SHA256",
                            "SNAPSHOT", "TAG", "BRANCH", "WAL"
                        );
                        println!("{}", "-".repeat(100));
                        for s in snaps {
                            println!(
                                "{:<20} {:<16} {:<16} {:<18} {}",
                                s.snapshot_id,
                                s.tag.as_deref().unwrap_or("-"),
                                s.source_branch,
                                s.wal_coordinate.as_deref().unwrap_or("-"),
                                &s.tree_sha256[..16]
                            );
                        }
                    }
                }
                BranchCommands::Start { name, instance }
                | BranchCommands::Wake { name, instance } => {
                    let rt = cow.start_branch(&instance, &name, 15_000).await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&rt)?);
                    } else {
                        let boot = rt
                            .boot_ms
                            .map(|ms| format!(" in {ms}ms"))
                            .unwrap_or_default();
                        println!(
                            "backwrite: branch '{}/{}' ({}@{}) is READY{boot}",
                            rt.instance, rt.branch, rt.engine, rt.version
                        );
                        println!("  uri: {}", rt.connection_uri);
                        if let Some(pid) = rt.pid {
                            println!("  pid: {pid}");
                        }
                    }
                }
                BranchCommands::Stop { name, instance }
                | BranchCommands::Sleep { name, instance } => {
                    cow.stop_branch(&instance, &name).await?;
                    if json {
                        println!(
                            "{}",
                            serde_json::json!({ "instance": instance, "branch": name, "state": "SLEEPING" })
                        );
                    } else {
                        println!("backwrite: stopped/slept branch '{instance}/{name}' cleanly.");
                    }
                }
                BranchCommands::Status { name, instance } => {
                    let rt = cow.branch_status(&instance, &name).await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&rt)?);
                    } else {
                        println!(
                            "{}/{} ({}@{}) — {} | uri: {}",
                            rt.instance,
                            rt.branch,
                            rt.engine,
                            rt.version,
                            if rt.running { "running" } else { "stopped" },
                            rt.connection_uri
                        );
                    }
                }
                BranchCommands::Sweep { instance } => {
                    let slept = cow.sweep_idle_branches(&instance, Utc::now()).await?;
                    if json {
                        println!(
                            "{}",
                            serde_json::json!({ "instance": instance, "slept": slept })
                        );
                    } else if slept.is_empty() {
                        println!("No idle branches exceeded timeout on '{instance}'.");
                    } else {
                        println!(
                            "backwrite: auto-slept idle branch(es): {}",
                            slept.join(", ")
                        );
                    }
                }
                BranchCommands::Prune {
                    instance,
                    idle,
                    expired,
                } => {
                    let report = cow
                        .prune_branches(
                            &instance,
                            PruneOptions {
                                idle_only: idle,
                                expired_only: expired,
                            },
                            Utc::now(),
                        )
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&report)?);
                    } else if report.removed.is_empty() {
                        println!("No branches pruned on '{instance}'.");
                    } else {
                        println!(
                            "backwrite: pruned branch(es): {}",
                            report.removed.join(", ")
                        );
                    }
                }
                BranchCommands::Rm {
                    name,
                    instance,
                    force,
                } => {
                    cow.delete_branch(&instance, &name, force).await?;
                    if json {
                        println!(
                            "{}",
                            serde_json::json!({ "instance": instance, "branch": name, "removed": true })
                        );
                    } else {
                        println!("backwrite: removed branch '{name}' from '{instance}'.");
                    }
                }
                BranchCommands::Claim {
                    name,
                    instance,
                    agent,
                    tables,
                    ttl_sec,
                } => {
                    let receipt = cow
                        .claim_branch(&instance, &name, &agent, &tables, ttl_sec)
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&receipt)?);
                    } else {
                        println!(
                            "backwrite: agent '{}' claimed '{}/{}' (token={}, valkey_synced={}, expires={})",
                            receipt.lock.agent_id,
                            receipt.lock.instance,
                            receipt.lock.branch,
                            receipt.lock.lock_token,
                            receipt.synced_valkey,
                            receipt.lock.expires_at
                        );
                    }
                }
                BranchCommands::Renew {
                    name,
                    instance,
                    agent,
                    ttl_sec,
                } => {
                    let receipt = cow.renew_lock(&instance, &name, &agent, ttl_sec).await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&receipt)?);
                    } else {
                        println!(
                            "backwrite: renewed lock for '{}' on '{}/{}' (valkey_synced={}, expires={})",
                            receipt.lock.agent_id,
                            receipt.lock.instance,
                            receipt.lock.branch,
                            receipt.synced_valkey,
                            receipt.lock.expires_at
                        );
                    }
                }
                BranchCommands::Release {
                    name,
                    instance,
                    agent,
                } => {
                    let released = cow.release_lock(&instance, &name, agent.as_deref()).await?;
                    if json {
                        println!(
                            "{}",
                            serde_json::json!({ "instance": instance, "branch": name, "released": released })
                        );
                    } else if released {
                        println!("backwrite: released lock on '{instance}/{name}'.");
                    } else {
                        println!("No active lock on '{instance}/{name}'.");
                    }
                }
                BranchCommands::Handoff {
                    name,
                    instance,
                    to_agent,
                    note,
                } => {
                    let receipt = cow
                        .handoff_branch(&instance, &name, &to_agent, note, None)
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&receipt)?);
                    } else {
                        println!(
                            "backwrite: handed off '{}/{}' to agent '{}' (token={}, valkey_synced={})",
                            receipt.lock.instance,
                            receipt.lock.branch,
                            receipt.lock.agent_id,
                            receipt.lock.lock_token,
                            receipt.synced_valkey
                        );
                    }
                }
                BranchCommands::Broadcast {
                    name,
                    instance,
                    event_type,
                    actor,
                    summary,
                } => {
                    let receipt = cow
                        .broadcast_branch_event(&instance, &name, &event_type, &actor, &summary)
                        .await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&receipt)?);
                    } else {
                        println!(
                            "backwrite: broadcast '{}' on '{}' (nats_delivered={})",
                            receipt.event_type, receipt.subject, receipt.delivered_nats
                        );
                    }
                }
                BranchCommands::Locks { instance } => {
                    let locks = cow.list_locks(&instance)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&locks)?);
                    } else if locks.is_empty() {
                        println!("No active branch locks on '{instance}'.");
                    } else {
                        println!("{:<22} {:<16} {:<18} EXPIRES", "BRANCH", "AGENT", "TOKEN");
                        println!("{}", "-".repeat(86));
                        for l in locks {
                            println!(
                                "{:<22} {:<16} {:<18} {}",
                                l.branch, l.agent_id, l.lock_token, l.expires_at
                            );
                        }
                    }
                }
                BranchCommands::Exec {
                    name,
                    instance,
                    sql,
                } => {
                    let res = cow.exec_branch_sql(&instance, &name, &sql).await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else if !res.columns.is_empty() || !res.rows.is_empty() {
                        if !res.columns.is_empty() {
                            println!("{}", res.columns.join(" | "));
                            println!("{}", "-".repeat(64));
                        }
                        for row in &res.rows {
                            println!("{}", row.join(" | "));
                        }
                    } else {
                        println!(
                            "backwrite: executed on '{instance}/{name}' (rows_affected={})",
                            res.rows_affected
                        );
                    }
                }
                BranchCommands::Mechanics { .. } => {}
            }
        }
    }
    Ok(())
}

/// Dispatches `backwrite import ...` subcommands.
///
/// # Errors
/// Returns an error if validation or import execution fails.
pub async fn handle_import(bw_home: &Path, json: bool, action: ImportCommands) -> Result<()> {
    let cow = CowManager::open(bw_home)?;
    match action {
        ImportCommands::Plan {
            instance,
            source,
            copy,
        } => {
            let plan = cow.plan_import(&instance, &source, copy.into_import_mode())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&plan)?);
            } else {
                println!(
                    "Backwrite Import Plan '{}' (vendor={}, engine={}, tls={})",
                    plan.import_id, plan.vendor, plan.engine, plan.tls_required
                );
                println!("  source: {}", plan.redacted_uri);
                for (i, step) in plan.steps.iter().enumerate() {
                    println!("  {}. {step}", i + 1);
                }
            }
        }
        ImportCommands::Run {
            instance,
            source,
            copy,
            mask_config,
            sha256,
        } => {
            let mask_rules = mask_config
                .as_deref()
                .map(MaskRulesConfig::from_file)
                .transpose()?;
            let receipt = cow
                .run_import(
                    &instance,
                    &source,
                    copy.into_import_mode(),
                    mask_rules.as_ref(),
                    sha256.as_deref(),
                )
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&receipt)?);
            } else {
                println!(
                    "backwrite: imported '{}' into '{}/main' (tables={}, rows={}, pii_masked={}, sha256={})",
                    receipt.redacted_uri,
                    receipt.instance,
                    receipt.tables_imported,
                    receipt.rows_imported,
                    receipt.pii_columns_masked,
                    &receipt.tree_sha256[..16]
                );
            }
        }
    }
    Ok(())
}

/// Dispatches `backwrite reconstruct ...` subcommands.
///
/// # Errors
/// Returns an error if any stage of `Prod Reconstruct` fails closed.
pub async fn handle_reconstruct(
    bw_home: &Path,
    json: bool,
    action: ReconstructCommands,
) -> Result<()> {
    let cow = CowManager::open(bw_home)?;
    match action {
        ReconstructCommands::Run {
            instance,
            branch,
            from,
            source,
            snapshot,
            pit,
            pii_cols,
            require_pii_rules,
            ttl,
        } => {
            let report = cow
                .reconstruct_prod(
                    &instance,
                    ReconstructRequest {
                        run_id: None,
                        source_branch: from,
                        source_uri: source,
                        snapshot_id: snapshot,
                        target_branch: branch,
                        target_point_in_time: pit,
                        pii_columns: pii_cols,
                        require_pii_rules,
                        branch_port: 0,
                        ttl_minutes: ttl,
                        cancel: None,
                    },
                    None,
                )
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "backwrite: Prod Reconstruct '{}' READY on '{}/{}' in {}ms (uri={}, masked={}, pitr={})",
                    report.run_id,
                    report.branch.instance,
                    report.branch.name,
                    report.total_ms,
                    report.connection_uri,
                    report.rows_masked,
                    report.pitr_configured
                );
                for ev in &report.events {
                    if ev.status == bw_cow::reconstruct::StageStatus::Passed {
                        println!(
                            "  [PASS] {:<20} ({}ms) — {}",
                            ev.stage.label(),
                            ev.elapsed_ms,
                            ev.detail
                        );
                    }
                }
            }
        }
        ReconstructCommands::Status {
            instance,
            run_id,
            watch,
        } => {
            let mut printed = 0usize;
            loop {
                let events = cow.list_reconstruct_events(&instance, run_id.as_deref())?;
                if json {
                    if !watch {
                        println!("{}", serde_json::to_string_pretty(&events)?);
                        break;
                    }
                    for ev in events.iter().skip(printed) {
                        println!("{}", serde_json::to_string(ev)?);
                    }
                } else if events.is_empty() && !watch {
                    println!("No Prod Reconstruct traces recorded yet for '{instance}'.");
                    break;
                } else {
                    if printed == 0 && !events.is_empty() {
                        println!(
                            "{:<18} {:<20} {:<10} {:<8} DETAIL",
                            "RUN_ID", "STAGE", "STATUS", "MS"
                        );
                        println!("{}", "-".repeat(104));
                    }
                    for ev in events.iter().skip(printed) {
                        println!(
                            "{:<18} {:<20} {:<10} {:<8} {}",
                            ev.run_id, ev.stage, ev.status, ev.elapsed_ms, ev.detail
                        );
                    }
                }
                printed = events.len();
                let terminal = events.iter().any(|ev| {
                    (ev.stage == "ready_verified" && ev.status == "passed") || ev.status == "failed"
                });
                if !watch || terminal {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
        }
    }
    Ok(())
}

/// Subcommands under `backwrite quiesce-intent`.
#[derive(Subcommand, Debug)]
pub enum QuiesceIntentCommands {
    /// List retained remote-quiesce intents and their crash-recovery outcome.
    Ls {
        /// Filter by owning instance.
        #[arg(long)]
        instance: Option<String>,
    },

    /// Resolve one retained intent. This never issues a remote command.
    Resolve {
        /// Intent identity printed by `quiesce-intent ls`.
        intent_id: String,

        /// The operator verified by hand that the remote fence is released.
        #[arg(long, conflicts_with = "abandon")]
        confirm_released: bool,

        /// The operator accepts an unknown remote state; the record stays as evidence.
        #[arg(long, conflicts_with = "confirm_released")]
        abandon: bool,
    },
}

/// Handles `backwrite quiesce-intent ls|resolve` against the durable journal.
pub fn handle_quiesce_intent(
    bw_home: &Path,
    json: bool,
    action: QuiesceIntentCommands,
) -> Result<()> {
    use bw_cow::quiesce::journal::{OperatorResolution, QuiesceJournal};
    let journal = QuiesceJournal::open(bw_home)?;
    match action {
        QuiesceIntentCommands::Ls { instance } => {
            let findings = journal
                .recover()?
                .into_iter()
                .filter(|f| instance.as_deref().is_none_or(|name| name == f.instance))
                .collect::<Vec<_>>();
            if json {
                println!("{}", serde_json::to_string_pretty(&findings)?);
            } else if findings.is_empty() {
                println!("no retained remote-quiesce intents");
            } else {
                for finding in &findings {
                    println!(
                        "{} {} {} instance={} operation={} phase={:?} owner_alive={} outcome={:?}",
                        finding.intent_id,
                        finding.engine,
                        finding.method,
                        finding.instance,
                        finding.operation_id,
                        finding.phase,
                        finding.owner_alive,
                        finding.outcome
                    );
                    println!("    {}", finding.detail);
                }
            }
        }
        QuiesceIntentCommands::Resolve {
            intent_id,
            confirm_released,
            abandon,
        } => {
            let resolution = match (confirm_released, abandon) {
                (true, false) => OperatorResolution::ConfirmedReleased,
                (false, true) => OperatorResolution::AbandonedHeld,
                _ => anyhow::bail!(
                    "pass exactly one of --confirm-released or --abandon after verifying the remote state"
                ),
            };
            let receipt = journal.resolve(&intent_id, resolution)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&receipt)?);
            } else {
                println!(
                    "resolved {} as {}: {}",
                    receipt.intent_id,
                    receipt.resolution.as_deref().unwrap_or("unspecified"),
                    receipt.detail
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod quiesce_intent_cli_tests {
    use super::QuiesceIntentCommands;
    use clap::Parser;

    #[test]
    fn cli_routes_quiesce_intent_resolution_after_shutdown() {
        let cli = crate::Cli::try_parse_from([
            "backwrite",
            "quiesce-intent",
            "resolve",
            "d4f6f4a1-6b1e-4c66-9a4e-2f0f0d7b3c11",
            "--confirm-released",
        ])
        .unwrap();
        match cli.command {
            Some(crate::Commands::QuiesceIntent {
                action:
                    QuiesceIntentCommands::Resolve {
                        intent_id,
                        confirm_released,
                        abandon,
                    },
            }) => {
                assert_eq!(intent_id, "d4f6f4a1-6b1e-4c66-9a4e-2f0f0d7b3c11");
                assert!(confirm_released);
                assert!(!abandon);
            }
            _ => panic!("quiesce-intent command was routed incorrectly"),
        }
        assert!(crate::Cli::try_parse_from([
            "backwrite",
            "quiesce-intent",
            "resolve",
            "d4f6f4a1-6b1e-4c66-9a4e-2f0f0d7b3c11"
        ])
        .is_ok());
    }
}

#[cfg(test)]
mod pii_cli_tests {
    #[test]
    fn reseal_requires_both_signed_inputs() {
        use clap::Parser;
        for args in [
            vec!["backwrite", "branch", "reseal-snapshot", "snap-old"],
            vec![
                "backwrite",
                "branch",
                "reseal-snapshot",
                "snap-old",
                "--attestation",
                "capture.json",
            ],
        ] {
            assert!(crate::Cli::try_parse_from(args).is_err());
        }
        assert!(crate::Cli::try_parse_from([
            "backwrite",
            "branch",
            "reseal-snapshot",
            "snap-old",
            "--attestation",
            "capture.json",
            "--signature",
            "capture.sig.json"
        ])
        .is_ok());
    }

    use super::*;
    use clap::Parser;
    #[test]
    fn physical_pii_requires_database_and_declared_columns() {
        assert!(crate::Cli::try_parse_from(["backwrite", "branch", "scrub-pii", "work"]).is_err());
        assert!(crate::Cli::try_parse_from([
            "backwrite",
            "branch",
            "scrub-pii",
            "work",
            "--database",
            "app_test"
        ])
        .is_err());
        let cli = crate::Cli::try_parse_from([
            "backwrite",
            "branch",
            "scrub-pii",
            "work",
            "--database",
            "app_test",
            "--column",
            "people.email",
            "--column",
            "people.phone",
        ])
        .unwrap();
        match cli.command {
            Some(crate::Commands::Branch {
                action:
                    BranchCommands::ScrubPii {
                        name,
                        database,
                        columns,
                        ..
                    },
            }) => {
                assert_eq!(name, "work");
                assert_eq!(database, "app_test");
                assert_eq!(columns, ["people.email", "people.phone"]);
            }
            _ => panic!("physical PII command was routed incorrectly"),
        }
    }
}

#[cfg(test)]
mod branch_creation_flag_tests {
    use super::*;
    use clap::Parser;
    #[test]
    fn scope_and_safety_flags_reach_typed_policy_without_default_downgrades() {
        let cli = crate::Cli::try_parse_from([
            "bw",
            "branch",
            "create",
            "scope-test",
            "--scope-mode",
            "subset",
            "--table",
            "orders,users",
            "--schema-only-table",
            "users",
            "--row-limit",
            "10",
            "--where",
            "id > 0",
            "--assigned-role",
            "read_only",
            "--no-auto-fk",
        ])
        .unwrap();
        let Some(crate::Commands::Branch {
            action: BranchCommands::Create { safety, .. },
        }) = cli.command
        else {
            panic!("branch create");
        };
        let policy = safety.into_policy().unwrap();
        assert_eq!(policy.scope_mode, bw_cow::BranchScopeMode::Subset);
        assert_eq!(policy.selected_tables, vec!["orders", "users"]);
        assert_eq!(policy.schema_only_tables, vec!["users"]);
        assert_eq!(policy.row_limit, Some(10));
        assert!(!policy.auto_fk);
        assert_eq!(policy.assigned_role, bw_cow::BranchAssignedRole::ReadOnly);
        assert_eq!(policy.pii_mode, bw_cow::BranchPiiMode::MaskWire);
        assert_eq!(policy.ast_mode, bw_cow::BranchAstMode::Strict);
        assert!(crate::Cli::try_parse_from([
            "bw",
            "branch",
            "create",
            "x",
            "--scope-mode",
            "invented"
        ])
        .is_err());
    }
}
