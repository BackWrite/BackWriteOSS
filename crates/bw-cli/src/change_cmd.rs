// SPDX-License-Identifier: Apache-2.0

//! CLI handlers for `backwrite change ...` and `backwrite release ...` (`bw-git`).

use anyhow::Result;
use bw_engine::catalog::EngineKind;
use bw_git::{
    compute_schema_hash, format_unified_ansi, promote_release, rollback_release,
    run_release_checks, AuthorType, ChangeEngineConfig, CreateReleaseRequest, DefaultDiffEngine,
    DiffEngine, DryRunRollbackCheck, ExternalPostgresPromoter, HistoryFilter, LocalSqlitePromoter,
    LockRiskCheck, PiiPolicyCheck, ReleaseCheck, ReleaseState, ReleasesConfig,
    SaveChangesetRequest, ShadowQueryCheck, ShadowQueryShape, SqlFileCaptureOpts,
    SqliteIntrospector, VendorPromoter,
};
use clap::Subcommand;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Subcommands under `backwrite change ...` (capture, clear, pending, save, history, inspect, compare).
#[derive(Subcommand, Debug)]
pub enum ChangeCommands {
    /// Capture DDL diff, explicit SQL migration file, or allowlisted seed table deltas.
    Capture {
        /// Target branch name.
        #[arg(long, default_value = "main")]
        branch: String,
        /// Auto-capture DDL diff between `--base-db` and `--branch-db`.
        #[arg(long)]
        ddl: bool,
        /// Path to base SQLite database for DDL or seed diffing.
        #[arg(long)]
        base_db: Option<PathBuf>,
        /// Path to branch SQLite database for DDL or seed diffing.
        #[arg(long)]
        branch_db: Option<PathBuf>,
        /// Explicit allowlisted seed/reference table to diff.
        #[arg(long)]
        table: Option<String>,
        /// Explicit forward SQL migration file to capture.
        #[arg(long)]
        sql: Option<PathBuf>,
        /// Optional explicit rollback SQL file.
        #[arg(long)]
        rollback_sql: Option<PathBuf>,
        /// Explicitly allow irreversible DDL (`DROP TABLE`, `DROP COLUMN`).
        #[arg(long)]
        allow_irreversible: bool,
    },
    /// Clear one or all captured pending changes on a branch.
    Clear {
        /// Branch name.
        #[arg(long, default_value = "main")]
        branch: String,
        /// Clear all pending changes on the branch.
        #[arg(long)]
        all: bool,
        /// Specific `change_id` to clear when `--all` is not set.
        #[arg(long)]
        change_id: Option<String>,
    },
    /// Show currently captured pending changes and detect live schema drift.
    Pending {
        /// Branch name.
        #[arg(long, default_value = "main")]
        branch: String,
        /// Optional live branch SQLite path for drift verification.
        #[arg(long)]
        branch_db: Option<PathBuf>,
    },
    /// Save all captured pending changes into an immutable SHA-256 changeset.
    Save {
        /// Branch name.
        #[arg(long, default_value = "main")]
        branch: String,
        /// Changeset summary message.
        #[arg(short = 'm', long)]
        message: String,
        /// Author identifier (`claude-code`, `cursor`, `alice@acme.com`, etc.).
        #[arg(long, default_value = "local-dev")]
        author: String,
        /// Optional live branch SQLite path to verify zero drift before saving.
        #[arg(long)]
        branch_db: Option<PathBuf>,
        /// Allow saving irreversible changes without rollback SQL.
        #[arg(long)]
        allow_irreversible: bool,
    },
    /// List immutable changeset history filtered by branch or author.
    History {
        /// Optional branch filter.
        #[arg(long)]
        branch: Option<String>,
        /// Optional author filter.
        #[arg(long)]
        author: Option<String>,
        /// Maximum records to return.
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
    /// Inspect one immutable changeset by ID, prefix, or tag name.
    Inspect {
        /// Full changeset ID, `>= 8`-char prefix, or tag name.
        changeset_id: String,
    },
    /// Override synthesized `rollback_sql` for one pending captured change before saving.
    RollbackSql {
        /// Owning branch name.
        #[arg(long)]
        branch: String,
        /// Pending change identifier (`chg-...`).
        change_id: String,
        /// Custom rollback SQL statement(s).
        #[arg(long)]
        sql: String,
    },
    /// Create a named tag pointing to an immutable changeset.
    Tag {
        /// Tag name (e.g., `v1.0.0`).
        name: String,
        /// Changeset ID or unique prefix.
        changeset_id: String,
    },
    /// List all named changeset tags.
    Tags,
    /// Cherry-pick an immutable changeset onto another branch.
    CherryPick {
        /// Source changeset ID, prefix, or tag name.
        changeset_id: String,
        /// Target branch name.
        #[arg(long)]
        to: String,
        /// Author applying the changeset.
        #[arg(long, default_value = "local-dev")]
        author: String,
    },
    /// Compare two SQLite schemas and emit a green/red unified diff.
    Compare {
        /// Base SQLite database path.
        #[arg(long)]
        base_db: PathBuf,
        /// Target/branch SQLite database path.
        #[arg(long)]
        branch_db: PathBuf,
    },
}

/// Subcommands under `backwrite release ...` (create, ls, inspect, check, comment, close, promote, rollback).
#[derive(Subcommand, Debug)]
pub enum ReleaseCommands {
    /// Reserve a target-side SQLite mutation lease and save its private credential.
    FenceClaim {
        #[arg(long)]
        target_db: PathBuf,
        #[arg(long, default_value = "local-dev")]
        owner: String,
        #[arg(long, default_value_t = 60)]
        ttl_sec: u64,
        #[arg(long)]
        out: PathBuf,
    },
    /// Renew an existing target-side SQLite lease without changing its epoch.
    FenceRenew {
        #[arg(long)]
        target_db: PathBuf,
        #[arg(long)]
        fence_file: PathBuf,
        #[arg(long, default_value_t = 60)]
        ttl_sec: u64,
        #[arg(long)]
        out: PathBuf,
    },
    /// Release only the matching target-side SQLite lease; retain the fencing epoch.
    FenceRelease {
        #[arg(long)]
        target_db: PathBuf,
        #[arg(long)]
        fence_file: PathBuf,
    },
    /// Create a new database release proposal (`--from <branch> --to <target>`).
    Create {
        /// Source branch containing saved changesets.
        #[arg(long)]
        from: String,
        /// Target database or branch label (e.g., `main`, `supabase-prod`).
        #[arg(long)]
        to: String,
        /// Release title.
        #[arg(long)]
        title: String,
        /// Optional release description.
        #[arg(long, default_value = "")]
        description: String,
        /// Author opening the release.
        #[arg(long, default_value = "local-dev")]
        author: String,
        /// Optional base SQLite DB path to pin pre-release `base_schema_hash`.
        #[arg(long)]
        base_db: Option<PathBuf>,
    },
    /// List release proposals optionally filtered by state.
    Ls {
        /// Optional state filter (`open`, `ready`, `promoted`, `checks_failed`, `closed`, `rolled_back`).
        #[arg(long)]
        state: Option<String>,
    },
    /// Inspect one release proposal and its check reports.
    Inspect {
        /// Release identifier (`rel-...`).
        id: String,
    },
    /// Run automated DB CI checks (`lock_risk`, `pii_policy`, `dry_run_rollback`, `shadow_query`).
    Check {
        /// Release identifier (`rel-...`).
        id: String,
        /// Optional target SQLite database path for live isolated dry-run/rollback & shadow checks.
        #[arg(long)]
        target_db: Option<PathBuf>,
        /// Optional external PostgreSQL target URI for live rolled-back transactional dry-run & shadow checks.
        #[arg(long)]
        target_uri: Option<String>,
        /// PostgreSQL schema namespace for `--target-uri` checks.
        #[arg(long, default_value = "public")]
        schema: String,
        /// Representative single-statement query to replay on an isolated migrated clone (repeatable).
        #[arg(long)]
        shadow_query: Vec<String>,
    },
    /// Attach a review comment to a release proposal.
    Comment {
        /// Release identifier (`rel-...`).
        id: String,
        /// Comment message.
        #[arg(short = 'm', long)]
        message: String,
        /// Optional 1-based SQL line number.
        #[arg(long)]
        line: Option<u32>,
        /// Comment author identifier.
        #[arg(long, default_value = "local-dev")]
        author: String,
    },
    /// Close an unpromoted release proposal without applying changes.
    Close {
        /// Release identifier (`rel-...`).
        id: String,
    },
    /// Promote a `READY` release in real time to local `main` or an external vendor target.
    Promote {
        /// Release identifier (`rel-...`).
        id: String,
        /// Local SQLite target database path.
        #[arg(long)]
        target_db: Option<PathBuf>,
        /// External PostgreSQL target URI (Supabase, Neon, RDS, Cloud SQL, on-prem).
        #[arg(long)]
        target_uri: Option<String>,
        /// Actor executing promotion.
        #[arg(long, default_value = "local-dev")]
        applied_by: String,
    },
    /// Execute verified `rollback_sql` for a `PROMOTED` release (1-click rollback).
    Rollback {
        /// Release identifier (`rel-...`).
        id: String,
        /// Local SQLite target database path.
        #[arg(long)]
        target_db: Option<PathBuf>,
        /// External PostgreSQL target URI.
        #[arg(long)]
        target_uri: Option<String>,
        /// Actor executing rollback.
        #[arg(long, default_value = "local-dev")]
        applied_by: String,
    },
}

/// Handles `backwrite change ...` subcommands.
///
/// # Errors
/// Returns an error if capture, diff, or changeset persistence fails.
pub fn handle_change(bw_home: &Path, action: ChangeCommands, json: bool) -> Result<()> {
    match action {
        ChangeCommands::Capture {
            branch,
            ddl: _,
            base_db,
            branch_db,
            table,
            sql,
            rollback_sql,
            allow_irreversible,
        } => {
            let mut cfg = ChangeEngineConfig::default();
            if let Some(ref tbl) = table {
                cfg.changes.seed_table_allowlist.push(tbl.clone());
            }
            let store = bw_git::ChangeStore::open(bw_home, cfg)?;
            let rec = if let Some(ref tbl) = table {
                let b_db =
                    base_db.ok_or_else(|| anyhow::anyhow!("--base-db required for --table"))?;
                let br_db =
                    branch_db.ok_or_else(|| anyhow::anyhow!("--branch-db required for --table"))?;
                let bh = compute_schema_hash(&SqliteIntrospector::new(&b_db).introspect_sync()?);
                let lh = compute_schema_hash(&SqliteIntrospector::new(&br_db).introspect_sync()?);
                store
                    .capture()
                    .capture_seed_table(&branch, &b_db, &br_db, tbl, &bh, &lh)?
            } else if let Some(ref sql_path) = sql {
                store.capture().capture_sql_file(&SqlFileCaptureOpts {
                    branch_id: &branch,
                    engine: EngineKind::Sqlite,
                    forward_file: sql_path,
                    rollback_file: rollback_sql.as_deref(),
                    base_schema_hash: "",
                    live_schema_hash: "",
                    allow_irreversible,
                })?
            } else {
                let b_db =
                    base_db.ok_or_else(|| anyhow::anyhow!("--base-db required for --ddl"))?;
                let br_db =
                    branch_db.ok_or_else(|| anyhow::anyhow!("--branch-db required for --ddl"))?;
                let base_ast = SqliteIntrospector::new(&b_db).introspect_sync()?;
                let branch_ast = SqliteIntrospector::new(&br_db).introspect_sync()?;
                let custom_rb = match rollback_sql {
                    Some(ref p) => Some(std::fs::read_to_string(p)?),
                    None => None,
                };
                store.capture().capture_ddl(
                    &branch,
                    &base_ast,
                    &branch_ast,
                    allow_irreversible,
                    custom_rb.as_deref(),
                )?
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&rec)?);
            } else {
                println!(
                    "backwrite: captured {} on branch '{}' ({})",
                    rec.label, rec.branch_id, rec.change_id
                );
            }
        }
        ChangeCommands::Clear {
            branch,
            all,
            change_id,
        } => {
            let store = bw_git::ChangeStore::open(bw_home, ChangeEngineConfig::default())?;
            let target_id = if all { None } else { change_id.as_deref() };
            let cleared = store.capture().clear(&branch, target_id)?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({ "branch": branch, "cleared": cleared })
                );
            } else {
                println!("backwrite: cleared {cleared} pending change(s) on '{branch}'");
            }
        }
        ChangeCommands::Pending { branch, branch_db } => {
            let store = bw_git::ChangeStore::open(bw_home, ChangeEngineConfig::default())?;
            let live_hash = match branch_db {
                Some(ref p) => Some(compute_schema_hash(
                    &SqliteIntrospector::new(p).introspect_sync()?,
                )),
                None => None,
            };
            let st = store
                .capture()
                .pending_status(&branch, live_hash.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else if st.captured.is_empty() {
                println!("No pending changes captured on '{branch}'.");
            } else {
                println!(
                    "Pending changes on '{branch}' (drift={}):",
                    st.drift_detected
                );
                for item in &st.captured {
                    println!(
                        "  {}  {}  {}",
                        item.change_id,
                        item.kind.as_str(),
                        item.label
                    );
                }
            }
        }
        ChangeCommands::Save {
            branch,
            message,
            author,
            branch_db,
            allow_irreversible,
        } => {
            let store = bw_git::ChangeStore::open(bw_home, ChangeEngineConfig::default())?;
            let live_hash = match branch_db {
                Some(ref p) => Some(compute_schema_hash(
                    &SqliteIntrospector::new(p).introspect_sync()?,
                )),
                None => None,
            };
            let author_type = AuthorType::infer_from_id(&author);
            let cs = store.changesets().save_changeset(&SaveChangesetRequest {
                branch_id: branch,
                author_type,
                author_id: author,
                message,
                live_schema_hash: live_hash,
                allow_irreversible,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&cs)?);
            } else {
                println!(
                    "backwrite: saved changeset {} on '{}' ({}: {})",
                    &cs.changeset_id[..12],
                    cs.branch_id,
                    cs.author_id,
                    cs.message
                );
            }
        }
        ChangeCommands::History {
            branch,
            author,
            limit,
        } => {
            let store = bw_git::ChangeStore::open(bw_home, ChangeEngineConfig::default())?;
            let rows = store.changesets().history(&HistoryFilter {
                branch_id: branch,
                author_id: author,
                author_type: None,
                limit,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else if rows.is_empty() {
                println!("No changesets recorded.");
            } else {
                for cs in rows {
                    println!(
                        "{}  [{}]  {} ({})  {}",
                        &cs.changeset_id[..12],
                        cs.branch_id,
                        cs.author_id,
                        cs.author_type.as_str(),
                        cs.message
                    );
                }
            }
        }
        ChangeCommands::Inspect { changeset_id } => {
            let store = bw_git::ChangeStore::open(bw_home, ChangeEngineConfig::default())?;
            let cs = store.changesets().inspect(&changeset_id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&cs)?);
            } else {
                println!("Changeset: {}", cs.changeset_id);
                println!("Branch:    {}", cs.branch_id);
                println!("Author:    {} ({})", cs.author_id, cs.author_type.as_str());
                println!("Message:   {}", cs.message);
                println!("Hash:      {}", cs.schema_hash);
                println!("--- forward_sql ---\n{}", cs.forward_sql);
                println!("--- rollback_sql ---\n{}", cs.rollback_sql);
            }
        }
        ChangeCommands::RollbackSql {
            branch,
            change_id,
            sql,
        } => {
            let store = bw_git::ChangeStore::open(bw_home, ChangeEngineConfig::default())?;
            let updated = store
                .capture()
                .override_rollback_sql(&branch, &change_id, &sql)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&updated)?);
            } else {
                println!(
                    "backwrite: updated rollback_sql for pending change {}",
                    updated.change_id
                );
            }
        }
        ChangeCommands::Tag { name, changeset_id } => {
            let store = bw_git::ChangeStore::open(bw_home, ChangeEngineConfig::default())?;
            let tag = store.changesets().tag(&name, &changeset_id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&tag)?);
            } else {
                println!(
                    "backwrite: tagged {} -> {}",
                    tag.name,
                    &tag.changeset_id[..12]
                );
            }
        }
        ChangeCommands::Tags => {
            let store = bw_git::ChangeStore::open(bw_home, ChangeEngineConfig::default())?;
            let tags = store.changesets().list_tags()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&tags)?);
            } else if tags.is_empty() {
                println!("No changeset tags recorded.");
            } else {
                for t in tags {
                    println!("{}  {}", t.name, &t.changeset_id[..12]);
                }
            }
        }
        ChangeCommands::CherryPick {
            changeset_id,
            to,
            author,
        } => {
            let store = bw_git::ChangeStore::open(bw_home, ChangeEngineConfig::default())?;
            let author_type = AuthorType::infer_from_id(&author);
            let rec =
                store
                    .changesets()
                    .apply_changeset(&changeset_id, &to, author_type, &author)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rec)?);
            } else {
                println!(
                    "backwrite: cherry-picked {} onto '{}' as {}",
                    changeset_id,
                    rec.branch_id,
                    &rec.changeset_id[..12]
                );
            }
        }
        ChangeCommands::Compare { base_db, branch_db } => {
            let base_ast = SqliteIntrospector::new(&base_db).introspect_sync()?;
            let branch_ast = SqliteIntrospector::new(&branch_db).introspect_sync()?;
            let diff = DefaultDiffEngine.diff_schemas(&base_ast, &branch_ast)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&diff)?);
            } else {
                print!("{}", format_unified_ansi(&diff, true));
            }
        }
    }
    Ok(())
}

/// Handles `backwrite release ...` subcommands.
///
/// # Errors
/// Returns an error if release state transitions, checks, promotion, or rollback fail.
pub async fn handle_release(bw_home: &Path, action: ReleaseCommands, json: bool) -> Result<()> {
    let store = bw_git::ChangeStore::open(bw_home, ChangeEngineConfig::default())?;
    let releases = store.releases();
    match action {
        ReleaseCommands::FenceClaim {
            target_db,
            owner,
            ttl_sec,
            out,
        } => {
            let claim = bw_git::fencing::claim_sqlite_fence(&target_db, &owner, ttl_sec)?;
            bw_git::fencing::write_fence_file(&out, &claim)?;
            println!(
                "{}",
                serde_json::json!({"epoch":claim.epoch,"owner":claim.owner,"expires_at_ms":claim.expires_at_ms,"credential_file":out})
            );
        }
        ReleaseCommands::FenceRenew {
            target_db,
            fence_file,
            ttl_sec,
            out,
        } => {
            let claim = bw_git::fencing::read_fence_file(&fence_file)?;
            let renewed = bw_git::fencing::renew_sqlite_fence(&target_db, &claim, ttl_sec)?;
            bw_git::fencing::write_fence_file(&out, &renewed)?;
            println!(
                "{}",
                serde_json::json!({"epoch":renewed.epoch,"expires_at_ms":renewed.expires_at_ms,"credential_file":out})
            );
        }
        ReleaseCommands::FenceRelease {
            target_db,
            fence_file,
        } => {
            let claim = bw_git::fencing::read_fence_file(&fence_file)?;
            bw_git::fencing::release_sqlite_fence(&target_db, &claim)?;
            println!(
                "{}",
                serde_json::json!({"released":true,"epoch":claim.epoch})
            );
        }

        ReleaseCommands::Create {
            from,
            to,
            title,
            description,
            author,
            base_db,
        } => {
            let cs_id = store
                .changesets()
                .head(&from)?
                .ok_or_else(|| anyhow::anyhow!("no saved changeset on branch '{from}'"))?;
            let base_hash = match base_db {
                Some(ref p) => compute_schema_hash(&SqliteIntrospector::new(p).introspect_sync()?),
                None => String::new(),
            };
            let rel = releases.create_release(&CreateReleaseRequest {
                source_branch: from,
                target_name: to,
                changeset_id: cs_id,
                base_schema_hash: base_hash,
                title,
                description,
                author_id: author,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rel)?);
            } else {
                println!(
                    "backwrite: created release {} ({} -> {}) [{}]",
                    rel.release_id,
                    rel.source_branch,
                    rel.target_name,
                    rel.state.as_str()
                );
            }
        }
        ReleaseCommands::Ls { state } => {
            let filter = match state.as_deref() {
                Some(raw) => Some(
                    ReleaseState::parse_strict(raw)
                        .ok_or_else(|| anyhow::anyhow!("invalid release state '{raw}'"))?,
                ),
                None => None,
            };
            let list = releases.list_releases(filter)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else if list.is_empty() {
                println!("No releases found.");
            } else {
                for r in list {
                    println!(
                        "{}  [{}]  {} -> {}  {}",
                        r.release_id,
                        r.state.as_str(),
                        r.source_branch,
                        r.target_name,
                        r.title
                    );
                }
            }
        }
        ReleaseCommands::Inspect { id } => {
            let rel = releases.get_release(&id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rel)?);
            } else {
                println!("Release:   {} [{}]", rel.release_id, rel.state.as_str());
                println!("Route:     {} -> {}", rel.source_branch, rel.target_name);
                println!("Changeset: {}", rel.changeset_id);
                println!("Title:     {}", rel.title);
                for c in &rel.checks {
                    println!(
                        "  check {:18} {:?} ({}ms, {} findings)",
                        c.check_name,
                        c.status,
                        c.duration_ms,
                        c.findings.len()
                    );
                }
            }
        }
        ReleaseCommands::Check {
            id,
            target_db,
            target_uri,
            schema,
            shadow_query,
        } => {
            if target_db.is_some() == target_uri.is_some() {
                anyhow::bail!("specify exactly one of --target-db or --target-uri");
            }
            if shadow_query.is_empty() {
                anyhow::bail!("at least one representative --shadow-query is required; skipped replay cannot authorize promotion");
            }
            let queries: Vec<ShadowQueryShape> = shadow_query
                .into_iter()
                .enumerate()
                .map(|(index, sql)| ShadowQueryShape {
                    name: format!("query-{}", index + 1),
                    sql,
                })
                .collect();
            let rel = releases.get_release(&id)?;
            let cs = store.changesets().inspect(&rel.changeset_id)?;
            let policy = Arc::new(bw_gateway::GatewayPolicyEngine::default());
            let mut checks: Vec<Box<dyn ReleaseCheck>> = vec![
                Box::new(LockRiskCheck {
                    engine: if target_db.is_some() {
                        EngineKind::Sqlite
                    } else {
                        EngineKind::Postgres
                    },
                    strict_concurrent_index: target_db.is_none(),
                }),
                Box::new(PiiPolicyCheck {
                    policy,
                    touched_columns: Vec::new(),
                }),
            ];
            if let Some(ref db_path) = target_db {
                checks.push(Box::new(DryRunRollbackCheck::for_sqlite_file(
                    db_path, true,
                )));
                checks.push(Box::new(ShadowQueryCheck::for_sqlite_file(
                    db_path,
                    queries.clone(),
                )));
            } else if let Some(ref uri) = target_uri {
                checks.push(Box::new(DryRunRollbackCheck::for_postgres(
                    uri, &schema, true,
                )));
                checks.push(Box::new(ShadowQueryCheck::for_postgres(
                    uri,
                    queries.clone(),
                )));
            }
            let updated = run_release_checks(
                &releases,
                &rel.release_id,
                &cs.forward_sql,
                &cs.rollback_sql,
                &rel.base_schema_hash,
                &checks,
            )
            .await?;
            let ready = updated.state == ReleaseState::Ready;
            if json {
                println!("{}", serde_json::to_string_pretty(&updated)?);
            } else {
                println!(
                    "backwrite: release {} checks complete -> {}",
                    updated.release_id,
                    updated.state.as_str()
                );
            }
            if !ready {
                anyhow::bail!("release checks did not pass; promotion is blocked");
            }
        }
        ReleaseCommands::Comment {
            id,
            message,
            line,
            author,
        } => {
            let cmt = releases.add_comment(&id, &author, line, &message)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&cmt)?);
            } else {
                println!("backwrite: comment {} added to {}", cmt.comment_id, id);
            }
        }
        ReleaseCommands::Close { id } => {
            let closed = releases.close_release(&id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&closed)?);
            } else {
                println!(
                    "backwrite: closed release {} -> {}",
                    closed.release_id,
                    closed.state.as_str()
                );
            }
        }
        ReleaseCommands::Promote {
            id,
            target_db,
            target_uri,
            applied_by,
        } => {
            let promoter = build_cli_promoter(target_db.as_deref(), target_uri.as_deref())?;
            let updated = promote_release(
                &releases,
                &store.changesets(),
                &id,
                promoter.as_ref(),
                &applied_by,
            )
            .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&updated)?);
            } else {
                println!(
                    "backwrite: promoted release {} -> {}",
                    updated.release_id,
                    updated.state.as_str()
                );
            }
        }
        ReleaseCommands::Rollback {
            id,
            target_db,
            target_uri,
            applied_by,
        } => {
            let promoter = build_cli_promoter(target_db.as_deref(), target_uri.as_deref())?;
            let updated = rollback_release(
                &releases,
                &store.changesets(),
                &id,
                promoter.as_ref(),
                &applied_by,
            )
            .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&updated)?);
            } else {
                println!(
                    "backwrite: rolled back release {} -> {}",
                    updated.release_id,
                    updated.state.as_str()
                );
            }
        }
    }
    Ok(())
}

fn build_cli_promoter(
    target_db: Option<&Path>,
    target_uri: Option<&str>,
) -> Result<Box<dyn VendorPromoter>> {
    if let Some(path) = target_db {
        return Ok(Box::new(LocalSqlitePromoter::new(
            path,
            "local-main",
            3_000,
        )));
    }
    if let Some(uri) = target_uri {
        if std::env::var_os("BW_MUTATION_FENCE_FILE").is_some() {
            anyhow::bail!("a SQLite fence cannot authorize an unfenced PostgreSQL target");
        }
        return Ok(Box::new(ExternalPostgresPromoter::new(
            "external-postgres",
            uri,
            "public",
            ReleasesConfig::default(),
        )));
    }
    anyhow::bail!("pass --target-db <sqlite_path> or --target-uri <postgres_uri>")
}
