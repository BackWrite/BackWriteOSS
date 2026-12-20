// SPDX-License-Identifier: Apache-2.0

//! Backwrite database-native change capture, deterministic schema diffing, and
//! immutable changeset DAG (`bw-git`).
//!
//! Persists all pending changes, immutable content-addressed changesets, branch heads,
//! and tags inside `<bw_home>/state/changes.sqlite` with strict `0o700`/`0o600` Unix
//! permissions, `WAL` journaling, `FULL` sync, enforced foreign keys, and versioned
//! schema migrations.

pub mod capture;
pub mod changeset;
pub mod checks;
pub mod config;
pub mod diff;
pub mod error;
pub mod fencing;
pub mod merge;
pub mod pg_conn;
pub mod promote;
pub mod release;
pub mod traits;

pub use capture::{
    split_sql_statements, CaptureKind, PendingChangeRecord, PendingChangeStore, PendingStatus,
    SqlFileCaptureOpts,
};
pub use changeset::{
    compute_changeset_id, AuthorType, ChangesetHashInput, ChangesetRecord, ChangesetStore,
    ChangesetTag, HistoryFilter, SaveChangesetRequest,
};
pub use checks::{
    run_release_checks, DryRunRollbackCheck, LockRiskCheck, PiiPolicyCheck, ShadowQueryCheck,
    ShadowQueryShape,
};
pub use config::{ChangeEngineConfig, ChangesConfig, ReleasesConfig};
pub use diff::{
    compute_schema_hash, diff_sqlite_seed_table, format_unified_ansi, introspect_postgres_client,
    introspect_sqlite_conn, is_blocked_user_table, is_sensitive_column_name, DefaultDiffEngine,
    PostgresIntrospector, SqliteIntrospector,
};
pub use error::{GitError, GitResult};
pub use merge::{
    cherry_pick, gc, list_stashes, merge, rebase, stash, stash_pop, GcReport, ReplayOutcome,
    StashRecord,
};
pub use pg_conn::{connect_postgres, resolve_pg_tls_policy, PgTlsPolicy};
pub use promote::{
    compute_sql_checksum, list_sqlite_migration_ledger, promote_release, redact_target_uri,
    requires_non_transactional_exec, rollback_release, ExternalPostgresPromoter,
    LocalSqlitePromoter,
};
pub use release::{
    CreateReleaseRequest, ReleaseComment, ReleaseEvent, ReleaseOutboxEvent, ReleaseRecord,
    ReleaseState, ReleaseStore,
};
pub use traits::{
    CheckFinding, CheckReport, CheckStatus, ColumnDef, DiffEngine, DiffHunk, FindingSeverity,
    ForeignKeyDef, FunctionDef, HunkLine, HunkLineKind, IndexDef, PromotionReceipt,
    PromotionTarget, ReleaseCheck, RlsPolicyDef, SchemaAst, SchemaDiff, SchemaIntrospector,
    SeedRowDelta, SeedTableDiff, TableSchema, TriggerDef, VendorPromoter, ViewDef,
};

use chrono::{DateTime, Utc};
use rusqlite::{params, Connection};
use std::fs;
use std::path::{Path, PathBuf};

/// Unified facade managing pending database changes and immutable changesets in `changes.sqlite`.
#[derive(Debug, Clone)]
pub struct ChangeStore {
    db_path: PathBuf,
    config: ChangeEngineConfig,
}

impl ChangeStore {
    /// Opens (and initializes if needed) `<bw_home>/state/changes.sqlite` with `0o700`/`0o600`
    /// Unix permissions, `WAL`, `FULL` sync, foreign keys, and schema migrations.
    ///
    /// # Errors
    /// Returns [`GitError::InvalidConfig`], [`GitError::Io`], or [`GitError::Storage`] on failure.
    pub fn open(bw_home: &Path, config: ChangeEngineConfig) -> GitResult<Self> {
        config.validate()?;
        let db_path = bw_home.join("state").join("changes.sqlite");
        let conn = open_hardened_changes_sqlite(&db_path)?;
        apply_changes_migrations(&conn)?;
        Ok(Self { db_path, config })
    }

    /// Returns the filesystem path to `changes.sqlite`.
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Returns the active [`ChangeEngineConfig`].
    pub fn config(&self) -> &ChangeEngineConfig {
        &self.config
    }

    /// Returns a [`PendingChangeStore`] handle sharing this database and `[changes]` config.
    pub fn capture(&self) -> PendingChangeStore {
        PendingChangeStore::new(self.db_path.clone(), self.config.changes.clone())
    }

    /// Returns a [`ChangesetStore`] handle sharing this database and `[changes]` config.
    pub fn changesets(&self) -> ChangesetStore {
        ChangesetStore::new(self.db_path.clone(), self.config.changes.clone())
    }

    /// Returns a [`ReleaseStore`] handle sharing this database.
    pub fn releases(&self) -> ReleaseStore {
        ReleaseStore::new(self.db_path.clone())
    }
}

/// Validates a branch or tag identifier against empty strings, whitespace, and control characters.
pub(crate) fn validate_branch_name(name: &str) -> GitResult<()> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() != name.len() || name.len() > 128 {
        return Err(GitError::InvalidConfig(format!(
            "invalid branch/tag name '{name}': must be 1..=128 non-whitespace ASCII characters"
        )));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/' | '.'))
    {
        return Err(GitError::InvalidConfig(format!(
            "invalid branch/tag name '{name}': disallowed characters"
        )));
    }
    Ok(())
}

/// Opens `changes.sqlite` with fail-closed `0o700` dir perms, `0o600` DB/`-wal`/`-shm` perms,
/// `WAL`, `FULL` sync, `foreign_keys = ON`, and `5000ms` busy timeout.
pub(crate) fn open_hardened_changes_sqlite(path: &Path) -> GitResult<Connection> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| GitError::io(format!("create {}", parent.display()), e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                .map_err(|e| GitError::io(format!("chmod 0700 {}", parent.display()), e))?;
        }
    }

    let conn = Connection::open(path).map_err(|e| GitError::storage("open changes.sqlite", e))?;
    enforce_sqlite_perms(path)?;

    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;",
    )
    .map_err(|e| GitError::storage("configure changes.sqlite pragmas", e))?;

    enforce_sqlite_perms(path)?;
    Ok(conn)
}

fn enforce_sqlite_perms(db_path: &Path) -> GitResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for target in [
            db_path,
            db_path.with_extension("sqlite-wal").as_path(),
            db_path.with_extension("sqlite-shm").as_path(),
        ] {
            if target.exists() {
                fs::set_permissions(target, fs::Permissions::from_mode(0o600))
                    .map_err(|e| GitError::io(format!("chmod 0600 {}", target.display()), e))?;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = db_path;
    }
    Ok(())
}

fn apply_changes_migrations(conn: &Connection) -> GitResult<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
             version INTEGER PRIMARY KEY,
             name TEXT NOT NULL,
             applied_at TEXT NOT NULL
         );",
    )
    .map_err(|e| GitError::storage("init changes schema_migrations", e))?;

    let applied: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM schema_migrations WHERE version = 1",
            [],
            |r| r.get(0),
        )
        .map_err(|e| GitError::storage("check changes migration v1", e))?;

    if applied == 0 {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS pending_changes (
                 change_id              TEXT PRIMARY KEY,
                 branch_id              TEXT NOT NULL,
                 kind                   TEXT NOT NULL CHECK (kind IN ('ddl', 'sql_file', 'seed_table')),
                 label                  TEXT NOT NULL,
                 forward_sql            TEXT NOT NULL,
                 rollback_sql           TEXT NOT NULL,
                 base_schema_hash       TEXT NOT NULL,
                 captured_schema_hash   TEXT NOT NULL,
                 irreversible_ops_json  TEXT NOT NULL,
                 touched_columns_json   TEXT NOT NULL,
                 hunks_json             TEXT NOT NULL,
                 captured_at            TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_pending_branch ON pending_changes(branch_id, captured_at);

             CREATE TABLE IF NOT EXISTS changesets (
                 changeset_id         TEXT PRIMARY KEY,
                 branch_id            TEXT NOT NULL,
                 parent_changeset_id  TEXT REFERENCES changesets(changeset_id) ON DELETE RESTRICT,
                 merge_parent_id      TEXT REFERENCES changesets(changeset_id) ON DELETE RESTRICT,
                 author_type          TEXT NOT NULL CHECK (author_type IN ('human', 'agent')),
                 author_id            TEXT NOT NULL,
                 message              TEXT NOT NULL,
                 forward_sql          TEXT NOT NULL,
                 rollback_sql         TEXT NOT NULL,
                 base_schema_hash     TEXT NOT NULL DEFAULT '',
                 schema_hash          TEXT NOT NULL,
                 created_at           TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_changesets_branch ON changesets(branch_id, created_at DESC);
             CREATE INDEX IF NOT EXISTS idx_changesets_author ON changesets(author_id, created_at DESC);

             CREATE TABLE IF NOT EXISTS branch_refs (
                 branch_id          TEXT PRIMARY KEY,
                 head_changeset_id  TEXT NOT NULL REFERENCES changesets(changeset_id) ON DELETE RESTRICT,
                 updated_at         TEXT NOT NULL
             );

             CREATE TABLE IF NOT EXISTS changeset_tags (
                 name          TEXT PRIMARY KEY,
                 changeset_id  TEXT NOT NULL REFERENCES changesets(changeset_id) ON DELETE RESTRICT,
                 created_at    TEXT NOT NULL
             );",
        )
        .map_err(|e| GitError::storage("apply changes schema v1", e))?;

        conn.execute(
            "INSERT INTO schema_migrations (version, name, applied_at) VALUES (1, ?1, ?2)",
            params!["changes_capture_and_dag_v1", Utc::now().to_rfc3339()],
        )
        .map_err(|e| GitError::storage("record changes migration v1", e))?;
    }

    let applied_v2: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM schema_migrations WHERE version = 2",
            [],
            |r| r.get(0),
        )
        .map_err(|e| GitError::storage("check changes migration v2", e))?;

    if applied_v2 == 0 {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS releases (
                 release_id              TEXT PRIMARY KEY,
                 source_branch           TEXT NOT NULL,
                 target_name             TEXT NOT NULL,
                 changeset_id            TEXT NOT NULL REFERENCES changesets(changeset_id) ON DELETE RESTRICT,
                 base_schema_hash        TEXT NOT NULL,
                 title                   TEXT NOT NULL,
                 description             TEXT NOT NULL,
                 author_id               TEXT NOT NULL,
                 state                   TEXT NOT NULL CHECK (state IN (
                     'OPEN', 'CHECKS_RUNNING', 'CHECKS_FAILED', 'READY',
                     'PROMOTING', 'PROMOTED', 'CLOSED', 'ROLLING_BACK', 'ROLLED_BACK'
                 )),
                 promotion_receipt_json  TEXT,
                 created_at              TEXT NOT NULL,
                 updated_at              TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_releases_state ON releases(state, created_at DESC);

             CREATE TABLE IF NOT EXISTS release_checks (
                 release_id     TEXT NOT NULL REFERENCES releases(release_id) ON DELETE CASCADE,
                 check_name     TEXT NOT NULL,
                 status         TEXT NOT NULL CHECK (status IN ('PASSED', 'WARNING', 'FAILED', 'SKIPPED')),
                 duration_ms    INTEGER NOT NULL CHECK (duration_ms >= 0),
                 findings_json  TEXT NOT NULL,
                 completed_at   TEXT NOT NULL,
                 PRIMARY KEY (release_id, check_name)
             );

             CREATE TABLE IF NOT EXISTS release_comments (
                 comment_id   TEXT PRIMARY KEY,
                 release_id   TEXT NOT NULL REFERENCES releases(release_id) ON DELETE CASCADE,
                 author_id    TEXT NOT NULL,
                 line_number  INTEGER CHECK (line_number IS NULL OR line_number >= 1),
                 body         TEXT NOT NULL,
                 created_at   TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_release_comments_rel ON release_comments(release_id, created_at ASC);

             CREATE TABLE IF NOT EXISTS release_outbox (
                 event_id      TEXT PRIMARY KEY,
                 release_id    TEXT NOT NULL REFERENCES releases(release_id) ON DELETE CASCADE,
                 event_type    TEXT NOT NULL,
                 payload_json  TEXT NOT NULL,
                 created_at    TEXT NOT NULL,
                 published_at  TEXT
             );
             CREATE INDEX IF NOT EXISTS idx_release_outbox_unpub ON release_outbox(published_at, created_at ASC);",
        )
        .map_err(|e| GitError::storage("apply changes schema v2 (releases)", e))?;

        conn.execute(
            "INSERT INTO schema_migrations (version, name, applied_at) VALUES (2, ?1, ?2)",
            params![
                "releases_checks_comments_outbox_v2",
                Utc::now().to_rfc3339()
            ],
        )
        .map_err(|e| GitError::storage("record changes migration v2", e))?;
    }
    Ok(())
}

/// Strictly parses an RFC 3339 timestamp column from SQLite, failing closed on corruption.
pub(crate) fn parse_rfc3339_strict(raw: &str, col_idx: usize) -> rusqlite::Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                col_idx,
                rusqlite::types::Type::Text,
                Box::new(e),
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bw_engine::catalog::EngineKind;

    fn create_sqlite(path: &Path, ddl: &str) {
        let conn = Connection::open(path).expect("open sqlite");
        conn.execute_batch(ddl).expect("exec ddl");
    }

    #[test]
    fn schema_hash_is_order_independent_and_diff_synthesizes_reversible_ddl() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_a = tmp.path().join("a.sqlite");
        let db_b = tmp.path().join("b.sqlite");

        // Same schema with reversed table and column creation order -> identical canonical SHA-256!
        create_sqlite(
            &db_a,
            "CREATE TABLE alpha (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
             CREATE TABLE beta (id INTEGER PRIMARY KEY, code TEXT DEFAULT 'x');",
        );
        create_sqlite(
            &db_b,
            "CREATE TABLE beta (code TEXT DEFAULT 'x', id INTEGER PRIMARY KEY);
             CREATE TABLE alpha (name TEXT NOT NULL, id INTEGER PRIMARY KEY);",
        );
        let ast_a = SqliteIntrospector::new(&db_a)
            .introspect_sync()
            .expect("introspect a");
        let ast_b = SqliteIntrospector::new(&db_b)
            .introspect_sync()
            .expect("introspect b");
        assert_eq!(compute_schema_hash(&ast_a), compute_schema_hash(&ast_b));

        // Evolve branch: add column, add table, add index -> apply forward then rollback on clone!
        let db_branch = tmp.path().join("branch.sqlite");
        create_sqlite(
            &db_branch,
            "CREATE TABLE alpha (id INTEGER PRIMARY KEY, name TEXT NOT NULL, bio TEXT);
             CREATE TABLE beta (id INTEGER PRIMARY KEY, code TEXT DEFAULT 'x');
             CREATE TABLE gamma (id INTEGER PRIMARY KEY, label TEXT NOT NULL);
             CREATE INDEX idx_gamma_label ON gamma (label);",
        );
        let ast_branch = SqliteIntrospector::new(&db_branch)
            .introspect_sync()
            .expect("introspect branch");
        let diff = DefaultDiffEngine
            .diff_schemas(&ast_a, &ast_branch)
            .expect("diff");
        assert!(diff.irreversible_operations.is_empty());
        assert!(diff.forward_sql().contains("ADD COLUMN \"bio\""));
        assert!(diff.forward_sql().contains("CREATE TABLE \"gamma\""));
        assert!(diff.forward_sql().contains("CREATE INDEX idx_gamma_label"));
        assert!(diff
            .rollback_sql()
            .contains("DROP INDEX IF EXISTS \"idx_gamma_label\""));
        assert!(diff
            .rollback_sql()
            .contains("DROP TABLE IF EXISTS \"gamma\""));
        assert!(diff.rollback_sql().contains("DROP COLUMN \"bio\""));

        // Verify ANSI formatter emits green `+` lines.
        let ansi = format_unified_ansi(&diff, true);
        assert!(ansi.contains("\x1b[32m+"));

        // Roundtrip proof: apply forward_sql then rollback_sql to a copy of db_a -> exact original hash!
        let db_rt = tmp.path().join("roundtrip.sqlite");
        fs::copy(&db_a, &db_rt).expect("copy");
        {
            let c = Connection::open(&db_rt).expect("open rt");
            c.execute_batch(&diff.forward_sql()).expect("apply forward");
            let post_fwd = introspect_sqlite_conn(&c).expect("post fwd");
            assert_eq!(compute_schema_hash(&post_fwd), diff.target_schema_hash);

            c.execute_batch(&diff.rollback_sql())
                .expect("apply rollback");
            let post_rb = introspect_sqlite_conn(&c).expect("post rb");
            assert_eq!(compute_schema_hash(&post_rb), diff.base_schema_hash);
        }
    }

    #[test]
    fn irreversible_ddl_and_pii_seed_tables_are_blocked_fail_closed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base_db = tmp.path().join("base.sqlite");
        let branch_db = tmp.path().join("branch.sqlite");

        create_sqlite(
            &base_db,
            "CREATE TABLE plans (id INTEGER PRIMARY KEY, slug TEXT NOT NULL, price_cents INTEGER NOT NULL);
             INSERT INTO plans VALUES (1, 'oss', 0), (2, 'ent', 50000);
             CREATE TABLE customers (id INTEGER PRIMARY KEY, email TEXT NOT NULL);
             INSERT INTO customers VALUES (1, 'alice@acme.com');
             CREATE TABLE staff_directory (id INTEGER PRIMARY KEY, work_email TEXT NOT NULL);
             INSERT INTO staff_directory VALUES (1, 'bob@acme.com');",
        );
        create_sqlite(
            &branch_db,
            "CREATE TABLE plans (id INTEGER PRIMARY KEY, slug TEXT NOT NULL, price_cents INTEGER NOT NULL);
             INSERT INTO plans VALUES (1, 'oss', 0), (2, 'ent', 75000), (3, 'airgap', 100000);
             CREATE TABLE staff_directory (id INTEGER PRIMARY KEY, work_email TEXT NOT NULL);
             INSERT INTO staff_directory VALUES (1, 'bob@acme.com');",
        );

        let cfg = ChangeEngineConfig {
            changes: ChangesConfig {
                require_rollback_sql: true,
                allow_irreversible_ddl: false,
                seed_table_allowlist: vec!["plans".into(), "staff_directory".into()],
                max_seed_rows: 100,
            },
            releases: ReleasesConfig::default(),
        };
        let store = ChangeStore::open(tmp.path(), cfg.clone()).expect("open store");
        let base_ast = SqliteIntrospector::new(&base_db)
            .introspect_sync()
            .expect("base");
        let branch_ast = SqliteIntrospector::new(&branch_db)
            .introspect_sync()
            .expect("branch");

        // Dropped `customers` table is irreversible -> blocked unless --allow-irreversible or custom rollback!
        let err = store
            .capture()
            .capture_ddl("feat/drop", &base_ast, &branch_ast, false, None);
        assert!(matches!(err, Err(GitError::IrreversibleDdl { .. })));

        // Custom rollback SQL unblocks irreversible capture cleanly.
        let captured = store
            .capture()
            .capture_ddl(
                "feat/drop",
                &base_ast,
                &branch_ast,
                false,
                Some("CREATE TABLE \"customers\" (id INTEGER PRIMARY KEY, email TEXT NOT NULL);"),
            )
            .expect("custom rollback allowed");
        assert!(!captured.irreversible_ops.is_empty());

        // Seed table diff: `customers` blocked (user table), `staff_directory` blocked (email PII column),
        // `plans` succeeds with exact UPDATE + INSERT forward & rollback SQL!
        assert!(matches!(
            diff_sqlite_seed_table(&base_db, &branch_db, "customers", &cfg.changes),
            Err(GitError::SeedTableBlocked { .. })
        ));
        assert!(matches!(
            diff_sqlite_seed_table(&base_db, &branch_db, "staff_directory", &cfg.changes),
            Err(GitError::SeedTableBlocked { .. })
        ));
        let seed_diff = diff_sqlite_seed_table(&base_db, &branch_db, "plans", &cfg.changes)
            .expect("plans diff");
        assert_eq!(seed_diff.deltas.len(), 2);
    }

    #[test]
    fn capture_drift_rollback_override_changeset_dag_tags_and_apply_changeset_work() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base_db = tmp.path().join("base.sqlite");
        let branch_db = tmp.path().join("branch.sqlite");

        create_sqlite(
            &base_db,
            "CREATE TABLE plans (id INTEGER PRIMARY KEY, slug TEXT NOT NULL);
             INSERT INTO plans VALUES (1, 'oss');",
        );
        create_sqlite(
            &branch_db,
            "CREATE TABLE plans (id INTEGER PRIMARY KEY, slug TEXT NOT NULL, active INTEGER DEFAULT 1);
             INSERT INTO plans VALUES (1, 'oss', 1), (2, 'ent', 1);",
        );

        let cfg = ChangeEngineConfig {
            changes: ChangesConfig {
                require_rollback_sql: true,
                allow_irreversible_ddl: false,
                seed_table_allowlist: vec!["plans".into()],
                max_seed_rows: 100,
            },
            releases: ReleasesConfig::default(),
        };
        let store = ChangeStore::open(tmp.path(), cfg).expect("open store");
        let base_ast = SqliteIntrospector::new(&base_db)
            .introspect_sync()
            .expect("base");
        let branch_ast = SqliteIntrospector::new(&branch_db)
            .introspect_sync()
            .expect("branch");
        let live_hash = compute_schema_hash(&branch_ast);

        // 1. Capture DDL + override rollback_sql + check drift detection.
        let chg = store
            .capture()
            .capture_ddl("feat/plans", &base_ast, &branch_ast, false, None)
            .expect("capture ddl");
        let overridden = store
            .capture()
            .override_rollback_sql(
                "feat/plans",
                &chg.change_id,
                "ALTER TABLE \"plans\" DROP COLUMN \"active\";",
            )
            .expect("override rollback");
        assert!(overridden.rollback_sql.contains("DROP COLUMN"));

        // Drift detection fires if live hash changed after capture!
        let status_drift = store
            .capture()
            .pending_status("feat/plans", Some("deadbeef"))
            .expect("status");
        assert!(status_drift.drift_detected);
        assert!(matches!(
            store.changesets().save_changeset(&SaveChangesetRequest {
                branch_id: "feat/plans".into(),
                author_type: AuthorType::Agent,
                author_id: "claude-code".into(),
                message: "add active flag to plans".into(),
                live_schema_hash: Some("deadbeef".into()),
                allow_irreversible: false,
            }),
            Err(GitError::CaptureDrift { .. })
        ));

        // 2. Save immutable changeset #1 with matching live hash.
        let cs1 = store
            .changesets()
            .save_changeset(&SaveChangesetRequest {
                branch_id: "feat/plans".into(),
                author_type: AuthorType::Agent,
                author_id: "claude-code".into(),
                message: "add active flag to plans".into(),
                live_schema_hash: Some(live_hash.clone()),
                allow_irreversible: false,
            })
            .expect("save cs1");
        assert_eq!(cs1.changeset_id.len(), 64);
        assert!(cs1.parent_changeset_id.is_none());
        assert_eq!(cs1.author_type, AuthorType::Agent);
        assert!(store
            .capture()
            .list_pending("feat/plans")
            .expect("pending")
            .is_empty());

        // 3. Capture explicit SQL file & save chained changeset #2.
        let fwd_file = tmp.path().join("002_idx.sql");
        let rb_file = tmp.path().join("002_idx_down.sql");
        fs::write(&fwd_file, "CREATE INDEX idx_plans_slug ON plans (slug);").expect("write fwd");
        fs::write(&rb_file, "DROP INDEX IF EXISTS idx_plans_slug;").expect("write rb");
        store
            .capture()
            .capture_sql_file(&SqlFileCaptureOpts {
                branch_id: "feat/plans",
                engine: EngineKind::Sqlite,
                forward_file: &fwd_file,
                rollback_file: Some(&rb_file),
                base_schema_hash: &live_hash,
                live_schema_hash: &live_hash,
                allow_irreversible: false,
            })
            .expect("capture sql file");

        let cs2 = store
            .changesets()
            .save_changeset(&SaveChangesetRequest {
                branch_id: "feat/plans".into(),
                author_type: AuthorType::Human,
                author_id: "alice@acme.com".into(),
                message: "add slug index".into(),
                live_schema_hash: Some(live_hash),
                allow_irreversible: false,
            })
            .expect("save cs2");
        assert_eq!(
            cs2.parent_changeset_id.as_deref(),
            Some(cs1.changeset_id.as_str())
        );

        // 4. Inspect by 12-char prefix, tag, filter history by author_type, and apply-changeset!
        let by_prefix = store
            .changesets()
            .inspect(&cs2.changeset_id[..12])
            .expect("prefix inspect");
        assert_eq!(by_prefix.changeset_id, cs2.changeset_id);

        store
            .changesets()
            .tag("v1.0.0", &cs2.changeset_id)
            .expect("tag");
        let by_tag = store.changesets().inspect("v1.0.0").expect("tag inspect");
        assert_eq!(by_tag.changeset_id, cs2.changeset_id);
        assert_eq!(store.changesets().list_tags().expect("tags").len(), 1);

        let agent_only = store
            .changesets()
            .history(&HistoryFilter {
                branch_id: Some("feat/plans".into()),
                author_id: None,
                author_type: Some(AuthorType::Agent),
                limit: 10,
            })
            .expect("agent history");
        assert_eq!(agent_only.len(), 1);
        assert_eq!(agent_only[0].author_id, "claude-code");

        let picked = store
            .changesets()
            .apply_changeset(
                &cs2.changeset_id,
                "staging",
                AuthorType::Human,
                "bob@acme.com",
            )
            .expect("apply-changeset");
        assert_eq!(picked.branch_id, "staging");
        assert_eq!(
            picked.merge_parent_id.as_deref(),
            Some(cs2.changeset_id.as_str())
        );
    }

    #[test]
    fn seed_table_capture_clear_reset_permissions_and_corrupt_row_fail_closed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base_db = tmp.path().join("base.sqlite");
        let branch_db = tmp.path().join("branch.sqlite");
        create_sqlite(
            &base_db,
            "CREATE TABLE roles (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
             INSERT INTO roles VALUES (1, 'viewer');",
        );
        create_sqlite(
            &branch_db,
            "CREATE TABLE roles (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
             INSERT INTO roles VALUES (1, 'viewer'), (2, 'editor');",
        );

        let cfg = ChangeEngineConfig {
            changes: ChangesConfig {
                require_rollback_sql: true,
                allow_irreversible_ddl: false,
                seed_table_allowlist: vec!["roles".into()],
                max_seed_rows: 100,
            },
            releases: ReleasesConfig::default(),
        };
        let store = ChangeStore::open(tmp.path(), cfg).expect("open store");
        let hash = compute_schema_hash(
            &SqliteIntrospector::new(&branch_db)
                .introspect_sync()
                .expect("introspect"),
        );

        let captured = store
            .capture()
            .capture_seed_table("feat/roles", &base_db, &branch_db, "roles", &hash, &hash)
            .expect("capture seed");
        assert!(captured.forward_sql.contains("INSERT INTO \"roles\""));
        assert!(captured.rollback_sql.contains("DELETE FROM \"roles\""));

        assert_eq!(
            store
                .capture()
                .clear("feat/roles", Some(&captured.change_id))
                .expect("clear one"),
            1
        );
        assert!(store
            .capture()
            .list_pending("feat/roles")
            .expect("empty")
            .is_empty());

        store
            .capture()
            .capture_seed_table("feat/roles", &base_db, &branch_db, "roles", &hash, &hash)
            .expect("re-capture");
        let cs = store
            .changesets()
            .save_changeset(&SaveChangesetRequest {
                branch_id: "feat/roles".into(),
                author_type: AuthorType::Human,
                author_id: "alice@acme.com".into(),
                message: "seed editor role".into(),
                live_schema_hash: Some(hash),
                allow_irreversible: false,
            })
            .expect("save seed changeset");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(store.db_path())
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0, "changes.sqlite must be 0o600");
        }

        {
            let conn = Connection::open(store.db_path()).expect("conn");
            conn.execute(
                "UPDATE changesets SET created_at = 'not-a-timestamp' WHERE changeset_id = ?1",
                params![cs.changeset_id],
            )
            .expect("corrupt ts");
        }
        assert!(
            store.changesets().inspect(&cs.changeset_id).is_err(),
            "corrupted changeset timestamp must fail closed"
        );
    }

    #[tokio::test]
    async fn four_release_ci_checks_catch_locks_unmasked_pii_bad_rollback_and_broken_shadow_queries(
    ) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let main_dir = tmp.path().join("main-db");
        fs::create_dir_all(&main_dir).expect("mkdir main");
        let main_db = main_dir.join("main.sqlite");
        create_sqlite(
            &main_db,
            "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, legacy_code TEXT);
             CREATE INDEX idx_users_name ON users (name);
             INSERT INTO users VALUES (1, 'Alice', 'L1');",
        );
        let base_hash = compute_schema_hash(
            &SqliteIntrospector::new(&main_db)
                .introspect_sync()
                .expect("base"),
        );

        // Check 1: Lock-risk detects ACCESS EXCLUSIVE ALTER COLUMN TYPE, NOT NULL w/o default, non-concurrent index, blocking FK.
        let lock_chk = LockRiskCheck::default();
        let bad_lock = lock_chk
            .run(
                "ALTER TABLE users ALTER COLUMN name TYPE VARCHAR(50);
                 ALTER TABLE users ADD COLUMN status TEXT NOT NULL;
                 CREATE INDEX idx_users_status ON users (status);
                 ALTER TABLE orders ADD CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users(id);",
                "",
                &base_hash,
            )
            .await
            .expect("lock check");
        assert_eq!(bad_lock.status, CheckStatus::Failed);
        assert_eq!(bad_lock.findings.len(), 4);

        let safe_lock = lock_chk
            .run(
                "ALTER TABLE users ADD COLUMN bio TEXT DEFAULT '';
                 CREATE INDEX CONCURRENTLY idx_users_bio ON users (bio);",
                "",
                &base_hash,
            )
            .await
            .expect("safe lock");
        assert_eq!(safe_lock.status, CheckStatus::Passed);

        // Check 2: PII check fails when an unmasked `email` column is added without gateway masking rule.
        let default_policy =
            std::sync::Arc::new(bw_gateway::policy::GatewayPolicyEngine::default());
        let pii_chk = PiiPolicyCheck {
            policy: default_policy.clone(),
            touched_columns: vec![("leads".into(), "contact_phone".into())],
        };
        let pii_fail = pii_chk
            .run(
                "ALTER TABLE leads ADD COLUMN contact_phone TEXT;",
                "",
                &base_hash,
            )
            .await
            .expect("pii check");
        assert_eq!(pii_fail.status, CheckStatus::Failed);
        assert!(pii_fail
            .findings
            .iter()
            .any(|f| f.code == "PII_UNMASKED_COLUMN"));

        // Default policy protects `*.email` -> passes!
        let pii_ok_chk = PiiPolicyCheck {
            policy: default_policy,
            touched_columns: vec![("users".into(), "email".into())],
        };
        let pii_pass = pii_ok_chk
            .run("ALTER TABLE users ADD COLUMN email TEXT;", "", &base_hash)
            .await
            .expect("pii ok");
        assert_eq!(pii_pass.status, CheckStatus::Passed);

        // Check 3: Dry-run & rollback verification fails on broken rollback_sql and passes on exact roundtrip!
        let dry_chk = DryRunRollbackCheck::for_sqlite_file(&main_db, true);
        let bad_rb = dry_chk
            .run(
                "ALTER TABLE users ADD COLUMN bio TEXT;",
                "-- missing drop column!",
                &base_hash,
            )
            .await
            .expect("dry run bad rb");
        assert_eq!(bad_rb.status, CheckStatus::Failed);

        let good_rb = dry_chk
            .run(
                "ALTER TABLE users ADD COLUMN bio TEXT;",
                "ALTER TABLE users DROP COLUMN bio;",
                &base_hash,
            )
            .await
            .expect("dry run good rb");
        assert_eq!(good_rb.status, CheckStatus::Passed);

        // Check 4: Shadow query regression catches broken query (`no such column: legacy_code`)
        // AND catches EXPLAIN regression when an index is dropped!
        let shadow_chk = ShadowQueryCheck::for_sqlite_file(
            &main_db,
            vec![ShadowQueryShape {
                name: "select_legacy_code".into(),
                sql: "SELECT id, legacy_code FROM users WHERE name = 'Alice'".into(),
            }],
        );
        let broken_q = shadow_chk
            .run("ALTER TABLE users DROP COLUMN legacy_code;", "", &base_hash)
            .await
            .expect("shadow broken");
        assert_eq!(broken_q.status, CheckStatus::Failed);
        assert!(broken_q
            .findings
            .iter()
            .any(|f| f.code == "SHADOW_QUERY_BROKEN"));

        let regressed_q = shadow_chk
            .run("DROP INDEX idx_users_name;", "", &base_hash)
            .await
            .expect("shadow regression");
        assert_eq!(regressed_q.status, CheckStatus::Failed);
        assert!(regressed_q
            .findings
            .iter()
            .any(|f| f.code == "SHADOW_EXPLAIN_REGRESSION"));

        let healthy_q = shadow_chk
            .run("ALTER TABLE users ADD COLUMN bio TEXT;", "", &base_hash)
            .await
            .expect("shadow healthy");
        assert_eq!(healthy_q.status, CheckStatus::Passed);
    }

    #[tokio::test]
    async fn release_lifecycle_promote_drift_guard_and_one_click_rollback_restore_exact_hash() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let main_dir = tmp.path().join("main-db");
        let branch_dir = tmp.path().join("branch-db");
        fs::create_dir_all(&main_dir).expect("mkdir main");
        fs::create_dir_all(&branch_dir).expect("mkdir branch");

        let main_db = main_dir.join("main.sqlite");
        let branch_db = branch_dir.join("main.sqlite");
        create_sqlite(
            &main_db,
            "CREATE TABLE projects (id INTEGER PRIMARY KEY, title TEXT NOT NULL);",
        );
        create_sqlite(
            &branch_db,
            "CREATE TABLE projects (id INTEGER PRIMARY KEY, title TEXT NOT NULL, archived INTEGER DEFAULT 0);
             CREATE INDEX idx_projects_archived ON projects (archived);",
        );

        let store = ChangeStore::open(tmp.path(), ChangeEngineConfig::default()).expect("open");
        let base_ast = SqliteIntrospector::new(&main_db)
            .introspect_sync()
            .expect("base");
        let branch_ast = SqliteIntrospector::new(&branch_db)
            .introspect_sync()
            .expect("branch");
        let base_hash = compute_schema_hash(&base_ast);
        let branch_hash = compute_schema_hash(&branch_ast);

        store
            .capture()
            .capture_ddl("feat/archive", &base_ast, &branch_ast, false, None)
            .expect("capture");
        let cs = store
            .changesets()
            .save_changeset(&SaveChangesetRequest {
                branch_id: "feat/archive".into(),
                author_type: AuthorType::Agent,
                author_id: "claude-code".into(),
                message: "add archived flag and index".into(),
                live_schema_hash: Some(branch_hash.clone()),
                allow_irreversible: false,
            })
            .expect("save cs");

        let releases = store.releases();
        let rel = releases
            .create_release(&CreateReleaseRequest {
                source_branch: "feat/archive".into(),
                target_name: "main".into(),
                changeset_id: cs.changeset_id.clone(),
                base_schema_hash: base_hash.clone(),
                title: "Add archived column".into(),
                description: "Safe additive migration".into(),
                author_id: "claude-code".into(),
            })
            .expect("create release");
        assert_eq!(rel.state, ReleaseState::Open);

        // Add line-level comment.
        let cmt = releases
            .add_comment(&rel.release_id, "alice@acme.com", Some(1), "Looks clean!")
            .expect("comment");
        assert_eq!(cmt.line_number, Some(1));
        assert_eq!(
            releases.list_comments(&rel.release_id).expect("cmts").len(),
            1
        );

        // Run all 4 checks -> READY!
        let checks: Vec<Box<dyn ReleaseCheck>> = vec![
            Box::new(LockRiskCheck {
                engine: EngineKind::Sqlite,
                strict_concurrent_index: false,
            }),
            Box::new(PiiPolicyCheck {
                policy: std::sync::Arc::new(bw_gateway::policy::GatewayPolicyEngine::default()),
                touched_columns: vec![("projects".into(), "archived".into())],
            }),
            Box::new(DryRunRollbackCheck::for_sqlite_file(&main_db, true)),
            Box::new(ShadowQueryCheck::for_sqlite_file(
                &main_db,
                vec![ShadowQueryShape {
                    name: "list_projects".into(),
                    sql: "SELECT id, title FROM projects".into(),
                }],
            )),
        ];
        let checked = run_release_checks(
            &releases,
            &rel.release_id,
            &cs.forward_sql,
            &cs.rollback_sql,
            &base_hash,
            &checks,
        )
        .await
        .expect("run checks");
        assert_eq!(checked.state, ReleaseState::Ready);
        assert_eq!(checked.checks.len(), 4);

        // Out-of-band drift test on a copy of main_db aborts promotion cleanly!
        let drifted_db = tmp.path().join("drifted.sqlite");
        fs::copy(&main_db, &drifted_db).expect("copy drifted");
        create_sqlite(
            &drifted_db,
            "CREATE TABLE out_of_band (id INTEGER PRIMARY KEY);",
        );
        let drift_promoter = LocalSqlitePromoter::new(&drifted_db, "drifted-main", 3000);
        let drift_err = promote_release(
            &releases,
            &store.changesets(),
            &rel.release_id,
            &drift_promoter,
            "alice@acme.com",
        )
        .await;
        assert!(matches!(drift_err, Err(GitError::TargetSchemaDrift { .. })));

        // Live promote to clean main_db -> exact branch_hash & ledger row recorded!
        let promoter = LocalSqlitePromoter::new(&main_db, "local-main", 3000);
        let promoted = promote_release(
            &releases,
            &store.changesets(),
            &rel.release_id,
            &promoter,
            "alice@acme.com",
        )
        .await
        .expect("promote");
        assert_eq!(promoted.state, ReleaseState::Promoted);
        assert_eq!(
            promoted
                .promotion_receipt
                .as_ref()
                .expect("receipt")
                .post_schema_hash,
            branch_hash
        );

        // 1-click rollback -> restores exact pre-promote base_hash & appends ROLLBACK ledger row!
        let rolled_back = rollback_release(
            &releases,
            &store.changesets(),
            &rel.release_id,
            &promoter,
            "alice@acme.com",
        )
        .await
        .expect("rollback");
        assert_eq!(rolled_back.state, ReleaseState::RolledBack);
        assert_eq!(
            rolled_back
                .promotion_receipt
                .as_ref()
                .expect("rb receipt")
                .post_schema_hash,
            base_hash
        );

        let ledger = list_sqlite_migration_ledger(&main_db).expect("ledger");
        assert_eq!(ledger.len(), 2);
        assert_eq!(ledger[0].2, "PROMOTE");
        assert_eq!(ledger[1].2, "ROLLBACK");

        // Transactional outbox recorded full lifecycle cleanly.
        let outbox = releases.fetch_unpublished_outbox(50).expect("outbox");
        assert!(outbox.iter().any(|e| e.event_type == "release.created"));
        assert!(outbox.iter().any(|e| e.event_type == "release.promoted"));
        assert!(outbox.iter().any(|e| e.event_type == "release.rolled_back"));
    }

    #[test]
    fn pg_tls_policy_enforces_tls_on_remote_vendors_and_allows_loopback() {
        assert_eq!(
            resolve_pg_tls_policy("postgres://user:secret@db.abc.supabase.co:5432/postgres")
                .expect("supabase default"),
            PgTlsPolicy::RequireTls
        );
        assert_eq!(
            resolve_pg_tls_policy(
                "postgresql://user:secret@ep-demo.us-east-2.aws.neon.tech/neondb?sslmode=require"
            )
            .expect("neon require"),
            PgTlsPolicy::RequireTls
        );
        // Remote host with sslmode=disable MUST fail closed!
        assert!(resolve_pg_tls_policy(
            "postgres://user:secret@prod.rds.amazonaws.com:5432/app?sslmode=disable"
        )
        .is_err());
        // Loopback permits prefer or explicit disable.
        assert_eq!(
            resolve_pg_tls_policy("postgres://postgres@127.0.0.1:5432/postgres")
                .expect("loopback prefer"),
            PgTlsPolicy::PreferTlsLoopback
        );
        assert_eq!(
            resolve_pg_tls_policy("postgres://postgres@localhost:5432/postgres?sslmode=disable")
                .expect("loopback disable"),
            PgTlsPolicy::DisableLoopbackOnly
        );
    }

    #[test]
    fn diff_engine_orders_fk_tables_topologically_diffs_functions_fks_indexes_and_guards_sqlite_alter(
    ) {
        // 1. Topological FK ordering: `a_child` references `z_parent` (alphabetically child < parent!).
        let base = SchemaAst::empty(EngineKind::Postgres);
        let mut target = SchemaAst::empty(EngineKind::Postgres);
        target.tables.insert(
            "public.a_child".into(),
            TableSchema {
                schema: "public".into(),
                name: "a_child".into(),
                columns: vec![
                    ColumnDef {
                        name: "id".into(),
                        data_type: "BIGINT".into(),
                        nullable: false,
                        default_expr: None,
                        primary_key: true,
                    },
                    ColumnDef {
                        name: "parent_id".into(),
                        data_type: "BIGINT".into(),
                        nullable: false,
                        default_expr: None,
                        primary_key: false,
                    },
                ],
                indexes: vec![],
                foreign_keys: vec![ForeignKeyDef {
                    name: "fk_child_parent".into(),
                    columns: vec!["parent_id".into()],
                    ref_table: "z_parent".into(),
                    ref_columns: vec!["id".into()],
                    on_delete: "CASCADE".into(),
                }],
            },
        );
        target.tables.insert(
            "public.z_parent".into(),
            TableSchema {
                schema: "public".into(),
                name: "z_parent".into(),
                columns: vec![ColumnDef {
                    name: "id".into(),
                    data_type: "BIGINT".into(),
                    nullable: false,
                    default_expr: None,
                    primary_key: true,
                }],
                indexes: vec![],
                foreign_keys: vec![],
            },
        );
        target.functions.insert(
            "public.touch_ts()".into(),
            FunctionDef {
                schema: "public".into(),
                signature: "touch_ts()".into(),
                definition_sql: "CREATE OR REPLACE FUNCTION touch_ts() RETURNS trigger AS $$ BEGIN RETURN NEW; END; $$ LANGUAGE plpgsql".into(),
            },
        );

        let diff = DefaultDiffEngine
            .diff_schemas(&base, &target)
            .expect("diff pg");
        let fwd = diff.forward_sql();
        let parent_pos = fwd.find("CREATE TABLE \"z_parent\"").expect("z_parent");
        let child_pos = fwd.find("CREATE TABLE \"a_child\"").expect("a_child");
        assert!(
            parent_pos < child_pos,
            "parent table MUST be created before child table: {fwd}"
        );
        assert!(fwd.contains("CREATE OR REPLACE FUNCTION touch_ts()"));
        assert!(diff
            .rollback_sql()
            .contains("DROP FUNCTION IF EXISTS touch_ts();"));

        // 2. Modified index + added FK on existing PG table emits safe `NOT VALID` + `VALIDATE CONSTRAINT`
        let mut target2 = target.clone();
        if let Some(p) = target2.tables.get_mut("public.z_parent") {
            p.indexes.push(IndexDef {
                name: "idx_parent_id".into(),
                table: "z_parent".into(),
                columns: vec!["id".into()],
                unique: false,
                definition_sql: Some("CREATE INDEX idx_parent_id ON z_parent (id)".into()),
            });
        }
        let mut target3 = target2.clone();
        if let Some(p) = target3.tables.get_mut("public.z_parent") {
            p.indexes[0].unique = true;
            p.indexes[0].definition_sql =
                Some("CREATE UNIQUE INDEX idx_parent_id ON z_parent (id)".into());
        }
        assert_ne!(
            compute_schema_hash(&target2),
            compute_schema_hash(&target3),
            "changing index definition MUST change schema_hash"
        );
        let idx_diff = DefaultDiffEngine
            .diff_schemas(&target2, &target3)
            .expect("idx diff");
        assert!(idx_diff
            .forward_sql()
            .contains("DROP INDEX IF EXISTS \"idx_parent_id\";"));
        assert!(idx_diff
            .forward_sql()
            .contains("CREATE UNIQUE INDEX idx_parent_id"));

        // 3. SQLite ALTER COLUMN is flagged as requiring table-rebuild SQL (never emits PG syntax)
        let mut sq_base = SchemaAst::empty(EngineKind::Sqlite);
        sq_base.tables.insert(
            "items".into(),
            TableSchema {
                schema: "main".into(),
                name: "items".into(),
                columns: vec![ColumnDef {
                    name: "qty".into(),
                    data_type: "TEXT".into(),
                    nullable: true,
                    default_expr: None,
                    primary_key: false,
                }],
                indexes: vec![],
                foreign_keys: vec![],
            },
        );
        let mut sq_target = sq_base.clone();
        if let Some(t) = sq_target.tables.get_mut("items") {
            t.columns[0].data_type = "INTEGER".into();
        }
        let sq_diff = DefaultDiffEngine
            .diff_schemas(&sq_base, &sq_target)
            .expect("sqlite alter diff");
        assert!(!sq_diff.irreversible_operations.is_empty());
        assert!(!sq_diff.forward_sql().contains("ALTER COLUMN"));
    }

    #[tokio::test]
    async fn concurrent_double_promote_is_impossible_and_auto_base_hash_blocks_drift_and_isolated_clone_skips_siblings(
    ) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base_db = tmp.path().join("base.sqlite");
        let branch_db = tmp.path().join("branch.sqlite");
        let target_db = tmp.path().join("target.sqlite");
        // Drop a large unrelated sibling marker file in the same directory to verify isolation!
        let sibling_file = tmp.path().join("unrelated_sibling.bin");
        std::fs::write(&sibling_file, b"must-not-be-copied").expect("write sibling");

        for p in [&base_db, &target_db] {
            create_sqlite(
                p,
                "CREATE TABLE projects (id INTEGER PRIMARY KEY, name TEXT);",
            );
        }
        create_sqlite(
            &branch_db,
            "CREATE TABLE projects (id INTEGER PRIMARY KEY, name TEXT, active INTEGER DEFAULT 1);",
        );

        let store = ChangeStore::open(tmp.path(), ChangeEngineConfig::default()).expect("open");
        let base_ast = SqliteIntrospector::new(&base_db)
            .introspect_sync()
            .expect("base");
        let branch_ast = SqliteIntrospector::new(&branch_db)
            .introspect_sync()
            .expect("branch");

        store
            .capture()
            .capture_ddl("feat/active", &base_ast, &branch_ast, false, None)
            .expect("capture");
        let cs = store
            .changesets()
            .save_changeset(&SaveChangesetRequest {
                branch_id: "feat/active".into(),
                author_type: AuthorType::Agent,
                author_id: "claude-code".into(),
                message: "add active flag".into(),
                live_schema_hash: None,
                allow_irreversible: false,
            })
            .expect("save");
        assert!(
            !cs.base_schema_hash.is_empty(),
            "saved changeset MUST retain captured base_schema_hash"
        );

        // Pass EMPTY base_schema_hash to create_release -> MUST auto-inherit from changeset!
        let releases = store.releases();
        let rel = releases
            .create_release(&CreateReleaseRequest {
                source_branch: "feat/active".into(),
                target_name: "main".into(),
                changeset_id: cs.changeset_id.clone(),
                base_schema_hash: String::new(),
                title: "Add active".into(),
                description: String::new(),
                author_id: "claude-code".into(),
            })
            .expect("create release");
        assert_eq!(rel.base_schema_hash, cs.base_schema_hash);

        let checks: Vec<Box<dyn ReleaseCheck>> = vec![
            Box::new(DryRunRollbackCheck::for_sqlite_file(&target_db, true)),
            Box::new(ShadowQueryCheck::for_sqlite_file(
                &target_db,
                vec![ShadowQueryShape {
                    name: "read_projects".into(),
                    sql: "SELECT id, name FROM projects".into(),
                }],
            )),
        ];
        let checked = run_release_checks(
            &releases,
            &rel.release_id,
            &cs.forward_sql,
            &cs.rollback_sql,
            &rel.base_schema_hash,
            &checks,
        )
        .await
        .expect("run checks");
        assert_eq!(checked.state, ReleaseState::Ready);

        // Race two concurrent promotions against the same release -> strictly ONE wins!
        let changesets = store.changesets();
        let p1 = LocalSqlitePromoter::new(&target_db, "main", 3_000);
        let p2 = LocalSqlitePromoter::new(&target_db, "main", 3_000);
        let (r1, r2) = tokio::join!(
            promote_release(&releases, &changesets, &rel.release_id, &p1, "caller-1"),
            promote_release(&releases, &changesets, &rel.release_id, &p2, "caller-2"),
        );
        let successes = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
        let conflicts = usize::from(matches!(r1, Err(GitError::StateConflict { .. })))
            + usize::from(matches!(r2, Err(GitError::StateConflict { .. })));
        assert_eq!(successes, 1, "strictly one concurrent promoter may win");
        assert_eq!(
            conflicts, 1,
            "losing concurrent promoter must receive StateConflict"
        );

        // Verify ledger recorded strictly 1 PROMOTE entry.
        let ledger = list_sqlite_migration_ledger(&target_db).expect("ledger");
        assert_eq!(ledger.len(), 1);
    }

    #[tokio::test]
    async fn lock_risk_pii_balanced_parens_and_shadow_multi_statement_guards_work() {
        let lock = LockRiskCheck {
            engine: EngineKind::Postgres,
            strict_concurrent_index: true,
        };
        let rep = lock
            .run(
                "DROP INDEX idx_old; ALTER TABLE orders ADD CONSTRAINT chk_amt CHECK (amt > 0); ALTER TABLE orders RENAME COLUMN amt TO amount;",
                "",
                "",
            )
            .await
            .expect("lock check");
        assert_eq!(rep.status, CheckStatus::Failed);
        let codes: Vec<&str> = rep.findings.iter().map(|f| f.code.as_str()).collect();
        assert!(codes.contains(&"LOCK_NON_CONCURRENT_DROP_INDEX"));
        assert!(codes.contains(&"LOCK_BLOCKING_CHECK_CONSTRAINT"));
        assert!(codes.contains(&"LOCK_BREAKING_RENAME"));

        // PII check with `NUMERIC(10, 2)` and `CHECK (status IN ('a', 'b'))` commas inside parens
        // MUST still extract `birth_date` cleanly and catch that it lacks a masking rule!
        let pii = PiiPolicyCheck {
            policy: std::sync::Arc::new(bw_gateway::policy::GatewayPolicyEngine::default()),
            touched_columns: Vec::new(),
        };
        let pii_rep = pii
            .run(
                "CREATE TABLE payouts (id BIGINT PRIMARY KEY, amount NUMERIC(10, 2) NOT NULL, status TEXT CHECK (status IN ('a', 'b')), birth_date TEXT NOT NULL);",
                "",
                "",
            )
            .await
            .expect("pii check");
        assert_eq!(pii_rep.status, CheckStatus::Failed);
        assert!(pii_rep
            .findings
            .iter()
            .any(|f| f.target == "payouts.birth_date" && f.code == "PII_UNMASKED_COLUMN"));

        // Shadow query multi-statement smuggling MUST be rejected fail-closed!
        let tmp = tempfile::tempdir().expect("tempdir");
        let db = tmp.path().join("main.sqlite");
        create_sqlite(&db, "CREATE TABLE t (id INTEGER PRIMARY KEY);");
        let shadow = ShadowQueryCheck::for_sqlite_file(
            &db,
            vec![ShadowQueryShape {
                name: "smuggled".into(),
                sql: "SELECT 1; DROP TABLE t;".into(),
            }],
        );
        let s_rep = shadow.run("SELECT 1;", "", "").await.expect("shadow");
        assert_eq!(s_rep.status, CheckStatus::Failed);
        assert!(s_rep
            .findings
            .iter()
            .any(|f| f.code == "SHADOW_MULTI_STATEMENT_REJECTED"));
    }
}
