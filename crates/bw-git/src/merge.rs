// SPDX-License-Identifier: Apache-2.0

//! Branch merge, rebase, cherry-pick, stash and garbage collection over the
//! immutable changeset DAG.
//!
//! Every replay is hash-guarded. A changeset may only be applied when the
//! target branch head carries the `base_schema_hash` the changeset was
//! captured against. A mismatch is a conflict, and nothing is written.

use crate::capture::PendingChangeRecord;
use crate::changeset::{AuthorType, ChangesetRecord, HistoryFilter};
use crate::error::{GitError, GitResult};
use crate::{open_hardened_changes_sqlite, validate_branch_name, ChangeStore};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};

/// Result of a merge, rebase or cherry-pick replay.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReplayOutcome {
    /// Changesets applied to the target, oldest first.
    pub applied: Vec<ChangesetRecord>,
    /// `true` when nothing had to be applied.
    pub up_to_date: bool,
}

/// A saved set of uncommitted branch changes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StashRecord {
    /// Stash identity.
    pub stash_id: String,
    /// Branch the changes came from.
    pub branch_id: String,
    /// Operator message.
    pub message: String,
    /// Saved pending change identities, oldest first.
    pub change_ids: Vec<String>,
    /// UTC creation time.
    pub created_at: DateTime<Utc>,
}

/// What `gc` removed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GcReport {
    /// Stash rows deleted.
    pub stashes_removed: usize,
    /// Changesets deleted.
    pub changesets_removed: usize,
    /// Orphan changesets that would be deleted (dry run only).
    pub orphaned: Vec<String>,
}

const STASH_TABLE: &str = "CREATE TABLE IF NOT EXISTS changeset_stashes (
     stash_id     TEXT PRIMARY KEY,
     branch_id    TEXT NOT NULL,
     message      TEXT NOT NULL,
     payload_json TEXT NOT NULL,
     created_at   TEXT NOT NULL
 );
 CREATE INDEX IF NOT EXISTS idx_stashes_branch ON changeset_stashes(branch_id, created_at DESC);";

const ORPHAN_SQL: &str = "SELECT c.changeset_id FROM changesets c
     WHERE NOT EXISTS (SELECT 1 FROM branch_refs b WHERE b.head_changeset_id = c.changeset_id)
       AND NOT EXISTS (SELECT 1 FROM changesets p WHERE p.parent_changeset_id = c.changeset_id)
       AND NOT EXISTS (SELECT 1 FROM changesets m WHERE m.merge_parent_id = c.changeset_id)";

/// Creates the stash table when it is missing. Idempotent.
///
/// # Errors
/// Returns [`GitError::Storage`] when the table cannot be created.
fn ensure_stash_table(store: &ChangeStore) -> GitResult<()> {
    let conn = open_hardened_changes_sqlite(store.db_path())?;
    conn.execute_batch(STASH_TABLE)
        .map_err(|e| GitError::storage("create changeset_stashes", e))
}

/// Changesets on `branch` that `target` does not carry yet, oldest first.
///
/// A changeset is present on the target when the target holds one with the same
/// `merge_parent_id`, which is what a cherry-pick or an earlier merge writes.
///
/// # Errors
/// Returns [`GitError::Storage`] on SQLite failure.
fn pending_for_target(
    store: &ChangeStore,
    branch: &str,
    target: &str,
) -> GitResult<Vec<ChangesetRecord>> {
    let mut history = store.changesets().history(&HistoryFilter {
        branch_id: Some(branch.to_string()),
        author_id: None,
        author_type: None,
        limit: 500,
    })?;
    history.reverse();
    let conn = open_hardened_changes_sqlite(store.db_path())?;
    let mut pending = Vec::new();
    for record in history {
        let applied: Option<String> = conn
            .query_row(
                "SELECT changeset_id FROM changesets WHERE branch_id = ?1 AND merge_parent_id = ?2",
                params![target, record.changeset_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| GitError::storage("lookup applied changeset", e))?;
        if applied.is_none() {
            pending.push(record);
        }
    }
    Ok(pending)
}

/// Checks that `record` can replay onto the current `target` head.
///
/// # Errors
/// Returns [`GitError::StateConflict`] when the head schema hash differs from
/// the changeset base schema hash.
fn ensure_replayable(store: &ChangeStore, record: &ChangesetRecord, target: &str) -> GitResult<()> {
    let current = match store.changesets().head(target)? {
        None => String::new(),
        Some(id) => store.changesets().inspect(&id)?.schema_hash,
    };
    if record.base_schema_hash == current {
        return Ok(());
    }
    let want = if record.base_schema_hash.is_empty() {
        "<none>".to_string()
    } else {
        record.base_schema_hash.clone()
    };
    let have = if current.is_empty() {
        "<none>".to_string()
    } else {
        current
    };
    Err(GitError::StateConflict {
        action: format!("replay {}", record.changeset_id),
        reason: format!("target {target} schema hash {have} does not match base {want}"),
    })
}

/// Applies `records` to `target` as chained changesets.
///
/// # Errors
/// Returns [`GitError::StateConflict`] on the first conflict.
fn replay(
    store: &ChangeStore,
    records: &[ChangesetRecord],
    target: &str,
    author_type: AuthorType,
    author_id: &str,
) -> GitResult<Vec<ChangesetRecord>> {
    let mut applied = Vec::new();
    for record in records {
        ensure_replayable(store, record, target)?;
        applied.push(store.changesets().apply_changeset(
            &record.changeset_id,
            target,
            author_type,
            author_id,
        )?);
    }
    Ok(applied)
}

fn require_author(author_id: &str, action: &str) -> GitResult<()> {
    let author = author_id.trim();
    if author.is_empty() || author.len() > 128 {
        return Err(GitError::InvalidConfig(format!(
            "{action} requires an author of 1..=128 characters"
        )));
    }
    Ok(())
}

/// Merges `source` into `target` by replaying the changesets the target lacks.
///
/// # Errors
/// Returns [`GitError::StateConflict`] when a changeset does not fit the target
/// head, and [`GitError::InvalidConfig`] for the same branch or a bad author.
pub fn merge(
    store: &ChangeStore,
    source: &str,
    target: &str,
    author_type: AuthorType,
    author_id: &str,
) -> GitResult<ReplayOutcome> {
    validate_branch_name(source)?;
    validate_branch_name(target)?;
    if source == target {
        return Err(GitError::InvalidConfig(
            "cannot merge a branch into itself".to_string(),
        ));
    }
    require_author(author_id, "merge")?;
    let pending = pending_for_target(store, source, target)?;
    let applied = replay(store, &pending, target, author_type, author_id)?;
    Ok(ReplayOutcome {
        up_to_date: applied.is_empty(),
        applied,
    })
}

/// Applies one changeset to `target` with the same guard as a merge.
///
/// # Errors
/// Returns [`GitError::StateConflict`] on drift, [`GitError::NotFound`] for an
/// unknown changeset.
pub fn cherry_pick(
    store: &ChangeStore,
    changeset: &str,
    target: &str,
    author_type: AuthorType,
    author_id: &str,
) -> GitResult<ChangesetRecord> {
    validate_branch_name(target)?;
    require_author(author_id, "cherry-pick")?;
    let record = store.changesets().inspect(changeset)?;
    ensure_replayable(store, &record, target)?;
    store
        .changesets()
        .apply_changeset(&record.changeset_id, target, author_type, author_id)
}

/// Rebases the changesets of `branch` onto the current head of `onto`.
///
/// Each replayed changeset is a new changeset on `branch`, so the branch keeps
/// its identity. The first changeset must fit the new parent.
///
/// # Errors
/// Returns [`GitError::StateConflict`] on the first conflict.
pub fn rebase(
    store: &ChangeStore,
    branch: &str,
    onto: &str,
    author_type: AuthorType,
    author_id: &str,
) -> GitResult<ReplayOutcome> {
    validate_branch_name(branch)?;
    validate_branch_name(onto)?;
    if branch == onto {
        return Err(GitError::InvalidConfig(
            "cannot rebase a branch onto itself".to_string(),
        ));
    }
    require_author(author_id, "rebase")?;
    let mut history = store.changesets().history(&HistoryFilter {
        branch_id: Some(branch.to_string()),
        author_id: None,
        author_type: None,
        limit: 500,
    })?;
    history.reverse();
    if history.is_empty() {
        return Ok(ReplayOutcome {
            applied: Vec::new(),
            up_to_date: true,
        });
    }
    let onto_head = store.changesets().head(onto)?;
    let base = history[0].base_schema_hash.clone();
    let parent_hash = match onto_head {
        None => String::new(),
        Some(id) => store.changesets().inspect(&id)?.schema_hash,
    };
    if parent_hash != base {
        return Err(GitError::StateConflict {
            action: format!("rebase {branch} onto {onto}"),
            reason: format!(
                "base {base} does not match {onto} head {}",
                if parent_hash.is_empty() {
                    "<none>"
                } else {
                    &parent_hash
                }
            ),
        });
    }
    let mut applied = Vec::new();
    for (index, record) in history.iter().enumerate() {
        if index > 0 {
            let head = store.changesets().head(branch)?;
            let current = match head {
                None => String::new(),
                Some(id) => store.changesets().inspect(&id)?.schema_hash,
            };
            if record.base_schema_hash != current {
                return Err(GitError::StateConflict {
                    action: format!("rebase {}", record.changeset_id),
                    reason: "branch chain drifted during rebase".to_string(),
                });
            }
        }
        applied.push(store.changesets().apply_changeset(
            &record.changeset_id,
            branch,
            author_type,
            author_id,
        )?);
    }
    Ok(ReplayOutcome {
        up_to_date: false,
        applied,
    })
}

/// Lifts the pending changes of `branch` into a stash and clears them.
///
/// # Errors
/// Returns [`GitError::NotFound`] when the branch has no pending changes.
pub fn stash(store: &ChangeStore, branch: &str, message: &str) -> GitResult<StashRecord> {
    validate_branch_name(branch)?;
    ensure_stash_table(store)?;
    let pending = store.capture().list_pending(branch)?;
    if pending.is_empty() {
        return Err(GitError::NotFound {
            kind: "pending changes",
            id: branch.to_string(),
        });
    }
    let record = StashRecord {
        stash_id: uuid::Uuid::new_v4().to_string(),
        branch_id: branch.to_string(),
        message: message.to_string(),
        change_ids: pending.iter().map(|c| c.change_id.clone()).collect(),
        created_at: Utc::now(),
    };
    let payload =
        serde_json::to_string(&pending).map_err(|e| GitError::serialization("encode stash", e))?;
    let mut conn = open_hardened_changes_sqlite(store.db_path())?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| GitError::storage("begin stash tx", e))?;
    tx.execute(
        "INSERT INTO changeset_stashes (stash_id, branch_id, message, payload_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            record.stash_id,
            record.branch_id,
            record.message,
            payload,
            record.created_at.to_rfc3339()
        ],
    )
    .map_err(|e| GitError::storage("insert stash", e))?;
    tx.commit()
        .map_err(|e| GitError::storage("commit stash tx", e))?;
    store.capture().reset(branch)?;
    Ok(record)
}

/// Lists stashes newest first, optionally for one branch.
///
/// # Errors
/// Returns [`GitError::Storage`] on SQLite failure.
pub fn list_stashes(store: &ChangeStore, branch: Option<&str>) -> GitResult<Vec<StashRecord>> {
    ensure_stash_table(store)?;
    let conn = open_hardened_changes_sqlite(store.db_path())?;
    let mut stmt = conn
        .prepare(
            "SELECT stash_id, branch_id, message, payload_json, created_at
             FROM changeset_stashes
             WHERE (?1 IS NULL OR branch_id = ?1)
             ORDER BY created_at DESC, stash_id DESC",
        )
        .map_err(|e| GitError::storage("prepare list_stashes", e))?;
    let rows = stmt
        .query_map(params![branch], |r| {
            let payload: String = r.get(3)?;
            let raw: String = r.get(4)?;
            let created_at = crate::parse_rfc3339_strict(&raw, 4)?;
            let saved: Vec<PendingChangeRecord> = serde_json::from_str(&payload).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    3,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })?;
            Ok(StashRecord {
                stash_id: r.get(0)?,
                branch_id: r.get(1)?,
                message: r.get(2)?,
                change_ids: saved.iter().map(|c| c.change_id.clone()).collect(),
                created_at,
            })
        })
        .map_err(|e| GitError::storage("query list_stashes", e))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| GitError::storage("decode stash row", e))
}

/// Restores a stash to its branch as pending changes and deletes the stash.
///
/// The restore and the delete share one transaction, so a stash cannot restore
/// twice. The saved rows come back with their original schema hashes, so a later
/// commit runs the same drift check it ran before the stash.
///
/// # Errors
/// Returns [`GitError::NotFound`] for an unknown stash, and
/// [`GitError::InvalidConfig`] when the payload cannot be decoded.
pub fn stash_pop(store: &ChangeStore, stash_id: &str) -> GitResult<StashRecord> {
    ensure_stash_table(store)?;
    let conn = open_hardened_changes_sqlite(store.db_path())?;
    let (record, payload): (StashRecord, String) = conn
        .query_row(
            "SELECT stash_id, branch_id, message, payload_json, created_at
             FROM changeset_stashes WHERE stash_id = ?1",
            params![stash_id],
            |r| {
                let payload: String = r.get(3)?;
                let raw: String = r.get(4)?;
                let created_at = crate::parse_rfc3339_strict(&raw, 4)?;
                Ok((
                    StashRecord {
                        stash_id: r.get(0)?,
                        branch_id: r.get(1)?,
                        message: r.get(2)?,
                        change_ids: Vec::new(),
                        created_at,
                    },
                    payload,
                ))
            },
        )
        .optional()
        .map_err(|e| GitError::storage("load stash", e))?
        .ok_or_else(|| GitError::NotFound {
            kind: "stash",
            id: stash_id.to_string(),
        })?;
    let saved: Vec<PendingChangeRecord> = serde_json::from_str(&payload)
        .map_err(|e| GitError::InvalidConfig(format!("decode stash payload: {e}")))?;
    store
        .capture()
        .restore_and_drop_stash(&record.branch_id, &saved, stash_id)?;
    Ok(StashRecord {
        change_ids: saved.iter().map(|c| c.change_id.clone()).collect(),
        ..record
    })
}

/// Removes stashes older than `retention` and orphaned changesets.
///
/// A changeset is orphaned when no branch head, no child and no merge parent
/// refers to it. With `dry_run` the report lists what would go and nothing is
/// deleted.
///
/// # Errors
/// Returns [`GitError::Storage`] on SQLite failure.
pub fn gc(store: &ChangeStore, retention: Duration, dry_run: bool) -> GitResult<GcReport> {
    ensure_stash_table(store)?;
    let cutoff = (Utc::now() - retention).to_rfc3339();
    let conn = open_hardened_changes_sqlite(store.db_path())?;
    let mut stmt = conn
        .prepare(ORPHAN_SQL)
        .map_err(|e| GitError::storage("prepare gc orphans", e))?;
    let orphaned = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(|e| GitError::storage("query gc orphans", e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| GitError::storage("decode gc orphan", e))?;
    drop(stmt);
    if dry_run {
        let stashes: usize = conn
            .query_row(
                "SELECT COUNT(*) FROM changeset_stashes WHERE created_at < ?1",
                params![cutoff],
                |r| r.get(0),
            )
            .map_err(|e| GitError::storage("count stale stashes", e))?;
        return Ok(GcReport {
            stashes_removed: stashes,
            changesets_removed: 0,
            orphaned,
        });
    }
    let tx = conn
        .unchecked_transaction()
        .map_err(|e| GitError::storage("begin gc tx", e))?;
    let mut changesets_removed = 0_usize;
    for id in &orphaned {
        changesets_removed += tx
            .execute(
                "DELETE FROM changesets WHERE changeset_id = ?1",
                params![id],
            )
            .map_err(|e| GitError::storage("delete orphan changeset", e))?;
    }
    let stashes_removed = tx
        .execute(
            "DELETE FROM changeset_stashes WHERE created_at < ?1",
            params![cutoff],
        )
        .map_err(|e| GitError::storage("gc stashes", e))?;
    tx.commit()
        .map_err(|e| GitError::storage("commit gc tx", e))?;
    Ok(GcReport {
        stashes_removed,
        changesets_removed,
        orphaned,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::SqlFileCaptureOpts;
    use crate::changeset::SaveChangesetRequest;
    use crate::config::ChangeEngineConfig;
    use crate::{compute_schema_hash, SchemaAst, SqliteIntrospector};
    use bw_engine::catalog::EngineKind;
    use rusqlite::Connection;
    use std::path::{Path, PathBuf};

    fn db(dir: &Path, name: &str, ddl: &str) -> PathBuf {
        let path = dir.join(name);
        let conn = Connection::open(&path).expect("open sqlite file");
        conn.execute_batch(ddl).expect("apply ddl");
        path
    }

    fn ast(path: &Path) -> SchemaAst {
        SqliteIntrospector::new(path)
            .introspect_sync()
            .expect("introspect sqlite file")
    }

    fn hash(path: &Path) -> String {
        compute_schema_hash(&ast(path))
    }

    fn store(dir: &Path) -> ChangeStore {
        ChangeStore::open(dir, ChangeEngineConfig::default()).expect("open change store")
    }

    fn commit_ddl(store: &ChangeStore, base: &Path, branch: &Path) -> ChangesetRecord {
        let base_ast = ast(base);
        let branch_ast = ast(branch);
        store
            .capture()
            .capture_ddl("feat/price", &base_ast, &branch_ast, false, None)
            .expect("capture ddl");
        store
            .changesets()
            .save_changeset(&SaveChangesetRequest {
                branch_id: "feat/price".into(),
                author_type: AuthorType::Agent,
                author_id: "agent".into(),
                message: "add price to plans".into(),
                live_schema_hash: Some(compute_schema_hash(&branch_ast)),
                allow_irreversible: false,
            })
            .expect("save changeset")
    }

    fn seed_head(store: &ChangeStore, dir: &Path, branch: &str, live_hash: &str) {
        let sql = dir.join(format!("{}.sql", branch.replace('/', "_")));
        std::fs::write(&sql, "CREATE TABLE bw_seed (id INTEGER PRIMARY KEY);\n")
            .expect("write seed sql");
        store
            .capture()
            .capture_sql_file(&SqlFileCaptureOpts {
                branch_id: branch,
                engine: EngineKind::Sqlite,
                forward_file: &sql,
                rollback_file: None,
                base_schema_hash: "",
                live_schema_hash: live_hash,
                allow_irreversible: true,
            })
            .expect("capture seed");
        store
            .changesets()
            .save_changeset(&SaveChangesetRequest {
                branch_id: branch.into(),
                author_type: AuthorType::Human,
                author_id: "alice".into(),
                message: "baseline".into(),
                live_schema_hash: Some(live_hash.to_string()),
                allow_irreversible: true,
            })
            .expect("save baseline");
    }

    fn duckdb_exec(path: &Path, sql: &str) -> String {
        let out = std::process::Command::new("python3")
            .arg("-c")
            .arg("import duckdb,sys; c=duckdb.connect(sys.argv[1]); c.execute(sys.argv[2]); c.close()")
            .arg(path)
            .arg(sql)
            .output()
            .expect("run python3 duckdb");
        assert!(
            out.status.success(),
            "duckdb exec failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    }

    fn duckdb_query(path: &Path, sql: &str) -> String {
        let out = std::process::Command::new("python3")
            .arg("-c")
            .arg("import duckdb,sys; c=duckdb.connect(sys.argv[1], read_only=True); print(c.execute(sys.argv[2]).fetchall()); c.close()")
            .arg(path)
            .arg(sql)
            .output()
            .expect("run python3 duckdb");
        assert!(
            out.status.success(),
            "duckdb query failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[test]
    fn merge_applies_forward_sql_to_a_real_sqlite_target() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base = db(
            tmp.path(),
            "base.sqlite",
            "CREATE TABLE plans (id INTEGER PRIMARY KEY, slug TEXT NOT NULL);",
        );
        let feat = db(
            tmp.path(),
            "feat.sqlite",
            "CREATE TABLE plans (id INTEGER PRIMARY KEY, slug TEXT NOT NULL, price INTEGER NOT NULL);
             INSERT INTO plans (id, slug, price) VALUES (1, 'oss', 0);",
        );
        let store = store(tmp.path());
        let cs = commit_ddl(&store, &base, &feat);
        seed_head(&store, tmp.path(), "main", &hash(&base));

        let outcome =
            merge(&store, "feat/price", "main", AuthorType::Human, "alice").expect("merge");
        assert_eq!(outcome.applied.len(), 1);
        assert!(!outcome.up_to_date);
        assert_eq!(
            outcome.applied[0].merge_parent_id.as_deref(),
            Some(cs.changeset_id.as_str())
        );

        // The forward SQL must produce the branch schema on a real target file.
        let target = tmp.path().join("target.sqlite");
        std::fs::copy(&base, &target).expect("copy base");
        let conn = Connection::open(&target).expect("open target");
        conn.execute_batch(&outcome.applied[0].forward_sql)
            .expect("apply forward sql");
        let has_price: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('plans') WHERE name = 'price'",
                [],
                |r| r.get(0),
            )
            .expect("pragma");
        assert_eq!(has_price, 1, "merged target must carry the new column");
        assert_eq!(hash(&target), hash(&feat), "merged schema must match");

        let again =
            merge(&store, "feat/price", "main", AuthorType::Human, "alice").expect("merge twice");
        assert!(again.up_to_date);
        assert!(again.applied.is_empty());
    }

    #[test]
    fn merge_conflict_writes_nothing_on_a_real_target() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base = db(
            tmp.path(),
            "base.sqlite",
            "CREATE TABLE plans (id INTEGER PRIMARY KEY);",
        );
        let feat = db(
            tmp.path(),
            "feat.sqlite",
            "CREATE TABLE plans (id INTEGER PRIMARY KEY, price INTEGER NOT NULL);",
        );
        let other = db(
            tmp.path(),
            "other.sqlite",
            "CREATE TABLE other (id INTEGER PRIMARY KEY);",
        );
        let store = store(tmp.path());
        commit_ddl(&store, &base, &feat);
        seed_head(&store, tmp.path(), "main", &hash(&other));
        let before = store
            .changesets()
            .history(&HistoryFilter {
                branch_id: Some("main".into()),
                author_id: None,
                author_type: None,
                limit: 50,
            })
            .expect("history")
            .len();

        let error = merge(&store, "feat/price", "main", AuthorType::Human, "alice")
            .expect_err("drift must conflict");
        assert!(matches!(error, GitError::StateConflict { .. }));
        let after = store
            .changesets()
            .history(&HistoryFilter {
                branch_id: Some("main".into()),
                author_id: None,
                author_type: None,
                limit: 50,
            })
            .expect("history")
            .len();
        assert_eq!(before, after, "a conflicted merge must not write");
    }

    #[test]
    fn cherry_pick_guards_the_target_schema_hash() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base = db(
            tmp.path(),
            "base.sqlite",
            "CREATE TABLE plans (id INTEGER PRIMARY KEY);",
        );
        let feat = db(
            tmp.path(),
            "feat.sqlite",
            "CREATE TABLE plans (id INTEGER PRIMARY KEY, price INTEGER NOT NULL);",
        );
        let other = db(
            tmp.path(),
            "other.sqlite",
            "CREATE TABLE other (id INTEGER PRIMARY KEY);",
        );
        let store = store(tmp.path());
        let cs = commit_ddl(&store, &base, &feat);
        seed_head(&store, tmp.path(), "staging", &hash(&base));
        seed_head(&store, tmp.path(), "drifted", &hash(&other));

        let picked = cherry_pick(
            &store,
            &cs.changeset_id,
            "staging",
            AuthorType::Human,
            "alice",
        )
        .expect("cherry-pick");
        assert_eq!(
            picked.merge_parent_id.as_deref(),
            Some(cs.changeset_id.as_str())
        );
        assert!(cherry_pick(
            &store,
            &cs.changeset_id,
            "drifted",
            AuthorType::Human,
            "alice"
        )
        .is_err());
    }

    #[test]
    fn stash_and_pop_round_trip_pending_rows_with_their_hashes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base = db(
            tmp.path(),
            "base.sqlite",
            "CREATE TABLE plans (id INTEGER PRIMARY KEY);",
        );
        let feat = db(
            tmp.path(),
            "feat.sqlite",
            "CREATE TABLE plans (id INTEGER PRIMARY KEY, price INTEGER NOT NULL);",
        );
        let store = store(tmp.path());
        let base_ast = ast(&base);
        let feat_ast = ast(&feat);
        let captured = store
            .capture()
            .capture_ddl("feat/stash", &base_ast, &feat_ast, false, None)
            .expect("capture");

        let saved = stash(&store, "feat/stash", "work in progress").expect("stash");
        assert_eq!(saved.change_ids, vec![captured.change_id.clone()]);
        assert!(store
            .capture()
            .list_pending("feat/stash")
            .unwrap()
            .is_empty());
        assert_eq!(list_stashes(&store, Some("feat/stash")).unwrap().len(), 1);

        let popped = stash_pop(&store, &saved.stash_id).expect("pop");
        assert_eq!(popped.change_ids, saved.change_ids);
        let restored = store.capture().list_pending("feat/stash").expect("pending");
        assert_eq!(restored.len(), 1);
        assert_eq!(restored[0].change_id, captured.change_id);
        assert_eq!(restored[0].base_schema_hash, captured.base_schema_hash);
        assert_eq!(
            restored[0].captured_schema_hash,
            captured.captured_schema_hash
        );
        assert!(
            stash_pop(&store, &saved.stash_id).is_err(),
            "pop is one-shot"
        );
    }

    #[test]
    fn gc_dry_run_keeps_rows_and_reports_nothing_for_a_live_branch() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base = db(
            tmp.path(),
            "base.sqlite",
            "CREATE TABLE plans (id INTEGER PRIMARY KEY);",
        );
        let feat = db(
            tmp.path(),
            "feat.sqlite",
            "CREATE TABLE plans (id INTEGER PRIMARY KEY, price INTEGER NOT NULL);",
        );
        let store = store(tmp.path());
        let cs = commit_ddl(&store, &base, &feat);
        let report = gc(&store, Duration::zero(), true).expect("gc dry run");
        assert_eq!(report.changesets_removed, 0);
        assert!(!report.orphaned.contains(&cs.changeset_id));
        assert!(store.changesets().inspect(&cs.changeset_id).is_ok());
    }

    #[test]
    fn rebase_replays_the_chain_and_guards_the_onto_head() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base = db(
            tmp.path(),
            "base.sqlite",
            "CREATE TABLE plans (id INTEGER PRIMARY KEY);",
        );
        let feat = db(
            tmp.path(),
            "feat.sqlite",
            "CREATE TABLE plans (id INTEGER PRIMARY KEY, price INTEGER NOT NULL);",
        );
        let other = db(
            tmp.path(),
            "other.sqlite",
            "CREATE TABLE other (id INTEGER PRIMARY KEY);",
        );
        let store = store(tmp.path());
        let cs = commit_ddl(&store, &base, &feat);
        seed_head(&store, tmp.path(), "main", &hash(&base));

        let outcome =
            rebase(&store, "feat/price", "main", AuthorType::Human, "alice").expect("rebase");
        assert_eq!(outcome.applied.len(), 1);
        assert_eq!(
            outcome.applied[0].merge_parent_id.as_deref(),
            Some(cs.changeset_id.as_str())
        );
        let head = store
            .changesets()
            .head("feat/price")
            .expect("head")
            .expect("head id");
        assert_ne!(head, cs.changeset_id, "rebase must move the branch head");

        // A drifted `onto` head must abort before any write.
        seed_head(&store, tmp.path(), "drifted", &hash(&other));
        let before = store
            .changesets()
            .history(&HistoryFilter {
                branch_id: Some("feat/price".into()),
                author_id: None,
                author_type: None,
                limit: 50,
            })
            .expect("history")
            .len();
        let error = rebase(&store, "feat/price", "drifted", AuthorType::Human, "alice")
            .expect_err("drift must conflict");
        assert!(matches!(error, GitError::StateConflict { .. }));
        let after = store
            .changesets()
            .history(&HistoryFilter {
                branch_id: Some("feat/price".into()),
                author_id: None,
                author_type: None,
                limit: 50,
            })
            .expect("history")
            .len();
        assert_eq!(before, after, "a conflicted rebase must not write");
    }

    #[test]
    fn merge_replays_onto_a_real_duckdb_file() {
        let has_duckdb = std::process::Command::new("python3")
            .args(["-c", "import duckdb"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !has_duckdb {
            return;
        }
        let tmp = tempfile::tempdir().expect("tempdir");
        let base = tmp.path().join("base.duckdb");
        duckdb_exec(
            &base,
            "CREATE TABLE plans (id INTEGER PRIMARY KEY, slug TEXT NOT NULL); INSERT INTO plans VALUES (1, 'oss');",
        );
        let feat = tmp.path().join("feat.duckdb");
        std::fs::copy(&base, &feat).expect("copy duckdb base");
        duckdb_exec(
            &feat,
            "ALTER TABLE plans ADD COLUMN price INTEGER; UPDATE plans SET price = 0 WHERE id = 1;",
        );

        let forward = tmp.path().join("duck_forward.sql");
        std::fs::write(&forward, "ALTER TABLE plans ADD COLUMN price INTEGER;\n")
            .expect("write forward sql");
        let store = store(tmp.path());
        store
            .capture()
            .capture_sql_file(&SqlFileCaptureOpts {
                branch_id: "feat/duck",
                engine: EngineKind::Duckdb,
                forward_file: &forward,
                rollback_file: None,
                base_schema_hash: "duck-base",
                live_schema_hash: "duck-live",
                allow_irreversible: true,
            })
            .expect("capture duckdb change");
        let cs = store
            .changesets()
            .save_changeset(&SaveChangesetRequest {
                branch_id: "feat/duck".into(),
                author_type: AuthorType::Agent,
                author_id: "agent".into(),
                message: "add price".into(),
                live_schema_hash: Some("duck-live".into()),
                allow_irreversible: true,
            })
            .expect("save duckdb changeset");

        let seed = tmp.path().join("duck_seed.sql");
        std::fs::write(&seed, "CREATE TABLE bw_seed (id INTEGER PRIMARY KEY);\n")
            .expect("write seed sql");
        store
            .capture()
            .capture_sql_file(&SqlFileCaptureOpts {
                branch_id: "main",
                engine: EngineKind::Duckdb,
                forward_file: &seed,
                rollback_file: None,
                base_schema_hash: "",
                live_schema_hash: "duck-base",
                allow_irreversible: true,
            })
            .expect("seed main");
        store
            .changesets()
            .save_changeset(&SaveChangesetRequest {
                branch_id: "main".into(),
                author_type: AuthorType::Human,
                author_id: "alice".into(),
                message: "baseline".into(),
                live_schema_hash: Some("duck-base".into()),
                allow_irreversible: true,
            })
            .expect("save baseline");

        let outcome = merge(&store, "feat/duck", "main", AuthorType::Human, "alice")
            .expect("merge duckdb branch");
        assert_eq!(outcome.applied.len(), 1);
        assert_eq!(
            outcome.applied[0].merge_parent_id.as_deref(),
            Some(cs.changeset_id.as_str())
        );

        // Apply the merged SQL to a real DuckDB file and query it back.
        let target = tmp.path().join("target.duckdb");
        std::fs::copy(&base, &target).expect("copy duckdb target");
        duckdb_exec(&target, &outcome.applied[0].forward_sql);
        assert_eq!(
            duckdb_query(
                &target,
                "SELECT COUNT(*) FROM pragma_table_info('plans') WHERE name = 'price'"
            ),
            "[(1,)]"
        );
        assert_eq!(
            duckdb_query(&target, "SELECT id, slug FROM plans"),
            "[(1, 'oss')]"
        );
        assert!(
            merge(&store, "feat/duck", "main", AuthorType::Human, "alice")
                .expect("second merge")
                .up_to_date
        );
    }
}
