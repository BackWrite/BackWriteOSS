// SPDX-License-Identifier: Apache-2.0

//! Real-file tests for snapshot pin, unpin, clone and diff on SQLite.

mod common;

use bw_cow::{CowManager, CreateBranchOptions};
use bw_engine::catalog::EngineKind;
use bw_engine::drivers::{InstanceConfig, InstancePaths};
use bw_engine::supervisor::save_instance_config;
use rusqlite::Connection;
use std::fs;
use std::path::{Path, PathBuf};

fn seed_sqlite(bw_home: &Path, name: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    common::seed_sqlite_runtime(bw_home, "3.55", "3.55.0");
    let paths = InstancePaths::for_instance(bw_home, name);
    let cfg = InstanceConfig::new(
        name.to_string(),
        EngineKind::Sqlite,
        "3.55".into(),
        "3.55.0".into(),
        None,
    );
    save_instance_config(&paths, &cfg)?;
    fs::create_dir_all(&paths.main_data_dir)?;
    let db = paths.main_data_dir.join("main.sqlite");
    let conn = Connection::open(&db)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT);
         INSERT INTO users VALUES (1, 'alice@prod.io');",
    )?;
    Ok(db)
}

fn branch_db(cow: &CowManager, instance: &str, branch: &str) -> PathBuf {
    let dsn = cow
        .inspect_branch(instance, branch)
        .expect("inspect branch")
        .dsn;
    PathBuf::from(dsn.trim_start_matches("sqlite://"))
}

#[tokio::test]
async fn pin_blocks_gc_and_clone_restores_real_files() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    seed_sqlite(tmp.path(), "db")?;
    let cow = CowManager::open(tmp.path())?;
    cow.create_branch(&CreateBranchOptions::from_main("db", "feat"))
        .await?;
    let snap = cow
        .create_snapshot("db", "feat", Some("v1".into()), None)
        .await?;
    assert!(!snap.pinned, "a new snapshot starts unpinned");
    assert!(Path::new(&snap.data_dir).is_dir());

    // Pin protects the row from deletion.
    let pinned = cow.pin_snapshot("db", "v1")?;
    assert!(pinned.pinned);
    assert!(pinned.pinned_at.is_some());
    cow.store().delete_snapshot(&snap.snapshot_id)?;
    assert!(
        cow.store().get_snapshot("db", &snap.snapshot_id)?.is_some(),
        "a pinned snapshot must survive delete_snapshot"
    );

    // The snapshot and its source branch hold the same bytes.
    let diff = cow.diff_snapshot("db", "v1", "feat")?;
    assert!(diff.added.is_empty(), "no files added: {diff:?}");
    assert!(diff.removed.is_empty(), "no files removed: {diff:?}");
    assert!(diff.modified.is_empty(), "no files modified: {diff:?}");

    // Clone builds a real branch from the snapshot files.
    let clone = cow.clone_snapshot("db", "v1", "clone/one").await?;
    assert_eq!(
        clone.base_snapshot_id.as_deref(),
        Some(snap.snapshot_id.as_str())
    );
    assert!(Path::new(&clone.data_dir).is_dir());
    let clone_db = branch_db(&cow, "db", "clone/one");
    let conn = Connection::open(&clone_db)?;
    let email: String = conn.query_row("SELECT email FROM users WHERE id = 1", [], |r| r.get(0))?;
    assert_eq!(email, "alice@prod.io");

    // Cloning an unknown snapshot or reusing a name fails loudly.
    assert!(cow.clone_snapshot("db", "v1", "clone/one").await.is_err());
    assert!(cow.clone_snapshot("db", "nope", "clone/two").await.is_err());

    // A change in the clone shows up in the snapshot diff.
    cow.exec_branch_sql("db", "clone/one", "UPDATE users SET email = 'bob@prod.io';")
        .await?;
    // WAL writes land in a volatile side file, so checkpoint before the diff.
    let conn = Connection::open(&clone_db)?;
    let email: String = conn.query_row("SELECT email FROM users WHERE id = 1", [], |r| r.get(0))?;
    assert_eq!(email, "bob@prod.io");
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    drop(conn);
    let changed = cow.diff_snapshot("db", "v1", "clone/one")?;
    assert!(
        !changed.modified.is_empty(),
        "an edited clone must differ: {changed:?}"
    );

    // Unpin releases the row for deletion.
    let unpinned = cow.unpin_snapshot("db", "v1")?;
    assert!(!unpinned.pinned);
    assert!(unpinned.pinned_at.is_none());
    // A clone's immutable source must remain addressable until the child is removed.
    cow.store().delete_snapshot(&snap.snapshot_id)?;
    assert!(cow.store().get_snapshot("db", &snap.snapshot_id)?.is_some());
    cow.delete_branch("db", "clone/one", false).await?;
    cow.delete_snapshot("db", &snap.snapshot_id)?;
    assert!(cow.store().get_snapshot("db", &snap.snapshot_id)?.is_none());
    Ok(())
}
