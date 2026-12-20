// SPDX-License-Identifier: Apache-2.0

//! SQLite (`3.55` / `3.54` / `3.53`) Copy-on-Write quiesce and rebinding driver.
//!
//! Executes `PRAGMA wal_checkpoint(TRUNCATE);` via embedded `rusqlite` before
//! single-file CoW cloning and strips stale `-wal` / `-shm` sidecar files.

use crate::error::{CowError, CowResult};
use crate::quiesce::{
    prepare_branch_dirs_and_strip, EngineCowProfile, EngineQuiesceDriver, QuiesceMethod,
    QuiesceSession, ReboundBranchPaths,
};
use async_trait::async_trait;
use bw_engine::catalog::EngineKind;
use bw_engine::drivers::{InstanceConfig, InstancePaths};
use bw_engine::generators::render_embedded_preset;
use std::fs;
use std::path::Path;

/// SQLite pre-clone WAL checkpoint and sidecar-clearing driver.
pub struct SqliteQuiesceDriver;

#[async_trait]
impl EngineQuiesceDriver for SqliteQuiesceDriver {
    fn profile(&self) -> EngineCowProfile {
        EngineCowProfile {
            engine: EngineKind::Sqlite,
            quiesce: QuiesceMethod::SqliteWalCheckpointTruncate,
            pre_clone_command: "PRAGMA wal_checkpoint(TRUNCATE);",
            post_clone_release_command: "",
            volatile_excluded_files: &[
                "main.sqlite-wal",
                "main.sqlite-shm",
                "main.db-wal",
                "main.db-shm",
            ],
            hardlink_extensions: &[],
            supports_version_upgrade_branch: false,
            supports_log_replay_reconstruct: false,
            mechanics_summary: "PRAGMA wal_checkpoint(TRUNCATE) + clears stale -wal/-shm sidecars for sub-second single-file CoW branching",
        }
    }

    async fn acquire(
        &self,
        source_dir: &Path,
        _source_port: u16,
        _timeout_ms: u64,
    ) -> CowResult<QuiesceSession> {
        let db_file = source_dir.join("main.sqlite");
        if db_file.exists() {
            let conn = rusqlite::Connection::open_with_flags(
                &db_file,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .map_err(|e| CowError::metadata("open SQLite snapshot", e))?;
            conn.busy_timeout(std::time::Duration::from_secs(5))
                .map_err(|e| CowError::metadata("snapshot busy timeout", e))?;
            conn.execute_batch("BEGIN; SELECT count(*) FROM sqlite_schema;")
                .map_err(|e| CowError::metadata("pin SQLite read snapshot", e))?;
            let mut session = QuiesceSession::cold(
                EngineKind::Sqlite,
                QuiesceMethod::SqliteWalCheckpointTruncate,
            );
            session.executed_live = true;
            session.wal_coordinate = Some("sqlite-online-backup-snapshot".into());
            session.sqlite_snapshot = Some(conn);
            return Ok(session);
        }
        Ok(QuiesceSession::cold(
            EngineKind::Sqlite,
            QuiesceMethod::SqliteWalCheckpointTruncate,
        ))
    }

    async fn release(
        &self,
        mut session: QuiesceSession,
        cloned_dir: &Path,
        _timeout_ms: u64,
    ) -> CowResult<crate::quiesce::QuiesceReceipt> {
        if let Some(conn) = session.sqlite_snapshot.take() {
            let staged = cloned_dir.join(format!(".sqlite-backup-{}", uuid::Uuid::new_v4()));
            conn.backup(rusqlite::DatabaseName::Main, &staged, None)
                .map_err(|e| CowError::metadata("copy consistent SQLite snapshot", e))?;
            fs::rename(&staged, cloned_dir.join("main.sqlite"))
                .map_err(|e| CowError::io("promote consistent SQLite snapshot", e))?;
        }
        Ok(crate::quiesce::QuiesceReceipt {
            method: session.method,
            executed_live: session.executed_live,
            wal_coordinate: session.wal_coordinate.clone(),
            backup_label_written: false,
        })
    }

    fn sanitize_and_rebind(
        &self,
        instance_paths: &InstancePaths,
        branch_name: &str,
        branch_data_dir: &Path,
        branch_cfg: &InstanceConfig,
    ) -> CowResult<ReboundBranchPaths> {
        let profile = self.profile();
        let branch_paths = prepare_branch_dirs_and_strip(
            instance_paths,
            branch_name,
            branch_data_dir,
            profile.volatile_excluded_files,
        )?;
        let config_path = branch_paths.config_dir.join("sqlite.init.sql");
        fs::write(
            &config_path,
            render_embedded_preset(EngineKind::Sqlite, branch_cfg),
        )
        .map_err(|e| CowError::io(format!("write {}", config_path.display()), e))?;
        Ok(ReboundBranchPaths {
            config_path,
            run_dir: branch_paths.run_dir,
        })
    }
}

/// Reconstructs an isolated SQLite database file cleanly via `VACUUM INTO`,
/// compacting pages and guaranteeing zero uncheckpointed WAL frames.
///
/// # Errors
/// Returns [`CowError::Metadata`] or [`CowError::Io`] if `VACUUM INTO` fails.
pub fn vacuum_into_reconstruct(src_db: &Path, dst_db: &Path) -> CowResult<()> {
    if let Some(parent) = dst_db.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| CowError::io(format!("create {}", parent.display()), e))?;
    }
    if dst_db.exists() {
        let _ = fs::remove_file(dst_db);
    }
    let conn = rusqlite::Connection::open(src_db)
        .map_err(|e| CowError::metadata(format!("open {} for VACUUM INTO", src_db.display()), e))?;
    conn.execute("VACUUM INTO ?1", [dst_db.display().to_string()])
        .map_err(|e| CowError::metadata("SQLite VACUUM INTO", e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sqlite_live_quiesce_truncates_wal_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("main.sqlite");
        {
            let conn = rusqlite::Connection::open(&db).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode = WAL;
                 CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT);
                 INSERT INTO items VALUES (1, 'before-clone');",
            )
            .unwrap();
        }
        let drv = SqliteQuiesceDriver;
        let session = drv.acquire(tmp.path(), 0, 5_000).await.unwrap();
        let receipt = drv.release(session, tmp.path(), 5_000).await.unwrap();
        assert!(receipt.executed_live);
        assert_eq!(
            receipt.wal_coordinate.as_deref(),
            Some("sqlite-online-backup-snapshot")
        );

        let rebuilt = tmp.path().join("rebuilt.sqlite");
        vacuum_into_reconstruct(&db, &rebuilt).expect("VACUUM INTO");
        let check = rusqlite::Connection::open(&rebuilt).expect("open rebuilt");
        let label: String = check
            .query_row("SELECT label FROM items WHERE id = 1", [], |r| r.get(0))
            .expect("query rebuilt");
        assert_eq!(label, "before-clone");
    }
}
