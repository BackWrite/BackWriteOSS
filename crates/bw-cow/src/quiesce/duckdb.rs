// SPDX-License-Identifier: Apache-2.0

//! DuckDB (`2.0` / `1.5` / `1.4`) Copy-on-Write quiesce and Parquet/Iceberg
//! zero-copy hardlink driver.
//!
//! Invokes cached `duckdb <main.duckdb> -c "CHECKPOINT;"` when available before
//! CoW cloning and zero-copy hardlinks immutable `.parquet` assets across branches.

use crate::error::{CowError, CowResult};
use crate::quiesce::{
    find_cached_client_binary, prepare_branch_dirs_and_strip, EngineCowProfile,
    EngineQuiesceDriver, QuiesceMethod, QuiesceSession, ReboundBranchPaths,
};
use async_trait::async_trait;
use bw_engine::catalog::EngineKind;
use bw_engine::drivers::{InstanceConfig, InstancePaths};
use bw_engine::generators::render_embedded_preset;
use std::fs;
use std::path::Path;
use std::time::Duration;
use tokio::process::Command;

/// DuckDB pre-clone checkpoint and zero-copy Parquet/Iceberg hardlink driver.
pub struct DuckdbQuiesceDriver;

#[async_trait]
impl EngineQuiesceDriver for DuckdbQuiesceDriver {
    fn profile(&self) -> EngineCowProfile {
        EngineCowProfile {
            engine: EngineKind::Duckdb,
            quiesce: QuiesceMethod::DuckdbCheckpoint,
            pre_clone_command: "CHECKPOINT;",
            post_clone_release_command: "",
            volatile_excluded_files: &["main.duckdb.wal", "main.duckdb.tmp"],
            hardlink_extensions: &[".parquet", ".iceberg", ".avro"],
            supports_version_upgrade_branch: false,
            supports_log_replay_reconstruct: false,
            mechanics_summary: "CHECKPOINT + truncates .wal; zero-copy CoW/hardlinks immutable Parquet and Iceberg assets across branches",
        }
    }

    async fn acquire(
        &self,
        source_dir: &Path,
        _source_port: u16,
        timeout_ms: u64,
    ) -> CowResult<QuiesceSession> {
        let mut session = QuiesceSession::cold(EngineKind::Duckdb, QuiesceMethod::DuckdbCheckpoint);
        let db_file = source_dir.join("main.duckdb");
        if db_file.exists() {
            if let Some(bin) = find_cached_client_binary(source_dir, EngineKind::Duckdb, "duckdb") {
                let timeout = Duration::from_millis(timeout_ms.max(1_000));
                if let Ok(Ok(res)) = tokio::time::timeout(
                    timeout,
                    Command::new(&bin)
                        .arg(&db_file)
                        .arg("-c")
                        .arg("CHECKPOINT;")
                        .output(),
                )
                .await
                {
                    if res.status.success() {
                        session.executed_live = true;
                        session.wal_coordinate = Some("duckdb-checkpointed".to_string());
                    }
                }
            }
        }
        if db_file.exists() && !session.executed_live {
            return Err(CowError::QuiesceFailed { engine: "duckdb", detail: "a successful DuckDB CHECKPOINT is required; cached runtime missing, failed, or timed out".into() });
        }
        Ok(session)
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
        let config_path = branch_paths.config_dir.join("duckdb.init.sql");
        fs::write(
            &config_path,
            render_embedded_preset(EngineKind::Duckdb, branch_cfg),
        )
        .map_err(|e| CowError::io(format!("write {}", config_path.display()), e))?;
        Ok(ReboundBranchPaths {
            config_path,
            run_dir: branch_paths.run_dir,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn duckdb_live_checkpoint_runs_cached_cli() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().expect("tempdir");
        let bw_home = tmp.path();
        let marker = bw_home.join("duckdb_ckpt.log");
        let bin_dir = bw_home.join("engines/duckdb/2.0.1/bin");
        let src_dir = bw_home.join("instances/olap/branches/main");
        fs::create_dir_all(&bin_dir).expect("mkdir bin");
        fs::create_dir_all(&src_dir).expect("mkdir src");
        fs::write(src_dir.join("main.duckdb"), b"DUCK").expect("write db");

        let mock_duck = bin_dir.join("duckdb");
        let script = format!("#!/bin/sh\necho \"$*\" >> '{}'\nexit 0\n", marker.display());
        fs::write(&mock_duck, script).expect("write mock");
        fs::set_permissions(&mock_duck, fs::Permissions::from_mode(0o755)).expect("chmod");

        let drv = DuckdbQuiesceDriver;
        let session = drv.acquire(&src_dir, 0, 2_000).await.expect("acquire");
        assert!(session.executed_live);
        assert!(fs::read_to_string(&marker)
            .expect("log")
            .contains("CHECKPOINT;"));
    }
}
