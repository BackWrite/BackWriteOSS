// SPDX-License-Identifier: Apache-2.0

//! MariaDB (`13.1` / `11.8` / `11.4`) Copy-on-Write quiesce and rebinding driver.
//!
//! Holds a live interactive `mariadb` client session open across the entire CoW
//! clone with `BACKUP STAGE START; BACKUP STAGE FLUSH; BACKUP STAGE BLOCK_COMMIT;`,
//! executes `BACKUP STAGE END;` on release or abort, strips `auto.cnf` and Aria
//! lockfiles, and writes branch-isolated `my.cnf`.

use crate::error::{CowError, CowResult};
use crate::quiesce::{
    find_cached_client_binary, prepare_branch_dirs_and_strip, tcp_reachable, EngineCowProfile,
    EngineQuiesceDriver, QuiesceMethod, QuiesceReceipt, QuiesceSession, ReboundBranchPaths,
};
use async_trait::async_trait;
use bw_engine::catalog::EngineKind;
use bw_engine::drivers::{InstanceConfig, InstancePaths};
use bw_engine::generators::render_mysql_cnf;
use std::fs;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

/// MariaDB pre-clone held-session `BACKUP STAGE` and branch sanitization driver.
pub struct MariadbQuiesceDriver;

#[async_trait]
impl EngineQuiesceDriver for MariadbQuiesceDriver {
    fn profile(&self) -> EngineCowProfile {
        EngineCowProfile {
            engine: EngineKind::Mariadb,
            quiesce: QuiesceMethod::MariadbBackupStage,
            pre_clone_command: "BACKUP STAGE START; BACKUP STAGE FLUSH; BACKUP STAGE BLOCK_COMMIT;",
            post_clone_release_command: "BACKUP STAGE END;",
            volatile_excluded_files: &[
                "auto.cnf",
                "mysqld.pid",
                "mariadbd.pid",
                "mysql.sock",
                "aria_log_control.lock",
            ],
            hardlink_extensions: &[],
            supports_version_upgrade_branch: true,
            supports_log_replay_reconstruct: true,
            mechanics_summary: "Held-session BACKUP STAGE quiesce preserving InnoDB/MyRocks/Aria dirs; strips auto.cnf and assigns branch-unique server-id & binlog",
        }
    }

    async fn acquire(
        &self,
        source_dir: &Path,
        source_port: u16,
        timeout_ms: u64,
    ) -> CowResult<QuiesceSession> {
        let mut session =
            QuiesceSession::cold(EngineKind::Mariadb, QuiesceMethod::MariadbBackupStage);
        if !tcp_reachable(source_port).await {
            return Ok(session);
        }
        let client_bin = find_cached_client_binary(source_dir, EngineKind::Mariadb, "mariadb")
            .or_else(|| find_cached_client_binary(source_dir, EngineKind::Mariadb, "mysql"));
        let Some(client_bin) = client_bin else {
            return Err(CowError::QuiesceFailed {
                engine: "mariadb",
                detail: "live backup fence acquisition failed".into(),
            });
        };

        let timeout = Duration::from_millis(timeout_ms.max(1_000));
        let port_str = source_port.to_string();
        let Ok(mut child) = Command::new(&client_bin)
            .args([
                "--protocol=TCP",
                "-h",
                "127.0.0.1",
                "-P",
                &port_str,
                "-u",
                "root",
                "--batch",
                "--raw",
                "--unbuffered",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
        else {
            return Err(CowError::QuiesceFailed {
                engine: "mariadb",
                detail: "live backup fence acquisition failed".into(),
            });
        };

        let Some(mut stdin) = child.stdin.take() else {
            let _ = child.kill().await;
            return Err(CowError::QuiesceFailed {
                engine: "mariadb",
                detail: "live backup fence acquisition failed".into(),
            });
        };
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill().await;
            return Err(CowError::QuiesceFailed {
                engine: "mariadb",
                detail: "live backup fence acquisition failed".into(),
            });
        };

        let stage_sql = "BACKUP STAGE START; BACKUP STAGE FLUSH; BACKUP STAGE BLOCK_COMMIT; SELECT 'BW_MARIADB_STAGED';\n";
        if stdin.write_all(stage_sql.as_bytes()).await.is_err() || stdin.flush().await.is_err() {
            let _ = child.kill().await;
            return Err(CowError::QuiesceFailed {
                engine: "mariadb",
                detail: "live backup fence acquisition failed".into(),
            });
        }

        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let staged = tokio::time::timeout(timeout, async {
            loop {
                line.clear();
                match reader.read_line(&mut line).await {
                    Ok(0) | Err(_) => return false,
                    Ok(_) if line.contains("BW_MARIADB_STAGED") => return true,
                    Ok(_) => {}
                }
            }
        })
        .await
        .unwrap_or(false);

        if staged {
            child.stdin = Some(stdin);
            child.stdout = Some(reader.into_inner());
            session.mysql_source_dir = Some(source_dir.to_path_buf());
            session.executed_live = true;
            session.wal_coordinate = Some("mariadb-backup-stage-held".to_string());
            session.held_child = Some((child, "BACKUP STAGE END;\n"));
        } else {
            let _ = child.kill().await;
        }
        if !session.executed_live {
            return Err(CowError::QuiesceFailed {
                engine: "mariadb",
                detail: "backup fence was not confirmed".into(),
            });
        }
        Ok(session)
    }

    async fn release(
        &self,
        mut session: QuiesceSession,
        cloned_dir: &Path,
        timeout_ms: u64,
    ) -> CowResult<QuiesceReceipt> {
        if let Some(source) = session.mysql_source_dir.as_deref() {
            super::copy_legacy_mysql_logs(source, cloned_dir)?;
        }
        if let Some((mut child, sql)) = session.held_child.take() {
            super::release_held_client(&mut child, sql, timeout_ms, "mariadb").await?;
        }
        Ok(QuiesceReceipt {
            method: session.method,
            executed_live: session.executed_live,
            wal_coordinate: session.wal_coordinate.clone(),
            backup_label_written: false,
        })
    }

    async fn abort(&self, session: QuiesceSession, timeout_ms: u64) {
        let _ = self.release(session, Path::new(""), timeout_ms).await;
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
        let config_path = branch_paths.config_dir.join("my.cnf");
        fs::write(&config_path, render_mysql_cnf(&branch_paths, branch_cfg))
            .map_err(|e| CowError::io(format!("write {}", config_path.display()), e))?;
        Ok(ReboundBranchPaths {
            config_path,
            run_dir: branch_paths.run_dir,
        })
    }
}

/// Replays MariaDB/MySQL binlogs up to an optional GTID/timestamp target into a
/// reconstructed branch using the cached `mariadb-binlog` / `mysqlbinlog` binary.
///
/// # Errors
/// Returns [`CowError::QuiesceFailed`] or [`CowError::Io`] if replay fails.
pub async fn replay_binlog_gtid(
    bw_home: &Path,
    engine: EngineKind,
    binlog_file: &Path,
    target_port: u16,
    stop_datetime_or_gtid: Option<&str>,
) -> CowResult<bool> {
    let dummy_src = bw_home.join("instances/x/branches/main");
    let binlog_tool = find_cached_client_binary(&dummy_src, engine, "mariadb-binlog")
        .or_else(|| find_cached_client_binary(&dummy_src, engine, "mysqlbinlog"));
    let client_tool = find_cached_client_binary(&dummy_src, engine, "mariadb")
        .or_else(|| find_cached_client_binary(&dummy_src, engine, "mysql"));
    let (Some(binlog_bin), Some(client_bin)) = (binlog_tool, client_tool) else {
        return Ok(false);
    };
    let mut args = vec![binlog_file.display().to_string()];
    if let Some(target) = stop_datetime_or_gtid {
        if target.contains(':') || target.contains('-') && !target.contains(' ') {
            args.push(format!("--stop-position={target}"));
        } else {
            args.push(format!("--stop-datetime={target}"));
        }
    }
    let out = Command::new(&binlog_bin)
        .args(&args)
        .output()
        .await
        .map_err(|e| CowError::io("run mysqlbinlog", e))?;
    if !out.status.success() {
        return Err(CowError::QuiesceFailed {
            engine: engine.as_str(),
            detail: String::from_utf8_lossy(&out.stderr).into_owned(),
        });
    }
    let mut child = Command::new(&client_bin)
        .args([
            "--protocol=TCP",
            "-h",
            "127.0.0.1",
            "-P",
            &target_port.to_string(),
            "-u",
            "root",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| CowError::io("spawn mysql replay client", e))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(&out.stdout)
            .await
            .map_err(|e| CowError::io("pipe binlog sql", e))?;
    }
    let status = child
        .wait()
        .await
        .map_err(|e| CowError::io("wait mysql replay", e))?;
    Ok(status.success())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[cfg(unix)]
    #[tokio::test]
    async fn mariadb_holds_backup_stage_session_open_until_release() {
        use std::os::unix::fs::PermissionsExt;

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let tmp = tempfile::tempdir().expect("tempdir");
        let bw_home = tmp.path();
        let marker = bw_home.join("mariadb_stage.log");
        let bin_dir = bw_home.join("engines/mariadb/11.8.2/bin");
        let src_dir = bw_home.join("instances/app/branches/main");
        fs::create_dir_all(&bin_dir).expect("mkdir bin");
        fs::create_dir_all(&src_dir).expect("mkdir src");

        let mock_bin = bin_dir.join("mariadb");
        let script = format!(
            "#!/bin/sh\n\
             while IFS= read -r line; do\n\
               case \"$line\" in\n\
                 *BACKUP\\ STAGE\\ START*) echo 'STAGED' >> '{}'; echo 'BW_MARIADB_STAGED' ;;\n\
                 *BACKUP\\ STAGE\\ END*) echo 'ENDED' >> '{}'; exit 0 ;;\n\
               esac\n\
             done\n",
            marker.display(),
            marker.display()
        );
        fs::write(&mock_bin, script).expect("write mock");
        fs::set_permissions(&mock_bin, fs::Permissions::from_mode(0o755)).expect("chmod");

        let drv = MariadbQuiesceDriver;
        let session = drv.acquire(&src_dir, port, 2_000).await.expect("acquire");
        assert!(session.executed_live);
        assert!(fs::read_to_string(&marker).expect("mid").contains("STAGED"));
        assert!(!fs::read_to_string(&marker).expect("mid").contains("ENDED"));
        let receipt = drv
            .release(session, &src_dir, 2_000)
            .await
            .expect("release");
        assert!(receipt.executed_live);
        assert!(fs::read_to_string(&marker).expect("end").contains("ENDED"));
    }
}
