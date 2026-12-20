// SPDX-License-Identifier: Apache-2.0

//! MySQL (`9.7` / `8.4` / `8.0`) Copy-on-Write quiesce and rebinding driver.
//!
//! Holds a live interactive `mysql` client session open across the entire CoW
//! clone with `FLUSH TABLES WITH READ LOCK`, sends `UNLOCK TABLES;` on release
//! or abort, strips `auto.cnf` so each branch generates a fresh `server_uuid`,
//! and writes branch-isolated `my.cnf` (unique `server-id` and `log-bin`).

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

/// MySQL pre-clone held-session quiesce and `auto.cnf` UUID-stripping driver.
pub struct MysqlQuiesceDriver;

#[async_trait]
impl EngineQuiesceDriver for MysqlQuiesceDriver {
    fn profile(&self) -> EngineCowProfile {
        EngineCowProfile {
            engine: EngineKind::Mysql,
            quiesce: QuiesceMethod::MysqlFlushTablesReadLock,
            pre_clone_command: "FLUSH TABLES WITH READ LOCK;",
            post_clone_release_command: "UNLOCK TABLES;",
            volatile_excluded_files: &["auto.cnf", "mysqld.pid", "mysql.sock", "mysql.sock.lock"],
            hardlink_extensions: &[],
            supports_version_upgrade_branch: true,
            supports_log_replay_reconstruct: true,
            mechanics_summary: "Held-session FLUSH TABLES WITH READ LOCK across clone + strips auto.cnf (fresh server_uuid) + branch-unique server-id & binlog",
        }
    }

    async fn acquire(
        &self,
        source_dir: &Path,
        source_port: u16,
        timeout_ms: u64,
    ) -> CowResult<QuiesceSession> {
        let mut session =
            QuiesceSession::cold(EngineKind::Mysql, QuiesceMethod::MysqlFlushTablesReadLock);
        if !tcp_reachable(source_port).await {
            return Ok(session);
        }
        let Some(client_bin) = find_cached_client_binary(source_dir, EngineKind::Mysql, "mysql")
        else {
            return Err(CowError::QuiesceFailed {
                engine: "mysql",
                detail: "cached MySQL client is missing".into(),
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
                engine: "mysql",
                detail: "MySQL lock client could not be spawned".into(),
            });
        };

        let Some(mut stdin) = child.stdin.take() else {
            let _ = child.kill().await;
            return Err(CowError::QuiesceFailed {
                engine: "mysql",
                detail: "MySQL lock client stdin is missing".into(),
            });
        };
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill().await;
            return Err(CowError::QuiesceFailed {
                engine: "mysql",
                detail: "MySQL lock client stdout is missing".into(),
            });
        };

        // Keep session open while holding FLUSH TABLES WITH READ LOCK!
        let lock_sql = "FLUSH TABLES WITH READ LOCK; SELECT 'BW_MYSQL_LOCKED';\n";
        if stdin.write_all(lock_sql.as_bytes()).await.is_err() || stdin.flush().await.is_err() {
            let _ = child.kill().await;
            return Err(CowError::QuiesceFailed {
                engine: "mysql",
                detail: "MySQL lock command could not be written".into(),
            });
        }

        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let locked = tokio::time::timeout(timeout, async {
            loop {
                line.clear();
                match reader.read_line(&mut line).await {
                    Ok(0) | Err(_) => return false,
                    Ok(_) if line.contains("BW_MYSQL_LOCKED") => return true,
                    Ok(_) => {}
                }
            }
        })
        .await
        .unwrap_or(false);

        if locked {
            child.stdin = Some(stdin);
            child.stdout = Some(reader.into_inner());
            session.mysql_source_dir = Some(source_dir.to_path_buf());
            session.executed_live = true;
            session.wal_coordinate = Some("mysql-ftwrl-held".to_string());
            session.held_child = Some((child, "UNLOCK TABLES;\n"));
        } else {
            let _ = child.kill().await;
        }
        if !session.executed_live {
            return Err(CowError::QuiesceFailed {
                engine: "mysql",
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
            super::release_held_client(&mut child, sql, timeout_ms, "mysql").await?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[cfg(unix)]
    #[tokio::test]
    async fn mysql_holds_ftwrl_session_open_until_release() {
        use std::os::unix::fs::PermissionsExt;

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let tmp = tempfile::tempdir().expect("tempdir");
        let bw_home = tmp.path();
        let marker = bw_home.join("lock_state.log");
        let bin_dir = bw_home.join("engines/mysql/8.4.5/bin");
        let src_dir = bw_home.join("instances/app/branches/main");
        fs::create_dir_all(&bin_dir).expect("mkdir bin");
        fs::create_dir_all(&src_dir).expect("mkdir src");

        let mock_mysql = bin_dir.join("mysql");
        let script = format!(
            "#!/bin/sh\n\
             while IFS= read -r line; do\n\
               case \"$line\" in\n\
                 *FLUSH*) echo 'LOCKED' >> '{}'; echo 'BW_MYSQL_LOCKED' ;;\n\
                 *UNLOCK*) echo 'UNLOCKED' >> '{}'; exit 0 ;;\n\
               esac\n\
             done\n",
            marker.display(),
            marker.display()
        );
        fs::write(&mock_mysql, script).expect("write mock");
        fs::set_permissions(&mock_mysql, fs::Permissions::from_mode(0o755)).expect("chmod");

        let drv = MysqlQuiesceDriver;
        let session = drv.acquire(&src_dir, port, 2_000).await.expect("acquire");
        assert!(session.executed_live);
        assert!(session.held_child.is_some());
        // While held, marker must contain LOCKED and NOT UNLOCKED yet!
        let mid = fs::read_to_string(&marker).expect("read mid");
        assert!(mid.contains("LOCKED"));
        assert!(!mid.contains("UNLOCKED"));

        let receipt = drv
            .release(session, &src_dir, 2_000)
            .await
            .expect("release");
        assert!(receipt.executed_live);
        let final_log = fs::read_to_string(&marker).expect("read final");
        assert!(final_log.contains("UNLOCKED"));
    }
}
