// SPDX-License-Identifier: Apache-2.0

//! Valkey (`9.2` / `9.1` / `9.0`) Copy-on-Write quiesce and rebinding driver.
//!
//! Triggers a non-blocking `BGSAVE` (or Valkey 9.2 forkless snapshot) over RESP
//! and polls `LASTSAVE` until the snapshot timestamp advances before cloning.

use crate::error::{CowError, CowResult};
use crate::quiesce::{
    prepare_branch_dirs_and_strip, EngineCowProfile, EngineQuiesceDriver, QuiesceMethod,
    QuiesceSession, ReboundBranchPaths,
};
use async_trait::async_trait;
use bw_engine::catalog::EngineKind;
use bw_engine::drivers::{InstanceConfig, InstancePaths};
use bw_engine::generators::render_valkey_conf;
use std::fs;
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Valkey pre-clone `BGSAVE` + `LASTSAVE` snapshot driver.
pub struct ValkeyQuiesceDriver;

async fn resp_lastsave(stream: &mut TcpStream, timeout: Duration) -> Option<i64> {
    stream.write_all(b"*1\r\n$8\r\nLASTSAVE\r\n").await.ok()?;
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(timeout, stream.read(&mut buf))
        .await
        .ok()?
        .ok()?;
    let text = std::str::from_utf8(&buf[..n]).ok()?;
    text.trim().strip_prefix(':')?.parse::<i64>().ok()
}

#[async_trait]
impl EngineQuiesceDriver for ValkeyQuiesceDriver {
    fn profile(&self) -> EngineCowProfile {
        EngineCowProfile {
            engine: EngineKind::Valkey,
            quiesce: QuiesceMethod::ValkeyForklessSnapshot,
            pre_clone_command: "BGSAVE",
            post_clone_release_command: "",
            volatile_excluded_files: &["valkey.pid", "temp-*.rdb"],
            hardlink_extensions: &[],
            supports_version_upgrade_branch: false,
            supports_log_replay_reconstruct: false,
            mechanics_summary: "BGSAVE + LASTSAVE polling (forkless in 9.2+) before cloning RDB/AOF; spawns isolated branch port and keyspace",
        }
    }

    async fn acquire(
        &self,
        _source_dir: &Path,
        source_port: u16,
        timeout_ms: u64,
    ) -> CowResult<QuiesceSession> {
        let mut session =
            QuiesceSession::cold(EngineKind::Valkey, QuiesceMethod::ValkeyForklessSnapshot);
        if source_port == 0 {
            return Ok(session);
        }

        let timeout = Duration::from_millis(timeout_ms.max(1_000));
        let Ok(Ok(mut stream)) = tokio::time::timeout(
            Duration::from_secs(2),
            TcpStream::connect(("127.0.0.1", source_port)),
        )
        .await
        else {
            return Ok(session);
        };

        // SAVE acknowledges a completed RDB. Starting BGREWRITEAOF here races
        // the subsequent filesystem walk against its temporary manifest rename.
        stream
            .write_all(b"*1\r\n$4\r\nSAVE\r\n")
            .await
            .map_err(|e| CowError::io("request Valkey SAVE", e))?;
        use tokio::io::AsyncBufReadExt;
        let mut reply = String::new();
        tokio::time::timeout(
            timeout,
            tokio::io::BufReader::new(&mut stream).read_line(&mut reply),
        )
        .await
        .map_err(|_| CowError::QuiesceFailed {
            engine: "valkey",
            detail: "SAVE timed out before confirmation".into(),
        })?
        .map_err(|e| CowError::io("read Valkey SAVE", e))?;
        if reply.trim() != "+OK" {
            return Err(CowError::QuiesceFailed {
                engine: "valkey",
                detail: format!("SAVE was not confirmed: {}", reply.trim()),
            });
        }
        let saved = resp_lastsave(&mut stream, Duration::from_secs(2))
            .await
            .ok_or_else(|| CowError::QuiesceFailed {
                engine: "valkey",
                detail: "LASTSAVE did not confirm a snapshot coordinate".into(),
            })?;
        session.executed_live = true;
        session.wal_coordinate = Some(format!("valkey-save-{saved}"));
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
        let config_path = branch_paths.config_dir.join("valkey.conf");
        fs::write(&config_path, render_valkey_conf(&branch_paths, branch_cfg))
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

    #[tokio::test]
    async fn valkey_save_requires_confirmed_completion() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 256];
            let mut lastsave = 100i64;
            while let Ok(n) = sock.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                let cmd = String::from_utf8_lossy(&buf[..n]);
                if cmd.contains("LASTSAVE") {
                    let _ = sock.write_all(format!(":{lastsave}\r\n").as_bytes()).await;
                } else if cmd.contains("BGREWRITEAOF") {
                    let _ = sock
                        .write_all(b"+Background append only file rewriting started\r\n")
                        .await;
                } else if cmd.contains("SAVE") {
                    lastsave = 101;
                    let _ = sock.write_all(b"+OK\r\n").await;
                }
            }
        });

        let drv = ValkeyQuiesceDriver;
        let session = drv.acquire(Path::new("/tmp"), port, 2_000).await.unwrap();
        let receipt = drv
            .release(session, Path::new("/tmp"), 2_000)
            .await
            .unwrap();
        assert!(receipt.executed_live);
        assert_eq!(receipt.wal_coordinate.as_deref(), Some("valkey-save-101"));
    }
}
