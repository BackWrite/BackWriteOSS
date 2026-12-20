// SPDX-License-Identifier: Apache-2.0

//! MongoDB (`8.3` / `8.0` / `7.0`) Copy-on-Write quiesce and rebinding driver.
//!
//! Brackets live WiredTiger `dbPath` clones with `db.fsyncLock()` / `db.fsyncUnlock()`
//! via the cached `mongosh` client binary, strips `mongod.lock` & `WiredTiger.lock`,
//! and rebinds `mongod.conf`.

use crate::error::{CowError, CowResult};
use crate::quiesce::{
    find_cached_client_binary, prepare_branch_dirs_and_strip, tcp_reachable, EngineCowProfile,
    EngineQuiesceDriver, QuiesceMethod, QuiesceReceipt, QuiesceSession, ReboundBranchPaths,
};
use async_trait::async_trait;
use bw_engine::catalog::EngineKind;
use bw_engine::drivers::{InstanceConfig, InstancePaths};
use bw_engine::generators::render_mongo_conf;
use std::fs;
use std::path::Path;
use std::time::Duration;
use tokio::process::Command;

/// MongoDB pre-clone `fsyncLock` and lockfile-stripping driver.
pub struct MongodbQuiesceDriver;

#[async_trait]
impl EngineQuiesceDriver for MongodbQuiesceDriver {
    fn profile(&self) -> EngineCowProfile {
        EngineCowProfile {
            engine: EngineKind::Mongodb,
            quiesce: QuiesceMethod::MongoFsyncLock,
            pre_clone_command: "db.fsyncLock()",
            post_clone_release_command: "db.fsyncUnlock()",
            volatile_excluded_files: &["mongod.lock", "WiredTiger.lock", "storage.bson.tmp"],
            hardlink_extensions: &[],
            supports_version_upgrade_branch: true,
            supports_log_replay_reconstruct: true,
            mechanics_summary: "db.fsyncLock/fsyncUnlock around WiredTiger dbPath CoW clone; strips mongod.lock; oplog replay for Prod Reconstruct",
        }
    }

    async fn acquire(
        &self,
        _source_dir: &Path,
        source_port: u16,
        timeout_ms: u64,
    ) -> CowResult<QuiesceSession> {
        let mut session = QuiesceSession::cold(EngineKind::Mongodb, QuiesceMethod::MongoFsyncLock);
        if !tcp_reachable(source_port).await {
            return Ok(session);
        }
        // Only an acknowledged acquisition authorizes automatic release.
        bw_engine::drivers::mongodb_fsync(source_port, true, timeout_ms.max(1_000)).await?;
        session.mongodb_port = Some(source_port);
        session.executed_live = true;
        session.wal_coordinate = Some("mongodb-fsynclock".into());
        Ok(session)
    }

    async fn release(
        &self,
        mut session: QuiesceSession,
        _cloned_dir: &Path,
        timeout_ms: u64,
    ) -> CowResult<QuiesceReceipt> {
        if let Some(port) = session.mongodb_port {
            bw_engine::drivers::mongodb_fsync(port, false, timeout_ms.max(1_000)).await?;
            session.mongodb_port.take();
        }
        if let Some((bin, args)) = session.release_binary.as_ref() {
            let timeout = Duration::from_millis(timeout_ms.max(1_000));
            let result = tokio::time::timeout(
                timeout,
                Command::new(bin).kill_on_drop(true).args(args).output(),
            )
            .await;
            if !matches!(result, Ok(Ok(ref out)) if out.status.success()) {
                return Err(CowError::QuiesceFailed {
                    engine: "mongodb",
                    detail: "fsyncUnlock failed or timed out".into(),
                });
            }
            session.release_binary.take();
        }
        Ok(QuiesceReceipt {
            method: session.method,
            executed_live: session.executed_live,
            wal_coordinate: session.wal_coordinate.clone(),
            backup_label_written: false,
        })
    }

    async fn abort(&self, session: QuiesceSession, timeout_ms: u64) {
        if let Err(error) = self.release(session, Path::new(""), timeout_ms).await {
            tracing::error!(%error, "MongoDB quiesce cleanup failed");
        }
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
        // Isolate cloned branch from `main`'s replica-set membership (`local.*`)
        // so the branch boots cleanly as an independent primary on its branch port.
        let local_rs_marker = branch_data_dir.join("local");
        if local_rs_marker.is_dir() {
            let _ = fs::remove_dir_all(&local_rs_marker);
        }
        let config_path = branch_paths.config_dir.join("mongod.conf");
        fs::write(&config_path, render_mongo_conf(&branch_paths, branch_cfg))
            .map_err(|e| CowError::io(format!("write {}", config_path.display()), e))?;
        Ok(ReboundBranchPaths {
            config_path,
            run_dir: branch_paths.run_dir,
        })
    }
}

/// Replays a MongoDB oplog dump into a reconstructed branch via cached
/// `mongorestore --oplogReplay` with optional `--oplogLimit`.
///
/// # Errors
/// Returns [`CowError::QuiesceFailed`] or [`CowError::Io`] if replay fails.
pub async fn replay_oplog_reconstruct(
    bw_home: &Path,
    oplog_dir: &Path,
    target_port: u16,
    oplog_limit: Option<&str>,
) -> CowResult<bool> {
    let dummy_src = bw_home.join("instances/x/branches/main");
    let Some(restore_bin) =
        find_cached_client_binary(&dummy_src, EngineKind::Mongodb, "mongorestore")
    else {
        return Ok(false);
    };
    let uri = format!("mongodb://127.0.0.1:{target_port}/?directConnection=true");
    let mut args = vec![
        format!("--uri={uri}"),
        "--oplogReplay".to_string(),
        oplog_dir.display().to_string(),
    ];
    if let Some(lim) = oplog_limit {
        args.push(format!("--oplogLimit={lim}"));
    }
    let out = Command::new(&restore_bin)
        .args(&args)
        .output()
        .await
        .map_err(|e| CowError::io("run mongorestore --oplogReplay", e))?;
    if !out.status.success() {
        return Err(CowError::QuiesceFailed {
            engine: "mongodb",
            detail: String::from_utf8_lossy(&out.stderr).into_owned(),
        });
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn build_op_msg_reply(response_to: i32, lock_count: i32) -> Vec<u8> {
        let mut doc_body = Vec::new();
        // BSON int32 "ok" = 1
        doc_body.push(0x10);
        doc_body.extend_from_slice(b"ok\0");
        doc_body.extend_from_slice(&1i32.to_le_bytes());
        // BSON int32 "lockCount" = lock_count
        doc_body.push(0x10);
        doc_body.extend_from_slice(b"lockCount\0");
        doc_body.extend_from_slice(&lock_count.to_le_bytes());
        doc_body.push(0x00);

        let mut doc = Vec::with_capacity(4 + doc_body.len());
        doc.extend_from_slice(&((4 + doc_body.len()) as i32).to_le_bytes());
        doc.extend_from_slice(&doc_body);

        let msg_len = (16 + 4 + 1 + doc.len()) as i32;
        let mut msg = Vec::with_capacity(msg_len as usize);
        msg.extend_from_slice(&msg_len.to_le_bytes());
        msg.extend_from_slice(&99i32.to_le_bytes());
        msg.extend_from_slice(&response_to.to_le_bytes());
        msg.extend_from_slice(&2013i32.to_le_bytes());
        msg.extend_from_slice(&0u32.to_le_bytes());
        msg.push(0u8);
        msg.extend_from_slice(&doc);
        msg
    }

    #[tokio::test]
    async fn mongodb_live_fsynclock_and_fsyncunlock_execute_cleanly() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_bg = Arc::clone(&seen);

        let _accept_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut hdr = [0u8; 16];
                if sock.read_exact(&mut hdr).await.is_err() {
                    continue;
                }
                let total_len = i32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                let request_id = i32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
                if total_len <= 16 {
                    continue;
                }
                let mut body = vec![0u8; total_len - 16];
                if sock.read_exact(&mut body).await.is_err() {
                    continue;
                }
                let is_unlock = body.windows(11).any(|w| w == b"fsyncUnlock");
                let lock_count = if is_unlock {
                    seen_bg.lock().unwrap().push("fsyncUnlock".into());
                    0
                } else {
                    seen_bg.lock().unwrap().push("fsyncLock".into());
                    1
                };
                let reply = build_op_msg_reply(request_id, lock_count);
                let _ = sock.write_all(&reply).await;
            }
        });

        let tmp = tempfile::tempdir().expect("tempdir");
        let src_dir = tmp.path().join("instances/app/branches/main");
        fs::create_dir_all(&src_dir).expect("mkdir src");

        let drv = MongodbQuiesceDriver;
        let session = drv.acquire(&src_dir, port, 2_000).await.expect("acquire");
        assert!(session.executed_live);
        let receipt = drv
            .release(session, &src_dir, 2_000)
            .await
            .expect("release");
        assert!(receipt.executed_live);
        let calls = seen.lock().unwrap().clone();
        assert_eq!(
            calls,
            vec!["fsyncLock".to_string(), "fsyncUnlock".to_string()]
        );
    }
}
