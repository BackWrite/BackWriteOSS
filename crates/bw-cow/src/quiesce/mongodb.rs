// SPDX-License-Identifier: Apache-2.0

//! MongoDB (`8.3` / `8.0` / `7.0`) Copy-on-Write quiesce and rebinding driver.
//!
//! Brackets live WiredTiger `dbPath` clones with `db.fsyncLock()` / `db.fsyncUnlock()`
//! via native MongoDB commands, strips `mongod.lock` & `WiredTiger.lock`,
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
    use std::path::PathBuf;
    use std::process::{Child, Stdio};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    struct RunningMongo(Child);

    impl Drop for RunningMongo {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    // Encode requests to the real server; no synthetic server responses are used.
    fn document(fields: Vec<(u8, &str, Vec<u8>)>) -> Vec<u8> {
        let mut body = Vec::new();
        for (kind, name, value) in fields {
            body.push(kind);
            body.extend_from_slice(name.as_bytes());
            body.push(0);
            body.extend_from_slice(&value);
        }
        body.push(0);
        let mut result = ((body.len() + 4) as i32).to_le_bytes().to_vec();
        result.extend_from_slice(&body);
        result
    }

    fn bson_string(value: &str) -> Vec<u8> {
        let mut result = ((value.len() + 1) as i32).to_le_bytes().to_vec();
        result.extend_from_slice(value.as_bytes());
        result.push(0);
        result
    }

    async fn send_insert(port: u16, id: i32) -> TcpStream {
        let doc = document(vec![(0x10, "_id", id.to_le_bytes().to_vec())]);
        let docs = document(vec![(0x03, "0", doc)]);
        let command = document(vec![
            (0x02, "insert", bson_string("fenced_writes")),
            (0x04, "documents", docs),
            (0x02, "$db", bson_string("quiesce_test")),
        ]);
        let mut message = ((21 + command.len()) as i32).to_le_bytes().to_vec();
        message.extend_from_slice(&id.to_le_bytes());
        message.extend_from_slice(&0i32.to_le_bytes());
        message.extend_from_slice(&2013i32.to_le_bytes());
        message.extend_from_slice(&[0; 5]);
        message.extend_from_slice(&command);
        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect real mongod");
        stream.write_all(&message).await.expect("send real insert");
        stream
    }

    async fn assert_inserted(mut stream: TcpStream, id: i32) {
        let mut header = [0u8; 16];
        stream
            .read_exact(&mut header)
            .await
            .expect("read insert response header");
        let length = i32::from_le_bytes(header[0..4].try_into().unwrap());
        assert!(
            (21..=1024 * 1024).contains(&length),
            "bounded OP_MSG response"
        );
        assert_eq!(i32::from_le_bytes(header[8..12].try_into().unwrap()), id);
        assert_eq!(i32::from_le_bytes(header[12..16].try_into().unwrap()), 2013);
        let mut body = vec![0; length as usize - 16];
        stream
            .read_exact(&mut body)
            .await
            .expect("read real insert result");
        let mut ok = b"\x01ok\0".to_vec();
        ok.extend_from_slice(&1f64.to_le_bytes());
        assert!(
            body.windows(ok.len()).any(|window| window == ok),
            "server must acknowledge command success"
        );
        assert!(
            body.windows(7).any(|window| window == b"\x10n\0\x01\0\0\0"),
            "server must acknowledge exactly one inserted document"
        );
    }

    #[tokio::test]
    async fn mongodb_live_fsynclock_and_fsyncunlock_execute_cleanly() {
        let mongod = std::env::var_os("BACKWRITE_TEST_MONGOD")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(format!("mongod{}", std::env::consts::EXE_SUFFIX)));
        let tmp = tempfile::tempdir().expect("tempdir");
        let source = tmp.path().join("data");
        fs::create_dir(&source).expect("create disposable dbPath");
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("reserve port");
        let port = listener.local_addr().expect("local port").port();
        drop(listener);
        let log = tmp.path().join("mongod.log");
        let child = std::process::Command::new(&mongod)
            .arg("--dbpath").arg(&source)
            .arg("--port").arg(port.to_string())
            .args(["--bind_ip", "127.0.0.1", "--nounixsocket", "--wiredTigerCacheSizeGB", "0.25"])
            .arg("--logpath").arg(&log)
            .stdout(Stdio::null()).stderr(Stdio::null())
            .spawn().expect("real mongod is required: put it on PATH or set BACKWRITE_TEST_MONGOD to a verified cached executable");
        let mut server = RunningMongo(child);
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                assert!(
                    server.0.try_wait().expect("poll mongod").is_none(),
                    "real mongod exited: {}",
                    fs::read_to_string(&log).unwrap_or_default()
                );
                if tcp_reachable(port).await {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("real mongod readiness");
        tokio::time::timeout(Duration::from_secs(10), async {
            assert_inserted(send_insert(port, 1).await, 1).await;
        })
        .await
        .expect("initial real write");

        let driver = MongodbQuiesceDriver;
        let session = driver
            .acquire(&source, port, 5_000)
            .await
            .expect("real fsyncLock");
        assert!(session.executed_live);
        let stream = send_insert(port, 2).await;
        let mut write = Box::pin(assert_inserted(stream, 2));
        assert!(
            tokio::time::timeout(Duration::from_millis(300), &mut write)
                .await
                .is_err(),
            "writes must remain fenced before release"
        );
        let receipt = driver
            .release(session, &source, 5_000)
            .await
            .expect("real fsyncUnlock");
        assert!(receipt.executed_live);
        tokio::time::timeout(Duration::from_secs(10), write)
            .await
            .expect("blocked write completes after unlock");
        tokio::time::timeout(Duration::from_secs(10), async {
            assert_inserted(send_insert(port, 3).await, 3).await;
        })
        .await
        .expect("subsequent writes remain usable");
    }
}
