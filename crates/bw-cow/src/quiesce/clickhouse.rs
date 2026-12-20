// SPDX-License-Identifier: Apache-2.0

//! ClickHouse (`26.10` / `25.8` / `24.8`) Copy-on-Write quiesce and rebinding driver.
//!
//! Discovers user tables over HTTP, runs `ALTER TABLE <db>.<table> FREEZE WITH NAME 'bw_snap'`
//! (zero-copy hardlinks for immutable `MergeTree` parts), and runs `UNFREEZE` on release/abort.

use crate::error::{CowError, CowResult};
use crate::quiesce::{
    prepare_branch_dirs_and_strip, EngineCowProfile, EngineQuiesceDriver, QuiesceMethod,
    QuiesceReceipt, QuiesceSession, ReboundBranchPaths,
};
use async_trait::async_trait;
use bw_engine::catalog::EngineKind;
use bw_engine::drivers::{InstanceConfig, InstancePaths};
use bw_engine::generators::{render_clickhouse_users_xml, render_clickhouse_xml};
use std::fs;
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// ClickHouse pre-clone `ALTER TABLE ... FREEZE` and `config.xml` rebinding driver.
pub struct ClickhouseQuiesceDriver;

async fn ch_http_query(port: u16, method: &str, sql: &str, timeout: Duration) -> Option<String> {
    let mut stream = tokio::time::timeout(
        Duration::from_secs(2),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .ok()?
    .ok()?;
    let encoded: String = sql
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => (b as char).to_string(),
            b' ' => "+".to_string(),
            other => format!("%{other:02X}"),
        })
        .collect();
    let req = format!(
        "{method} /?query={encoded} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.ok()?;
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(timeout, stream.read_to_end(&mut raw)).await;
    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text.split_once("\r\n\r\n")?;
    if !head.contains("200 OK") {
        return None;
    }
    Some(body.trim().to_string())
}

#[async_trait]
impl EngineQuiesceDriver for ClickhouseQuiesceDriver {
    fn profile(&self) -> EngineCowProfile {
        EngineCowProfile {
            engine: EngineKind::Clickhouse,
            quiesce: QuiesceMethod::ClickhouseFreezeParts,
            pre_clone_command: "ALTER TABLE ... FREEZE WITH NAME 'bw_snap';",
            post_clone_release_command: "ALTER TABLE ... UNFREEZE WITH NAME 'bw_snap';",
            volatile_excluded_files: &["status", "clickhouse-server.pid"],
            hardlink_extensions: &[],
            supports_version_upgrade_branch: false,
            supports_log_replay_reconstruct: false,
            mechanics_summary: "ALTER TABLE FREEZE zero-copy hardlinks for immutable MergeTree parts + UNFREEZE cleanup + isolated branch config.xml",
        }
    }

    async fn acquire(
        &self,
        _source_dir: &Path,
        source_port: u16,
        timeout_ms: u64,
    ) -> CowResult<QuiesceSession> {
        let mut session =
            QuiesceSession::cold(EngineKind::Clickhouse, QuiesceMethod::ClickhouseFreezeParts);
        if source_port == 0 {
            return Ok(session);
        }
        let timeout = Duration::from_millis(timeout_ms.max(1_000));
        let Some(tables_raw) = ch_http_query(
            source_port,
            "GET",
            "SELECT database, name FROM system.tables WHERE database NOT IN ('system','INFORMATION_SCHEMA','information_schema') FORMAT TabSeparated",
            timeout,
        )
        .await
        else {
            return Err(CowError::QuiesceFailed { engine: "clickhouse", detail: "cannot enumerate live tables for freeze".into() });
        };

        session.clickhouse_port = source_port;
        for line in tables_raw.lines() {
            let mut parts = line.split('\t');
            let (Some(db), Some(tbl)) = (parts.next(), parts.next()) else {
                continue;
            };
            let db = db.trim();
            let tbl = tbl.trim();
            if db.is_empty() || tbl.is_empty() {
                continue;
            }
            let fqn = format!("`{}`.`{}`", db.replace('`', ""), tbl.replace('`', ""));
            let freeze_sql = format!(
                "ALTER TABLE {fqn} FREEZE WITH NAME '{}'",
                session.clickhouse_snapshot_name
            );
            session.clickhouse_frozen_tables.push(fqn);
            if ch_http_query(source_port, "POST", &freeze_sql, timeout)
                .await
                .is_none()
            {
                return Err(CowError::QuiesceFailed {
                    engine: "clickhouse",
                    detail: "table freeze failed".into(),
                });
            }
        }
        let _ = ch_http_query(source_port, "POST", "SYSTEM FLUSH LOGS", timeout).await;

        session.executed_live = true;
        session.clickhouse_port = source_port;
        session.wal_coordinate = Some(format!(
            "clickhouse-frozen-{}",
            session.clickhouse_frozen_tables.len()
        ));
        Ok(session)
    }

    async fn release(
        &self,
        mut session: QuiesceSession,
        _cloned_dir: &Path,
        timeout_ms: u64,
    ) -> CowResult<QuiesceReceipt> {
        let timeout = Duration::from_millis(timeout_ms.max(1_000));
        while let Some(fqn) = session.clickhouse_frozen_tables.first().cloned() {
            let sql = format!(
                "ALTER TABLE {fqn} UNFREEZE WITH NAME '{}'",
                session.clickhouse_snapshot_name
            );
            if ch_http_query(session.clickhouse_port, "POST", &sql, timeout)
                .await
                .is_none()
            {
                return Err(CowError::QuiesceFailed {
                    engine: "clickhouse",
                    detail: "table unfreeze failed".into(),
                });
            }
            session.clickhouse_frozen_tables.remove(0);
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
            tracing::error!(%error, "ClickHouse quiesce cleanup failed");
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
        // Clean cloned `shadow/` freeze links and `metadata_dropped/` so the branch
        // boots with clean table metadata and zero stale freeze artifacts.
        for stale_dir in ["shadow", "metadata_dropped"] {
            let p = branch_data_dir.join(stale_dir);
            if p.exists() {
                let _ = fs::remove_dir_all(&p);
            }
        }
        fs::create_dir_all(branch_paths.run_dir.join("tmp"))
            .map_err(|e| CowError::io("create clickhouse branch tmp", e))?;
        fs::create_dir_all(branch_data_dir.join("user_files"))
            .map_err(|e| CowError::io("create clickhouse branch user_files", e))?;
        fs::create_dir_all(branch_data_dir.join("format_schemas"))
            .map_err(|e| CowError::io("create clickhouse branch format_schemas", e))?;
        fs::write(
            branch_paths.config_dir.join("users.xml"),
            render_clickhouse_users_xml(),
        )
        .map_err(|e| CowError::io("write branch users.xml", e))?;
        let config_path = branch_paths.config_dir.join("config.xml");
        fs::write(
            &config_path,
            render_clickhouse_xml(&branch_paths, branch_cfg),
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
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn clickhouse_live_quiesce_freezes_and_unfreezes_user_tables() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_srv = Arc::clone(&seen);

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let seen_conn = Arc::clone(&seen_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let first_line = req.lines().next().unwrap_or("").to_string();
                    seen_conn.lock().unwrap().push(first_line.clone());
                    let body = if first_line.contains("system.tables") {
                        "default\tevents\n"
                    } else {
                        ""
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let drv = ClickhouseQuiesceDriver;
        let session = drv.acquire(Path::new("/tmp"), port, 2_000).await.unwrap();
        assert_eq!(session.clickhouse_frozen_tables.len(), 1);
        let receipt = drv
            .release(session, Path::new("/tmp"), 2_000)
            .await
            .unwrap();
        assert!(receipt.executed_live);
        assert_eq!(
            receipt.wal_coordinate.as_deref(),
            Some("clickhouse-frozen-1")
        );

        let calls = seen.lock().unwrap();
        assert!(calls.iter().any(|c| c.contains("FREEZE+WITH+NAME")));
        assert!(calls.iter().any(|c| c.contains("UNFREEZE+WITH+NAME")));
    }
}
