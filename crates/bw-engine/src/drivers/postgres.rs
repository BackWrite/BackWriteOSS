// SPDX-License-Identifier: Apache-2.0

//! PostgreSQL (`19` / `18` / `17`) zero-Docker native driver.
//!
//! Uses [`crate::generators::render_postgres_conf`] for lightweight CDC-ready
//! configuration, supervises `postgres -D`, and reads `ParameterStatus("server_version")`
//! directly off the PostgreSQL v3.0 wire handshake.

use crate::catalog::{version_matches_exact, EngineKind};
use crate::drivers::{
    require_cached_binary, EngineCapabilities, EngineDriver, InstanceConfig, InstancePaths,
};
use crate::error::{EngineError, EngineResult};
use crate::generators::render_postgres_conf;
use async_trait::async_trait;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;

const SUBPROCESS_TIMEOUT_SECS: u64 = 30;

/// Native driver for pinned PostgreSQL releases.
pub struct PostgresDriver;

impl PostgresDriver {
    /// Opens a PostgreSQL v3.0 wire startup handshake and reads the server's
    /// `ParameterStatus("server_version", ...)` message directly off the wire.
    async fn probe_server_version_wire(port: u16) -> EngineResult<String> {
        let mut stream = tokio::time::timeout(
            Duration::from_secs(2),
            TcpStream::connect(("127.0.0.1", port)),
        )
        .await
        .map_err(|_| EngineError::ProcessFailure {
            context: "postgres version handshake".to_string(),
            detail: format!("connection to 127.0.0.1:{port} timed out"),
        })?
        .map_err(|e| EngineError::io(format!("connect 127.0.0.1:{port}"), e))?;

        let mut body = Vec::new();
        body.extend_from_slice(&196_608i32.to_be_bytes());
        body.extend_from_slice(b"user\0postgres\0database\0postgres\0\0");
        let total_len = i32::try_from(body.len() + 4).map_err(|_| EngineError::ProcessFailure {
            context: "postgres startup packet".to_string(),
            detail: "packet length overflow".to_string(),
        })?;
        let mut packet = Vec::with_capacity(body.len() + 4);
        packet.extend_from_slice(&total_len.to_be_bytes());
        packet.extend_from_slice(&body);
        stream
            .write_all(&packet)
            .await
            .map_err(|e| EngineError::io("write postgres startup message", e))?;

        let mut server_version: Option<String> = None;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            let mut hdr = [0u8; 5];
            let read =
                tokio::time::timeout(Duration::from_millis(800), stream.read_exact(&mut hdr)).await;
            let Ok(Ok(_)) = read else {
                break;
            };
            let tag = hdr[0];
            let raw_len = i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
            let Ok(msg_len) = usize::try_from(raw_len) else {
                break;
            };
            if !(4..=65_536).contains(&msg_len) {
                break;
            }
            let mut payload = vec![0u8; msg_len - 4];
            stream
                .read_exact(&mut payload)
                .await
                .map_err(|e| EngineError::io("read postgres wire payload", e))?;

            if tag == b'S' {
                let mut parts = payload.split(|&b| b == 0);
                if let (Some(k), Some(v)) = (parts.next(), parts.next()) {
                    if k == b"server_version" {
                        server_version = Some(String::from_utf8_lossy(v).into_owned());
                        break;
                    }
                }
            } else if tag == b'Z' || tag == b'E' {
                break;
            }
        }
        let _ = stream.write_all(&[b'X', 0, 0, 0, 4]).await;
        server_version.ok_or_else(|| EngineError::ProcessFailure {
            context: "postgres version handshake".to_string(),
            detail: format!("postgres on port {port} did not report server_version"),
        })
    }
}

#[async_trait]
impl EngineDriver for PostgresDriver {
    fn kind(&self) -> EngineKind {
        EngineKind::Postgres
    }

    fn capabilities(&self) -> EngineCapabilities {
        EngineCapabilities {
            supports_networking: true,
            supports_replication: true,
            supports_point_in_time_recovery: true,
            supports_logical_backup: true,
            supports_extensions: true,
            supports_hot_upgrade: true,
            supports_transactions: true,
            supports_multi_database: true,
        }
    }

    async fn init_data_dir(
        &self,
        bin_dir: &Path,
        paths: &InstancePaths,
        cfg: &InstanceConfig,
    ) -> EngineResult<()> {
        paths.ensure_dirs()?;
        let spec = format!("postgres@{}", cfg.version);
        let pg_version_file = paths.main_data_dir.join("PG_VERSION");
        if !pg_version_file.exists() {
            let initdb = require_cached_binary(bin_dir, "initdb", &spec)?;
            let out = tokio::time::timeout(
                Duration::from_secs(SUBPROCESS_TIMEOUT_SECS),
                Command::new(&initdb)
                    .arg("-D")
                    .arg(&paths.main_data_dir)
                    .arg("-U")
                    .arg("postgres")
                    .arg("--encoding=UTF8")
                    .arg("--locale=C")
                    .arg("--auth=trust")
                    .arg("--no-instructions")
                    .output(),
            )
            .await
            .map_err(|_| EngineError::ProcessFailure {
                context: "initdb".to_string(),
                detail: format!("timed out after {SUBPROCESS_TIMEOUT_SECS}s"),
            })?
            .map_err(|e| EngineError::io(format!("run {}", initdb.display()), e))?;

            if !out.status.success() {
                return Err(EngineError::ProcessFailure {
                    context: format!("initdb ({})", out.status),
                    detail: String::from_utf8_lossy(&out.stderr).into_owned(),
                });
            }
        }

        let bw_conf = paths.config_dir.join("backwrite.postgresql.conf");
        fs::write(&bw_conf, render_postgres_conf(paths, cfg))
            .map_err(|e| EngineError::io("write backwrite.postgresql.conf", e))?;

        let main_conf = paths.main_data_dir.join("postgresql.conf");
        if main_conf.exists() {
            let include_line = format!("include_if_exists = '{}'", bw_conf.display());
            let current = fs::read_to_string(&main_conf)
                .map_err(|e| EngineError::io("read postgresql.conf", e))?;
            if !current.contains(&include_line) {
                let mut f = OpenOptions::new()
                    .append(true)
                    .open(&main_conf)
                    .map_err(|e| EngineError::io("open postgresql.conf", e))?;
                writeln!(f, "\n# Backwrite lightweight profile\n{include_line}")
                    .map_err(|e| EngineError::io("append include_if_exists", e))?;
            }
        }
        Ok(())
    }

    async fn start(
        &self,
        bin_dir: &Path,
        paths: &InstancePaths,
        cfg: &InstanceConfig,
    ) -> EngineResult<Option<u32>> {
        paths.ensure_socket_dir()?;
        let spec = format!("postgres@{}", cfg.version);
        let postgres = require_cached_binary(bin_dir, "postgres", &spec)?;
        let bw_conf = paths.config_dir.join("backwrite.postgresql.conf");
        fs::write(&bw_conf, render_postgres_conf(paths, cfg))
            .map_err(|e| EngineError::io("write backwrite.postgresql.conf", e))?;

        let log_out = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&paths.log_file)
            .map_err(|e| EngineError::io("open engine.log", e))?;
        let log_err = log_out
            .try_clone()
            .map_err(|e| EngineError::io("clone engine.log handle", e))?;

        let mut child = Command::new(&postgres)
            .arg("-D")
            .arg(&paths.main_data_dir)
            .arg("-p")
            .arg(cfg.port.to_string())
            .arg("-k")
            .arg(paths.socket_dir())
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_out))
            .stderr(Stdio::from(log_err))
            .spawn()
            .map_err(|e| EngineError::io(format!("spawn {}", postgres.display()), e))?;

        let pid = crate::process::record_child(paths, &mut child).await?;
        Ok(Some(pid))
    }

    async fn stop(
        &self,
        bin_dir: Option<&Path>,
        pid: Option<u32>,
        paths: &InstancePaths,
    ) -> EngineResult<()> {
        if let Some(pid) = pid {
            crate::process::terminate(paths, pid, 5_000, true).await?;
            return paths.remove_socket_dir();
        }
        // pg_ctl trusts a numeric postmaster.pid, so it cannot authorize a stop
        // without our process-incarnation proof either.
        let _ = bin_dir;
        if paths.main_data_dir.join("postmaster.pid").exists() {
            return Err(EngineError::ProcessFailure {
                context: "stop PostgreSQL".into(),
                detail: "cannot confirm PostgreSQL process ownership; data retained".into(),
            });
        }
        Ok(())
    }

    async fn healthcheck(
        &self,
        _paths: &InstancePaths,
        cfg: &InstanceConfig,
    ) -> EngineResult<bool> {
        // A server can accept TCP and answer SSLRequest with 'N' while still
        // starting up. Require the startup handshake (server_version) so the
        // supervisor does not race verify_runtime_version against FATAL
        // "the database system is starting up" errors.
        Ok(Self::probe_server_version_wire(cfg.port).await.is_ok())
    }

    async fn verify_runtime_version(
        &self,
        _paths: &InstancePaths,
        cfg: &InstanceConfig,
    ) -> EngineResult<String> {
        let reported = Self::probe_server_version_wire(cfg.port).await?;
        let expected = cfg.expected_exact_version();
        if !version_matches_exact(&reported, expected) {
            return Err(EngineError::VersionMismatch {
                spec: format!("postgres@{}", cfg.version),
                stage: "live server handshake",
                expected: expected.to_string(),
                reported,
            });
        }
        Ok(reported)
    }

    fn connection_uri(&self, _paths: &InstancePaths, cfg: &InstanceConfig) -> String {
        format!("postgres://postgres@127.0.0.1:{}/postgres", cfg.port)
    }
}
