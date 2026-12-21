// SPDX-License-Identifier: Apache-2.0

//! MySQL (`9.7` / `8.4` / `8.0`) and MariaDB (`13.1` / `11.8` / `11.4`) native driver.

use crate::catalog::{version_matches_exact, EngineKind};
use crate::drivers::{
    apply_runtime_env, graceful_terminate_pid, require_cached_binary, EngineCapabilities,
    EngineDriver, InstanceConfig, InstancePaths,
};
use crate::error::{EngineError, EngineResult};
use crate::generators::render_mysql_cnf;
use async_trait::async_trait;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::process::Command;

const SUBPROCESS_TIMEOUT_SECS: u64 = 45;

/// Native driver for pinned MySQL and MariaDB releases.
pub struct MysqlDriver {
    kind: EngineKind,
}

impl MysqlDriver {
    /// Creates a MySQL driver.
    pub fn mysql() -> Self {
        Self {
            kind: EngineKind::Mysql,
        }
    }

    /// Creates a MariaDB driver.
    pub fn mariadb() -> Self {
        Self {
            kind: EngineKind::Mariadb,
        }
    }

    fn resolve_daemon(&self, bin_dir: &Path, version: &str) -> EngineResult<PathBuf> {
        let spec = format!("{}@{version}", self.kind.as_str());
        let primary = match self.kind {
            EngineKind::Mariadb => "mariadbd",
            EngineKind::Mysql
            | EngineKind::Postgres
            | EngineKind::Sqlite
            | EngineKind::Duckdb
            | EngineKind::Valkey
            | EngineKind::Mongodb
            | EngineKind::Clickhouse => "mysqld",
        };
        let primary_path = crate::drivers::resolve_cached_binary(bin_dir, primary);
        if primary_path.exists() {
            return Ok(primary_path);
        }
        require_cached_binary(bin_dir, "mysqld", &spec)
    }

    fn client_binary(&self, bin_dir: &Path, version: &str) -> EngineResult<PathBuf> {
        let spec = format!("{}@{version}", self.kind.as_str());
        let names: &[&str] = if self.kind == EngineKind::Mariadb {
            &["mariadb", "mysql"]
        } else {
            &["mysql", "mariadb"]
        };
        for name in names {
            let candidate = crate::drivers::resolve_cached_binary(bin_dir, name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
        require_cached_binary(bin_dir, names[0], &spec)
    }

    async fn ensure_default_database(
        &self,
        bin_dir: &Path,
        cfg: &InstanceConfig,
    ) -> EngineResult<()> {
        let client = self.client_binary(bin_dir, &cfg.version)?;
        let database = cfg.name.replace('`', "``");
        let port_arg = format!("--port={}", cfg.port);
        let sql = format!("CREATE DATABASE IF NOT EXISTS `{database}`");
        let mut command = Command::new(client);
        command.args([
            "--no-defaults",
            "--protocol=TCP",
            "--host=127.0.0.1",
            &port_arg,
            "--user=root",
            "--batch",
            "--skip-column-names",
            "-e",
            &sql,
        ]);
        apply_runtime_env(&mut command, bin_dir);
        let out = tokio::time::timeout(
            Duration::from_secs(SUBPROCESS_TIMEOUT_SECS),
            command.output(),
        )
        .await
        .map_err(|_| EngineError::ProcessFailure {
            context: "mysql default database".to_string(),
            detail: format!("timed out after {SUBPROCESS_TIMEOUT_SECS}s"),
        })?
        .map_err(|e| EngineError::io("run cached mysql client for default database", e))?;
        if !out.status.success() {
            return Err(EngineError::ProcessFailure {
                context: "mysql default database".to_string(),
                detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
            });
        }
        Ok(())
    }

    async fn probe_handshake_version(port: u16) -> EngineResult<String> {
        let mut stream = tokio::time::timeout(
            Duration::from_secs(2),
            TcpStream::connect(("127.0.0.1", port)),
        )
        .await
        .map_err(|_| EngineError::ProcessFailure {
            context: "mysql handshake".to_string(),
            detail: format!("connection to 127.0.0.1:{port} timed out"),
        })?
        .map_err(|e| EngineError::io(format!("connect 127.0.0.1:{port}"), e))?;

        let mut hdr = [0u8; 4];
        tokio::time::timeout(Duration::from_millis(800), stream.read_exact(&mut hdr))
            .await
            .map_err(|_| EngineError::ProcessFailure {
                context: "mysql handshake".to_string(),
                detail: "timed out reading packet header".to_string(),
            })?
            .map_err(|e| EngineError::io("read mysql handshake header", e))?;

        let len = usize::from(hdr[0]) | (usize::from(hdr[1]) << 8) | (usize::from(hdr[2]) << 16);
        if !(2..=4096).contains(&len) {
            return Err(EngineError::ProcessFailure {
                context: "mysql handshake".to_string(),
                detail: format!("unexpected handshake packet length {len}"),
            });
        }
        let mut payload = vec![0u8; len];
        stream
            .read_exact(&mut payload)
            .await
            .map_err(|e| EngineError::io("read mysql handshake payload", e))?;

        if payload[0] != 0x0a {
            return Err(EngineError::ProcessFailure {
                context: "mysql handshake".to_string(),
                detail: format!("unexpected protocol byte 0x{:02x}", payload[0]),
            });
        }
        let nul_pos = payload[1..].iter().position(|&b| b == 0).ok_or_else(|| {
            EngineError::ProcessFailure {
                context: "mysql handshake".to_string(),
                detail: "unterminated server version banner".to_string(),
            }
        })?;
        Ok(String::from_utf8_lossy(&payload[1..=nul_pos]).into_owned())
    }
}

#[async_trait]
impl EngineDriver for MysqlDriver {
    fn kind(&self) -> EngineKind {
        self.kind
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
        fs::create_dir_all(&paths.main_data_dir)
            .map_err(|e| EngineError::io("create mysql datadir", e))?;
        let my_cnf = paths.config_dir.join("my.cnf");
        fs::write(&my_cnf, render_mysql_cnf(paths, cfg))
            .map_err(|e| EngineError::io("write my.cnf", e))?;

        if paths.main_data_dir.join("mysql").exists() {
            return Ok(());
        }

        let daemon = self.resolve_daemon(bin_dir, &cfg.version)?;
        let out = if self.kind == EngineKind::Mariadb {
            let spec = format!("mariadb@{}", cfg.version);
            let tool = require_cached_binary(bin_dir, "mariadb-install-db", &spec)?;
            let mut command = Command::new(&tool);
            command
                .arg("--no-defaults")
                .arg(format!("--datadir={}", paths.main_data_dir.display()))
                .arg("--auth-root-authentication-method=normal");
            apply_runtime_env(&mut command, bin_dir);
            tokio::time::timeout(
                Duration::from_secs(SUBPROCESS_TIMEOUT_SECS),
                command.output(),
            )
            .await
            .map_err(|_| EngineError::ProcessFailure {
                context: "mariadb-install-db".to_string(),
                detail: format!("timed out after {SUBPROCESS_TIMEOUT_SECS}s"),
            })?
            .map_err(|e| EngineError::io(format!("run {}", tool.display()), e))?
        } else {
            let mut command = Command::new(&daemon);
            command
                .arg(format!("--defaults-file={}", my_cnf.display()))
                .arg("--initialize-insecure");
            apply_runtime_env(&mut command, bin_dir);
            tokio::time::timeout(
                Duration::from_secs(SUBPROCESS_TIMEOUT_SECS),
                command.output(),
            )
            .await
            .map_err(|_| EngineError::ProcessFailure {
                context: "mysqld --initialize-insecure".to_string(),
                detail: format!("timed out after {SUBPROCESS_TIMEOUT_SECS}s"),
            })?
            .map_err(|e| EngineError::io(format!("run {}", daemon.display()), e))?
        };

        if !out.status.success() {
            return Err(EngineError::ProcessFailure {
                context: format!("{} init ({})", self.kind, out.status),
                detail: String::from_utf8_lossy(&out.stderr).into_owned(),
            });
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
        let my_cnf = paths.config_dir.join("my.cnf");
        fs::write(&my_cnf, render_mysql_cnf(paths, cfg))
            .map_err(|e| EngineError::io("write my.cnf", e))?;

        let daemon = self.resolve_daemon(bin_dir, &cfg.version)?;
        let log_out = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&paths.log_file)
            .map_err(|e| EngineError::io("open engine.log", e))?;
        let log_err = log_out
            .try_clone()
            .map_err(|e| EngineError::io("clone engine.log handle", e))?;

        let mut command = Command::new(&daemon);
        command
            .arg(format!("--defaults-file={}", my_cnf.display()))
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_out))
            .stderr(Stdio::from(log_err));
        apply_runtime_env(&mut command, bin_dir);
        let mut child = command
            .spawn()
            .map_err(|e| EngineError::io(format!("spawn {}", daemon.display()), e))?;

        let pid = crate::process::record_child(paths, &mut child).await?;
        Ok(Some(pid))
    }

    async fn stop(
        &self,
        _bin_dir: Option<&Path>,
        pid: Option<u32>,
        _paths: &InstancePaths,
    ) -> EngineResult<()> {
        if let Some(p) = pid {
            graceful_terminate_pid(_paths, p, 5_000).await?;
            _paths.remove_socket_dir()?;
        }
        Ok(())
    }

    async fn healthcheck(
        &self,
        _paths: &InstancePaths,
        cfg: &InstanceConfig,
    ) -> EngineResult<bool> {
        Ok(Self::probe_handshake_version(cfg.port).await.is_ok())
    }

    async fn verify_runtime_version(
        &self,
        _paths: &InstancePaths,
        cfg: &InstanceConfig,
    ) -> EngineResult<String> {
        let reported = Self::probe_handshake_version(cfg.port).await?;
        let expected = cfg.expected_exact_version();
        if !version_matches_exact(&reported, expected) {
            return Err(EngineError::VersionMismatch {
                spec: format!("{}@{}", self.kind, cfg.version),
                stage: "live server handshake",
                expected: expected.to_string(),
                reported,
            });
        }
        Ok(reported)
    }

    async fn bootstrap_after_start(
        &self,
        bin_dir: &Path,
        _paths: &InstancePaths,
        cfg: &InstanceConfig,
    ) -> EngineResult<()> {
        self.ensure_default_database(bin_dir, cfg).await
    }

    fn connection_uri(&self, _paths: &InstancePaths, cfg: &InstanceConfig) -> String {
        format!("mysql://root@127.0.0.1:{}/{}", cfg.port, cfg.name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_uri_uses_instance_database() {
        let cfg = InstanceConfig::new(
            "app-db".into(),
            EngineKind::Mysql,
            "8.4".into(),
            "8.4.5".into(),
            Some(3306),
        );
        let paths = InstancePaths::for_instance(Path::new("/tmp/bw-test"), "app-db");
        assert_eq!(
            MysqlDriver::mysql().connection_uri(&paths, &cfg),
            "mysql://root@127.0.0.1:3306/app-db"
        );
        let maria = InstanceConfig::new(
            "app-db".into(),
            EngineKind::Mariadb,
            "11.8".into(),
            "11.8.3".into(),
            Some(3307),
        );
        assert_eq!(
            MysqlDriver::mariadb().connection_uri(&paths, &maria),
            "mysql://root@127.0.0.1:3307/app-db"
        );
    }
}
