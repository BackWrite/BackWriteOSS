// SPDX-License-Identifier: Apache-2.0

//! Zero-daemon embedded drivers for SQLite (`3.55` / `3.54` / `3.53`) and
//! DuckDB (`2.0` / `1.5` / `1.4`).

use crate::catalog::EngineKind;
use crate::drivers::{EngineCapabilities, EngineDriver, InstanceConfig, InstancePaths};
use crate::error::{EngineError, EngineResult};
use crate::generators::render_embedded_preset;
use async_trait::async_trait;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Magic 16-byte header required by every SQLite 3 database file.
const SQLITE3_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// DuckDB 4-byte storage header magic (`"DUCK"` at byte offset 8).
const DUCKDB_HEADER_MAGIC: &[u8; 4] = b"DUCK";

fn header_prefix(path: &Path, limit: u64) -> EngineResult<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|file| file.take(limit).read_to_end(&mut bytes))
        .map_err(|e| EngineError::io("read embedded database header", e))?;
    Ok(bytes)
}

fn cached_sqlite(paths: &InstancePaths, cfg: &InstanceConfig) -> Option<PathBuf> {
    let home = paths.root.parent().and_then(Path::parent)?;
    let path = home
        .join("engines")
        .join("sqlite")
        .join(&cfg.version)
        .join("bin")
        .join("sqlite3");
    path.is_file().then_some(path)
}

async fn sqlite_cli_version(binary: &Path, database: &Path) -> EngineResult<String> {
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        tokio::process::Command::new(binary)
            .arg(database)
            .arg("SELECT sqlite_version();")
            .output(),
    )
    .await
    .map_err(|_| EngineError::ProcessFailure {
        context: "SQLite query".into(),
        detail: "runtime timed out".into(),
    })?
    .map_err(|e| EngineError::io("execute verified SQLite runtime", e))?;
    if !output.status.success() {
        return Err(EngineError::ProcessFailure {
            context: "SQLite query".into(),
            detail: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn cached_duckdb(paths: &InstancePaths, cfg: &InstanceConfig) -> EngineResult<PathBuf> {
    let home =
        paths
            .root
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| EngineError::ProcessFailure {
                context: "locate DuckDB runtime".into(),
                detail: "invalid instance layout".into(),
            })?;
    let path = home
        .join("engines")
        .join("duckdb")
        .join(&cfg.version)
        .join("bin")
        .join("duckdb");
    if !path.is_file() {
        return Err(EngineError::MissingBinary {
            spec: format!("duckdb@{}", cfg.version),
            path,
        });
    }
    Ok(path)
}

async fn duckdb_query(binary: &Path, database: &Path, sql: &str) -> EngineResult<String> {
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        tokio::process::Command::new(binary)
            .arg("-csv")
            .arg("-noheader")
            .arg(database)
            .arg("-c")
            .arg(sql)
            .output(),
    )
    .await
    .map_err(|_| EngineError::ProcessFailure {
        context: "DuckDB query".into(),
        detail: "runtime timed out".into(),
    })?
    .map_err(|e| EngineError::io("execute verified DuckDB runtime", e))?;
    if !output.status.success() {
        return Err(EngineError::ProcessFailure {
            context: "DuckDB query".into(),
            detail: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Embedded file-backed driver for SQLite and DuckDB instances.
pub struct EmbeddedDriver {
    kind: EngineKind,
}

impl EmbeddedDriver {
    /// Creates an embedded SQLite driver.
    pub fn sqlite() -> Self {
        Self {
            kind: EngineKind::Sqlite,
        }
    }

    /// Creates an embedded DuckDB driver.
    pub fn duckdb() -> Self {
        Self {
            kind: EngineKind::Duckdb,
        }
    }

    /// Returns the primary database file path inside `branches/main/`.
    pub fn db_file(&self, paths: &InstancePaths) -> PathBuf {
        match self.kind {
            EngineKind::Sqlite => paths.main_data_dir.join("main.sqlite"),
            EngineKind::Duckdb => paths.main_data_dir.join("main.duckdb"),
            EngineKind::Postgres
            | EngineKind::Mysql
            | EngineKind::Mariadb
            | EngineKind::Valkey
            | EngineKind::Mongodb
            | EngineKind::Clickhouse => paths.main_data_dir.join("main.db"),
        }
    }
}

#[async_trait]
impl EngineDriver for EmbeddedDriver {
    fn kind(&self) -> EngineKind {
        self.kind
    }

    fn capabilities(&self) -> EngineCapabilities {
        EngineCapabilities {
            supports_networking: false,
            supports_replication: false,
            supports_point_in_time_recovery: false,
            supports_logical_backup: true,
            supports_extensions: true,
            supports_hot_upgrade: false,
            supports_transactions: true,
            supports_multi_database: false,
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
            .map_err(|e| EngineError::io("create embedded datadir", e))?;

        let preset_file = paths
            .config_dir
            .join(format!("{}.init.sql", self.kind.as_str()));
        fs::write(&preset_file, render_embedded_preset(self.kind, cfg))
            .map_err(|e| EngineError::io("write embedded init preset", e))?;

        let db_path = self.db_file(paths);
        if !db_path.exists() {
            match self.kind {
                EngineKind::Sqlite => {
                    let conn = rusqlite::Connection::open(&db_path).map_err(|e| {
                        EngineError::ProcessFailure {
                            context: format!("init sqlite {}", db_path.display()),
                            detail: e.to_string(),
                        }
                    })?;
                    conn.execute_batch(
                        "PRAGMA journal_mode = WAL;
                         PRAGMA synchronous = NORMAL;
                         PRAGMA foreign_keys = ON;
                         PRAGMA user_version = 1;",
                    )
                    .map_err(|e| EngineError::ProcessFailure {
                        context: "configure sqlite pragmas".to_string(),
                        detail: e.to_string(),
                    })?;
                }
                EngineKind::Duckdb => {
                    let candidate = crate::drivers::resolve_cached_binary(bin_dir, "duckdb");
                    let binary = if candidate.is_file() {
                        candidate
                    } else {
                        cached_duckdb(paths, cfg)?
                    };
                    duckdb_query(&binary, &db_path, "CHECKPOINT;").await?;
                }
                EngineKind::Postgres
                | EngineKind::Mysql
                | EngineKind::Mariadb
                | EngineKind::Valkey
                | EngineKind::Mongodb
                | EngineKind::Clickhouse => {
                    fs::write(&db_path, b"")
                        .map_err(|e| EngineError::io("write initial embedded file", e))?;
                }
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
        let db_path = self.db_file(paths);
        if !db_path.exists() {
            self.init_data_dir(bin_dir, paths, cfg).await?;
        }
        self.verify_runtime_version(paths, cfg).await?;
        fs::write(paths.run_dir.join("embedded.active"), "active\n")
            .map_err(|e| EngineError::io("write embedded active marker", e))?;
        Ok(None)
    }

    async fn stop(
        &self,
        _bin_dir: Option<&Path>,
        _pid: Option<u32>,
        paths: &InstancePaths,
    ) -> EngineResult<()> {
        let marker = paths.run_dir.join("embedded.active");
        if marker.exists() {
            fs::remove_file(&marker)
                .map_err(|e| EngineError::io("remove embedded active marker", e))?;
        }
        Ok(())
    }

    async fn healthcheck(&self, paths: &InstancePaths, cfg: &InstanceConfig) -> EngineResult<bool> {
        if !self.db_file(paths).exists() || !paths.run_dir.join("embedded.active").exists() {
            return Ok(false);
        }
        self.verify_runtime_version(paths, cfg).await?;
        Ok(true)
    }

    async fn verify_runtime_version(
        &self,
        paths: &InstancePaths,
        cfg: &InstanceConfig,
    ) -> EngineResult<String> {
        let db_path = self.db_file(paths);
        if !db_path.exists() {
            return Err(EngineError::ProcessFailure {
                context: "verify embedded file".to_string(),
                detail: format!("file '{}' does not exist", db_path.display()),
            });
        }
        if self.kind == EngineKind::Sqlite {
            let bytes = header_prefix(&db_path, 16)?;
            if bytes.len() < 16 || &bytes[0..16] != SQLITE3_HEADER_MAGIC {
                return Err(EngineError::ProcessFailure {
                    context: "verify sqlite header".to_string(),
                    detail: format!("corrupt SQLite header in '{}'", db_path.display()),
                });
            }
            let runtime_ver: String = if let Some(bin) = cached_sqlite(paths, cfg) {
                sqlite_cli_version(&bin, &db_path).await?
            } else {
                let conn = rusqlite::Connection::open(&db_path).map_err(|e| {
                    EngineError::ProcessFailure {
                        context: "open sqlite for version verify".to_string(),
                        detail: e.to_string(),
                    }
                })?;
                conn.query_row("SELECT sqlite_version()", [], |r| r.get(0))
                    .map_err(|e| EngineError::ProcessFailure {
                        context: "query sqlite_version()".to_string(),
                        detail: e.to_string(),
                    })?
            };
            if runtime_ver != cfg.expected_exact_version() {
                return Err(EngineError::VersionMismatch {
                    spec: format!("sqlite@{}", cfg.version),
                    stage: "embedded runtime",
                    expected: cfg.expected_exact_version().into(),
                    reported: runtime_ver,
                });
            }
            return Ok(format!("SQLite {runtime_ver} (embedded)"));
        } else if self.kind == EngineKind::Duckdb {
            let bytes = header_prefix(&db_path, 12)?;
            if bytes.len() < 12 || &bytes[8..12] != DUCKDB_HEADER_MAGIC {
                return Err(EngineError::ProcessFailure {
                    context: "verify duckdb header".to_string(),
                    detail: format!("corrupt DuckDB header in '{}'", db_path.display()),
                });
            }
        }
        if self.kind == EngineKind::Duckdb {
            let actual =
                duckdb_query(&cached_duckdb(paths, cfg)?, &db_path, "SELECT version();").await?;
            let version = actual.trim().trim_matches('"').trim_start_matches('v');
            if version != cfg.expected_exact_version() {
                return Err(EngineError::VersionMismatch {
                    spec: format!("duckdb@{}", cfg.version),
                    stage: "embedded runtime",
                    expected: cfg.expected_exact_version().into(),
                    reported: actual,
                });
            }
            return Ok(format!("DuckDB {version} (embedded)"));
        }
        Ok(format!(
            "{} {} (embedded)",
            self.kind.display_name(),
            cfg.expected_exact_version()
        ))
    }

    fn connection_uri(&self, paths: &InstancePaths, _cfg: &InstanceConfig) -> String {
        let db = self.db_file(paths);
        match self.kind {
            EngineKind::Sqlite => format!("sqlite://{}", db.display()),
            EngineKind::Duckdb => format!("duckdb://{}", db.display()),
            EngineKind::Postgres
            | EngineKind::Mysql
            | EngineKind::Mariadb
            | EngineKind::Valkey
            | EngineKind::Mongodb
            | EngineKind::Clickhouse => format!("file://{}", db.display()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readiness_header_reads_are_bounded() {
        use std::io::Write;
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(SQLITE3_HEADER_MAGIC).unwrap();
        file.as_file().set_len(64 * 1024 * 1024).unwrap();
        assert_eq!(
            header_prefix(file.path(), 16).unwrap(),
            SQLITE3_HEADER_MAGIC
        );
    }

    #[tokio::test]
    async fn sqlite_and_duckdb_boot_instant_zero_daemon() {
        let tmp = tempfile::tempdir().unwrap();

        let sq_driver = EmbeddedDriver::sqlite();
        let sq_paths = InstancePaths::for_instance(tmp.path(), "edge-sq");
        let sq_cfg = InstanceConfig::new(
            "edge-sq".into(),
            EngineKind::Sqlite,
            "3.55".into(),
            "3.55.0".into(),
            None,
        );
        sq_driver
            .init_data_dir(Path::new(""), &sq_paths, &sq_cfg)
            .await
            .unwrap();
        // Without a pinned 3.55.0 runtime, bundled rusqlite (3.44.x) must fail closed on exact version mismatch.
        let mismatch = sq_driver
            .start(Path::new(""), &sq_paths, &sq_cfg)
            .await
            .unwrap_err();
        assert!(matches!(
            mismatch,
            EngineError::VersionMismatch {
                stage: "embedded runtime",
                ..
            }
        ));

        // Seed cached pinned sqlite3 and duckdb binaries to verify exact-version embedded boot.
        let sq_bin_dir = tmp.path().join("engines/sqlite/3.55/bin");
        fs::create_dir_all(&sq_bin_dir).unwrap();
        let sq_bin = sq_bin_dir.join("sqlite3");
        fs::write(&sq_bin, "#!/bin/sh\necho '3.55.0'\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&sq_bin, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let pid = sq_driver
            .start(&sq_bin_dir, &sq_paths, &sq_cfg)
            .await
            .unwrap();
        assert!(pid.is_none());
        assert!(sq_driver.healthcheck(&sq_paths, &sq_cfg).await.unwrap());
        assert!(sq_driver
            .verify_runtime_version(&sq_paths, &sq_cfg)
            .await
            .unwrap()
            .contains("3.55.0"));

        let dk_bin_dir = tmp.path().join("engines/duckdb/2.0/bin");
        fs::create_dir_all(&dk_bin_dir).unwrap();
        let dk_bin = dk_bin_dir.join("duckdb");
        fs::write(
            &dk_bin,
            "#!/bin/sh\nDB=\"$3\"\nSQL=\"$5\"\nif [ \"$SQL\" = \"CHECKPOINT;\" ]; then\n  printf '\\0\\0\\0\\0\\0\\0\\0\\0DUCK\\0\\0\\0\\0' > \"$DB\"\n  exit 0\nfi\necho 'v2.0.1'\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dk_bin, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let dk_driver = EmbeddedDriver::duckdb();
        let dk_paths = InstancePaths::for_instance(tmp.path(), "olap-dk");
        let dk_cfg = InstanceConfig::new(
            "olap-dk".into(),
            EngineKind::Duckdb,
            "2.0".into(),
            "2.0.1".into(),
            None,
        );
        dk_driver
            .init_data_dir(&dk_bin_dir, &dk_paths, &dk_cfg)
            .await
            .unwrap();
        dk_driver
            .start(&dk_bin_dir, &dk_paths, &dk_cfg)
            .await
            .unwrap();
        assert!(dk_driver.healthcheck(&dk_paths, &dk_cfg).await.unwrap());
        assert!(dk_driver
            .verify_runtime_version(&dk_paths, &dk_cfg)
            .await
            .unwrap()
            .contains("2.0.1"));
    }
}
