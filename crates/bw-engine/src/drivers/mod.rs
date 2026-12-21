// SPDX-License-Identifier: Apache-2.0

//! Engine driver trait, CoW-ready instance layout, and process lifecycle helpers.

pub mod daemons;
pub mod embedded;
pub mod mysql;
pub mod postgres;

use crate::catalog::{EngineKind, RuntimeMode};
use crate::error::{EngineError, EngineResult};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Adds bundled engine library directories to `LD_LIBRARY_PATH` for a child command.
pub(crate) fn apply_runtime_env(command: &mut tokio::process::Command, bin_dir: &Path) {
    #[cfg(windows)]
    {
        // Prevent console window flash and ensure bundled DLLs in bin/ and lib/
        // resolve immediately ahead of system PATH.
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        let mut dll_dirs: Vec<PathBuf> = vec![bin_dir.to_path_buf()];
        if let Some(root) = bin_dir.parent() {
            for rel in ["lib", "lib/private"] {
                let candidate = root.join(rel);
                if candidate.is_dir() {
                    dll_dirs.push(candidate);
                }
            }
        }
        if let Some(existing) = std::env::var_os("PATH") {
            dll_dirs.extend(std::env::split_paths(&existing));
        }
        if let Ok(joined) = std::env::join_paths(&dll_dirs) {
            command.env("PATH", joined);
        }
        return;
    }

    #[cfg(not(windows))]
    {
        let Some(root) = bin_dir.parent() else {
            return;
        };
        let mut paths: Vec<PathBuf> = Vec::new();
        for rel in ["lib", "lib/private"] {
            let candidate = root.join(rel);
            if candidate.is_dir() {
                paths.push(candidate);
            }
        }
        if paths.is_empty() {
            return;
        }
        let env_key = if cfg!(target_os = "macos") {
            "DYLD_LIBRARY_PATH"
        } else {
            "LD_LIBRARY_PATH"
        };
        if let Some(existing) = std::env::var_os(env_key) {
            if !existing.is_empty() {
                paths.extend(std::env::split_paths(&existing));
            }
        }
        let joined =
            std::env::join_paths(paths).unwrap_or_else(|_| root.join("lib").into_os_string());
        command.env(env_key, joined);
    }
}

/// Explicit capability matrix declared by each database engine driver.
///
/// Surfaces operational differences honestly across engines rather than assuming
/// every relational, analytical, document, embedded, or key-value store exposes
/// identical runtime features.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineCapabilities {
    /// Exposes a localhost TCP listener (`false` for embedded file engines).
    pub supports_networking: bool,
    /// Supports WAL, binlog, or oplog replication streams for CDC.
    pub supports_replication: bool,
    /// Supports point-in-time / log-replay reconstruction.
    pub supports_point_in_time_recovery: bool,
    /// Supports logical SQL or document dump backups.
    pub supports_logical_backup: bool,
    /// Supports loadable extensions or plugins (e.g., `pgvector`, DuckDB `httpfs`).
    pub supports_extensions: bool,
    /// Supports CoW branch major/minor version upgrade testing.
    pub supports_hot_upgrade: bool,
    /// Supports multi-statement ACID transactions.
    pub supports_transactions: bool,
    /// Supports hosting multiple logical databases inside one instance.
    pub supports_multi_database: bool,
}

/// Durable configuration stored in `~/.backwrite/instances/<name>/instance.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstanceConfig {
    /// Local instance identifier.
    pub name: String,
    /// Database engine family.
    pub engine: EngineKind,
    /// Pinned version channel (e.g., `"19"`, `"8.4"`, `"3.55"`).
    pub version: String,
    /// Exact packaged build version (e.g., `"19.1"`, `"8.4.5"`, `"3.55.0"`).
    #[serde(default)]
    pub full_version: String,
    /// Localhost TCP port (`0` for embedded engines).
    pub port: u16,
    /// Lightweight memory/buffer cap in MB (default: `64`).
    pub memory_mb: u32,
    /// Maximum client connections (default: `25` for Postgres, `30` for MySQL).
    pub max_connections: u32,
    /// Idle branch auto-suspend timeout in minutes.
    pub auto_suspend_minutes: u32,
    /// Declarative extensions/plugins enabled for this instance (e.g., `pgvector`, `pg_trgm`, `httpfs`).
    #[serde(default)]
    pub extensions: Vec<String>,
    /// Custom engine configuration key-value overrides injected safely into generated config files.
    #[serde(default)]
    pub config_overrides: BTreeMap<String, String>,
    /// Ordered SQL or seed script paths executed automatically after first initialization.
    #[serde(default)]
    pub init_scripts: Vec<PathBuf>,
    /// UTC creation timestamp.
    pub created_at: DateTime<Utc>,
}

impl InstanceConfig {
    /// Builds a lightweight tuned configuration for a new local instance.
    pub fn new(
        name: String,
        engine: EngineKind,
        version: String,
        full_version: String,
        port: Option<u16>,
    ) -> Self {
        let max_connections = match engine {
            EngineKind::Postgres => 25,
            EngineKind::Mysql | EngineKind::Mariadb => 30,
            EngineKind::Sqlite
            | EngineKind::Duckdb
            | EngineKind::Valkey
            | EngineKind::Mongodb
            | EngineKind::Clickhouse => 64,
        };
        Self {
            name,
            engine,
            version,
            full_version,
            port: port.unwrap_or_else(|| engine.default_port()),
            memory_mb: 64,
            max_connections,
            auto_suspend_minutes: 15,
            extensions: Vec::new(),
            config_overrides: BTreeMap::new(),
            init_scripts: Vec::new(),
            created_at: Utc::now(),
        }
    }

    /// Returns the exact pinned patch version when recorded, falling back to `version`
    /// only for legacy `instance.json` files created before `full_version` existed.
    pub fn expected_exact_version(&self) -> &str {
        if self.full_version.is_empty() {
            &self.version
        } else {
            &self.full_version
        }
    }
}

/// CoW-ready filesystem layout for one local database instance.
#[derive(Debug, Clone)]
pub struct InstancePaths {
    /// Instance root (`~/.backwrite/instances/<name>`).
    pub root: PathBuf,
    /// Parent directory holding `main/` and Copy-on-Write branch clones.
    pub branches_dir: PathBuf,
    /// Primary branch data directory (`branches/main/`).
    pub main_data_dir: PathBuf,
    /// Auto-generated lightweight engine configuration directory.
    pub config_dir: PathBuf,
    /// Runtime PID lockfiles and Unix sockets.
    pub run_dir: PathBuf,
    /// Engine stdout/stderr log directory.
    pub logs_dir: PathBuf,
    /// Path to `instance.json`.
    pub config_json: PathBuf,
    /// Path to `run/engine.pid`.
    pub pid_file: PathBuf,
    /// Path to `logs/engine.log`.
    pub log_file: PathBuf,
}

impl InstancePaths {
    /// Computes the canonical directory layout under `bw_home/instances/<name>`.
    pub fn for_instance(bw_home: &Path, name: &str) -> Self {
        let root = bw_home.join("instances").join(name);
        let branches_dir = root.join("branches");
        let main_data_dir = branches_dir.join("main");
        let config_dir = root.join("config");
        let run_dir = root.join("run");
        let logs_dir = root.join("logs");
        let config_json = root.join("instance.json");
        let pid_file = run_dir.join("engine.pid");
        let log_file = logs_dir.join("engine.log");
        Self {
            root,
            branches_dir,
            main_data_dir,
            config_dir,
            run_dir,
            logs_dir,
            config_json,
            pid_file,
            log_file,
        }
    }

    /// Returns a private short Unix-socket directory when the instance path exceeds sun_path.
    pub fn socket_dir(&self) -> PathBuf {
        #[cfg(unix)]
        if self.run_dir.as_os_str().len() > 75 {
            use sha2::{Digest, Sha256};
            use std::os::unix::ffi::OsStrExt;
            let key = hex::encode(Sha256::digest(self.run_dir.as_os_str().as_bytes()));
            // SAFETY: geteuid has no pointer arguments and does not modify process state.
            let uid = unsafe { libc::geteuid() };
            return PathBuf::from(format!("/tmp/bw-sock-{uid}-{}", &key[..32]));
        }
        self.run_dir.clone()
    }

    /// Returns the actual configured default Unix socket for PostgreSQL/MySQL-family engines.
    pub fn unix_socket_path(&self, engine: EngineKind, port: u16) -> Option<PathBuf> {
        #[cfg(unix)]
        return match engine {
            EngineKind::Postgres => Some(self.socket_dir().join(format!(".s.PGSQL.{port}"))),
            EngineKind::Mysql | EngineKind::Mariadb => Some(self.socket_dir().join("mysql.sock")),
            _ => None,
        };
        #[cfg(not(unix))]
        {
            let _ = (engine, port);
            None
        }
    }

    /// Creates and checks the socket directory without following a pre-existing symlink.
    ///
    /// # Errors
    /// Rejects directories not privately owned by the current user.
    pub fn ensure_socket_dir(&self) -> EngineResult<()> {
        let dir = self.socket_dir();
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
            match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => (),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(error) => return Err(EngineError::io("create socket directory", error)),
            }
            let file = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&dir)
                .map_err(|e| EngineError::io("open private socket directory", e))?;
            let metadata = file
                .metadata()
                .map_err(|e| EngineError::io("stat socket directory", e))?;
            // SAFETY: geteuid has no pointer arguments and does not modify process state.
            if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o777 != 0o700 {
                return Err(EngineError::PolicyDenied {
                    action: "socket_directory".into(),
                    reason: "socket directory must be owned by the current user with mode 0700"
                        .into(),
                });
            }
        }
        #[cfg(not(unix))]
        std::fs::create_dir_all(&dir).map_err(|e| EngineError::io("create socket directory", e))?;
        Ok(())
    }

    /// Removes an owned short socket directory after the matching process has stopped.
    ///
    /// # Errors
    /// Rejects an unsafe directory or a filesystem cleanup failure.
    pub fn remove_socket_dir(&self) -> EngineResult<()> {
        let dir = self.socket_dir();
        if dir != self.run_dir
            && dir
                .try_exists()
                .map_err(|e| EngineError::io("inspect socket directory", e))?
        {
            self.ensure_socket_dir()?;
            std::fs::remove_dir_all(dir)
                .map_err(|e| EngineError::io("remove socket directory", e))?;
        }
        Ok(())
    }

    /// Creates all required subdirectories for an instance with `0o700` permissions on Unix.
    ///
    /// # Errors
    /// Returns [`EngineError::Io`] if any directory cannot be created.
    pub fn ensure_dirs(&self) -> EngineResult<()> {
        for dir in [
            &self.root,
            &self.branches_dir,
            &self.config_dir,
            &self.run_dir,
            &self.logs_dir,
        ] {
            std::fs::create_dir_all(dir)
                .map_err(|e| EngineError::io(format!("create {}", dir.display()), e))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                    .map_err(|e| EngineError::io(format!("chmod 0700 {}", dir.display()), e))?;
            }
        }
        Ok(())
    }
}

/// Lifecycle interface implemented by each supported database engine driver.
#[async_trait]
pub trait EngineDriver: Send + Sync {
    /// Returns the engine family handled by this driver.
    fn kind(&self) -> EngineKind;

    /// Returns the canonical lowercase engine identifier (e.g., `"postgres"`).
    fn name(&self) -> &'static str {
        self.kind().as_str()
    }

    /// Returns whether this driver manages a background daemon or an embedded file.
    fn runtime_mode(&self) -> RuntimeMode {
        self.kind().runtime_mode()
    }

    /// Returns the explicit operational capability matrix for this engine.
    fn capabilities(&self) -> EngineCapabilities;

    /// Initializes `branches/main` and writes lightweight local configuration files.
    ///
    /// # Errors
    /// Returns an error if required cached binaries are missing or initialization fails.
    async fn init_data_dir(
        &self,
        bin_dir: &Path,
        paths: &InstancePaths,
        cfg: &InstanceConfig,
    ) -> EngineResult<()>;

    /// Starts the engine process (or activates an embedded store).
    /// Returns `Some(pid)` for daemon engines and `None` for embedded engines.
    ///
    /// # Errors
    /// Returns an error if the cached binary is missing or fails to spawn.
    async fn start(
        &self,
        bin_dir: &Path,
        paths: &InstancePaths,
        cfg: &InstanceConfig,
    ) -> EngineResult<Option<u32>>;

    /// Gracefully stops a running daemon so lockfiles are never left corrupted.
    ///
    /// # Errors
    /// Returns an error if termination signals cannot be delivered.
    async fn stop(
        &self,
        bin_dir: Option<&Path>,
        pid: Option<u32>,
        paths: &InstancePaths,
    ) -> EngineResult<()>;

    /// Executes a real wire/TCP or file readiness probe against the instance.
    ///
    /// # Errors
    /// Returns an error on unexpected local I/O failures.
    async fn healthcheck(&self, paths: &InstancePaths, cfg: &InstanceConfig) -> EngineResult<bool>;

    /// Queries the live running engine and asserts it reports the exact requested
    /// pinned version before marking the instance `READY`.
    ///
    /// # Errors
    /// Returns [`EngineError::VersionMismatch`] if the live server version mismatches `cfg.version`.
    async fn verify_runtime_version(
        &self,
        paths: &InstancePaths,
        cfg: &InstanceConfig,
    ) -> EngineResult<String>;

    /// Performs an idempotent engine-specific bootstrap after the server is ready.
    ///
    /// This runs on every fresh start and restart. Engines without a server-side
    /// schema bootstrap keep the default no-op implementation.
    ///
    /// # Errors
    /// Returns [`EngineError::ProcessFailure`] when the bootstrap client fails.
    async fn bootstrap_after_start(
        &self,
        _bin_dir: &Path,
        _paths: &InstancePaths,
        _cfg: &InstanceConfig,
    ) -> EngineResult<()> {
        Ok(())
    }

    /// Returns the local connection URI exposed to clients and the gateway.
    fn connection_uri(&self, paths: &InstancePaths, cfg: &InstanceConfig) -> String;
}

/// Returns the concrete driver implementation for any [`EngineKind`].
pub fn driver_for(kind: EngineKind) -> Box<dyn EngineDriver> {
    match kind {
        EngineKind::Postgres => Box::new(postgres::PostgresDriver),
        EngineKind::Mysql => Box::new(mysql::MysqlDriver::mysql()),
        EngineKind::Mariadb => Box::new(mysql::MysqlDriver::mariadb()),
        EngineKind::Sqlite => Box::new(embedded::EmbeddedDriver::sqlite()),
        EngineKind::Duckdb => Box::new(embedded::EmbeddedDriver::duckdb()),
        EngineKind::Valkey => Box::new(daemons::ValkeyDriver),
        EngineKind::Mongodb => Box::new(daemons::MongodbDriver),
        EngineKind::Clickhouse => Box::new(daemons::ClickhouseDriver),
    }
}

/// Acquires or releases a real MongoDB filesystem fence without requiring a separate shell package.
///
/// # Errors
/// Returns transport, timeout, command or lock-count verification errors.
pub async fn mongodb_fsync(port: u16, lock: bool, timeout_ms: u64) -> EngineResult<()> {
    daemons::mongodb_fsync(port, lock, timeout_ms).await
}

/// Returns the host-platform executable filename (`<base>.exe` on Windows, `<base>` on Unix).
pub(crate) fn platform_bin_name(base: &str) -> String {
    let suffix = std::env::consts::EXE_SUFFIX;
    if !suffix.is_empty() && !base.ends_with(suffix) {
        format!("{base}{suffix}")
    } else {
        base.to_string()
    }
}

/// Resolves a binary inside `bin_dir`, checking the host executable suffix first
/// (`<name>.exe` on Windows) and falling back to the bare name.
pub(crate) fn resolve_cached_binary(bin_dir: &Path, name: &str) -> PathBuf {
    let host = bin_dir.join(platform_bin_name(name));
    if host.exists() {
        return host;
    }
    let bare = bin_dir.join(name);
    if bare.exists() {
        return bare;
    }
    host
}

/// Resolves an exact binary strictly inside the cached `bin_dir`.
/// Never falls back to `$PATH` or OS system packages.
pub(crate) fn require_cached_binary(
    bin_dir: &Path,
    name: &str,
    spec: &str,
) -> EngineResult<PathBuf> {
    let path = resolve_cached_binary(bin_dir, name);
    if !path.exists() {
        return Err(EngineError::MissingBinary {
            spec: spec.to_string(),
            path,
        });
    }
    Ok(path)
}

/// Stops a registered daemon through an incarnation-checked OS process handle.
pub(crate) async fn graceful_terminate_pid(
    paths: &InstancePaths,
    pid: u32,
    timeout_ms: u64,
) -> EngineResult<()> {
    crate::process::terminate(paths, pid, timeout_ms, false).await
}

/// Returns `true` if an OS process with `pid` is currently alive.
#[cfg(unix)]
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    // SAFETY: Signal `0` probes process existence without delivering a signal.
    unsafe {
        let rc = libc::kill(raw_pid, 0);
        if rc == 0 {
            return true;
        }
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
}

/// Windows PID liveness check via `OpenProcess` + `GetExitCodeProcess`.
#[cfg(windows)]
pub fn is_pid_alive(pid: u32) -> bool {
    if pid <= 4 {
        return false;
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
        fn GetExitCodeProcess(handle: isize, exit_code: *mut u32) -> i32;
        fn CloseHandle(handle: isize) -> i32;
    }
    // SAFETY: Win32 handle is checked non-zero and closed immediately.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle == 0 {
            return false;
        }
        let mut exit_code: u32 = 0;
        let ok = GetExitCodeProcess(handle, &mut exit_code);
        CloseHandle(handle);
        ok != 0 && exit_code == STILL_ACTIVE
    }
}

/// Non-Unix, non-Windows fallback for PID liveness checks.
#[cfg(not(any(unix, windows)))]
pub fn is_pid_alive(_pid: u32) -> bool {
    false
}

#[cfg(all(test, unix))]
mod socket_path_tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    #[test]
    fn long_paths_get_private_isolated_bindable_socket_directories() {
        let home = tempfile::tempdir().unwrap();
        let long = home.path().join("long-path-".repeat(20));
        let paths = InstancePaths::for_instance(&long, "first");
        let other = InstancePaths::for_instance(&long, "second");
        assert_ne!(paths.socket_dir(), other.socket_dir());
        paths.ensure_socket_dir().unwrap();
        let socket = paths.socket_dir().join("mysql.sock");
        assert!(socket.as_os_str().len() < 100);
        let listener = UnixListener::bind(socket).unwrap();
        drop(listener);
        paths.remove_socket_dir().unwrap();
        assert!(!paths.socket_dir().exists());
        std::os::unix::fs::symlink(home.path(), paths.socket_dir()).unwrap();
        assert!(paths.ensure_socket_dir().is_err());
        std::fs::remove_file(paths.socket_dir()).unwrap();
        assert!(home.path().exists());
    }
}
