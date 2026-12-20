// SPDX-License-Identifier: Apache-2.0

//! Native process supervisor, atomic PID lockfile management, pre-flight port checks,
//! and readiness verification.

use crate::catalog::{EngineKind, RuntimeMode};
use crate::drivers::{driver_for, is_pid_alive, InstanceConfig, InstancePaths};
use crate::error::{EngineError, EngineResult};
use crate::installer::write_file_atomic;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::net::TcpListener;
use std::path::Path;
use std::time::Instant;

/// Live status snapshot for one local database instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstanceStatus {
    /// Local instance identifier.
    pub name: String,
    /// Database engine family.
    pub engine: EngineKind,
    /// Pinned version channel.
    pub version: String,
    /// Verified live version string reported by the running server (when available).
    pub runtime_version: Option<String>,
    /// Execution model (`daemon` or `embedded`).
    pub mode: RuntimeMode,
    /// Localhost TCP port (`0` for embedded engines).
    pub port: u16,
    /// Whether the instance is currently active and accepting connections.
    pub running: bool,
    /// Live OS process ID for supervised daemons.
    pub pid: Option<u32>,
    /// Local connection URI for clients and the Rust wire gateway.
    pub connection_uri: String,
    /// Primary branch data directory (`branches/main/`).
    pub data_dir: String,
    /// Measured boot duration in milliseconds.
    pub boot_ms: Option<u128>,
}

/// Returns `true` if `127.0.0.1:<port>` is free to bind.
pub fn is_port_available(port: u16) -> bool {
    if port == 0 {
        return true;
    }
    TcpListener::bind(("127.0.0.1", port)).is_ok()
}

/// Allocates a collision-free localhost TCP port for a database instance.
///
/// Embedded engines always receive port `0`. For daemons:
/// - Starts at `requested_port.unwrap_or_else(|| engine.default_port())`.
/// - When `auto_port` is `false`, returns the candidate port if `127.0.0.1:<port>`
///   is free, or [`EngineError::PortInUse`] otherwise.
/// - When `auto_port` is `true`, skips ports reserved by other saved instances or
///   actively bound on `127.0.0.1`, scanning up to 200 sequential ports.
///
/// # Errors
/// Returns [`EngineError::PortInUse`] if no free port can be allocated.
pub fn allocate_port(
    bw_home: &Path,
    engine: EngineKind,
    requested_port: Option<u16>,
    auto_port: bool,
    ignore_instance: Option<&str>,
) -> EngineResult<u16> {
    if engine.runtime_mode() == RuntimeMode::Embedded {
        return Ok(0);
    }

    let base = requested_port.unwrap_or_else(|| engine.default_port());
    if !auto_port {
        if is_port_available(base) {
            return Ok(base);
        }
        return Err(EngineError::PortInUse { port: base });
    }

    let reserved = collect_reserved_ports(bw_home, ignore_instance);
    for offset in 0u16..=200 {
        let Some(candidate) = base.checked_add(offset) else {
            break;
        };
        if candidate == 0 {
            continue;
        }
        if !reserved.contains(&candidate) && is_port_available(candidate) {
            return Ok(candidate);
        }
    }
    Err(EngineError::PortInUse { port: base })
}

fn collect_reserved_ports(bw_home: &Path, ignore_instance: Option<&str>) -> HashSet<u16> {
    let mut reserved = HashSet::new();
    let instances_root = bw_home.join("instances");
    let Ok(entries) = fs::read_dir(&instances_root) else {
        return reserved;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if Some(name.as_str()) == ignore_instance {
            continue;
        }
        if let Ok(cfg) = load_instance_config(bw_home, &name) {
            if cfg.port != 0 {
                reserved.insert(cfg.port);
            }
        }
    }
    reserved
}

/// Returns a verified live PID for display. Use `checked_live_pid` for lifecycle
/// operations so unknown ownership is an error rather than an absent process.
pub use crate::process::checked_live_pid;

pub fn read_live_pid(paths: &InstancePaths) -> Option<u32> {
    checked_live_pid(paths).ok().flatten()
}

/// Atomically persists the daemon PID into `run/engine.pid`.
///
/// # Errors
/// Returns [`EngineError::Io`] if the PID file cannot be written.
pub fn write_pid(paths: &InstancePaths, pid: u32) -> EngineResult<()> {
    crate::process::register(paths, pid)
}

/// Removes `run/engine.pid` after graceful shutdown.
pub fn clear_pid(paths: &InstancePaths) {
    if let Err(error) = crate::process::clear_stopped(paths) {
        tracing::warn!(%error,"daemon ownership records retained");
    }
}

/// Loads `instance.json` for a named local instance.
///
/// # Errors
/// Returns [`EngineError::InstanceNotFound`] or [`EngineError::Json`].
pub fn load_instance_config(bw_home: &Path, name: &str) -> EngineResult<InstanceConfig> {
    let paths = InstancePaths::for_instance(bw_home, name);
    let raw =
        fs::read_to_string(&paths.config_json).map_err(|_| EngineError::InstanceNotFound {
            name: name.to_string(),
        })?;
    let cfg: InstanceConfig =
        serde_json::from_str(&raw).map_err(|e| EngineError::json("parse instance.json", e))?;
    if cfg.name != name {
        return Err(EngineError::PolicyDenied {
            action: "instance_identity".into(),
            reason: "instance.json names a different managed instance".into(),
        });
    }
    Ok(cfg)
}

/// Atomically writes `instance.json` into the instance directory.
///
/// # Errors
/// Returns [`EngineError::Io`] or [`EngineError::Json`].
pub fn save_instance_config(paths: &InstancePaths, cfg: &InstanceConfig) -> EngineResult<()> {
    paths.ensure_dirs()?;
    let json = serde_json::to_vec_pretty(cfg)
        .map_err(|e| EngineError::json("serialize instance.json", e))?;
    write_file_atomic(&paths.config_json, &json)
}

/// Lists all saved local instances sorted by name along with live status.
///
/// # Errors
/// Returns [`EngineError::Io`] if the instances directory cannot be read.
pub async fn list_instances(bw_home: &Path) -> EngineResult<Vec<InstanceStatus>> {
    let instances_root = bw_home.join("instances");
    if !instances_root.exists() {
        return Ok(Vec::new());
    }
    let mut results = Vec::new();
    let entries = fs::read_dir(&instances_root)
        .map_err(|e| EngineError::io(format!("read {}", instances_root.display()), e))?;
    for entry in entries {
        let entry = entry.map_err(|e| EngineError::io("read instance entry", e))?;
        let ft = entry
            .file_type()
            .map_err(|e| EngineError::io("inspect instance entry", e))?;
        if !ft.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let cfg = load_instance_config(bw_home, &name)?;
        results.push(inspect_instance(bw_home, &cfg).await?);
    }
    results.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(results)
}

/// Inspects live running state, PID, and connection URI for a single instance.
///
/// # Errors
/// Returns an error on unexpected local I/O failures.
pub async fn inspect_instance(
    bw_home: &Path,
    cfg: &InstanceConfig,
) -> EngineResult<InstanceStatus> {
    let paths = InstancePaths::for_instance(bw_home, &cfg.name);
    let driver = driver_for(cfg.engine);
    let (running, pid) = match cfg.engine.runtime_mode() {
        RuntimeMode::Embedded => {
            let healthy = driver.healthcheck(&paths, cfg).await.unwrap_or(false);
            (healthy, None)
        }
        RuntimeMode::Daemon => {
            let pid = checked_live_pid(&paths)?;
            let running = pid.is_some() && driver.healthcheck(&paths, cfg).await.unwrap_or(false);
            (running, pid)
        }
    };

    let runtime_version = if running {
        Some(driver.verify_runtime_version(&paths, cfg).await?)
    } else {
        None
    };
    Ok(InstanceStatus {
        name: cfg.name.clone(),
        engine: cfg.engine,
        version: cfg.version.clone(),
        runtime_version,
        mode: cfg.engine.runtime_mode(),
        port: cfg.port,
        running,
        pid,
        connection_uri: driver.connection_uri(&paths, cfg),
        data_dir: paths.main_data_dir.display().to_string(),
        boot_ms: None,
    })
}

/// Finds any currently running primary database daemon (excluding `ignore_name`).
///
/// # Errors
/// Returns an error if the instance directory cannot be scanned.
pub async fn find_active_primary(
    bw_home: &Path,
    ignore_name: Option<&str>,
) -> EngineResult<Option<InstanceStatus>> {
    for inst in list_instances(bw_home).await? {
        if Some(inst.name.as_str()) == ignore_name {
            continue;
        }
        if (inst.running || inst.pid.is_some()) && inst.engine.is_primary_daemon() {
            return Ok(Some(inst));
        }
    }
    Ok(None)
}

/// Initializes (if needed), validates port availability, starts the engine,
/// polls readiness, and enforces live runtime version verification.
///
/// # Errors
/// Returns [`EngineError::PortInUse`], [`EngineError::ProcessFailure`], or
/// [`EngineError::VersionMismatch`] if startup or verification fails.
pub async fn start_and_wait(
    bw_home: &Path,
    bin_dir: &Path,
    cfg: &InstanceConfig,
    readiness_timeout_ms: u64,
) -> EngineResult<InstanceStatus> {
    let _maintenance = crate::maintenance::write_access(bw_home, &cfg.name)?;
    start_and_wait_locked(bw_home, bin_dir, cfg, readiness_timeout_ms).await
}

pub(crate) async fn start_and_wait_locked(
    bw_home: &Path,
    bin_dir: &Path,
    cfg: &InstanceConfig,
    readiness_timeout_ms: u64,
) -> EngineResult<InstanceStatus> {
    let paths = InstancePaths::for_instance(bw_home, &cfg.name);
    let driver = driver_for(cfg.engine);

    let current = inspect_instance(bw_home, cfg).await?;
    if current.running {
        return Ok(current);
    }
    if current.pid.is_some() {
        return Err(EngineError::ProcessFailure {
            context: format!("{} readiness", cfg.name),
            detail: "existing daemon is alive but not ready; stop it explicitly before restarting"
                .into(),
        });
    }

    if cfg.engine.runtime_mode() == RuntimeMode::Daemon && !is_port_available(cfg.port) {
        return Err(EngineError::PortInUse { port: cfg.port });
    }

    let started = Instant::now();
    driver.init_data_dir(bin_dir, &paths, cfg).await?;
    let pid = driver.start(bin_dir, &paths, cfg).await?;
    if let Some(p) = pid {
        if checked_live_pid(&paths)? != Some(p) {
            return Err(EngineError::ProcessFailure {
                context: "daemon startup ownership".into(),
                detail: "spawned process no longer matches its recorded identity".into(),
            });
        }
    }

    let deadline =
        tokio::time::Instant::now() + tokio::time::Duration::from_millis(readiness_timeout_ms);
    let mut ready = false;
    while tokio::time::Instant::now() < deadline {
        if driver.healthcheck(&paths, cfg).await.unwrap_or(false) {
            ready = true;
            break;
        }
        if let Some(p) = pid {
            if !is_pid_alive(p) {
                clear_pid(&paths);
                let tail = read_logs(&paths, 25).unwrap_or_default();
                return Err(EngineError::ProcessFailure {
                    context: format!("{} ({}@{}) startup", cfg.name, cfg.engine, cfg.version),
                    detail: format!("process exited during startup. Recent logs:\n{tail}"),
                });
            }
        }
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
    }

    if !ready {
        driver.stop(Some(bin_dir), pid, &paths).await?;
        clear_pid(&paths);
        let tail = read_logs(&paths, 25).unwrap_or_default();
        return Err(EngineError::ProcessFailure {
            context: format!("{} ({}@{}) readiness", cfg.name, cfg.engine, cfg.version),
            detail: format!(
                "timed out on port {} after {}ms. Recent logs:\n{tail}",
                cfg.port, readiness_timeout_ms
            ),
        });
    }

    let runtime_version = match driver.verify_runtime_version(&paths, cfg).await {
        Ok(ver) => ver,
        Err(err) => {
            driver.stop(Some(bin_dir), pid, &paths).await?;
            clear_pid(&paths);
            return Err(err);
        }
    };
    if let Err(err) = driver.bootstrap_after_start(bin_dir, &paths, cfg).await {
        let _ = driver.stop(Some(bin_dir), pid, &paths).await;
        clear_pid(&paths);
        return Err(err);
    }

    let boot_ms = started.elapsed().as_millis();
    Ok(InstanceStatus {
        name: cfg.name.clone(),
        engine: cfg.engine,
        version: cfg.version.clone(),
        runtime_version: Some(runtime_version),
        mode: cfg.engine.runtime_mode(),
        port: cfg.port,
        running: true,
        pid,
        connection_uri: driver.connection_uri(&paths, cfg),
        data_dir: paths.main_data_dir.display().to_string(),
        boot_ms: Some(boot_ms),
    })
}

/// Gracefully stops a running instance and removes its PID lockfile.
///
/// # Errors
/// Returns an error if termination signals fail.
pub async fn stop_instance(
    bw_home: &Path,
    bin_dir: Option<&Path>,
    cfg: &InstanceConfig,
) -> EngineResult<()> {
    let _maintenance = crate::maintenance::write_access(bw_home, &cfg.name)?;
    stop_instance_locked(bw_home, bin_dir, cfg).await
}

pub(crate) async fn stop_instance_locked(
    bw_home: &Path,
    bin_dir: Option<&Path>,
    cfg: &InstanceConfig,
) -> EngineResult<()> {
    let paths = InstancePaths::for_instance(bw_home, &cfg.name);
    let driver = driver_for(cfg.engine);
    let pid = checked_live_pid(&paths)?;
    if pid.is_none()
        && cfg.engine.runtime_mode() == RuntimeMode::Daemon
        && !is_port_available(cfg.port)
    {
        return Err(EngineError::ProcessFailure {
            context: "stop daemon".into(),
            detail: "live endpoint has no verified owned process; no signal sent".into(),
        });
    }
    driver.stop(bin_dir, pid, &paths).await?;
    clear_pid(&paths);
    Ok(())
}

/// Reads the trailing `lines` lines from `<instance>/logs/engine.log`.
///
/// # Errors
/// Returns [`EngineError::Io`] if the log file cannot be read.
pub fn read_logs(paths: &InstancePaths, lines: usize) -> EngineResult<String> {
    if !paths.log_file.exists() {
        return Ok(String::new());
    }
    let content = fs::read_to_string(&paths.log_file)
        .map_err(|e| EngineError::io(format!("read {}", paths.log_file.display()), e))?;
    let all: Vec<&str> = content.lines().collect();
    let start = all.len().saturating_sub(lines);
    Ok(all[start..].join("\n"))
}

/// Validates a safe local instance slug (`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$`).
///
/// # Errors
/// Returns [`EngineError::InvalidInstanceName`] if validation fails.
pub fn validate_instance_name(name: &str) -> EngineResult<()> {
    if name.is_empty()
        || name.len() > 63
        || !name.starts_with(|c: char| c.is_ascii_alphanumeric())
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(EngineError::InvalidInstanceName(name.to_string()));
    }
    Ok(())
}
