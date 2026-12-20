// SPDX-License-Identifier: Apache-2.0

//! Side-by-side branch runtime supervisor (`start`, `stop`, `status`).
//!
//! Boots isolated Copy-on-Write branches concurrently alongside `main` using each
//! branch's dedicated data directory, port, socket directory, and PID lockfile.

use crate::error::{CowError, CowResult};
use crate::lineage::{BranchRecord, BranchState, LineageStore};
use bw_engine::catalog::{resolve_spec, EngineKind, RuntimeMode};
use bw_engine::drivers::{driver_for, is_pid_alive, InstanceConfig, InstancePaths};
use bw_engine::error::EngineError;
use bw_engine::installer::read_receipt;
use bw_engine::supervisor::{
    checked_live_pid, clear_pid, is_port_available, load_instance_config, read_logs,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Live runtime status for one Copy-on-Write branch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchRuntimeStatus {
    /// Owning instance identifier.
    pub instance: String,
    /// Logical branch name.
    pub branch: String,
    /// Engine family.
    pub engine: EngineKind,
    /// Pinned engine channel.
    pub version: String,
    /// Exact packaged build version.
    pub full_version: String,
    /// Verified live version reported by the running branch process, when available.
    pub runtime_version: Option<String>,
    /// Isolated localhost TCP port (`0` for embedded engines).
    pub port: u16,
    /// Whether the branch process (or embedded store) is currently active.
    pub running: bool,
    /// Live OS process ID for daemon branches.
    pub pid: Option<u32>,
    /// Local connection URI targeting this branch specifically.
    pub connection_uri: String,
    /// Branch data directory path on disk.
    pub data_dir: String,
    /// Measured boot latency in milliseconds (set by [`start_branch`]).
    pub boot_ms: Option<u64>,
}

/// Constructs branch-scoped [`InstancePaths`] pointing at the branch's isolated
/// data, config, run, PID, and log locations.
pub fn branch_runtime_paths(bw_home: &Path, branch: &BranchRecord) -> InstancePaths {
    let base = InstancePaths::for_instance(bw_home, &branch.instance);
    if branch.name == "main" {
        return base;
    }
    let slug = branch.name.replace('/', "__");
    let config_dir = base.config_dir.join("branches").join(&slug);
    let run_dir = base.run_dir.join("branches").join(&slug);
    InstancePaths {
        root: base.root,
        branches_dir: base.branches_dir,
        main_data_dir: PathBuf::from(&branch.data_dir),
        config_dir,
        pid_file: run_dir.join("engine.pid"),
        run_dir,
        log_file: base.logs_dir.join(format!("branch-{slug}.log")),
        logs_dir: base.logs_dir,
        config_json: base.config_json,
    }
}

/// Builds a branch-specific [`InstanceConfig`] bound to `branch.port` and `branch.version`.
fn branch_instance_config(bw_home: &Path, branch: &BranchRecord) -> CowResult<InstanceConfig> {
    let mut cfg = load_instance_config(bw_home, &branch.instance)?;
    cfg.engine = branch.engine;
    cfg.version = branch.version.clone();
    cfg.full_version = branch.full_version.clone();
    cfg.port = branch.port;
    Ok(cfg)
}

/// Starts an isolated Copy-on-Write branch on its allocated port/data directory,
/// polls real wire/file readiness, and enforces exact runtime version verification.
///
/// # Errors
/// Returns [`CowError::BranchNotFound`], [`CowError::Engine`] (including
/// [`EngineError::PortInUse`], [`EngineError::MissingBinary`], or
/// [`EngineError::VersionMismatch`]), or [`CowError::Metadata`] on failure.
pub async fn start_branch(
    bw_home: &Path,
    store: &LineageStore,
    instance: &str,
    branch_name: &str,
    readiness_timeout_ms: u64,
) -> CowResult<BranchRuntimeStatus> {
    let _operation = crate::operation::lock(bw_home, instance, branch_name)?;
    if branch_name.starts_with("bw-internal/")
        || crate::reset::pending(bw_home, instance, branch_name)
    {
        return Err(CowError::InvalidConfig(
            "branch is reserved for recovery".into(),
        ));
    }
    let branch =
        store
            .get_branch(instance, branch_name)?
            .ok_or_else(|| CowError::BranchNotFound {
                instance: instance.to_string(),
                branch: branch_name.to_string(),
            })?;
    if matches!(
        branch.state,
        BranchState::Creating | BranchState::Error | BranchState::Deleting
    ) {
        return Err(CowError::InvalidConfig(
            "branch is not ready to start".into(),
        ));
    }
    let paths = branch_runtime_paths(bw_home, &branch);
    let cfg = branch_instance_config(bw_home, &branch)?;
    let driver = driver_for(branch.engine);

    let current = inspect_branch_runtime(bw_home, &branch).await?;
    if current.running {
        store.set_branch_state(instance, branch_name, BranchState::Running, Utc::now())?;
        return Ok(current);
    }
    if current.pid.is_some() {
        return Err(EngineError::ProcessFailure {
            context: format!("{} branch {} readiness", instance, branch_name),
            detail: "existing daemon is alive but not ready; stop it explicitly before restarting"
                .into(),
        }
        .into());
    }

    paths.ensure_dirs()?;

    let spec = format!("{}@{}", branch.engine.as_str(), branch.version);
    let release = resolve_spec(&spec)?;
    let bin_dir = if branch.engine.runtime_mode() == RuntimeMode::Daemon
        || branch.engine == bw_engine::catalog::EngineKind::Duckdb
    {
        let installed = bw_engine::installer::require_verified_cached(bw_home, release)?;
        if !is_port_available(cfg.port) {
            return Err(CowError::Engine(EngineError::PortInUse { port: cfg.port }));
        }
        installed.bin_dir
    } else {
        PathBuf::new()
    };

    let started = Instant::now();
    let pid = driver.start(&bin_dir, &paths, &cfg).await?;
    if let Some(p) = pid {
        if checked_live_pid(&paths)? != Some(p) {
            return Err(CowError::InvalidConfig(
                "spawned branch process no longer matches its recorded identity".into(),
            ));
        }
    }

    let deadline =
        tokio::time::Instant::now() + tokio::time::Duration::from_millis(readiness_timeout_ms);
    let mut ready = false;
    while tokio::time::Instant::now() < deadline {
        if driver.healthcheck(&paths, &cfg).await.unwrap_or(false) {
            ready = true;
            break;
        }
        if let Some(p) = pid {
            if !is_pid_alive(p) {
                clear_pid(&paths);
                let tail = read_logs(&paths, 25).unwrap_or_default();
                return Err(CowError::Engine(EngineError::ProcessFailure {
                    context: format!("{instance}/{branch_name} ({spec}) startup"),
                    detail: format!("branch process exited during startup. Recent logs:\n{tail}"),
                }));
            }
        }
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
    }

    if !ready {
        driver.stop(Some(&bin_dir), pid, &paths).await?;
        clear_pid(&paths);
        let tail = read_logs(&paths, 25).unwrap_or_default();
        return Err(CowError::Engine(EngineError::ProcessFailure {
            context: format!("{instance}/{branch_name} ({spec}) readiness"),
            detail: format!(
                "timed out on port {} after {}ms. Recent logs:\n{tail}",
                cfg.port, readiness_timeout_ms
            ),
        }));
    }

    let runtime_version = match driver.verify_runtime_version(&paths, &cfg).await {
        Ok(ver) => ver,
        Err(err) => {
            driver.stop(Some(&bin_dir), pid, &paths).await?;
            clear_pid(&paths);
            return Err(CowError::Engine(err));
        }
    };

    if let Err(error) = driver.bootstrap_after_start(&bin_dir, &paths, &cfg).await {
        let _ = driver.stop(Some(&bin_dir), pid, &paths).await;
        clear_pid(&paths);
        return Err(error.into());
    }
    store.set_branch_state(instance, branch_name, BranchState::Running, Utc::now())?;
    let boot_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(BranchRuntimeStatus {
        instance: branch.instance,
        branch: branch.name,
        engine: branch.engine,
        version: branch.version,
        full_version: branch.full_version,
        runtime_version: Some(runtime_version),
        port: cfg.port,
        running: true,
        pid,
        connection_uri: driver.connection_uri(&paths, &cfg),
        data_dir: paths.main_data_dir.display().to_string(),
        boot_ms: Some(boot_ms),
    })
}

/// Gracefully stops a running Copy-on-Write branch process and marks it `Stopped`.
///
/// # Errors
/// Returns [`CowError::BranchNotFound`] or [`CowError::Engine`] on failure.
pub async fn stop_branch(
    bw_home: &Path,
    store: &LineageStore,
    instance: &str,
    branch_name: &str,
) -> CowResult<()> {
    let _operation = crate::operation::lock(bw_home, instance, branch_name)?;
    if crate::reset::pending(bw_home, instance, branch_name) {
        return Err(CowError::InvalidConfig(
            "pending reset must be recovered before stopping".into(),
        ));
    }
    stop_branch_locked(bw_home, store, instance, branch_name).await
}

pub(crate) async fn stop_branch_locked(
    bw_home: &Path,
    store: &LineageStore,
    instance: &str,
    branch_name: &str,
) -> CowResult<()> {
    let branch =
        store
            .get_branch(instance, branch_name)?
            .ok_or_else(|| CowError::BranchNotFound {
                instance: instance.to_string(),
                branch: branch_name.to_string(),
            })?;
    let paths = branch_runtime_paths(bw_home, &branch);
    let driver = driver_for(branch.engine);
    let spec = format!("{}@{}", branch.engine.as_str(), branch.version);
    let bin_dir = resolve_spec(&spec)
        .ok()
        .and_then(|rel| read_receipt(bw_home, rel))
        .map(|inst| inst.bin_dir);

    let pid = checked_live_pid(&paths)?;
    if pid.is_none() && branch.engine.runtime_mode() == RuntimeMode::Daemon {
        let cfg = branch_instance_config(bw_home, &branch)?;
        if !is_port_available(cfg.port) {
            return Err(CowError::InvalidConfig(
                "live branch endpoint has no verified owned process; no signal sent".into(),
            ));
        }
    }
    driver.stop(bin_dir.as_deref(), pid, &paths).await?;
    clear_pid(&paths);
    store.set_branch_state(instance, branch_name, BranchState::Sleeping, Utc::now())?;
    Ok(())
}

/// Inspects live running state, PID, and connection URI for one branch.
///
/// # Errors
/// Returns [`CowError::Engine`] on configuration errors.
pub async fn inspect_branch_runtime(
    bw_home: &Path,
    branch: &BranchRecord,
) -> CowResult<BranchRuntimeStatus> {
    let paths = branch_runtime_paths(bw_home, branch);
    let cfg = branch_instance_config(bw_home, branch)?;
    let driver = driver_for(branch.engine);

    let (running, pid) = if branch.engine.runtime_mode() == RuntimeMode::Embedded {
        let healthy = driver.healthcheck(&paths, &cfg).await.unwrap_or(false);
        (healthy, None)
    } else {
        let pid = checked_live_pid(&paths)?;
        let running = pid.is_some() && driver.healthcheck(&paths, &cfg).await.unwrap_or(false);
        (running, pid)
    };

    let runtime_version = if running {
        Some(driver.verify_runtime_version(&paths, &cfg).await?)
    } else {
        None
    };
    Ok(BranchRuntimeStatus {
        instance: branch.instance.clone(),
        branch: branch.name.clone(),
        engine: branch.engine,
        version: branch.version.clone(),
        full_version: branch.full_version.clone(),
        runtime_version,
        port: cfg.port,
        running,
        pid,
        connection_uri: driver.connection_uri(&paths, &cfg),
        data_dir: paths.main_data_dir.display().to_string(),
        boot_ms: None,
    })
}
