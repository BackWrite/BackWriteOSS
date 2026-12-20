// SPDX-License-Identifier: Apache-2.0

//! Portable database engine installer, configuration generator, and process supervisor.
//!
//! Manages `~/.backwrite/engines/` and `~/.backwrite/instances/` with zero Docker
//! dependencies, fail-closed SHA-256 verification, three-point exact-version
//! checking, and air-gapped `.tar.zst` bundle installation.

pub mod catalog;
pub mod drivers;
pub mod error;
pub mod generators;
mod initialization;
mod install_cache;
pub mod installer;
pub mod maintenance;
pub mod paths;
pub mod process;
mod release_trust;
pub mod supervisor;
mod upstream;

use catalog::{list_catalog, resolve_spec, EngineRelease, MirrorConfig, PlatformTarget};
use drivers::{InstanceConfig, InstancePaths};
use error::{EngineError, EngineResult};
use installer::{install_engine, read_receipt, InstallOptions, InstalledEngine};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use supervisor::{
    allocate_port, find_active_primary, inspect_instance, is_port_available, list_instances,
    load_instance_config, read_logs, save_instance_config, validate_instance_name, InstanceStatus,
};

/// Options passed to [`EngineManager::up`].
#[derive(Debug, Clone)]
pub struct UpOptions {
    /// Local instance name (`~/.backwrite/instances/<name>`).
    pub name: String,
    /// Engine and pinned version specifier (e.g., `"postgres@19"`).
    pub engine_spec: String,
    /// Optional localhost port override.
    pub port: Option<u16>,
    /// When `true`, automatically picks the next free localhost port on collision.
    pub auto_port: bool,
    /// Optional lightweight memory/buffer cap in MB (default: `64`).
    pub memory_mb: Option<u32>,
    /// Declarative extensions/plugins to enable (e.g., `pgvector`, `pg_stat_statements`, `httpfs`).
    pub extensions: Vec<String>,
    /// Custom key-value engine configuration overrides injected safely into config files.
    pub config_overrides: BTreeMap<String, String>,
    /// Optional SQL init scripts executed automatically after the instance becomes ready.
    pub init_scripts: Vec<PathBuf>,
    /// Archive install options (offline `--bundle`, `--sha256`, `--allow-unverified`).
    pub install: InstallOptions,
    /// When `true`, cleanly stops any active primary database before starting this one.
    pub auto_switch: bool,
    /// Readiness probe timeout in milliseconds.
    pub readiness_timeout_ms: u64,
}

impl Default for UpOptions {
    fn default() -> Self {
        Self {
            name: "app-db".to_string(),
            engine_spec: "postgres@19".to_string(),
            port: None,
            auto_port: false,
            memory_mb: None,
            extensions: Vec::new(),
            config_overrides: BTreeMap::new(),
            init_scripts: Vec::new(),
            install: InstallOptions::default(),
            auto_switch: false,
            readiness_timeout_ms: 15_000,
        }
    }
}

/// Host diagnostic report returned by [`EngineManager::doctor`].
#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    /// Detected host platform (`linux-x64`, `linux-arm64`, or `darwin-arm64`).
    pub platform: PlatformTarget,
    /// Backwrite home directory path.
    pub home_dir: String,
    /// Whether `home_dir` is writable.
    pub home_writable: bool,
    /// Configured HTTPS bundle mirror base URL.
    pub mirror_url: String,
    /// Number of verified engine releases currently cached locally.
    pub cached_engines: usize,
    /// Total number of catalog releases supported.
    pub catalog_total: usize,
    /// Number of saved local instances.
    pub saved_instances: usize,
    /// Currently active primary database instance name, if any.
    pub active_primary: Option<String>,
    /// Whether standard local Postgres port `5432` is currently free.
    pub port_5432_free: bool,
    /// Whether standard local MySQL port `3306` is currently free.
    pub port_3306_free: bool,
}

/// High-level manager for cached engine binaries and local database instances.
#[derive(Debug, Clone)]
pub struct EngineManager {
    bw_home: PathBuf,
    mirror: MirrorConfig,
    enforce_single_active_primary: bool,
}

impl EngineManager {
    /// Creates an `EngineManager` using `$BACKWRITE_HOME` (or `~/.backwrite`) and
    /// validates `BACKWRITE_BUNDLE_MIRROR` once at startup.
    ///
    /// # Errors
    /// Returns an error if the home directory cannot be resolved or the configured
    /// mirror URL is insecure/invalid.
    pub fn default_oss() -> EngineResult<Self> {
        let home = if let Ok(custom) = std::env::var("BACKWRITE_HOME") {
            PathBuf::from(custom)
        } else {
            dirs::home_dir()
                .ok_or_else(|| {
                    EngineError::io(
                        "resolve user home dir",
                        std::io::Error::new(
                            std::io::ErrorKind::NotFound,
                            "could not determine home directory",
                        ),
                    )
                })?
                .join(".backwrite")
        };
        let mirror = MirrorConfig::from_env()?;
        Ok(Self {
            bw_home: home,
            mirror,
            enforce_single_active_primary: true,
        })
    }

    /// Creates an `EngineManager` with explicit home directory and mirror configuration.
    pub fn with_config(
        bw_home: impl Into<PathBuf>,
        mirror: MirrorConfig,
        enforce_single_active_primary: bool,
    ) -> Self {
        Self {
            bw_home: bw_home.into(),
            mirror,
            enforce_single_active_primary,
        }
    }

    /// Returns the Backwrite home directory path.
    pub fn home(&self) -> &Path {
        &self.bw_home
    }

    /// Returns the configured [`MirrorConfig`].
    pub fn mirror(&self) -> &MirrorConfig {
        &self.mirror
    }

    /// Installs an exact pinned engine release online or air-gapped via `--bundle`.
    ///
    /// # Errors
    /// Fails closed on missing/mismatched SHA-256 digests, unsafe tar entries, or
    /// mismatched `--version` output.
    pub async fn install(
        &self,
        engine_spec: &str,
        opts: &InstallOptions,
    ) -> EngineResult<InstalledEngine> {
        let release = resolve_spec(engine_spec)?;
        install_engine(&self.bw_home, release, &self.mirror, opts).await
    }

    /// Initializes (if needed) and starts a local database instance.
    ///
    /// # Errors
    /// Returns [`EngineError::SinglePrimaryActive`], [`EngineError::PortInUse`],
    /// [`EngineError::VersionMismatch`], or other typed errors on failure.
    pub async fn up(&self, opts: UpOptions) -> EngineResult<InstanceStatus> {
        validate_instance_name(&opts.name)?;
        let _maintenance = maintenance::write_access(&self.bw_home, &opts.name)?;
        let release = resolve_spec(&opts.engine_spec)?;
        let existing_paths = InstancePaths::for_instance(&self.bw_home, &opts.name);
        if existing_paths.config_json.exists() {
            let existing = load_instance_config(&self.bw_home, &opts.name)?;
            if existing.engine != release.engine
                || existing.version != release.version
                || existing.full_version != release.full_version
            {
                return Err(EngineError::PolicyDenied {action:"instance_version_change".into(),reason:"up cannot relabel or reopen existing data with another build; use a verified upgrade or legacy-runtime recovery workflow".into()});
            }
        }

        if self.enforce_single_active_primary && release.engine.is_primary_daemon() {
            if let Some(active) = find_active_primary(&self.bw_home, Some(&opts.name)).await? {
                if opts.auto_switch {
                    self.down(&active.name).await?;
                } else {
                    return Err(EngineError::SinglePrimaryActive {
                        active_name: active.name,
                        active_spec: format!("{}@{}", active.engine, active.version),
                        active_port: active.port,
                        requested_name: opts.name,
                    });
                }
            }
        }

        let installed = install_engine(&self.bw_home, release, &self.mirror, &opts.install).await?;
        opts.install.emit_progress(
            "configuring",
            82,
            format!("Configuring {} database...", release.engine.display_name()),
        );
        let paths = InstancePaths::for_instance(&self.bw_home, &opts.name);

        let is_new = !paths.config_json.exists();
        let mut cfg = if is_new {
            let allocated = allocate_port(
                &self.bw_home,
                release.engine,
                opts.port,
                opts.auto_port,
                Some(&opts.name),
            )?;
            InstanceConfig::new(
                opts.name.clone(),
                release.engine,
                release.version.to_string(),
                release.full_version.to_string(),
                Some(allocated),
            )
        } else {
            let mut existing = load_instance_config(&self.bw_home, &opts.name)?;
            if existing.full_version.is_empty() {
                existing.full_version = release.full_version.to_string();
            }
            if let Some(p) = opts.port {
                if p != existing.port && supervisor::checked_live_pid(&paths)?.is_some() {
                    return Err(EngineError::ProcessFailure {
                        context: format!("{} port reconfiguration", opts.name),
                        detail: "stop the existing daemon before changing its port".into(),
                    });
                }
                existing.port = if opts.auto_port {
                    allocate_port(
                        &self.bw_home,
                        release.engine,
                        Some(p),
                        true,
                        Some(&opts.name),
                    )?
                } else {
                    p
                };
            } else if opts.auto_port
                && supervisor::checked_live_pid(&paths)?.is_none()
                && !inspect_instance(&self.bw_home, &existing).await?.running
                && !is_port_available(existing.port)
            {
                existing.port = allocate_port(
                    &self.bw_home,
                    release.engine,
                    Some(existing.port),
                    true,
                    Some(&opts.name),
                )?;
            }
            existing
        };
        if let Some(m) = opts.memory_mb {
            cfg.memory_mb = m;
        }
        if !opts.extensions.is_empty() {
            cfg.extensions = opts.extensions.clone();
        }
        if !opts.config_overrides.is_empty() {
            for (k, v) in opts.config_overrides {
                cfg.config_overrides.insert(k, v);
            }
        }
        if !opts.init_scripts.is_empty() {
            cfg.init_scripts = opts.init_scripts.clone();
        }

        save_instance_config(&paths, &cfg)?;

        opts.install.emit_progress(
            "starting",
            90,
            format!(
                "Starting {} and checking readiness...",
                release.engine.display_name()
            ),
        );
        let status = supervisor::start_and_wait_locked(
            &self.bw_home,
            &installed.bin_dir,
            &cfg,
            opts.readiness_timeout_ms,
        )
        .await?;

        if !cfg.init_scripts.is_empty() || !cfg.extensions.is_empty() {
            if let Err(error) = self
                .apply_extensions_and_init_scripts_locked(&paths, &installed.bin_dir, &cfg)
                .await
            {
                if let Err(cleanup) =
                    supervisor::stop_instance_locked(&self.bw_home, Some(&installed.bin_dir), &cfg)
                        .await
                {
                    return Err(EngineError::ProcessFailure {
                        context: "initialization and shutdown".into(),
                        detail: format!("{error}; cleanup failed: {cleanup}"),
                    });
                }
                return Err(error);
            }
        }

        let ready_detail = if status.port == 0 {
            "embedded local file".to_string()
        } else {
            format!(":{}", status.port)
        };
        opts.install.emit_progress(
            "ready",
            100,
            format!("Database provisioned and ready on {ready_detail}"),
        );
        Ok(status)
    }

    /// Executes declarative extension SQL and user-supplied `init_scripts` idempotently
    /// (recording a `.init-applied` marker so reboots do not re-run seed scripts).
    ///
    /// # Errors
    /// Returns [`EngineError::Io`] or [`EngineError::ProcessFailure`] if any script fails.
    pub async fn apply_extensions_and_init_scripts(
        &self,
        paths: &InstancePaths,
        bin_dir: &Path,
        cfg: &InstanceConfig,
    ) -> EngineResult<usize> {
        let _maintenance = maintenance::read_access(&self.bw_home, &cfg.name)?;
        self.apply_extensions_and_init_scripts_locked(paths, bin_dir, cfg)
            .await
    }

    async fn apply_extensions_and_init_scripts_locked(
        &self,
        paths: &InstancePaths,
        bin_dir: &Path,
        cfg: &InstanceConfig,
    ) -> EngineResult<usize> {
        initialization::apply(paths, bin_dir, cfg).await
    }

    /// Cleanly stops the active primary database and activates another saved instance.
    ///
    /// # Errors
    /// Returns an error if `target_name` does not exist or fails to start.
    pub async fn switch(&self, target_name: &str) -> EngineResult<InstanceStatus> {
        self.switch_with_install(target_name, InstallOptions::default())
            .await
    }

    /// Cleanly stops the active primary database and activates another saved instance
    /// using explicit [`InstallOptions`] for runtime cache verification.
    ///
    /// # Errors
    /// Returns an error if `target_name` does not exist or fails to start.
    pub async fn switch_with_install(
        &self,
        target_name: &str,
        install: InstallOptions,
    ) -> EngineResult<InstanceStatus> {
        validate_instance_name(target_name)?;
        let cfg = load_instance_config(&self.bw_home, target_name)?;
        let spec = format!("{}@{}", cfg.engine.as_str(), cfg.version);
        self.up(UpOptions {
            name: target_name.to_string(),
            engine_spec: spec,
            port: Some(cfg.port),
            auto_port: false,
            memory_mb: Some(cfg.memory_mb),
            extensions: cfg.extensions,
            config_overrides: cfg.config_overrides,
            init_scripts: cfg.init_scripts,
            install,
            auto_switch: true,
            readiness_timeout_ms: 15_000,
        })
        .await
    }

    /// Gracefully stops a running local instance.
    ///
    /// # Errors
    /// Returns an error if the instance does not exist or cannot be stopped.
    pub async fn down(&self, name: &str) -> EngineResult<()> {
        let _maintenance = maintenance::write_access(&self.bw_home, name)?;
        self.down_locked(name).await
    }

    async fn down_locked(&self, name: &str) -> EngineResult<()> {
        let cfg = load_instance_config(&self.bw_home, name)?;
        let release = resolve_spec(&format!("{}@{}", cfg.engine.as_str(), cfg.version))?;
        let bin_dir = read_receipt(&self.bw_home, release).map(|i| i.bin_dir);
        supervisor::stop_instance_locked(&self.bw_home, bin_dir.as_deref(), &cfg).await
    }

    /// Deletes a saved local instance directory (`~/.backwrite/instances/<name>`).
    ///
    /// # Errors
    /// Returns [`EngineError::InstanceRunning`] if running and `force` is `false`.
    pub async fn rm(&self, name: &str, force: bool) -> EngineResult<()> {
        let _maintenance = maintenance::write_access(&self.bw_home, name)?;
        validate_instance_name(name)?;
        let cfg = load_instance_config(&self.bw_home, name)?;
        let status = inspect_instance(&self.bw_home, &cfg).await?;
        if status.running
            || (cfg.engine.runtime_mode() == catalog::RuntimeMode::Daemon
                && !is_port_available(cfg.port))
            || status.pid.is_some()
            || (cfg.engine == catalog::EngineKind::Postgres
                && InstancePaths::for_instance(&self.bw_home, name)
                    .main_data_dir
                    .join("postmaster.pid")
                    .exists())
        {
            if force {
                self.down_locked(name).await?;
            } else {
                return Err(EngineError::InstanceRunning {
                    name: name.to_string(),
                });
            }
        }
        let paths = InstancePaths::for_instance(&self.bw_home, name);
        paths.remove_socket_dir()?;
        if paths.root.exists() {
            fs::remove_dir_all(&paths.root)
                .map_err(|e| EngineError::io(format!("remove {}", paths.root.display()), e))?;
        }
        Ok(())
    }

    /// Lists all saved local instances and their live status.
    ///
    /// # Errors
    /// Returns an error if the instances directory cannot be inspected.
    pub async fn ls(&self) -> EngineResult<Vec<InstanceStatus>> {
        list_instances(&self.bw_home).await
    }

    /// Inspects live status of one saved instance.
    ///
    /// # Errors
    /// Returns [`EngineError::InstanceNotFound`] if the instance does not exist.
    pub async fn status(&self, name: &str) -> EngineResult<InstanceStatus> {
        let cfg = load_instance_config(&self.bw_home, name)?;
        inspect_instance(&self.bw_home, &cfg).await
    }

    /// Returns trailing log lines from `<instance>/logs/engine.log`.
    ///
    /// # Errors
    /// Returns an error if the instance does not exist or logs cannot be read.
    pub fn logs(&self, name: &str, lines: usize) -> EngineResult<String> {
        let _ = load_instance_config(&self.bw_home, name)?;
        let paths = InstancePaths::for_instance(&self.bw_home, name);
        read_logs(&paths, lines)
    }

    /// Runs local host diagnostics (`backwrite engine doctor`).
    ///
    /// # Errors
    /// Returns an error if host platform detection or instance scanning fails.
    pub async fn doctor(&self) -> EngineResult<DoctorReport> {
        let platform = PlatformTarget::current()?;
        let home_writable = fs::create_dir_all(&self.bw_home).is_ok();
        let catalog = list_catalog();
        let cached_engines = catalog.iter().filter(|r| self.is_installed(r)).count();
        let instances = self.ls().await?;
        let active_primary = find_active_primary(&self.bw_home, None)
            .await?
            .map(|i| format!("{} ({}@{})", i.name, i.engine, i.version));

        Ok(DoctorReport {
            platform,
            home_dir: self.bw_home.display().to_string(),
            home_writable,
            mirror_url: self.mirror.base_url().to_string(),
            cached_engines,
            catalog_total: catalog.len(),
            saved_instances: instances.len(),
            active_primary,
            port_5432_free: is_port_available(5432),
            port_3306_free: is_port_available(3306),
        })
    }

    /// Returns `true` if `release` has a verified installation receipt in the local cache.
    pub fn is_installed(&self, release: &EngineRelease) -> bool {
        read_receipt(&self.bw_home, release).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::net::TcpListener;

    fn build_mock_postgres_bundle(dest: &Path, cli_ver: &str, wire_ver: &str) -> String {
        let initdb_script = b"#!/bin/sh\n\
            while [ $# -gt 0 ]; do\n\
              if [ \"$1\" = \"-D\" ]; then DATA=\"$2\"; shift 2; else shift; fi\n\
            done\n\
            mkdir -p \"$DATA\"\n\
            echo 19 > \"$DATA/PG_VERSION\"\n\
            echo 'user_marker=ok' > \"$DATA/data_intact.txt\"\n\
            touch \"$DATA/postgresql.conf\"\n";

        let postgres_script = format!(
            "#!/usr/bin/env node\n\
            if (process.argv.includes('--version')) {{ console.log('postgres (PostgreSQL) {cli_ver}'); process.exit(0); }}\n\
            const net = require('net');\n\
            const args = process.argv.slice(2);\n\
            const portIdx = args.indexOf('-p');\n\
            const port = portIdx >= 0 ? Number(args[portIdx + 1]) : 5432;\n\
            const srv = net.createServer((sock) => {{\n\
              sock.on('error', () => {{}});\n\
              sock.once('data', (buf) => {{\n\
                if (buf.length === 8 && buf.readInt32BE(4) === 80877103) {{\n\
                  sock.write(Buffer.from('N'));\n\
                  sock.end();\n\
                }} else {{\n\
                  const payload = Buffer.from('server_version\\x00{wire_ver}\\x00');\n\
                  const msg = Buffer.alloc(5 + payload.length);\n\
                  msg[0] = 0x53;\n\
                  msg.writeInt32BE(4 + payload.length, 1);\n\
                  payload.copy(msg, 5);\n\
                  const ready = Buffer.from([0x5a, 0, 0, 0, 5, 0x49]);\n\
                  sock.write(Buffer.concat([msg, ready]));\n\
                }}\n\
              }});\n\
            }});\n\
            srv.listen(port, '127.0.0.1', () => console.log('pg ready on ' + port));\n\
            process.on('SIGTERM', () => {{ srv.close(() => process.exit(0)); }});\n"
        );

        let out = File::create(dest).unwrap();
        let encoder = zstd::stream::write::Encoder::new(out, 3).unwrap();
        let mut tar_builder = tar::Builder::new(encoder);

        for (name, bytes) in [
            ("bin/initdb", initdb_script.as_slice()),
            ("bin/postgres", postgres_script.as_bytes()),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            tar_builder.append_data(&mut header, name, bytes).unwrap();
        }
        let encoder = tar_builder.into_inner().unwrap();
        encoder.finish().unwrap();
        installer::compute_sha256_file(dest).unwrap()
    }

    fn seed_mock_sqlite_bin(bw_home: &Path, channel: &str, exact_version: &str) {
        let bin_dir = bw_home
            .join("engines")
            .join("sqlite")
            .join(channel)
            .join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let bin = bin_dir.join("sqlite3");
        fs::write(&bin, format!("#!/bin/sh\necho '{exact_version}'\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let receipt = serde_json::json!({
            "engine": "sqlite",
            "version": channel,
            "full_version": exact_version,
            "platform": PlatformTarget::current().unwrap(),
            "mode": "embedded",
            "source": "test:seeded",
            "sha256": "test",
            "sha3_256": "test",
            "verified_binary_version": format!("{exact_version} test"),
            "signature_verified": false,
            "sbom_verified": false,
            "installed_at": chrono::Utc::now()
        });
        fs::write(
            bw_home
                .join("engines")
                .join("sqlite")
                .join(channel)
                .join(".backwrite-installed.json"),
            serde_json::to_vec(&receipt).unwrap(),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn full_lifecycle_3point_verification_port_guard_crash_recovery_and_rm() {
        let tmp = tempfile::tempdir().unwrap();
        let bw_home = tmp.path().join("bw_home");
        seed_mock_sqlite_bin(&bw_home, "3.55", "3.55.0");
        let bundle = tmp.path().join("pg19-linux-x64.tar.zst");
        let sha = build_mock_postgres_bundle(&bundle, "19.0", "19.0");
        let mgr = EngineManager::with_config(&bw_home, MirrorConfig::default(), true);

        let installed = mgr
            .install(
                "postgres@19",
                &InstallOptions {
                    bundle_path: Some(bundle),
                    expected_sha256: Some(sha),
                    allow_unverified: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(installed.receipt.verified_binary_version.contains("19.0"));

        let unverified = InstallOptions {
            allow_unverified: true,
            ..Default::default()
        };

        let occupied = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let busy_port = occupied.local_addr().unwrap().port();
        let port_err = mgr
            .up(UpOptions {
                name: "busy-db".into(),
                engine_spec: "postgres@19".into(),
                port: Some(busy_port),
                install: unverified.clone(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(port_err, EngineError::PortInUse { .. }));

        // With auto_port enabled, the allocator transparently steps past busy_port.
        let auto_st = mgr
            .up(UpOptions {
                name: "auto-db".into(),
                engine_spec: "postgres@19".into(),
                port: Some(busy_port),
                auto_port: true,
                install: unverified.clone(),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(auto_st.running);
        assert_ne!(auto_st.port, busy_port);
        mgr.rm("auto-db", true).await.unwrap();
        drop(occupied);

        let free1 = TcpListener::bind(("127.0.0.1", 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let st1 = mgr
            .up(UpOptions {
                name: "app-db".into(),
                engine_spec: "postgres@19".into(),
                port: Some(free1),
                install: unverified.clone(),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(st1.running);
        assert_eq!(st1.runtime_version.as_deref(), Some("19.0"));
        assert!(st1.boot_ms.unwrap() < 2_000);

        let sq = mgr
            .up(UpOptions {
                name: "local-meta".into(),
                engine_spec: "sqlite@3.55".into(),
                install: unverified.clone(),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(sq.running);

        // Crash recovery: SIGKILL -> `up` reaps stale PID and preserves data_dir.
        #[cfg(unix)]
        unsafe {
            libc::kill(st1.pid.unwrap() as libc::pid_t, libc::SIGKILL);
        }
        tokio::time::sleep(tokio::time::Duration::from_millis(120)).await;
        assert!(!mgr.status("app-db").await.unwrap().running);
        let recovered = mgr
            .up(UpOptions {
                name: "app-db".into(),
                engine_spec: "postgres@19".into(),
                port: Some(free1),
                install: unverified.clone(),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(recovered.running);
        assert!(PathBuf::from(&recovered.data_dir)
            .join("data_intact.txt")
            .exists());

        let free2 = TcpListener::bind(("127.0.0.1", 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let second_err = mgr
            .up(UpOptions {
                name: "billing-db".into(),
                engine_spec: "postgres@19".into(),
                port: Some(free2),
                install: unverified.clone(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(
            second_err,
            EngineError::SinglePrimaryActive { .. }
        ));

        let st2 = mgr
            .up(UpOptions {
                name: "billing-db".into(),
                engine_spec: "postgres@19".into(),
                port: Some(free2),
                auto_switch: true,
                install: unverified.clone(),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(st2.running);
        assert!(!mgr.status("app-db").await.unwrap().running);

        let back = mgr.switch_with_install("app-db", unverified).await.unwrap();
        assert!(back.running);
        assert!(!mgr.status("billing-db").await.unwrap().running);

        let doc = mgr.doctor().await.unwrap();
        assert_eq!(doc.catalog_total, list_catalog().len());
        assert_eq!(doc.active_primary.as_deref(), Some("app-db (postgres@19)"));

        assert!(matches!(
            mgr.rm("app-db", false).await,
            Err(EngineError::InstanceRunning { .. })
        ));
        mgr.rm("app-db", true).await.unwrap();
        mgr.rm("billing-db", false).await.unwrap();
        mgr.rm("local-meta", true).await.unwrap();
        assert!(mgr.ls().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn live_runtime_sibling_patch_mismatch_stops_daemon_and_fails() {
        let tmp = tempfile::tempdir().unwrap();
        // CLI banner matches 19.0, but live wire server reports sibling patch 19.9 -> MUST fail ExactBuild.
        let bundle = tmp.path().join("pg19-lying-wire.tar.zst");
        let sha = build_mock_postgres_bundle(&bundle, "19.0", "19.9");
        let mgr =
            EngineManager::with_config(tmp.path().join("bw_home"), MirrorConfig::default(), true);
        let free = TcpListener::bind(("127.0.0.1", 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();

        let err = mgr
            .up(UpOptions {
                name: "bad-wire".into(),
                engine_spec: "postgres@19".into(),
                port: Some(free),
                install: InstallOptions {
                    bundle_path: Some(bundle),
                    expected_sha256: Some(sha),
                    allow_unverified: true,
                    ..Default::default()
                },
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            EngineError::VersionMismatch {
                stage: "live server handshake",
                ..
            }
        ));
        assert!(!mgr.status("bad-wire").await.unwrap().running);
    }

    #[tokio::test]
    async fn extensions_config_overrides_init_scripts_and_host_mariadb_probe() {
        let tmp = tempfile::tempdir().unwrap();
        let bw_home = tmp.path().join("bw_home");
        seed_mock_sqlite_bin(&bw_home, "3.55", "3.55.0");
        let mgr = EngineManager::with_config(&bw_home, MirrorConfig::default(), true);
        let seeded_install = InstallOptions {
            allow_unverified: true,
            ..Default::default()
        };
        let invalid_script = tmp.path().join("invalid.sql");
        fs::write(&invalid_script, "INVALID SQL;").unwrap();
        assert!(mgr
            .up(UpOptions {
                name: "failed-init".into(),
                engine_spec: "sqlite@3.55".into(),
                init_scripts: vec![invalid_script],
                install: seeded_install.clone(),
                ..Default::default()
            })
            .await
            .is_err());
        let failed_paths = InstancePaths::for_instance(&bw_home, "failed-init");
        assert!(!failed_paths.run_dir.join("embedded.active").exists());
        assert!(!failed_paths.config_dir.join(".init-applied").exists());
        assert!(failed_paths.main_data_dir.join("main.sqlite").exists());

        // 1. Extension SQL + safe config override sanitization (rejecting newline injection)
        let mut pg_cfg = InstanceConfig::new(
            "pg-ext".into(),
            catalog::EngineKind::Postgres,
            "19".into(),
            "19.1".into(),
            Some(5432),
        );
        pg_cfg.extensions = vec!["pgvector".into(), "pg_stat_statements".into()];
        pg_cfg
            .config_overrides
            .insert("work_mem".into(), "16MB".into());
        pg_cfg
            .config_overrides
            .insert("bad\nkey".into(), "x".into());
        let pg_paths = InstancePaths::for_instance(&bw_home, "pg-ext");
        let pg_conf = generators::render_postgres_conf(&pg_paths, &pg_cfg);
        assert!(pg_conf.contains("shared_preload_libraries = 'pg_stat_statements'"));
        assert!(pg_conf.contains("work_mem = 16MB"));
        assert!(!pg_conf.contains("bad\nkey"));
        let ext_sql =
            generators::render_extensions_sql(catalog::EngineKind::Postgres, &pg_cfg.extensions);
        assert!(ext_sql.contains("CREATE EXTENSION IF NOT EXISTS \"vector\";"));

        // 2. Init script execution on real embedded SQLite instance (runs once idempotently)
        let init_sql = tmp.path().join("001_seed.sql");
        fs::write(
            &init_sql,
            "CREATE TABLE app_meta (k TEXT PRIMARY KEY, v TEXT); INSERT INTO app_meta VALUES ('env', 'local');",
        )
        .unwrap();
        let mut overrides = BTreeMap::new();
        overrides.insert("cache_size".into(), "-16000".into());
        let st = mgr
            .up(UpOptions {
                name: "seeded-sqlite".into(),
                engine_spec: "sqlite@3.55".into(),
                config_overrides: overrides,
                init_scripts: vec![init_sql],
                install: seeded_install,
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(st.running);
        let db = InstancePaths::for_instance(&bw_home, "seeded-sqlite")
            .main_data_dir
            .join("main.sqlite");
        let conn = rusqlite::Connection::open(&db).unwrap();
        let env_val: String = conn
            .query_row("SELECT v FROM app_meta WHERE k = 'env'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(env_val, "local");

        // 3. Live host upstream daemon binary probe if `/usr/bin/mariadb` is installed
        let host_mariadb = Path::new("/usr/bin/mariadb");
        if host_mariadb.exists() {
            let out = tokio::process::Command::new(host_mariadb)
                .arg("--version")
                .output()
                .await
                .unwrap();
            assert!(out.status.success());
            let banner = String::from_utf8_lossy(&out.stdout);
            assert!(
                banner.to_ascii_lowercase().contains("mariadb")
                    || banner.to_ascii_lowercase().contains("mysql")
            );
        }
    }
}
