// SPDX-License-Identifier: Apache-2.0

//! PostgreSQL (`19` / `18` / `17`) Copy-on-Write quiesce and rebinding driver.
//!
//! Wraps live-cluster clones in `pg_backup_start()` / `pg_backup_stop()` +
//! `backup_label` (ensuring WAL consistency across multi-file clones), strips
//! `postmaster.pid`/`postmaster.opts`, rewrites `postgresql.conf` include lines,
//! resets `primary_conninfo` in `postgresql.auto.conf`, and writes PITR
//! `recovery.signal` directives when requested.

use crate::error::{CowError, CowResult};
use crate::quiesce::{
    prepare_branch_dirs_and_strip, tcp_reachable, EngineCowProfile, EngineQuiesceDriver,
    QuiesceMethod, QuiesceReceipt, QuiesceSession, ReboundBranchPaths,
};
use async_trait::async_trait;
use bw_engine::catalog::EngineKind;
use bw_engine::drivers::{InstanceConfig, InstancePaths};
use bw_engine::generators::render_postgres_conf;
use std::fs;
use std::path::Path;
use std::time::Duration;
use tokio_postgres::NoTls;

fn copy_backup_wal(source: &Path, destination: &Path) -> CowResult<()> {
    let wal = destination.join("pg_wal");
    fs::create_dir_all(&wal).map_err(|e| CowError::io("create clone WAL directory", e))?;
    for entry in fs::read_dir(source.join("pg_wal"))
        .map_err(|e| CowError::io("read retained backup WAL", e))?
    {
        let entry = entry.map_err(|e| CowError::io("read backup WAL entry", e))?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if (name.len() == 24 && name.bytes().all(|b| b.is_ascii_hexdigit()))
            || name.ends_with(".history")
        {
            if !entry
                .file_type()
                .map_err(|e| CowError::io("stat backup WAL", e))?
                .is_file()
            {
                return Err(CowError::InvalidConfig(
                    "backup WAL is not a regular file".into(),
                ));
            }
            fs::copy(entry.path(), wal.join(name.as_ref()))
                .map_err(|e| CowError::io("copy sealed backup WAL", e))?;
        }
    }
    Ok(())
}

/// PostgreSQL pre-clone quiesce and post-clone sanitization driver.
pub struct PostgresQuiesceDriver;

#[async_trait]
impl EngineQuiesceDriver for PostgresQuiesceDriver {
    fn profile(&self) -> EngineCowProfile {
        EngineCowProfile {
            engine: EngineKind::Postgres,
            quiesce: QuiesceMethod::PostgresBackupFence,
            pre_clone_command: "SELECT pg_backup_start('backwrite_cow', true);",
            post_clone_release_command: "SELECT * FROM pg_backup_stop(false);",
            volatile_excluded_files: &["postmaster.pid", "postmaster.opts", "standby.signal"],
            hardlink_extensions: &[],
            supports_version_upgrade_branch: true,
            supports_log_replay_reconstruct: true,
            mechanics_summary: "pg_backup_start/stop WAL consistency fence + backup_label; strips postmaster.pid; rewrites postgresql.conf; binary COPY & PITR",
        }
    }

    async fn acquire(
        &self,
        source_dir: &Path,
        source_port: u16,
        timeout_ms: u64,
    ) -> CowResult<QuiesceSession> {
        let profile = self.profile();
        if !tcp_reachable(source_port).await {
            return Ok(QuiesceSession::cold(EngineKind::Postgres, profile.quiesce));
        }

        let timeout = Duration::from_millis(timeout_ms.max(1_000));
        let conn_str = format!(
            "host=127.0.0.1 port={source_port} user=postgres dbname=postgres connect_timeout=3"
        );
        let connect_res =
            tokio::time::timeout(timeout, tokio_postgres::connect(&conn_str, NoTls)).await;
        let Ok(Ok((client, connection))) = connect_res else {
            return Err(CowError::QuiesceFailed {
                engine: "postgres",
                detail:
                    "live PostgreSQL authentication/connection failed; refusing an unfenced copy"
                        .into(),
            });
        };
        tokio::spawn(async move {
            let _ = connection.await;
        });

        let mut session = QuiesceSession::cold(EngineKind::Postgres, profile.quiesce);
        session.pg_source_dir = Some(source_dir.to_path_buf());
        session.pg_client = Some(client);
        let client = session
            .pg_client
            .as_ref()
            .ok_or_else(|| CowError::QuiesceFailed {
                engine: "postgres",
                detail: "PostgreSQL quiesce connection missing".into(),
            })?;
        // A temporary physical slot pins the required WAL until the clone has
        // received the backup-stop record. Session loss releases it automatically.
        let slot = format!("bw_cow_{}", uuid::Uuid::new_v4().simple());
        tokio::time::timeout(
            timeout,
            client.query_one(
                "SELECT slot_name FROM pg_create_physical_replication_slot($1, true, true)",
                &[&slot],
            ),
        )
        .await
        .map_err(|_| CowError::QuiesceFailed {
            engine: "postgres",
            detail: "WAL retention slot timed out".into(),
        })?
        .map_err(|error| CowError::QuiesceFailed {
            engine: "postgres",
            detail: format!("cannot retain backup WAL: {error}"),
        })?;
        let _ = tokio::time::timeout(timeout, client.batch_execute("CHECKPOINT;")).await;
        let row = tokio::time::timeout(
            timeout,
            client.query_one("SELECT pg_backup_start('backwrite_cow', true)::text", &[]),
        )
        .await
        .map_err(|_| CowError::QuiesceFailed {
            engine: "postgres",
            detail: format!("pg_backup_start timed out after {timeout_ms}ms"),
        })?
        .map_err(|e| CowError::QuiesceFailed {
            engine: "postgres",
            detail: format!("pg_backup_start failed: {e}"),
        })?;
        let lsn: String = row.get(0);

        session.executed_live = true;
        session.wal_coordinate = Some(lsn);
        Ok(session)
    }

    async fn release(
        &self,
        mut session: QuiesceSession,
        cloned_dir: &Path,
        timeout_ms: u64,
    ) -> CowResult<QuiesceReceipt> {
        let mut backup_label_written = false;
        let mut wal_coordinate = session.wal_coordinate.clone();

        if let Some(client) = session.pg_client.take() {
            let timeout = Duration::from_millis(timeout_ms.max(1_000));
            let row = tokio::time::timeout(
                timeout,
                client.query_one(
                    "SELECT lsn::text, labelfile, spcmapfile FROM pg_backup_stop(false)",
                    &[],
                ),
            )
            .await
            .map_err(|_| CowError::QuiesceFailed {
                engine: "postgres",
                detail: format!("pg_backup_stop timed out after {timeout_ms}ms"),
            })?
            .map_err(|e| CowError::QuiesceFailed {
                engine: "postgres",
                detail: format!("pg_backup_stop failed: {e}"),
            })?;

            tokio::time::timeout(timeout, client.simple_query("SELECT pg_switch_wal()"))
                .await
                .map_err(|_| CowError::QuiesceFailed {
                    engine: "postgres",
                    detail: "sealing backup WAL timed out".into(),
                })?
                .map_err(|error| CowError::QuiesceFailed {
                    engine: "postgres",
                    detail: format!("cannot seal backup WAL: {error}"),
                })?;
            let source = session.pg_source_dir.take().ok_or_else(|| {
                CowError::InvalidConfig("missing PostgreSQL backup source".into())
            })?;
            let destination = cloned_dir.to_path_buf();
            tokio::task::spawn_blocking(move || copy_backup_wal(&source, &destination))
                .await
                .map_err(|error| {
                    CowError::InvalidConfig(format!("copy backup WAL worker failed: {error}"))
                })??;
            let stop_lsn: String = row.get(0);
            let label_file: String = row.get(1);
            let spcmap_file: String = row.get(2);

            fs::write(cloned_dir.join("backup_label"), label_file.as_bytes())
                .map_err(|e| CowError::io("write postgres backup_label", e))?;
            if !spcmap_file.trim().is_empty() {
                fs::write(cloned_dir.join("tablespace_map"), spcmap_file.as_bytes())
                    .map_err(|e| CowError::io("write postgres tablespace_map", e))?;
            }
            wal_coordinate = Some(stop_lsn);
            backup_label_written = true;
        }

        Ok(QuiesceReceipt {
            method: session.method,
            executed_live: session.executed_live,
            wal_coordinate,
            backup_label_written,
        })
    }

    async fn abort(&self, mut session: QuiesceSession, timeout_ms: u64) {
        if let Some(client) = session.pg_client.take() {
            let timeout = Duration::from_millis(timeout_ms.max(1_000));
            let _ = tokio::time::timeout(
                timeout,
                client.query_one("SELECT lsn::text FROM pg_backup_stop(false)", &[]),
            )
            .await;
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

        let config_path = branch_paths.config_dir.join("backwrite.postgresql.conf");
        fs::write(
            &config_path,
            render_postgres_conf(&branch_paths, branch_cfg),
        )
        .map_err(|e| CowError::io(format!("write {}", config_path.display()), e))?;

        // Rewrite `include_if_exists` inside cloned `postgresql.conf` so the branch
        // loads its own port and socket directory instead of `main`'s.
        let pg_conf = branch_data_dir.join("postgresql.conf");
        if pg_conf.exists() {
            let original = fs::read_to_string(&pg_conf)
                .map_err(|e| CowError::io(format!("read {}", pg_conf.display()), e))?;
            let filtered: Vec<&str> = original
                .lines()
                .filter(|line| {
                    let t = line.trim();
                    !t.starts_with("include_if_exists") && t != "# Backwrite lightweight profile"
                })
                .collect();
            let mut updated = filtered.join("\n");
            updated.push_str(&format!(
                "\n# Backwrite lightweight profile\ninclude_if_exists = '{}'\n",
                config_path.display()
            ));
            fs::write(&pg_conf, updated)
                .map_err(|e| CowError::io(format!("rewrite {}", pg_conf.display()), e))?;
        }

        // Strip any inherited `primary_conninfo` from `postgresql.auto.conf` so branches
        // never accidentally connect back to an upstream production primary.
        let auto_conf = branch_data_dir.join("postgresql.auto.conf");
        if auto_conf.exists() {
            let original = fs::read_to_string(&auto_conf)
                .map_err(|e| CowError::io(format!("read {}", auto_conf.display()), e))?;
            let sanitized: Vec<&str> = original
                .lines()
                .filter(|line| !line.trim_start().starts_with("primary_conninfo"))
                .collect();
            fs::write(&auto_conf, format!("{}\n", sanitized.join("\n")))
                .map_err(|e| CowError::io(format!("sanitize {}", auto_conf.display()), e))?;
        }

        let marker = branch_data_dir.join("backwrite.cow_fence.json");
        let payload = serde_json::json!({
            "quiesce": profile.quiesce,
            "branch": branch_name,
            "port": branch_cfg.port,
            "wal_replay_consistent": true,
        });
        let bytes = serde_json::to_vec_pretty(&payload)
            .map_err(|e| CowError::json("serialize cow fence marker", e))?;
        fs::write(&marker, bytes)
            .map_err(|e| CowError::io(format!("write {}", marker.display()), e))?;

        Ok(ReboundBranchPaths {
            config_path,
            run_dir: branch_paths.run_dir,
        })
    }
}

/// Writes `recovery.signal` and `recovery_target_lsn` / `recovery_target_time` into
/// a reconstructed PostgreSQL branch.
///
/// # Errors
/// Returns [`CowError::Io`] if writing recovery files fails.
pub fn configure_postgres_pitr(
    branch_data_dir: &Path,
    branch_config_path: &Path,
    target_pit: &str,
) -> CowResult<bool> {
    let trimmed = target_pit.trim();
    if trimmed.is_empty() {
        return Ok(false);
    }

    fs::write(branch_data_dir.join("recovery.signal"), b"")
        .map_err(|e| CowError::io("write postgres recovery.signal", e))?;

    let is_lsn = trimmed.contains('/')
        && trimmed
            .split('/')
            .all(|seg| !seg.is_empty() && seg.chars().all(|c| c.is_ascii_hexdigit()));
    let directive = if is_lsn {
        format!("recovery_target_lsn = '{trimmed}'")
    } else {
        let safe_time = trimmed.replace('\'', "");
        format!("recovery_target_time = '{safe_time}'")
    };

    let mut current = fs::read_to_string(branch_config_path)
        .map_err(|e| CowError::io(format!("read {}", branch_config_path.display()), e))?;
    current.push_str("\n# Backwrite Prod Reconstruct PITR target\n");
    current.push_str(&directive);
    current.push_str("\nrecovery_target_action = 'promote'\n");
    fs::write(branch_config_path, current)
        .map_err(|e| CowError::io(format!("write {}", branch_config_path.display()), e))?;
    Ok(true)
}

pub(crate) async fn cached_upgrade_tools(
    home: &Path,
    old_version: &str,
    old_exact_build: &str,
    new_version: &str,
    new_exact_build: &str,
) -> CowResult<(std::path::PathBuf, std::path::PathBuf)> {
    use bw_engine::catalog::{resolve_spec, VersionMatchMode};
    let old = resolve_spec(&format!("postgres@{old_version}"))?;
    let new = resolve_spec(&format!("postgres@{new_version}"))?;
    if old.full_version != old_exact_build || new.full_version != new_exact_build {
        return Err(CowError::Engine(bw_engine::error::EngineError::PolicyDenied {
            action: "cow_upgrade_source_identity".into(),
            reason: "upgrade tools must match the captured exact source and target builds; channel aliases cannot substitute another patch".into(),
        }));
    }
    let mut bins = Vec::new();
    for release in [old, new] {
        let cached = bw_engine::installer::require_verified_cached(home, release)?;
        let output = tokio::time::timeout(
            Duration::from_secs(10),
            tokio::process::Command::new(cached.bin_dir.join("postgres"))
                .kill_on_drop(true)
                .arg("--version")
                .output(),
        )
        .await
        .map_err(|_| CowError::QuiesceFailed {
            engine: "postgres",
            detail: "cached version probe timed out".into(),
        })?
        .map_err(|e| CowError::io("verify PostgreSQL upgrade binary", e))?;
        let banner = String::from_utf8_lossy(&output.stdout);
        if !output.status.success()
            || !release
                .version_expectation()
                .matches(&banner, VersionMatchMode::ExactBuild)
        {
            return Err(CowError::QuiesceFailed {
                engine: "postgres",
                detail: format!("cached {} version verification failed", release.spec()),
            });
        }
        bins.push(cached.bin_dir);
    }
    for tool in ["initdb", "pg_upgrade", "pg_ctl"] {
        if !bins[1].join(tool).is_file() {
            return Err(CowError::QuiesceFailed {
                engine: "postgres",
                detail: format!("target cache lacks {tool}"),
            });
        }
    }
    if !bins[0].join("pg_ctl").is_file() {
        return Err(CowError::QuiesceFailed {
            engine: "postgres",
            detail: "source cache lacks pg_ctl".into(),
        });
    }
    Ok((bins.remove(0), bins.remove(0)))
}

struct UpgradeCleanup {
    bins: [std::path::PathBuf; 2],
    data: [std::path::PathBuf; 2],
    work: Option<tempfile::TempDir>,
    _operation: Option<crate::operation::OperationLock>,
}
impl Drop for UpgradeCleanup {
    fn drop(&mut self) {
        for (bin, data) in self.bins.iter().zip(&self.data) {
            if !data.join("postmaster.pid").exists() {
                continue;
            }
            let started = std::time::Instant::now();
            if let Ok(mut child) = std::process::Command::new(bin.join("pg_ctl"))
                .arg("-D")
                .arg(data)
                .args(["-m", "immediate", "-w", "-t", "5", "stop"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
            {
                loop {
                    if matches!(child.try_wait(), Ok(Some(_))) {
                        break;
                    }
                    if started.elapsed() > Duration::from_secs(6) {
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
        if self.data.iter().any(|p| p.join("postmaster.pid").exists()) {
            if let Some(work) = self.work.take() {
                let _ = work.keep();
            }
            tracing::error!("PostgreSQL upgrade cleanup requires recovery; cluster data retained");
        }
    }
}

/// Owns the OS process group of one auxiliary native tool.
///
/// `pg_upgrade` starts short-lived postmasters of its own. Killing only the
/// direct child leaves those processes running against the staged cluster, so
/// every auxiliary tool runs in its own process group and the whole group is
/// terminated and observed before a failure is reported. Cancellation signals
/// the group from `Drop` as a last resort.
struct AuxiliaryGroup {
    pgid: u32,
    armed: bool,
}

impl AuxiliaryGroup {
    fn new(pgid: Option<u32>) -> Self {
        Self {
            pgid: pgid.unwrap_or(0),
            armed: pgid.is_some_and(|pid| pid > 1),
        }
    }
    fn disarm(&mut self) {
        self.armed = false;
    }
    #[cfg(unix)]
    fn signal(&self, signal: i32) {
        if self.pgid > 1 {
            // SAFETY: a negative pid addresses only the owned process group.
            unsafe {
                libc::kill(-(self.pgid as i32), signal);
            }
        }
    }
    fn group_exists(&self) -> bool {
        #[cfg(unix)]
        {
            if self.pgid <= 1 {
                return false;
            }
            // SAFETY: signal 0 only performs existence and permission checks.
            if unsafe { libc::kill(-(self.pgid as i32), 0) } == 0 {
                return true;
            }
            std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        }
        #[cfg(not(unix))]
        {
            false
        }
    }
    /// Terminates the owned group and confirms that it is gone. The direct
    /// child is reaped as part of the confirmation so a zombie cannot be
    /// mistaken for a surviving auxiliary process.
    async fn terminate(&mut self, child: &mut tokio::process::Child) -> CowResult<()> {
        if !self.armed {
            return Ok(());
        }
        #[cfg(unix)]
        {
            self.signal(libc::SIGTERM);
            if self.wait_deadline(child, Duration::from_secs(5)).await {
                self.armed = false;
                return Ok(());
            }
            self.signal(libc::SIGKILL);
            if self.wait_deadline(child, Duration::from_secs(2)).await {
                self.armed = false;
                return Ok(());
            }
            Err(CowError::QuiesceFailed {
                engine: "postgres",
                detail:
                    "auxiliary PostgreSQL process group did not exit; cluster data retained for recovery"
                        .into(),
            })
        }
        #[cfg(not(unix))]
        {
            let _ = child;
            self.armed = false;
            Ok(())
        }
    }

    async fn wait_deadline(&self, child: &mut tokio::process::Child, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut reaped = false;
        loop {
            if !reaped && matches!(child.try_wait(), Ok(Some(_))) {
                reaped = true;
            }
            if reaped && !self.group_exists() {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return reaped && !self.group_exists();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

impl Drop for AuxiliaryGroup {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        #[cfg(unix)]
        {
            tracing::warn!(
                pgid = self.pgid,
                "terminating orphaned auxiliary PostgreSQL process group"
            );
            self.signal(libc::SIGKILL);
        }
    }
}

/// Runs one auxiliary native tool in its own process group with a hard timeout.
async fn run_auxiliary_tool(
    mut command: tokio::process::Command,
    timeout: Duration,
    label: &'static str,
) -> CowResult<std::process::Output> {
    use std::process::Stdio;
    use tokio::io::AsyncReadExt;
    command
        .kill_on_drop(true)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    command.process_group(0);
    let mut child = command
        .spawn()
        .map_err(|e| CowError::io(format!("spawn auxiliary {label}"), e))?;
    let mut group = AuxiliaryGroup::new(child.id());
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let collect = async {
        let (status, stdout, stderr) = tokio::join!(
            child.wait(),
            async {
                let mut bytes = Vec::new();
                if let Some(pipe) = stdout.as_mut() {
                    pipe.read_to_end(&mut bytes).await?;
                }
                Ok::<_, std::io::Error>(bytes)
            },
            async {
                let mut bytes = Vec::new();
                if let Some(pipe) = stderr.as_mut() {
                    pipe.read_to_end(&mut bytes).await?;
                }
                Ok::<_, std::io::Error>(bytes)
            }
        );
        Ok::<_, std::io::Error>((status?, stdout?, stderr?))
    };
    match tokio::time::timeout(timeout, collect).await {
        Ok(Ok((status, stdout, stderr))) => {
            if group.group_exists() {
                // A tool that exits must not leave auxiliary processes behind.
                group.terminate(&mut child).await?;
                return Err(CowError::QuiesceFailed {
                    engine: "postgres",
                    detail: format!("{label} exited but left auxiliary processes; terminated"),
                });
            }
            group.disarm();
            Ok(std::process::Output {
                status,
                stdout,
                stderr,
            })
        }
        Ok(Err(error)) => {
            let _ = group.terminate(&mut child).await;
            Err(CowError::io(format!("wait for auxiliary {label}"), error))
        }
        Err(_) => {
            group.terminate(&mut child).await?;
            Err(CowError::QuiesceFailed {
                engine: "postgres",
                detail: format!("{label} timed out; auxiliary process group terminated"),
            })
        }
    }
}

pub(crate) async fn upgrade_link_locked(
    old_bin: &Path,
    new_bin: &Path,
    old_data: &Path,
    new_data: &Path,
    operation: crate::operation::OperationLock,
) -> CowResult<bool> {
    run_upgrade_link(old_bin, new_bin, old_data, new_data, Some(operation)).await
}

/// Runs cached `pg_upgrade --link` when upgrading a CoW-cloned PostgreSQL 17/18
/// cluster to a newer major version (e.g., PostgreSQL 19).
///
/// Returns `Ok(true)` if `pg_upgrade --link` executed cleanly, or `Ok(false)`
/// if either cached engine binary set is not yet installed locally.
///
/// # Errors
/// Returns [`CowError::QuiesceFailed`] if `pg_upgrade --link` executes and exits non-zero.
pub async fn try_pg_upgrade_link(
    old_bin_dir: &Path,
    new_bin_dir: &Path,
    old_data_dir: &Path,
    new_data_dir: &Path,
) -> CowResult<bool> {
    run_upgrade_link(old_bin_dir, new_bin_dir, old_data_dir, new_data_dir, None).await
}

async fn run_upgrade_link(
    old_bin_dir: &Path,
    new_bin_dir: &Path,
    old_data_dir: &Path,
    new_data_dir: &Path,
    operation: Option<crate::operation::OperationLock>,
) -> CowResult<bool> {
    let pg_upgrade = new_bin_dir.join("pg_upgrade");
    let initdb = new_bin_dir.join("initdb");
    if !pg_upgrade.exists() || !initdb.exists() || !old_bin_dir.join("postgres").exists() {
        return Ok(false);
    }
    if old_data_dir.join("postmaster.pid").exists() || new_data_dir.join("postmaster.pid").exists()
    {
        return Err(CowError::QuiesceFailed {
            engine: "postgres",
            detail: "offline clone required; postmaster.pid is present".into(),
        });
    }
    let work = tempfile::Builder::new()
        .prefix("bw-pg-upgrade-")
        .tempdir()
        .map_err(|e| CowError::io("create isolated PostgreSQL upgrade workspace", e))?;
    let old_listener = std::net::TcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| CowError::io("allocate old upgrade port", e))?;
    let new_listener = std::net::TcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| CowError::io("allocate new upgrade port", e))?;
    let old_port = old_listener
        .local_addr()
        .map_err(|e| CowError::io("read old upgrade port", e))?
        .port()
        .to_string();
    let new_port = new_listener
        .local_addr()
        .map_err(|e| CowError::io("read new upgrade port", e))?
        .port()
        .to_string();
    drop((old_listener, new_listener));
    let workspace = work.path().to_path_buf();
    let _cleanup = UpgradeCleanup {
        bins: [old_bin_dir.to_owned(), new_bin_dir.to_owned()],
        data: [old_data_dir.to_owned(), new_data_dir.to_owned()],
        work: Some(work),
        _operation: operation,
    };
    let mut init_cmd = tokio::process::Command::new(&initdb);
    init_cmd
        .current_dir(&workspace)
        .args(["-D"])
        .arg(new_data_dir)
        .args([
            "-U",
            "postgres",
            "--encoding=UTF8",
            "--locale=C",
            "--auth=trust",
        ]);
    let init_out = run_auxiliary_tool(init_cmd, Duration::from_secs(3600), "initdb").await?;
    if !init_out.status.success() {
        return Err(CowError::QuiesceFailed {
            engine: "postgres",
            detail: String::from_utf8_lossy(&init_out.stderr).into_owned(),
        });
    }
    let mut upgrade_cmd = tokio::process::Command::new(&pg_upgrade);
    upgrade_cmd
        .current_dir(&workspace)
        .arg("--socketdir")
        .arg(&workspace)
        .arg("-p")
        .arg(old_port)
        .arg("-P")
        .arg(new_port)
        .arg("--link")
        .arg("-b")
        .arg(old_bin_dir)
        .arg("-B")
        .arg(new_bin_dir)
        .arg("-d")
        .arg(old_data_dir)
        .arg("-D")
        .arg(new_data_dir)
        .arg("-U")
        .arg("postgres");
    let up_out = run_auxiliary_tool(upgrade_cmd, Duration::from_secs(3600), "pg_upgrade").await?;
    if !up_out.status.success() {
        return Err(CowError::QuiesceFailed {
            engine: "postgres",
            detail: String::from_utf8_lossy(&up_out.stderr).into_owned(),
        });
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    fn upgrade_fixture_tool(path: &Path, script: &str) {
        use std::os::unix::fs::PermissionsExt;
        fs::write(path, script).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[cfg(unix)]
    fn process_gone(pid: i32) -> bool {
        // SAFETY: signal 0 only checks process existence.
        unsafe { libc::kill(pid, 0) != 0 }
    }

    #[cfg(unix)]
    async fn wait_until_gone(pid: i32) -> bool {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if process_gone(pid) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        process_gone(pid)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn auxiliary_tool_timeout_terminates_its_whole_process_group() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("grandchild.pid");
        let tool = dir.path().join("pg_upgrade");
        upgrade_fixture_tool(
            &tool,
            &format!(
                "#!/bin/sh\nsleep 300 &\necho $! > '{}'\nwait\n",
                marker.display()
            ),
        );
        let mut command = tokio::process::Command::new(&tool);
        command.current_dir(dir.path());
        let error = run_auxiliary_tool(command, Duration::from_millis(400), "pg_upgrade")
            .await
            .expect_err("timeout must fail the auxiliary tool");
        assert!(error.to_string().contains("timed out"), "{error}");
        let pid: i32 = fs::read_to_string(&marker).unwrap().trim().parse().unwrap();
        assert!(
            wait_until_gone(pid).await,
            "auxiliary grandchild survived the timeout"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn auxiliary_tool_success_is_bounded_and_leaves_no_group() {
        let dir = tempfile::tempdir().unwrap();
        let tool = dir.path().join("initdb");
        upgrade_fixture_tool(&tool, "#!/bin/sh\necho ready\n");
        let mut command = tokio::process::Command::new(&tool);
        command.current_dir(dir.path());
        let output = run_auxiliary_tool(command, Duration::from_secs(10), "initdb")
            .await
            .unwrap();
        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stdout).contains("ready"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancelled_auxiliary_tool_kills_its_process_group() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("grandchild.pid");
        let tool = dir.path().join("pg_upgrade");
        upgrade_fixture_tool(
            &tool,
            &format!(
                "#!/bin/sh\nsleep 300 &\necho $! > '{}'\nwait\n",
                marker.display()
            ),
        );
        let mut command = tokio::process::Command::new(&tool);
        command.current_dir(dir.path());
        let task = tokio::spawn(async move {
            run_auxiliary_tool(command, Duration::from_secs(60), "pg_upgrade").await
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !marker.exists() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let pid: i32 = fs::read_to_string(&marker).unwrap().trim().parse().unwrap();
        task.abort();
        assert!(task.await.is_err());
        assert!(
            wait_until_gone(pid).await,
            "cancelled auxiliary group survived"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn upgrade_executes_in_isolation_and_missing_or_failed_tools_never_claim_success() {
        let home = tempfile::tempdir().unwrap();
        let old = home.path().join("old");
        let new = home.path().join("new");
        let old_data = home.path().join("old-data");
        let new_data = home.path().join("new-data");
        for dir in [&old, &new, &old_data, &new_data] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(old_data.join("keep"), b"old data").unwrap();
        assert!(!try_pg_upgrade_link(&old, &new, &old_data, &new_data)
            .await
            .unwrap());
        upgrade_fixture_tool(&old.join("postgres"), "#!/bin/sh\nexit 0\n");
        upgrade_fixture_tool(&new.join("initdb"), "#!/bin/sh\nexit 9\n");
        upgrade_fixture_tool(&new.join("pg_upgrade"), "#!/bin/sh\nexit 0\n");
        assert!(try_pg_upgrade_link(&old, &new, &old_data, &new_data)
            .await
            .is_err());
        upgrade_fixture_tool(&new.join("initdb"), "#!/bin/sh\nexit 0\n");
        upgrade_fixture_tool(
            &new.join("pg_upgrade"),
            "#!/bin/sh\n[ \"$PWD\" != / ] || exit 5\nexit 0\n",
        );
        assert!(try_pg_upgrade_link(&old, &new, &old_data, &new_data)
            .await
            .unwrap());
        assert_eq!(fs::read(old_data.join("keep")).unwrap(), b"old data");
        fs::write(old_data.join("postmaster.pid"), b"unverified").unwrap();
        assert!(try_pg_upgrade_link(&old, &new, &old_data, &new_data)
            .await
            .is_err());
    }

    #[test]
    fn postgres_sanitize_and_pitr_strip_primary_conninfo_and_write_recovery_signal() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = InstancePaths::for_instance(tmp.path(), "pgtest");
        let data_dir = paths.branches_dir.join("feat__pitr");
        fs::create_dir_all(&data_dir).expect("mkdir");
        fs::write(data_dir.join("postmaster.pid"), "9999\n").expect("pid");
        fs::write(
            data_dir.join("postgresql.auto.conf"),
            "primary_conninfo = 'host=prod'\nmax_connections = '25'\n",
        )
        .expect("auto conf");
        fs::write(
            data_dir.join("postgresql.conf"),
            "# Backwrite lightweight profile\ninclude_if_exists = '/old/path'\n",
        )
        .expect("pg conf");

        let cfg = InstanceConfig::new(
            "pgtest".into(),
            EngineKind::Postgres,
            "19".into(),
            "19.1".into(),
            Some(5510),
        );
        let drv = PostgresQuiesceDriver;
        let rebound = drv
            .sanitize_and_rebind(&paths, "feat/pitr", &data_dir, &cfg)
            .expect("sanitize");
        assert!(!data_dir.join("postmaster.pid").exists());
        assert!(!fs::read_to_string(data_dir.join("postgresql.auto.conf"))
            .expect("auto")
            .contains("primary_conninfo"));
        assert!(
            configure_postgres_pitr(&data_dir, &rebound.config_path, "0/16B3748").expect("pitr")
        );
        assert!(data_dir.join("recovery.signal").exists());
        assert!(fs::read_to_string(&rebound.config_path)
            .expect("conf")
            .contains("recovery_target_lsn = '0/16B3748'"));
    }
}

#[cfg(test)]
mod exact_upgrade_identity_tests {
    #[tokio::test]
    async fn channel_alias_cannot_replace_a_captured_patch() {
        let home = tempfile::tempdir().unwrap();
        let releases = bw_engine::catalog::list_catalog()
            .iter()
            .filter(|r| r.engine == bw_engine::catalog::EngineKind::Postgres)
            .collect::<Vec<_>>();
        let old = &releases[1];
        let new = &releases[0];
        for (old_exact, new_exact) in [
            ("unrecorded.patch", new.full_version),
            (old.full_version, "unrecorded.patch"),
        ] {
            let err = super::cached_upgrade_tools(
                home.path(),
                old.version,
                old_exact,
                new.version,
                new_exact,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(err, crate::CowError::Engine(bw_engine::error::EngineError::PolicyDenied { ref action, .. }) if action == "cow_upgrade_source_identity")
            );
            assert!(!home.path().join("engines").exists());
        }
    }
}
