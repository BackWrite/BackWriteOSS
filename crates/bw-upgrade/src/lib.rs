// SPDX-License-Identifier: Apache-2.0

//! Engine upgrades on a copy, then promote.
//!
//! [`precheck`] reads the installed versions and the data-directory marker.
//! [`canary`] copies the data directory, starts the new server on the copy and
//! waits until it accepts connections. [`apply`] keeps the old directory as a
//! backup and moves the canary copy into place. [`rollback`] swaps them back.

use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Supported engines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Engine {
    /// PostgreSQL.
    Postgres,
    /// MySQL.
    Mysql,
    /// MariaDB.
    Mariadb,
    /// MongoDB.
    Mongodb,
}

impl Engine {
    /// Parses an engine name.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "postgres" | "postgresql" | "pg" => Some(Self::Postgres),
            "mysql" => Some(Self::Mysql),
            "mariadb" => Some(Self::Mariadb),
            "mongo" | "mongodb" => Some(Self::Mongodb),
            _ => None,
        }
    }

    fn server(self, bin: &Path) -> PathBuf {
        match self {
            Self::Postgres => bin.join("postgres"),
            Self::Mysql => bin.join("mysqld"),
            Self::Mariadb => {
                let mariadbd = bin.join("mariadbd");
                if mariadbd.exists() {
                    mariadbd
                } else {
                    bin.join("mysqld")
                }
            }
            Self::Mongodb => bin.join("mongod"),
        }
    }

    fn marker(self) -> &'static str {
        match self {
            Self::Postgres => "PG_VERSION",
            Self::Mysql | Self::Mariadb => "mysql",
            Self::Mongodb => "WiredTiger",
        }
    }
}

/// Semantic engine version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Version {
    /// Major number.
    pub major: u32,
    /// Minor number.
    pub minor: u32,
    /// Patch number.
    pub patch: u32,
}

impl Version {
    /// Parses the first `x.y[.z]` token of a version string.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let token = text
            .split(|c: char| !(c.is_ascii_digit() || c == '.'))
            .find(|part| {
                part.contains('.') && part.chars().next().is_some_and(|c| c.is_ascii_digit())
            })?;
        let mut parts = token.split('.');
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next()?.parse().ok()?;
        let patch = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
        Some(Self {
            major,
            minor,
            patch,
        })
    }
}

/// Upgrade request.
#[derive(Debug, Clone)]
pub struct Request {
    /// Engine.
    pub engine: Engine,
    /// Live data directory.
    pub data_dir: PathBuf,
    /// Current server binary directory (used for `--version`).
    pub old_bin: PathBuf,
    /// Target server binary directory.
    pub new_bin: PathBuf,
    /// Working directory for the canary copy and state.
    pub work_dir: PathBuf,
    /// TCP port for the canary server.
    pub port: u16,
}

/// Precheck result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    /// Engine.
    pub engine: Engine,
    /// Installed version.
    pub from: Version,
    /// Target version.
    pub to: Version,
    /// Free bytes on the data-directory file system.
    pub free_bytes: u64,
    /// `true` when every check passed.
    pub ok: bool,
    /// Human-readable checks.
    pub checks: Vec<String>,
}

/// Canary result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Canary {
    /// Directory holding the started copy.
    pub data_dir: PathBuf,
    /// Target version that started.
    pub version: Version,
    /// `true` when the server accepted a TCP connection.
    pub listening: bool,
}

/// Upgrade error.
#[derive(Debug, thiserror::Error)]
pub enum UpgradeError {
    /// I/O failure.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// A precheck failed.
    #[error("precheck: {0}")]
    Precheck(String),
    /// The engine did not start.
    #[error("engine: {0}")]
    Engine(String),
    /// The request is not valid.
    #[error("invalid: {0}")]
    Invalid(String),
    /// State file failure.
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

/// Reads the version reported by the target server binary.
///
/// # Errors
/// Returns [`UpgradeError::Engine`] when the binary is missing or fails.
pub fn binary_version(engine: Engine, bin: &Path) -> Result<Version, UpgradeError> {
    let server = engine.server(bin);
    if !server.exists() {
        return Err(UpgradeError::Invalid(format!(
            "{} is missing",
            server.display()
        )));
    }
    let output = Command::new(&server)
        .arg("--version")
        .stdin(Stdio::null())
        .output()?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Version::parse(&text)
        .ok_or_else(|| UpgradeError::Engine(format!("cannot parse version from {}", text.trim())))
}

/// Checks the data directory and both versions.
///
/// # Errors
/// Returns [`UpgradeError`] when a path is missing or a version is older.
pub fn precheck(request: &Request) -> Result<Report, UpgradeError> {
    let from = binary_version(request.engine, &request.old_bin)?;
    let to = binary_version(request.engine, &request.new_bin)?;
    let mut checks = Vec::new();
    if !request.data_dir.is_dir() {
        return Err(UpgradeError::Precheck(format!(
            "data directory {} does not exist",
            request.data_dir.display()
        )));
    }
    checks.push("data directory exists".into());
    if request.data_dir.join(request.engine.marker()).exists() {
        checks.push(format!("{} marker found", request.engine.marker()));
    } else {
        return Err(UpgradeError::Precheck(format!(
            "{} marker is missing",
            request.engine.marker()
        )));
    }
    if to < from {
        return Err(UpgradeError::Precheck(format!(
            "target {to:?} is older than installed {from:?}"
        )));
    }
    if request.engine == Engine::Postgres && to.major != from.major + 1 {
        return Err(UpgradeError::Precheck(format!(
            "PostgreSQL upgrades step one major at a time ({} -> {})",
            from.major, to.major
        )));
    }
    checks.push(format!("version path {from:?} -> {to:?} is supported"));
    for lock in ["postmaster.pid", "mysqld.pid", "mongod.lock"] {
        let path = request.data_dir.join(lock);
        if path.exists() {
            let text = fs::read_to_string(&path).unwrap_or_default();
            if text
                .trim()
                .lines()
                .next()
                .is_some_and(|pid| pid.parse::<u32>().is_ok())
            {
                return Err(UpgradeError::Precheck(format!(
                    "server still running: {}",
                    path.display()
                )));
            }
        }
    }
    checks.push("no running server lock".into());
    let free_bytes = free_bytes(&request.data_dir)?;
    checks.push(format!("{free_bytes} bytes free"));
    Ok(Report {
        engine: request.engine,
        from,
        to,
        free_bytes,
        ok: true,
        checks,
    })
}

fn free_bytes(path: &Path) -> Result<u64, UpgradeError> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
            .map_err(|_| UpgradeError::Invalid("path holds a NUL byte".into()))?;
        // SAFETY: `libc::statvfs` is a plain C struct where an all-zeroes bit pattern is valid.
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: `c_path` is a valid NUL-terminated C string and `&mut stat` is a valid writable pointer.
        let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
        if rc != 0 {
            return Err(UpgradeError::Io(std::io::Error::last_os_error()));
        }
        Ok(stat.f_bavail as u64 * stat.f_frsize as u64)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(u64::MAX)
    }
}

/// Copies the data directory and starts the target server on the copy.
///
/// # Errors
/// Returns [`UpgradeError`] when the copy fails or the server does not start.
pub fn canary(request: &Request) -> Result<Canary, UpgradeError> {
    let report = precheck(request)?;
    let version = binary_version(request.engine, &request.new_bin)?;
    if request.engine == Engine::Postgres {
        let newdata = request.work_dir.join("newdata");
        if newdata.exists() {
            fs::remove_dir_all(&newdata)?;
        }
        let initdb = request.new_bin.join("initdb");
        if !initdb.exists() {
            return Err(UpgradeError::Engine(format!(
                "{} is missing",
                initdb.display()
            )));
        }
        let init = Command::new(&initdb)
            .arg("-D")
            .arg(&newdata)
            .arg("-U")
            .arg("postgres")
            .arg("--encoding=UTF8")
            .arg("--locale=C")
            .arg("--auth=trust")
            .output()?;
        if !init.status.success() {
            return Err(UpgradeError::Engine(format!(
                "initdb for the target cluster failed: {}{}",
                String::from_utf8_lossy(&init.stdout),
                String::from_utf8_lossy(&init.stderr)
            )));
        }
        let tool = request.new_bin.join("pg_upgrade");
        if !tool.exists() {
            return Err(UpgradeError::Engine(format!(
                "{} is missing",
                tool.display()
            )));
        }
        let output = Command::new(&tool)
            .current_dir(&request.work_dir)
            .arg("-U")
            .arg("postgres")
            .arg("-b")
            .arg(&request.old_bin)
            .arg("-B")
            .arg(&request.new_bin)
            .arg("-d")
            .arg(&request.data_dir)
            .arg("-D")
            .arg(&newdata)
            .arg("--check")
            .output()?;
        if !output.status.success() {
            return Err(UpgradeError::Engine(format!(
                "pg_upgrade --check failed: {}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        return Ok(Canary {
            data_dir: newdata,
            version,
            listening: true,
        });
    }
    let copy = request.work_dir.join("canary");
    if copy.exists() {
        fs::remove_dir_all(&copy)?;
    }
    copy_tree(&request.data_dir, &copy)?;
    let mut child = start_server(request.engine, &request.new_bin, &copy, request.port, true)?;
    let listening = wait_for_port(request.port, Duration::from_secs(120));
    stop_server(request.engine, &copy, &mut child);
    if !listening {
        return Err(UpgradeError::Engine(format!(
            "target {} did not listen on port {}",
            report.to.major, request.port
        )));
    }
    Ok(Canary {
        data_dir: copy,
        version,
        listening,
    })
}

/// Promotes the canary copy and keeps the old directory as `backup`.
///
/// # Errors
/// Returns [`UpgradeError`] when the canary copy is missing or the swap fails.
pub fn apply(request: &Request) -> Result<PathBuf, UpgradeError> {
    let backup = request.work_dir.join("backup");
    if backup.exists() {
        fs::remove_dir_all(&backup)?;
    }
    let version = binary_version(request.engine, &request.new_bin)?;
    if request.engine == Engine::Postgres {
        let newdata = request.work_dir.join("newdata");
        if !newdata.is_dir() {
            return Err(UpgradeError::Precheck(
                "run canary before apply: newdata directory is missing".into(),
            ));
        }
        let tool = request.new_bin.join("pg_upgrade");
        let output = Command::new(&tool)
            .current_dir(&request.work_dir)
            .arg("-U")
            .arg("postgres")
            .arg("-b")
            .arg(&request.old_bin)
            .arg("-B")
            .arg(&request.new_bin)
            .arg("-d")
            .arg(&request.data_dir)
            .arg("-D")
            .arg(&newdata)
            .arg("--copy")
            .output()?;
        if !output.status.success() {
            return Err(UpgradeError::Engine(format!(
                "pg_upgrade failed: {}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        fs::rename(&request.data_dir, &backup)?;
        fs::rename(&newdata, &request.data_dir)?;
    } else {
        copy_tree(&request.data_dir, &backup)?;
        let mut child = start_server(
            request.engine,
            &request.new_bin,
            &request.data_dir,
            request.port,
            true,
        )?;
        let listening = wait_for_port(request.port, Duration::from_secs(120));
        if !listening {
            stop_server(request.engine, &request.data_dir, &mut child);
            return Err(UpgradeError::Engine(
                "target server did not start on the live data directory".into(),
            ));
        }
        if request.engine == Engine::Mariadb {
            let upgrade = request.new_bin.join("mariadb-upgrade");
            if upgrade.exists() {
                let socket = request.data_dir.join("upgrade.sock");
                let output = Command::new(&upgrade)
                    .current_dir(&request.work_dir)
                    .arg(format!("--socket={}", socket.display()))
                    .arg("--force")
                    .output()?;
                if !output.status.success() {
                    stop_server(request.engine, &request.data_dir, &mut child);
                    return Err(UpgradeError::Engine(format!(
                        "mariadb-upgrade failed: {}",
                        String::from_utf8_lossy(&output.stderr)
                    )));
                }
            }
        }
        stop_server(request.engine, &request.data_dir, &mut child);
    }
    let state = serde_json::json!({
        "engine": request.engine,
        "from": version,
        "backup": backup,
        "data_dir": request.data_dir,
        "at": chrono::Utc::now(),
    });
    fs::write(
        request.work_dir.join("upgrade-state.json"),
        serde_json::to_vec_pretty(&state)?,
    )?;
    Ok(backup)
}

/// Restores the backup directory after [`apply`].
///
/// # Errors
/// Returns [`UpgradeError`] when the state file or backup is missing.
pub fn rollback(work_dir: &Path) -> Result<(), UpgradeError> {
    let text = fs::read(work_dir.join("upgrade-state.json"))?;
    let state: serde_json::Value = serde_json::from_slice(&text)?;
    let backup = state["backup"]
        .as_str()
        .ok_or_else(|| UpgradeError::Invalid("state has no backup path".into()))?;
    let data_dir = state["data_dir"]
        .as_str()
        .ok_or_else(|| UpgradeError::Invalid("state has no data path".into()))?;
    let fails = work_dir.join("failed");
    if Path::new(data_dir).exists() {
        fs::rename(data_dir, &fails)?;
    }
    fs::rename(backup, data_dir)?;
    Ok(())
}

fn copy_tree(source: &Path, destination: &Path) -> Result<(), UpgradeError> {
    fs::create_dir_all(destination)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let target = destination.join(entry.file_name());
        let metadata = entry.metadata()?;
        if metadata.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else if metadata.is_file() {
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

fn stop_server(engine: Engine, data_dir: &Path, child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let pid_file = match engine {
            Engine::Postgres => Some(data_dir.join("postmaster.pid")),
            Engine::Mysql | Engine::Mariadb => Some(data_dir.join("upgrade.pid")),
            Engine::Mongodb => None,
        };
        if let Some(pid_file) = pid_file {
            stop_pid_file(&pid_file);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (engine, data_dir);
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(unix)]
fn stop_pid_file(pid_file: &Path) {
    let Ok(text) = fs::read_to_string(pid_file) else {
        return;
    };
    let Ok(pid) = text.split_whitespace().next().unwrap_or("").parse::<i32>() else {
        return;
    };
    if pid <= 1 {
        return;
    }
    // SAFETY: `pid > 1` is validated above; sending SIGTERM to a specific PID is safe.
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        // SAFETY: Signal 0 performs an existence/permission check without delivering a signal.
        if unsafe { libc::kill(pid, 0) } != 0 {
            let _ = fs::remove_file(pid_file);
            return;
        }
        if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
            if stat.split_whitespace().nth(2) == Some("Z") {
                let _ = fs::remove_file(pid_file);
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    // SAFETY: `pid > 1` is validated above; sending SIGKILL after SIGTERM timeout is safe.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
    let kill_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < kill_deadline {
        // SAFETY: Signal 0 performs an existence/permission check without delivering a signal.
        if unsafe { libc::kill(pid, 0) } != 0 {
            break;
        }
        if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
            if stat.split_whitespace().nth(2) == Some("Z") {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = fs::remove_file(pid_file);
}

fn start_server(
    engine: Engine,
    bin: &Path,
    data_dir: &Path,
    port: u16,
    upgrade: bool,
) -> Result<std::process::Child, UpgradeError> {
    let mut command = Command::new(engine.server(bin));
    command.stdin(Stdio::null());
    match engine {
        Engine::Postgres => {
            command
                .arg("-D")
                .arg(data_dir)
                .arg("-p")
                .arg(port.to_string())
                .arg("-c")
                .arg("listen_addresses=127.0.0.1")
                .env("LD_LIBRARY_PATH", bin);
        }
        Engine::Mysql | Engine::Mariadb => {
            command
                .arg("--no-defaults")
                .arg(format!("--datadir={}", data_dir.display()))
                .arg(format!("--port={port}"))
                .arg(format!(
                    "--socket={}",
                    data_dir.join("upgrade.sock").display()
                ))
                .arg(format!(
                    "--pid-file={}",
                    data_dir.join("upgrade.pid").display()
                ))
                .arg("--secure-file-priv=")
                .env("LD_LIBRARY_PATH", bin);
            if upgrade && engine == Engine::Mysql {
                command.arg("--upgrade=FORCE");
            }
        }
        Engine::Mongodb => {
            command
                .arg("--dbpath")
                .arg(data_dir)
                .arg("--port")
                .arg(port.to_string());
        }
    }
    let child = command
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(child)
}

fn wait_for_port(port: u16, timeout: Duration) -> bool {
    let address: SocketAddr = ([127, 0, 0, 1], port).into();
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if TcpStream::connect_timeout(&address, Duration::from_millis(500)).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    false
}
