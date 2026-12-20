// SPDX-License-Identifier: Apache-2.0

//! Real point-in-time execution for server engines.
//!
//! [`execute`] starts the engine on a restored copy of the source data
//! directory, replays the engine's own log to the requested coordinate, waits
//! for the engine to serve reads, runs an optional verification query, and
//! stops the engine again. A restore only succeeds when the engine itself
//! reports the recovered state; writing settings files is not enough.

use crate::error::{CowError, CowResult};
use crate::pitr::PitrTarget;
use bw_engine::catalog::EngineKind;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

/// Where the recovery binaries and logs live for one restore.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PitrRuntime {
    /// Directory holding `postgres`, `mysqld`/`mariadbd`, `mongod` and their clients.
    pub bin_dir: PathBuf,
    /// WAL archive (PostgreSQL) or binary-log directory (MySQL/MariaDB).
    #[serde(default)]
    pub archive_dir: Option<PathBuf>,
    /// `mongodump --oplog` output directory for MongoDB.
    #[serde(default)]
    pub dump_dir: Option<PathBuf>,
    /// SQL or JavaScript run against the recovered engine; its first value is reported.
    #[serde(default)]
    pub verify_sql: Option<String>,
    /// Database the verification query runs in (PostgreSQL).
    #[serde(default)]
    pub verify_database: Option<String>,
}

/// Result of one real recovery run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PitrExecution {
    /// Engine that ran the recovery.
    pub engine: EngineKind,
    /// Local port the recovered engine served on.
    pub port: u16,
    /// `true` when the engine finished recovery and left recovery mode.
    pub promoted: bool,
    /// First column of `verify_sql`, when a verification query was given.
    pub verify_value: Option<String>,
    /// Last lines of the engine log, for a failed run.
    pub log_tail: String,
    /// Wall-clock duration of the run in milliseconds.
    pub elapsed_ms: u64,
}

struct RunningEngine {
    pid: u32,
}

impl RunningEngine {
    fn stop(&self) {
        #[cfg(unix)]
        {
            // SAFETY: the pid belongs to the engine process this run started.
            unsafe {
                libc::kill(self.pid as i32, libc::SIGTERM);
            }
        }
    }
}

fn io_err(context: &str, error: impl std::fmt::Display) -> CowError {
    CowError::InvalidConfig(format!("{context}: {error}"))
}

fn bin(runtime: &PitrRuntime, name: &str) -> CowResult<PathBuf> {
    let path = runtime.bin_dir.join(name);
    if !path.is_file() {
        return Err(CowError::InvalidConfig(format!(
            "recovery binary {name} is missing from {}",
            runtime.bin_dir.display()
        )));
    }
    Ok(path)
}

fn tail(path: &Path, lines: usize) -> String {
    let text = fs::read_to_string(path).unwrap_or_default();
    let all: Vec<&str> = text.lines().collect();
    all[all.len().saturating_sub(lines)..].join("\n")
}

async fn port_open(port: u16) -> bool {
    matches!(
        tokio::time::timeout(
            Duration::from_millis(250),
            TcpStream::connect(("127.0.0.1", port))
        )
        .await,
        Ok(Ok(_))
    )
}

fn free_port() -> CowResult<u16> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| io_err("allocate recovery port", e))?;
    listener
        .local_addr()
        .map(|a| a.port())
        .map_err(|e| io_err("read recovery port", e))
}

async fn terminate(engine: &RunningEngine, data_dir: &Path, timeout: Duration) {
    let pid = engine.pid;
    engine.stop();
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !data_dir.join("postmaster.pid").exists() && !data_dir.join("mysqld.pid").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    #[cfg(unix)]
    {
        // SAFETY: signal 0 only checks that the started process still exists.
        if unsafe { libc::kill(pid as i32, 0) } == 0 {
            // SAFETY: the pid belongs to the engine process this run started.
            unsafe {
                libc::kill(pid as i32, libc::SIGKILL);
            }
        }
    }
}

async fn spawn_engine(
    program: &Path,
    args: &[String],
    log_path: &Path,
) -> CowResult<RunningEngine> {
    let log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .map_err(|e| io_err("open recovery log", e))?;
    let err = log
        .try_clone()
        .map_err(|e| io_err("clone recovery log", e))?;
    let child = tokio::process::Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(err))
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| io_err(&format!("spawn {}", program.display()), e))?;
    let pid = child
        .id()
        .ok_or_else(|| CowError::InvalidConfig("recovered engine has no process id".into()))?;
    tokio::spawn(async move {
        let mut child = child;
        let _ = child.wait().await;
    });
    Ok(RunningEngine { pid })
}

/// Runs one real recovery and returns what the recovered engine reported.
///
/// # Errors
/// Returns [`CowError::InvalidConfig`] when the binaries, logs or verify query
/// are missing, and [`CowError::Io`] when the engine cannot be started.
pub async fn execute(
    target: &PitrTarget,
    runtime: &PitrRuntime,
    data_dir: &Path,
    port: Option<u16>,
) -> CowResult<PitrExecution> {
    let started = Instant::now();
    let port = port.unwrap_or(free_port()?);
    let log_dir = data_dir.parent().unwrap_or(data_dir).to_path_buf();
    let log_path = log_dir.join(format!("pitr-{}.log", target.engine.as_str()));
    let _ = fs::remove_file(&log_path);
    match target.engine {
        EngineKind::Postgres => {
            run_postgres(target, runtime, data_dir, port, &log_path, started).await
        }
        EngineKind::Mysql | EngineKind::Mariadb => {
            run_mysql(target, runtime, data_dir, port, &log_path, started).await
        }
        EngineKind::Mongodb => run_mongo(target, runtime, data_dir, port, &log_path, started).await,
        other => Err(CowError::InvalidConfig(format!(
            "{} has no live recovery runner",
            other.as_str()
        ))),
    }
}

async fn run_postgres(
    target: &PitrTarget,
    runtime: &PitrRuntime,
    data_dir: &Path,
    port: u16,
    log_path: &Path,
    started: Instant,
) -> CowResult<PitrExecution> {
    let archive = runtime.archive_dir.as_ref().ok_or_else(|| {
        CowError::InvalidConfig("PostgreSQL recovery needs an archive_dir".into())
    })?;
    let conf = target.postgres_recovery_conf_from(archive)?;
    let auto = data_dir.join("postgresql.auto.conf");
    let current = fs::read_to_string(&auto).unwrap_or_default();
    let filtered: Vec<&str> = current
        .lines()
        .filter(|l| {
            let t = l.trim_start();
            !(t.starts_with("recovery_target")
                || t.starts_with("restore_command")
                || t.starts_with("port ="))
        })
        .collect();
    let mut body = filtered.join("\n");
    body.push('\n');
    body.push_str(&conf);
    body.push_str(&format!("port = {port}\nlisten_addresses = '127.0.0.1'\n"));
    fs::write(&auto, body).map_err(|e| io_err("write postgresql.auto.conf", e))?;
    fs::write(data_dir.join("recovery.signal"), b"")
        .map_err(|e| io_err("write recovery.signal", e))?;

    let run_dir = data_dir.join("bw-pitr-run");
    fs::create_dir_all(&run_dir).map_err(|e| io_err("create recovery run dir", e))?;
    let engine = spawn_engine(
        &bin(runtime, "postgres")?,
        &[
            "-D".into(),
            data_dir.display().to_string(),
            "-p".into(),
            port.to_string(),
            "-k".into(),
            run_dir.display().to_string(),
        ],
        log_path,
    )
    .await?;

    let deadline = Instant::now() + Duration::from_secs(180);
    while Instant::now() < deadline {
        let database = runtime.verify_database.as_deref().unwrap_or("postgres");
        let conn =
            format!("host=127.0.0.1 port={port} user=postgres dbname={database} connect_timeout=2");
        if let Ok(Ok((client, connection))) = tokio::time::timeout(
            Duration::from_secs(3),
            tokio_postgres::connect(&conn, tokio_postgres::NoTls),
        )
        .await
        {
            tokio::spawn(async move {
                let _ = connection.await;
            });
            if let Ok(row) = client.query_one("SELECT pg_is_in_recovery()", &[]).await {
                let in_recovery: bool = row.get(0);
                if !in_recovery {
                    let verify_value = match runtime.verify_sql.as_deref() {
                        Some(sql) => client.simple_query(sql).await.ok().and_then(|msgs| {
                            msgs.into_iter().find_map(|m| match m {
                                tokio_postgres::SimpleQueryMessage::Row(row) => {
                                    row.get(0).map(str::to_string)
                                }
                                _ => None,
                            })
                        }),
                        None => None,
                    };
                    drop(client);
                    terminate(&engine, data_dir, Duration::from_secs(30)).await;
                    // SIGTERM was sent through the handle above; wait for the pid file.
                    wait_gone(data_dir, "postmaster.pid").await;
                    return Ok(PitrExecution {
                        engine: EngineKind::Postgres,
                        port,
                        promoted: true,
                        verify_value,
                        log_tail: tail(log_path, 15),
                        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(0),
                    });
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    terminate(&engine, data_dir, Duration::from_secs(5)).await;
    Err(CowError::InvalidConfig(format!(
        "PostgreSQL recovery did not promote within 180s. Log:\n{}",
        tail(log_path, 20)
    )))
}

async fn wait_gone(data_dir: &Path, pid_file: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline && data_dir.join(pid_file).exists() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn client_bin(runtime: &PitrRuntime, engine: EngineKind) -> CowResult<PathBuf> {
    let candidates: &[&str] = match engine {
        EngineKind::Mysql => &["mysql", "mariadb"],
        _ => &["mariadb", "mysql"],
    };
    for name in candidates {
        let path = runtime.bin_dir.join(name);
        if path.is_file() {
            return Ok(path);
        }
    }
    Err(CowError::InvalidConfig(
        "recovery needs a mysql or mariadb client in bin_dir".into(),
    ))
}

async fn run_mysql(
    target: &PitrTarget,
    runtime: &PitrRuntime,
    data_dir: &Path,
    port: u16,
    log_path: &Path,
    started: Instant,
) -> CowResult<PitrExecution> {
    let archive = runtime.archive_dir.as_ref().ok_or_else(|| {
        CowError::InvalidConfig("MySQL/MariaDB recovery needs a binlog archive_dir".into())
    })?;
    let daemon = match bin(runtime, "mariadbd") {
        Ok(path) => path,
        Err(_) => bin(runtime, "mysqld")?,
    };
    let socket = data_dir.join("bw-pitr.sock");
    let pid_file = data_dir.join("mysqld.pid");
    let engine = spawn_engine(
        &daemon,
        &[
            "--no-defaults".into(),
            format!("--datadir={}", data_dir.display()),
            format!("--port={port}"),
            "--bind-address=127.0.0.1".into(),
            format!("--socket={}", socket.display()),
            format!("--pid-file={}", pid_file.display()),
            "--skip-networking=0".into(),
            "--secure-file-priv=".into(),
            format!("--log-error={}", log_path.display()),
        ],
        log_path,
    )
    .await?;

    let client = client_bin(runtime, target.engine)?;
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut ready = false;
    while Instant::now() < deadline {
        if port_open(port).await {
            let probe = tokio::process::Command::new(&client)
                .args([
                    "-h127.0.0.1",
                    "-P",
                    &port.to_string(),
                    "-uroot",
                    "-e",
                    "SELECT 1",
                ])
                .output()
                .await;
            if matches!(probe, Ok(ref out) if out.status.success()) {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    if !ready {
        terminate(&engine, data_dir, Duration::from_secs(5)).await;
        return Err(CowError::InvalidConfig(format!(
            "{} did not start for recovery. Log:\n{}",
            target.engine.as_str(),
            tail(log_path, 20)
        )));
    }

    let binlog_tool = runtime
        .bin_dir
        .join(if target.engine == EngineKind::Mariadb {
            "mariadb-binlog"
        } else {
            "mysqlbinlog"
        });
    let logs: Vec<PathBuf> = fs::read_dir(archive)
        .map_err(|e| io_err("read binlog archive", e))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    n.starts_with("binlog.") && !n.ends_with(".index") && !n.ends_with(".idx")
                })
        })
        .collect();
    if logs.is_empty() {
        terminate(&engine, data_dir, Duration::from_secs(5)).await;
        return Err(CowError::InvalidConfig(format!(
            "no binary logs found in {}",
            archive.display()
        )));
    }
    let mut sorted = logs;
    sorted.sort();
    let mut command = tokio::process::Command::new(&binlog_tool);
    match &target.to_time {
        Some(time) => {
            command.arg(format!(
                "--stop-datetime={}",
                time.format("%Y-%m-%d %H:%M:%S")
            ));
        }
        None => {
            if let Some(gtid) = &target.to_gtid {
                command.arg(format!("--include-gtids={gtid}"));
            }
        }
    }
    command.args(&sorted);
    let replay = command
        .output()
        .await
        .map_err(|e| io_err("run binlog reader", e))?;
    if !replay.status.success() {
        terminate(&engine, data_dir, Duration::from_secs(5)).await;
        return Err(CowError::InvalidConfig(format!(
            "binlog read failed: {}",
            String::from_utf8_lossy(&replay.stderr)
        )));
    }
    let mut apply = tokio::process::Command::new(&client)
        .args(["-h127.0.0.1", "-P", &port.to_string(), "-uroot"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| io_err("start binlog apply", e))?;
    if let Some(stdin) = apply.stdin.as_mut() {
        use tokio::io::AsyncWriteExt;
        stdin
            .write_all(&replay.stdout)
            .await
            .map_err(|e| io_err("write binlog events", e))?;
    }
    drop(apply.stdin.take());
    let applied = apply
        .wait_with_output()
        .await
        .map_err(|e| io_err("apply binlog events", e))?;
    if !applied.status.success() {
        terminate(&engine, data_dir, Duration::from_secs(5)).await;
        return Err(CowError::InvalidConfig(format!(
            "binlog apply failed: {}",
            String::from_utf8_lossy(&applied.stderr)
        )));
    }

    let verify_value = match runtime.verify_sql.as_deref() {
        Some(sql) => {
            let out = tokio::process::Command::new(&client)
                .args([
                    "-h127.0.0.1",
                    "-P",
                    &port.to_string(),
                    "-uroot",
                    "-N",
                    "-B",
                    "-e",
                    sql,
                ])
                .output()
                .await
                .map_err(|e| io_err("run verify query", e))?;
            if !out.status.success() {
                terminate(&engine, data_dir, Duration::from_secs(5)).await;
                return Err(CowError::InvalidConfig(format!(
                    "verify query failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                )));
            }
            Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
        }
        None => None,
    };
    terminate(&engine, data_dir, Duration::from_secs(10)).await;
    wait_gone(data_dir, "mysqld.pid").await;
    Ok(PitrExecution {
        engine: target.engine,
        port,
        promoted: true,
        verify_value,
        log_tail: tail(log_path, 10),
        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(0),
    })
}

async fn run_mongo(
    target: &PitrTarget,
    runtime: &PitrRuntime,
    data_dir: &Path,
    port: u16,
    log_path: &Path,
    started: Instant,
) -> CowResult<PitrExecution> {
    let dump = runtime
        .dump_dir
        .as_ref()
        .ok_or_else(|| CowError::InvalidConfig("MongoDB recovery needs a dump_dir".into()))?;
    fs::create_dir_all(data_dir).map_err(|e| io_err("create mongodb data dir", e))?;
    let engine = spawn_engine(
        &bin(runtime, "mongod")?,
        &[
            format!("--dbpath={}", data_dir.display()),
            format!("--port={port}"),
            "--bind_ip=127.0.0.1".into(),
            format!("--logpath={}", log_path.display()),
            "--logappend".into(),
        ],
        log_path,
    )
    .await?;
    let deadline = Instant::now() + Duration::from_secs(90);
    while Instant::now() < deadline && !port_open(port).await {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    if !port_open(port).await {
        terminate(&engine, data_dir, Duration::from_secs(5)).await;
        return Err(CowError::InvalidConfig(format!(
            "mongod did not start. Log:\n{}",
            tail(log_path, 20)
        )));
    }
    let uri = format!("mongodb://127.0.0.1:{port}/?directConnection=true");
    let limit = target
        .to_oplog
        .clone()
        .or_else(|| target.to_time.map(|t| format!("{}:1", t.timestamp())));
    let mut restore = tokio::process::Command::new(&bin(runtime, "mongorestore")?);
    restore.args([format!("--uri={uri}"), "--oplogReplay".into()]);
    if let Some(limit) = limit {
        restore.arg(format!("--oplogLimit={limit}"));
    }
    restore.arg(dump);
    let out = restore
        .output()
        .await
        .map_err(|e| io_err("run mongorestore", e))?;
    if !out.status.success() {
        terminate(&engine, data_dir, Duration::from_secs(5)).await;
        return Err(CowError::InvalidConfig(format!(
            "mongorestore --oplogReplay failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    let verify_value = match runtime.verify_sql.as_deref() {
        Some(js) => {
            let out = tokio::process::Command::new(&bin(runtime, "mongosh")?)
                .args(["--quiet", &uri, "--eval", js])
                .output()
                .await
                .map_err(|e| io_err("run mongosh verify", e))?;
            if !out.status.success() {
                terminate(&engine, data_dir, Duration::from_secs(5)).await;
                return Err(CowError::InvalidConfig(format!(
                    "mongosh verify failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                )));
            }
            Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
        }
        None => None,
    };
    terminate(&engine, data_dir, Duration::from_secs(10)).await;
    Ok(PitrExecution {
        engine: EngineKind::Mongodb,
        port,
        promoted: true,
        verify_value,
        log_tail: tail(log_path, 10),
        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(0),
    })
}

/// Reads a small file completely, used by tests and diagnostics.
pub fn read_log(path: &Path) -> String {
    let mut text = String::new();
    if let Ok(mut file) = std::fs::File::open(path) {
        let _ = std::io::Read::read_to_string(&mut file, &mut text);
    }
    text
}

/// Reads until the stream ends; kept for callers that capture tool output.
pub async fn drain(mut reader: impl tokio::io::AsyncRead + Unpin) -> String {
    let mut bytes = Vec::new();
    let _ = reader.read_to_end(&mut bytes).await;
    String::from_utf8_lossy(&bytes).into_owned()
}
