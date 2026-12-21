// SPDX-License-Identifier: Apache-2.0
//! Execute initialization through the selected engine, never count unread commands as applied.
use crate::{
    catalog::EngineKind,
    drivers::{apply_runtime_env, InstanceConfig, InstancePaths},
    error::{EngineError, EngineResult},
    generators,
    installer::write_file_atomic,
};
use std::{fs, path::Path, process::Stdio, time::Duration};
use tokio::process::Command;

fn failure(detail: impl Into<String>) -> EngineError {
    EngineError::ProcessFailure {
        context: "engine initialization".into(),
        detail: detail.into(),
    }
}
async fn execute(mut command: Command) -> EngineResult<()> {
    command.kill_on_drop(true).stdout(Stdio::null());
    let output = tokio::time::timeout(Duration::from_secs(60), command.output())
        .await
        .map_err(|_| {
            failure(
                "cached initialization client timed out; use idempotent scripts before retrying",
            )
        })?
        .map_err(|e| EngineError::io("execute cached initialization client", e))?;
    if !output.status.success() {
        return Err(failure(format!(
            "cached initialization client failed ({})",
            output.status
        )));
    }
    Ok(())
}
fn cached(bin_dir: &Path, names: &[&str]) -> EngineResult<std::path::PathBuf> {
    names
        .iter()
        .map(|name| crate::drivers::resolve_cached_binary(bin_dir, name))
        .find(|p| p.is_file())
        .ok_or_else(|| {
            failure(format!(
                "required cached initialization client is missing: {}",
                names.join(" or ")
            ))
        })
}
pub(crate) async fn apply(
    paths: &InstancePaths,
    bin_dir: &Path,
    cfg: &InstanceConfig,
) -> EngineResult<usize> {
    let marker = paths.config_dir.join(".init-applied");
    if marker.is_file() {
        return Ok(0);
    }
    if marker.exists() {
        return Err(failure("initialization marker is not a regular file"));
    }
    if cfg.extensions.is_empty() && cfg.init_scripts.is_empty() {
        return Ok(0);
    }
    if cfg.extensions.iter().any(|raw| {
        let ext = raw.trim();
        ext.is_empty()
            || !ext
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    }) {
        return Err(failure("invalid extension identifier"));
    }
    if !cfg.extensions.is_empty()
        && !matches!(cfg.engine, EngineKind::Postgres | EngineKind::Duckdb)
    {
        return Err(failure(
            "extension activation is supported only for PostgreSQL and DuckDB",
        ));
    }
    // Preflight every script before executing any command.
    for script in &cfg.init_scripts {
        fs::File::open(script).map_err(|e| EngineError::io("open initialization script", e))?;
    }
    let extensions = generators::render_extensions_sql(cfg.engine, &cfg.extensions);
    if !extensions.is_empty() {
        write_file_atomic(
            &paths.config_dir.join("extensions.sql"),
            extensions.as_bytes(),
        )?;
    }
    if cfg.engine == EngineKind::Sqlite {
        let mut conn = rusqlite::Connection::open(paths.main_data_dir.join("main.sqlite"))
            .map_err(|e| failure(e.to_string()))?;
        let tx = conn.transaction().map_err(|e| failure(e.to_string()))?;
        for script in &cfg.init_scripts {
            let sql = fs::read_to_string(script)
                .map_err(|e| EngineError::io("read initialization SQL", e))?;
            bw_ast::attach::check_read_only_attach(bw_ast::attach::AttachEngine::Sqlite, &sql)
                .map_err(|e| failure(e.to_string()))?;
            tx.execute_batch(&sql).map_err(|e| failure(e.to_string()))?;
        }
        tx.commit().map_err(|e| failure(e.to_string()))?;
    } else if cfg.engine == EngineKind::Postgres {
        let mut command = Command::new(cached(bin_dir, &["psql"])?);
        command.args([
            "-X",
            "-w",
            "-h",
            "127.0.0.1",
            "-p",
            &cfg.port.to_string(),
            "-U",
            "postgres",
            "-d",
            "postgres",
            "-v",
            "ON_ERROR_STOP=1",
            "--single-transaction",
        ]);
        if !extensions.is_empty() {
            command.arg("-c").arg(&extensions);
        }
        for script in &cfg.init_scripts {
            command.arg("-f").arg(script);
        }
        apply_runtime_env(&mut command, bin_dir);
        execute(command).await?;
    } else {
        let mut scripts = Vec::new();
        if !extensions.is_empty() {
            let file = paths.config_dir.join("extensions.sql");
            write_file_atomic(&file, extensions.as_bytes())?;
            scripts.push(file);
        }
        scripts.extend(cfg.init_scripts.iter().cloned());
        for script in scripts {
            if cfg.init_scripts.contains(&script) {
                let sql = fs::read_to_string(&script)
                    .map_err(|e| EngineError::io("read initialization SQL", e))?;
                let attach_engine = match cfg.engine {
                    EngineKind::Duckdb => Some(bw_ast::attach::AttachEngine::Duckdb),
                    EngineKind::Sqlite => Some(bw_ast::attach::AttachEngine::Sqlite),
                    _ => None,
                };
                if let Some(engine) = attach_engine {
                    bw_ast::attach::check_read_only_attach(engine, &sql)
                        .map_err(|e| failure(e.to_string()))?;
                }
            }
            let mut command = match cfg.engine {
                EngineKind::Duckdb => {
                    let mut c = Command::new(cached(bin_dir, &["duckdb"])?);
                    c.arg(paths.main_data_dir.join("main.duckdb")).arg("-bail");
                    c
                }
                EngineKind::Mysql | EngineKind::Mariadb => {
                    let names = if cfg.engine == EngineKind::Mariadb {
                        &["mariadb", "mysql"][..]
                    } else {
                        &["mysql"][..]
                    };
                    let mut c = Command::new(cached(bin_dir, names)?);
                    c.args([
                        "--no-defaults",
                        "--protocol=TCP",
                        "--host=127.0.0.1",
                        "--user=root",
                        "--batch",
                    ])
                    .arg(format!("--port={}", cfg.port))
                    .arg(format!("--database={}", cfg.name));
                    c
                }
                EngineKind::Mongodb => {
                    let mut c = Command::new(cached(bin_dir, &["mongosh"])?);
                    c.args(["--quiet", "--norc"])
                        .arg(format!(
                            "mongodb://127.0.0.1:{}/admin?directConnection=true",
                            cfg.port
                        ))
                        .arg("--file")
                        .arg(&script);
                    c
                }
                EngineKind::Clickhouse => {
                    let binary = cached(bin_dir, &["clickhouse-client", "clickhouse"])?;
                    let multicall = binary.file_name().is_some_and(|n| n == "clickhouse");
                    let mut c = Command::new(binary);
                    if multicall {
                        c.arg("client");
                    }
                    c.args([
                        "--host",
                        "127.0.0.1",
                        "--port",
                        &generators::clickhouse_tcp_port(cfg.port).to_string(),
                        "--multiquery",
                    ]);
                    c
                }
                EngineKind::Valkey => {
                    let mut c = Command::new(cached(bin_dir, &["valkey-cli", "redis-cli"])?);
                    c.args(["-h", "127.0.0.1", "-p", &cfg.port.to_string(), "--pipe"]);
                    c
                }
                _ => return Err(failure("unsupported initialization engine")),
            };
            command
                .stdin(Stdio::from(fs::File::open(&script).map_err(|e| {
                    EngineError::io("open initialization input", e)
                })?));
            apply_runtime_env(&mut command, bin_dir);
            execute(command).await?;
        }
    }
    write_file_atomic(
        &marker,
        format!("applied={}\n", cfg.init_scripts.len()).as_bytes(),
    )?;
    Ok(cfg.init_scripts.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    #[tokio::test]
    async fn failed_extension_client_never_writes_success_and_valkey_input_executes_once() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        let (paths, mut cfg) = fixture(home.path(), EngineKind::Postgres);
        let bin = home.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        let psql = bin.join("psql");
        fs::write(&psql, "#!/bin/sh\nexit 7\n").unwrap();
        fs::set_permissions(&psql, fs::Permissions::from_mode(0o700)).unwrap();
        cfg.extensions.push("pgvector".into());
        assert!(apply(&paths, &bin, &cfg).await.is_err());
        assert!(!paths.config_dir.join(".init-applied").exists());
        let client = bin.join("valkey-cli");
        fs::write(
            &client,
            "#!/bin/sh\ncat > \"$(dirname \"$0\")/received.input\"\n",
        )
        .unwrap();
        fs::set_permissions(&client, fs::Permissions::from_mode(0o700)).unwrap();
        cfg.engine = EngineKind::Valkey;
        cfg.extensions.clear();
        let script = home.path().join("input.resp");
        fs::write(&script, b"*1\r\n$4\r\nPING\r\n").unwrap();
        cfg.init_scripts.push(script.clone());
        assert_eq!(apply(&paths, &bin, &cfg).await.unwrap(), 1);
        assert_eq!(
            fs::read(bin.join("received.input")).unwrap(),
            fs::read(&script).unwrap()
        );
        fs::write(script, b"new input").unwrap();
        assert_eq!(apply(&paths, &bin, &cfg).await.unwrap(), 0);
        assert_eq!(
            fs::read(bin.join("received.input")).unwrap(),
            b"*1\r\n$4\r\nPING\r\n"
        );
    }
    fn fixture(home: &Path, engine: EngineKind) -> (InstancePaths, InstanceConfig) {
        let paths = InstancePaths::for_instance(home, "init");
        paths.ensure_dirs().unwrap();
        fs::create_dir_all(&paths.main_data_dir).unwrap();
        let cfg = InstanceConfig::new(
            "init".into(),
            engine,
            "test".into(),
            "test".into(),
            Some(5432),
        );
        (paths, cfg)
    }
    #[tokio::test]
    async fn sqlite_failure_rolls_back_all_scripts_and_never_marks_success() {
        let home = tempfile::tempdir().unwrap();
        let (paths, mut cfg) = fixture(home.path(), EngineKind::Sqlite);
        let first = home.path().join("first.sql");
        let second = home.path().join("second.sql");
        fs::write(&first, "CREATE TABLE example(id INTEGER);").unwrap();
        fs::write(&second, "INVALID SQL;").unwrap();
        cfg.init_scripts = vec![first, second.clone()];
        assert!(apply(&paths, home.path(), &cfg).await.is_err());
        assert!(!paths.config_dir.join(".init-applied").exists());
        let conn = rusqlite::Connection::open(paths.main_data_dir.join("main.sqlite")).unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM sqlite_master WHERE name='example'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        fs::write(second, "INSERT INTO example VALUES(1);").unwrap();
        assert_eq!(apply(&paths, home.path(), &cfg).await.unwrap(), 2);
        assert_eq!(apply(&paths, home.path(), &cfg).await.unwrap(), 0);
    }
    #[tokio::test]
    async fn missing_cached_clients_never_report_applied_scripts() {
        for engine in [
            EngineKind::Postgres,
            EngineKind::Mysql,
            EngineKind::Mariadb,
            EngineKind::Duckdb,
            EngineKind::Mongodb,
            EngineKind::Clickhouse,
            EngineKind::Valkey,
        ] {
            let home = tempfile::tempdir().unwrap();
            let (paths, mut cfg) = fixture(home.path(), engine);
            let script = home.path().join("input");
            fs::write(&script, "input").unwrap();
            cfg.init_scripts.push(script);
            assert!(apply(&paths, home.path(), &cfg).await.is_err());
            assert!(!paths.config_dir.join(".init-applied").exists());
        }
    }
}
