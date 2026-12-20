// SPDX-License-Identifier: Apache-2.0

//! Engine-specific operations that run real vendor clients.
//!
//! Each operation builds the vendor command, passes credentials through the
//! environment (never argv), checks the exit status, and returns the engine's
//! own output. Identifiers and literals are quoted before they reach SQL.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Engine operation error.
#[derive(Debug, thiserror::Error)]
pub enum PathError {
    /// The client binary could not run.
    #[error("run {program}: {source}")]
    Spawn {
        /// Program path.
        program: String,
        /// OS error.
        source: std::io::Error,
    },
    /// The engine rejected the operation.
    #[error("{program} exited with {status}: {stderr}")]
    Engine {
        /// Program path.
        program: String,
        /// Exit status.
        status: String,
        /// Captured standard error.
        stderr: String,
    },
    /// The request is not safe or not valid.
    #[error("invalid request: {0}")]
    Invalid(String),
    /// Output could not be parsed.
    #[error("parse: {0}")]
    Parse(String),
}

/// PostgreSQL connection through `psql`.
#[derive(Debug, Clone)]
pub struct PgClient {
    /// `psql` path.
    pub program: PathBuf,
    /// Host name or socket directory.
    pub host: String,
    /// Port.
    pub port: u16,
    /// Role.
    pub user: String,
    /// Database.
    pub database: String,
    /// Optional password, passed as `PGPASSWORD`.
    pub password: Option<String>,
}

impl PgClient {
    /// Client with the default `psql` program.
    #[must_use]
    pub fn new(host: &str, port: u16, user: &str, database: &str) -> Self {
        Self {
            program: PathBuf::from("psql"),
            host: host.to_string(),
            port,
            user: user.to_string(),
            database: database.to_string(),
            password: None,
        }
    }

    fn query(&self, sql: &str) -> Result<String, PathError> {
        let mut command = Command::new(&self.program);
        command
            .arg("-X")
            .arg("-q")
            .arg("-t")
            .arg("-A")
            .arg("-v")
            .arg("ON_ERROR_STOP=1")
            .arg("-h")
            .arg(&self.host)
            .arg("-p")
            .arg(self.port.to_string())
            .arg("-U")
            .arg(&self.user)
            .arg("-d")
            .arg(&self.database)
            .arg("-c")
            .arg(sql);
        if let Some(password) = &self.password {
            command.env("PGPASSWORD", password);
        }
        let output = command.output().map_err(|source| PathError::Spawn {
            program: self.program.display().to_string(),
            source,
        })?;
        if !output.status.success() {
            return Err(PathError::Engine {
                program: self.program.display().to_string(),
                status: output.status.to_string(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }
}

/// PostgreSQL replication slot row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotRow {
    /// Slot name.
    pub name: String,
    /// `physical` or `logical`.
    pub slot_type: String,
    /// Output plugin for logical slots.
    pub plugin: String,
    /// `t` when a consumer is connected.
    pub active: bool,
    /// Restart LSN.
    pub restart_lsn: String,
}

/// Runs `REINDEX INDEX [CONCURRENTLY]`.
///
/// # Errors
/// Returns [`PathError`] when the identifier is empty or the engine rejects it.
pub fn postgres_reindex(
    client: &PgClient,
    index: &str,
    concurrently: bool,
) -> Result<String, PathError> {
    if index.trim().is_empty() {
        return Err(PathError::Invalid("index name is empty".into()));
    }
    let sql = format!(
        "REINDEX INDEX {}{}",
        if concurrently { "CONCURRENTLY " } else { "" },
        quote_ident(index)
    );
    client.query(&sql)
}

/// Creates a physical replication slot.
///
/// # Errors
/// Returns [`PathError`] when the name is empty or the engine rejects it.
pub fn postgres_create_physical_slot(
    client: &PgClient,
    name: &str,
    immediate_reserve: bool,
) -> Result<String, PathError> {
    if name.trim().is_empty() {
        return Err(PathError::Invalid("slot name is empty".into()));
    }
    let reserved = if immediate_reserve { "true" } else { "false" };
    client.query(&format!(
        "SELECT slot_name FROM pg_create_physical_replication_slot({}, {reserved})",
        quote_literal(name)
    ))
}

/// Creates a logical replication slot and returns its LSN.
///
/// # Errors
/// Returns [`PathError`] when the name or plugin is empty.
pub fn postgres_create_logical_slot(
    client: &PgClient,
    name: &str,
    plugin: &str,
) -> Result<String, PathError> {
    if name.trim().is_empty() || plugin.trim().is_empty() {
        return Err(PathError::Invalid(
            "slot name and plugin are required".into(),
        ));
    }
    client.query(&format!(
        "SELECT lsn FROM pg_create_logical_replication_slot({}, {})",
        quote_literal(name),
        quote_literal(plugin)
    ))
}

/// Drops a replication slot only when it is inactive.
///
/// With `wait`, polls the slot until it becomes inactive or `timeout` passes.
///
/// # Errors
/// Returns [`PathError::Invalid`] when the name is empty, the slot is missing,
/// the slot is active without `wait`, or the wait times out.
pub fn postgres_drop_slot(
    client: &PgClient,
    name: &str,
    wait: bool,
    timeout: std::time::Duration,
) -> Result<String, PathError> {
    if name.trim().is_empty() {
        return Err(PathError::Invalid("slot name is empty".into()));
    }
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match postgres_slot_active(client, name)? {
            None => {
                return Err(PathError::Invalid(format!(
                    "replication slot {name} does not exist"
                )));
            }
            Some(false) => break,
            Some(true) if !wait => {
                return Err(PathError::Invalid(format!(
                    "replication slot {name} is active; stop the consumer or use --wait"
                )));
            }
            Some(true) => {
                if std::time::Instant::now() >= deadline {
                    return Err(PathError::Invalid(format!(
                        "replication slot {name} is still active after {}s",
                        timeout.as_secs()
                    )));
                }
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
        }
    }
    client.query(&format!(
        "SELECT pg_drop_replication_slot({})",
        quote_literal(name)
    ))
}

fn postgres_slot_active(client: &PgClient, name: &str) -> Result<Option<bool>, PathError> {
    let output = client.query(&format!(
        "SELECT active FROM pg_replication_slots WHERE slot_name = {}",
        quote_literal(name)
    ))?;
    match output.trim() {
        "" => Ok(None),
        "t" => Ok(Some(true)),
        "f" => Ok(Some(false)),
        other => Err(PathError::Parse(format!("active flag: {other}"))),
    }
}

/// Lists replication slots.
///
/// # Errors
/// Returns [`PathError`] when the query fails.
pub fn postgres_slots(client: &PgClient) -> Result<Vec<SlotRow>, PathError> {
    let output = client.query(
        "SELECT slot_name, slot_type, COALESCE(plugin, ''), active, COALESCE(restart_lsn::text, '') \
         FROM pg_replication_slots ORDER BY slot_name",
    )?;
    let mut rows = Vec::new();
    for line in output.lines().filter(|line| !line.trim().is_empty()) {
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() < 5 {
            return Err(PathError::Parse(format!("slot row: {line}")));
        }
        rows.push(SlotRow {
            name: fields[0].to_string(),
            slot_type: fields[1].to_string(),
            plugin: fields[2].to_string(),
            active: fields[3] == "t",
            restart_lsn: fields[4].to_string(),
        });
    }
    Ok(rows)
}

/// MariaDB/MySQL connection through the command-line client.
#[derive(Debug, Clone)]
pub struct MariaClient {
    /// Client path (`mariadb` or `mysql`).
    pub program: PathBuf,
    /// Host.
    pub host: String,
    /// Port.
    pub port: u16,
    /// User.
    pub user: String,
    /// Optional password, passed as `MYSQL_PWD`.
    pub password: Option<String>,
}

impl MariaClient {
    /// Client with the default `mariadb` program.
    #[must_use]
    pub fn new(host: &str, port: u16, user: &str) -> Self {
        Self {
            program: PathBuf::from("mariadb"),
            host: host.to_string(),
            port,
            user: user.to_string(),
            password: None,
        }
    }

    fn query(&self, sql: &str) -> Result<String, PathError> {
        let mut command = Command::new(&self.program);
        command
            .arg("--batch")
            .arg("--skip-column-names")
            .arg("-h")
            .arg(&self.host)
            .arg("-P")
            .arg(self.port.to_string())
            .arg("-u")
            .arg(&self.user)
            .arg("-e")
            .arg(sql);
        if let Some(password) = &self.password {
            command.env("MYSQL_PWD", password);
        }
        let output = command.output().map_err(|source| PathError::Spawn {
            program: self.program.display().to_string(),
            source,
        })?;
        if !output.status.success() {
            return Err(PathError::Engine {
                program: self.program.display().to_string(),
                status: output.status.to_string(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }
}

/// Writes the flashback of one binary log to `output`.
///
/// Runs `mariadb-binlog --flashback` with optional start and stop times, so the
/// output reverses every row change in the file.
///
/// # Errors
/// Returns [`PathError`] when the binlog or program is missing or the tool
/// fails.
pub fn mariadb_flashback(
    binlog_program: &Path,
    binlog: &Path,
    output: &Path,
    start: Option<&str>,
    stop: Option<&str>,
) -> Result<u64, PathError> {
    if !binlog.is_file() {
        return Err(PathError::Invalid(format!(
            "binlog {} does not exist",
            binlog.display()
        )));
    }
    let file = std::fs::File::create(output).map_err(|source| PathError::Spawn {
        program: output.display().to_string(),
        source,
    })?;
    let mut command = Command::new(binlog_program);
    command.arg("--flashback");
    if let Some(start) = start {
        command.arg(format!("--start-datetime={start}"));
    }
    if let Some(stop) = stop {
        command.arg(format!("--stop-datetime={stop}"));
    }
    command.arg(binlog).stdout(Stdio::from(file));
    let result = command.output().map_err(|source| PathError::Spawn {
        program: binlog_program.display().to_string(),
        source,
    })?;
    if !result.status.success() {
        return Err(PathError::Engine {
            program: binlog_program.display().to_string(),
            status: result.status.to_string(),
            stderr: String::from_utf8_lossy(&result.stderr).trim().to_string(),
        });
    }
    let size = std::fs::metadata(output).map(|m| m.len()).unwrap_or(0);
    Ok(size)
}

/// Reads the `wsrep_*` status variables.
///
/// # Errors
/// Returns [`PathError`] when the query fails or the output is malformed.
pub fn mariadb_wsrep_status(
    client: &MariaClient,
) -> Result<std::collections::BTreeMap<String, String>, PathError> {
    let output = client.query("SHOW STATUS LIKE 'wsrep\\_%'")?;
    let mut values = std::collections::BTreeMap::new();
    for line in output.lines().filter(|line| !line.trim().is_empty()) {
        if let Some((key, value)) = line.split_once('\t') {
            values.insert(key.to_string(), value.to_string());
        }
    }
    if values.is_empty() {
        return Err(PathError::Parse("no wsrep_* status rows".into()));
    }
    Ok(values)
}

/// One Valkey node reached through `valkey-cli` or `redis-cli`.
#[derive(Debug, Clone)]
pub struct ValkeyNode {
    /// Client path.
    pub program: PathBuf,
    /// Host.
    pub host: String,
    /// Port.
    pub port: u16,
    /// Optional password, passed as `REDISCLI_AUTH`.
    pub password: Option<String>,
}

impl ValkeyNode {
    /// Node with the default `valkey-cli` program.
    #[must_use]
    pub fn new(host: &str, port: u16) -> Self {
        Self {
            program: PathBuf::from("valkey-cli"),
            host: host.to_string(),
            port,
            password: None,
        }
    }

    fn call(&self, args: &[&str]) -> Result<String, PathError> {
        let mut command = Command::new(&self.program);
        command
            .arg("-h")
            .arg(&self.host)
            .arg("-p")
            .arg(self.port.to_string())
            .arg("--raw");
        command.args(args);
        if let Some(password) = &self.password {
            command.env("REDISCLI_AUTH", password);
        }
        let output = command.output().map_err(|source| PathError::Spawn {
            program: self.program.display().to_string(),
            source,
        })?;
        if !output.status.success() {
            return Err(PathError::Engine {
                program: self.program.display().to_string(),
                status: output.status.to_string(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }
}

/// Moves one hash slot from `source` to `target`.
///
/// Runs the documented resharding sequence: mark `MIGRATING`, move keys with
/// `MIGRATE`, then assign the slot with `SETSLOT NODE` on both nodes.
///
/// # Errors
/// Returns [`PathError`] when a step fails or the slot is out of range.
pub fn valkey_reshard_slot(
    source: &ValkeyNode,
    target: &ValkeyNode,
    target_id: &str,
    slot: u16,
    timeout_ms: u64,
) -> Result<usize, PathError> {
    if slot > 16_383 {
        return Err(PathError::Invalid(format!("slot {slot} is out of range")));
    }
    if source.host == target.host && source.port == target.port {
        return Err(PathError::Invalid(
            "source and target are the same node".into(),
        ));
    }
    if target_id.trim().is_empty() {
        return Err(PathError::Invalid("target node id is empty".into()));
    }
    let slot_text = slot.to_string();
    source.call(&["CLUSTER", "SETSLOT", &slot_text, "MIGRATING", target_id])?;
    let mut moved = 0usize;
    loop {
        let keys = source.call(&["CLUSTER", "GETKEYSINSLOT", &slot_text, "100"])?;
        let keys: Vec<&str> = keys.lines().filter(|key| !key.is_empty()).collect();
        if keys.is_empty() {
            break;
        }
        for key in keys {
            let timeout = timeout_ms.to_string();
            source.call(&[
                "MIGRATE",
                &target.host,
                &target.port.to_string(),
                key,
                "0",
                &timeout,
            ])?;
            moved += 1;
        }
    }
    source.call(&["CLUSTER", "SETSLOT", &slot_text, "NODE", target_id])?;
    target.call(&["CLUSTER", "SETSLOT", &slot_text, "NODE", target_id])?;
    Ok(moved)
}

/// ClickHouse connection through `clickhouse-client`.
#[derive(Debug, Clone)]
pub struct ClickHouseClient {
    /// Client path.
    pub program: PathBuf,
    /// Host.
    pub host: String,
    /// Native port.
    pub port: u16,
    /// User.
    pub user: String,
    /// Optional password, passed as `CLICKHOUSE_PASSWORD`.
    pub password: Option<String>,
    /// Database.
    pub database: String,
}

impl ClickHouseClient {
    /// Client with the default `clickhouse-client` program.
    #[must_use]
    pub fn new(host: &str, port: u16, database: &str) -> Self {
        Self {
            program: PathBuf::from("clickhouse-client"),
            host: host.to_string(),
            port,
            user: "default".to_string(),
            password: None,
            database: database.to_string(),
        }
    }

    fn query(&self, sql: &str) -> Result<String, PathError> {
        let mut command = Command::new(&self.program);
        command
            .arg("--host")
            .arg(&self.host)
            .arg("--port")
            .arg(self.port.to_string())
            .arg("--user")
            .arg(&self.user)
            .arg("--database")
            .arg(&self.database)
            .arg("--query")
            .arg(sql);
        if let Some(password) = &self.password {
            command.env("CLICKHOUSE_PASSWORD", password);
        }
        let output = command.output().map_err(|source| PathError::Spawn {
            program: self.program.display().to_string(),
            source,
        })?;
        if !output.status.success() {
            return Err(PathError::Engine {
                program: self.program.display().to_string(),
                status: output.status.to_string(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }
}

/// Runs `ALTER TABLE ... FREEZE` for a ClickHouse table.
///
/// # Errors
/// Returns [`PathError`] when the table name is empty or the engine fails.
pub fn clickhouse_freeze(
    client: &ClickHouseClient,
    table: &str,
    name: Option<&str>,
) -> Result<String, PathError> {
    if table.trim().is_empty() {
        return Err(PathError::Invalid("table name is empty".into()));
    }
    let mut sql = format!("ALTER TABLE {} FREEZE", quote_backtick(table));
    if let Some(name) = name {
        if name.is_empty() || name.contains('\'') {
            return Err(PathError::Invalid(
                "freeze name is empty or holds a quote".into(),
            ));
        }
        sql.push_str(&format!(" WITH NAME '{name}'"));
    }
    client.query(&sql)
}

pub use bw_ast::attach::{check_read_only_attach, AttachEngine};

fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn quote_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn quote_backtick(name: &str) -> String {
    let parts: Vec<String> = name
        .split('.')
        .map(|part| format!("`{}`", part.replace('`', "``")))
        .collect();
    parts.join(".")
}

/// Runs `VACUUM`, optionally `FULL` and `ANALYZE`, on one table or the database.
///
/// # Errors
/// Returns [`PathError`] when the identifier is empty or PostgreSQL rejects it.
pub fn postgres_vacuum(
    client: &PgClient,
    table: Option<&str>,
    full: bool,
    analyze: bool,
) -> Result<String, PathError> {
    let mut options = Vec::new();
    if full {
        options.push("FULL");
    }
    if analyze {
        options.push("ANALYZE");
    }
    let option_text = if options.is_empty() {
        String::new()
    } else {
        format!("({}) ", options.join(", "))
    };
    let sql = match table {
        Some(table) if !table.trim().is_empty() => {
            format!("VACUUM {option_text}{}", quote_ident(table))
        }
        Some(_) => return Err(PathError::Invalid("table name is empty".into())),
        None => format!("VACUUM {option_text}").trim_end().to_string(),
    };
    client.query(&sql)
}

/// Creates the `vector` extension and an index for a vector column.
///
/// `method` is `hnsw` or `ivfflat`. `opclass` is one of `vector_l2_ops`,
/// `vector_ip_ops`, `vector_cosine_ops`.
///
/// # Errors
/// Returns [`PathError::Invalid`] for an unknown method, operator class or
/// empty table or column.
pub fn postgres_create_vector_index(
    client: &PgClient,
    table: &str,
    column: &str,
    method: &str,
    opclass: &str,
) -> Result<String, PathError> {
    if table.trim().is_empty() || column.trim().is_empty() {
        return Err(PathError::Invalid("table and column are required".into()));
    }
    let method = method.to_ascii_lowercase();
    if method != "hnsw" && method != "ivfflat" {
        return Err(PathError::Invalid(format!(
            "unknown vector method {method}"
        )));
    }
    let allowed = ["vector_l2_ops", "vector_ip_ops", "vector_cosine_ops"];
    if !allowed.contains(&opclass) {
        return Err(PathError::Invalid(format!(
            "unknown vector opclass {opclass}"
        )));
    }
    let sql = format!(
        "CREATE EXTENSION IF NOT EXISTS vector; \
         CREATE INDEX IF NOT EXISTS {index} ON {table} USING {method} ({column} {opclass})",
        index = quote_ident(&format!("{table}_{column}_{method}")),
        table = quote_ident(table),
        column = quote_ident(column),
    );
    client.query(&sql)
}

/// Enables row-level security and creates a policy for one role.
///
/// # Errors
/// Returns [`PathError::Invalid`] for an empty table, role or predicate, or a
/// predicate that holds a semicolon.
pub fn postgres_enable_rls(
    client: &PgClient,
    table: &str,
    role: &str,
    predicate: &str,
) -> Result<String, PathError> {
    if table.trim().is_empty() || role.trim().is_empty() || predicate.trim().is_empty() {
        return Err(PathError::Invalid(
            "table, role and predicate are required".into(),
        ));
    }
    if predicate.contains(';') {
        return Err(PathError::Invalid(
            "RLS predicate must be one expression".into(),
        ));
    }
    let sql = format!(
        "ALTER TABLE {table} ENABLE ROW LEVEL SECURITY; \
         ALTER TABLE {table} FORCE ROW LEVEL SECURITY; \
         DROP POLICY IF EXISTS {policy} ON {table}; \
         CREATE POLICY {policy} ON {table} USING ({predicate}); \
         GRANT SELECT ON {table} TO {role}",
        table = quote_ident(table),
        policy = quote_ident("bw_rls"),
        role = quote_ident(role),
    );
    client.query(&sql)
}

/// Counts visible rows while acting as `role`.
///
/// # Errors
/// Returns [`PathError`] when the role cannot read the table.
pub fn postgres_rls_probe(client: &PgClient, table: &str, role: &str) -> Result<String, PathError> {
    client.query(&format!(
        "SET ROLE {role}; SELECT count(*) FROM {table}; RESET ROLE",
        role = quote_ident(role),
        table = quote_ident(table),
    ))
}

/// Enables GTID mode step by step and makes it consistent.
///
/// # Errors
/// Returns [`PathError`] when the server rejects a step.
pub fn mysql_enable_gtid(client: &MariaClient) -> Result<String, PathError> {
    for statement in [
        "SET GLOBAL enforce_gtid_consistency = ON",
        "SET GLOBAL gtid_mode = OFF_PERMISSIVE",
        "SET GLOBAL gtid_mode = ON_PERMISSIVE",
        "SET GLOBAL gtid_mode = ON",
    ] {
        client.query(statement)?;
    }
    client.query("SELECT @@GLOBAL.gtid_mode, @@GLOBAL.gtid_executed")
}

/// Reads the GTID mode and executed set.
///
/// # Errors
/// Returns [`PathError`] when the query fails.
pub fn mysql_gtid_status(client: &MariaClient) -> Result<String, PathError> {
    client.query("SELECT @@GLOBAL.gtid_mode, @@GLOBAL.gtid_executed")
}

/// Runs `CLONE LOCAL DATA DIRECTORY`.
///
/// # Errors
/// Returns [`PathError::Invalid`] when the directory is empty, relative or
/// exists.
pub fn mysql_clone_local(client: &MariaClient, data_dir: &Path) -> Result<String, PathError> {
    if !data_dir.is_absolute() {
        return Err(PathError::Invalid(
            "clone directory must be absolute".into(),
        ));
    }
    if data_dir.exists() {
        return Err(PathError::Invalid(format!(
            "clone directory {} already exists",
            data_dir.display()
        )));
    }
    let sql = format!(
        "CLONE LOCAL DATA DIRECTORY = {}",
        quote_literal(&data_dir.display().to_string())
    );
    client.query(&sql)
}

/// Runs `CLONE INSTANCE` from a donor server.
///
/// # Errors
/// Returns [`PathError::Invalid`] for empty fields, a relative directory or an
/// existing directory.
pub fn mysql_clone_remote(
    client: &MariaClient,
    donor_host: &str,
    donor_port: u16,
    user: &str,
    password: &str,
    data_dir: &Path,
) -> Result<String, PathError> {
    if donor_host.is_empty() || user.is_empty() || password.is_empty() {
        return Err(PathError::Invalid(
            "donor host, user and password are required".into(),
        ));
    }
    if !data_dir.is_absolute() || data_dir.exists() {
        return Err(PathError::Invalid(
            "clone directory must be an absolute path that does not exist".into(),
        ));
    }
    let sql = format!(
        "CLONE INSTANCE FROM {}@{}:{} IDENTIFIED BY {} DATA DIRECTORY = {}",
        quote_literal(user),
        quote_literal(donor_host),
        donor_port,
        quote_literal(password),
        quote_literal(&data_dir.display().to_string()),
    );
    client.query(&sql)
}

/// Reads a table as it was at `timestamp` with `FOR SYSTEM_TIME AS OF`.
///
/// # Errors
/// Returns [`PathError::Invalid`] for empty fields or a timestamp with
/// unexpected characters.
pub fn mariadb_as_of(
    client: &MariaClient,
    table: &str,
    timestamp: &str,
    columns: &str,
) -> Result<String, PathError> {
    if table.trim().is_empty() || timestamp.trim().is_empty() {
        return Err(PathError::Invalid(
            "table and timestamp are required".into(),
        ));
    }
    if !timestamp
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '-' | ':' | ' ' | '.'))
    {
        return Err(PathError::Invalid(
            "timestamp holds an unexpected character".into(),
        ));
    }
    let columns = if columns.trim().is_empty() {
        "*".to_string()
    } else {
        let mut parts = Vec::new();
        for column in columns.split(',') {
            let column = column.trim();
            if column.is_empty()
                || !column
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                return Err(PathError::Invalid(format!("bad column {column}")));
            }
            parts.push(quote_ident(column));
        }
        parts.join(", ")
    };
    client.query(&format!(
        "SELECT {columns} FROM {table} FOR SYSTEM_TIME AS OF TIMESTAMP {}",
        quote_literal(timestamp),
        table = quote_ident(table),
    ))
}

/// Valkey ACL user settings.
#[derive(Debug, Clone)]
pub struct ValkeyAcl {
    /// User name.
    pub user: String,
    /// Password.
    pub password: String,
    /// Key pattern (for example `app:*`).
    pub keys: String,
    /// Command rules (for example `+get +set -@dangerous`).
    pub commands: Vec<String>,
}

/// Creates or replaces a Valkey ACL user.
///
/// # Errors
/// Returns [`PathError::Invalid`] for empty fields or an unsafe command rule.
pub fn valkey_acl_set_user(node: &ValkeyNode, acl: &ValkeyAcl) -> Result<String, PathError> {
    if acl.user.is_empty() || acl.password.is_empty() || acl.keys.is_empty() {
        return Err(PathError::Invalid(
            "user, password and key pattern are required".into(),
        ));
    }
    for rule in &acl.commands {
        if !rule.starts_with(['+', '-', '~', '@']) && rule != "allkeys" && rule != "resetkeys" {
            return Err(PathError::Invalid(format!("bad ACL rule {rule}")));
        }
        if rule.contains(char::is_whitespace) {
            return Err(PathError::Invalid(format!("bad ACL rule {rule}")));
        }
    }
    let mut args: Vec<String> = vec![
        "ACL".into(),
        "SETUSER".into(),
        acl.user.clone(),
        "reset".into(),
        "on".into(),
        format!(">{}", acl.password),
        format!("~{}", acl.keys),
    ];
    args.extend(acl.commands.iter().cloned());
    node.call_owned(&args)
}

/// Lists ACL users and rules.
///
/// # Errors
/// Returns [`PathError`] when the node rejects the command.
pub fn valkey_acl_list(node: &ValkeyNode) -> Result<String, PathError> {
    node.call(&["ACL", "LIST"])
}

/// Deletes one ACL user.
///
/// # Errors
/// Returns [`PathError::Invalid`] when the user name is empty.
pub fn valkey_acl_delete_user(node: &ValkeyNode, user: &str) -> Result<String, PathError> {
    if user.is_empty() {
        return Err(PathError::Invalid("user name is empty".into()));
    }
    node.call(&["ACL", "DELUSER", user])
}

impl ValkeyNode {
    fn call_owned(&self, args: &[String]) -> Result<String, PathError> {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.call(&refs)
    }
}

/// MongoDB connection through `mongosh`.
#[derive(Debug, Clone)]
pub struct MongoClient {
    /// `mongosh` path.
    pub program: PathBuf,
    /// Host.
    pub host: String,
    /// Port.
    pub port: u16,
    /// Database.
    pub database: String,
}

impl MongoClient {
    /// Client with the default `mongosh` program.
    #[must_use]
    pub fn new(host: &str, port: u16, database: &str) -> Self {
        Self {
            program: PathBuf::from("mongosh"),
            host: host.to_string(),
            port,
            database: database.to_string(),
        }
    }

    fn eval(&self, script: &str) -> Result<String, PathError> {
        let output = Command::new(&self.program)
            .arg("--quiet")
            .arg("--norc")
            .arg("--host")
            .arg(&self.host)
            .arg("--port")
            .arg(self.port.to_string())
            .arg(&self.database)
            .arg("--eval")
            .arg(script)
            .output()
            .map_err(|source| PathError::Spawn {
                program: self.program.display().to_string(),
                source,
            })?;
        if !output.status.success() {
            return Err(PathError::Engine {
                program: self.program.display().to_string(),
                status: output.status.to_string(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }
}

/// Reads the first and last oplog timestamp as Extended JSON.
///
/// # Errors
/// Returns [`PathError`] when the oplog is missing or `mongosh` fails.
pub fn mongo_oplog_window(client: &MongoClient) -> Result<String, PathError> {
    client.eval(
        "const o = db.getSiblingDB('local').oplog.rs; \
         EJSON.stringify({first: o.find().sort({$natural: 1}).limit(1).next().ts, \
         last: o.find().sort({$natural: -1}).limit(1).next().ts})",
    )
}

/// Reads oplog entries newer than `seconds` ago, up to `limit`.
///
/// # Errors
/// Returns [`PathError::Invalid`] for a limit of zero or over 10,000.
pub fn mongo_oplog_since(
    client: &MongoClient,
    seconds: i64,
    limit: usize,
) -> Result<String, PathError> {
    if limit == 0 || limit > 10_000 {
        return Err(PathError::Invalid("limit must be 1..=10000".into()));
    }
    client.eval(&format!(
        "const cutoff = new Date(Date.now() - {} * 1000); \
         const o = db.getSiblingDB('local').oplog.rs; \
         EJSON.stringify(o.find({{ts: {{$gte: Timestamp.fromNumber(cutoff.getTime() / 1000)}}}}).limit({}).toArray())",
        seconds, limit
    ))
}

/// Reads the feature compatibility version.
///
/// # Errors
/// Returns [`PathError`] when `mongosh` fails.
pub fn mongo_get_fcv(client: &MongoClient) -> Result<String, PathError> {
    client.eval(
        "const r = db.adminCommand({getParameter: 1, featureCompatibilityVersion: 1}); \
         print(r.featureCompatibilityVersion.version)",
    )
}

/// Sets the feature compatibility version after confirmation.
///
/// # Errors
/// Returns [`PathError::Invalid`] for a version that is not `major.minor`.
pub fn mongo_set_fcv(client: &MongoClient, version: &str) -> Result<String, PathError> {
    let mut parts = version.split('.');
    let major = parts.next().and_then(|p| p.parse::<u32>().ok());
    let minor = parts.next().and_then(|p| p.parse::<u32>().ok());
    if major.is_none() || minor.is_none() || parts.next().is_some() {
        return Err(PathError::Invalid("FCV must be major.minor".into()));
    }
    client.eval(&format!(
        "EJSON.stringify(db.adminCommand({{setFeatureCompatibilityVersion: '{}', confirm: true}}))",
        version
    ))
}

/// ClickHouse Keeper connection through `clickhouse-keeper-client`.
#[derive(Debug, Clone)]
pub struct KeeperClient {
    /// Client path.
    pub program: PathBuf,
    /// Host.
    pub host: String,
    /// Client port.
    pub port: u16,
}

impl KeeperClient {
    /// Client with the default program.
    #[must_use]
    pub fn new(host: &str, port: u16) -> Self {
        Self {
            program: PathBuf::from("clickhouse-keeper-client"),
            host: host.to_string(),
            port,
        }
    }

    fn query(&self, query: &str) -> Result<String, PathError> {
        let output = Command::new(&self.program)
            .arg("-h")
            .arg(&self.host)
            .arg("-p")
            .arg(self.port.to_string())
            .arg("-q")
            .arg(query)
            .output()
            .map_err(|source| PathError::Spawn {
                program: self.program.display().to_string(),
                source,
            })?;
        if !output.status.success() {
            return Err(PathError::Engine {
                program: self.program.display().to_string(),
                status: output.status.to_string(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }
}

/// Lists a Keeper path.
///
/// # Errors
/// Returns [`PathError::Invalid`] for a path that is not absolute or holds a
/// quote or semicolon.
pub fn keeper_ls(client: &KeeperClient, path: &str) -> Result<String, PathError> {
    check_keeper_path(path)?;
    client.query(&format!("ls {path}"))
}

/// Reads one Keeper node.
///
/// # Errors
/// Returns [`PathError::Invalid`] for a bad path.
pub fn keeper_get(client: &KeeperClient, path: &str) -> Result<String, PathError> {
    check_keeper_path(path)?;
    client.query(&format!("get {path}"))
}

/// Reads Keeper node statistics.
///
/// # Errors
/// Returns [`PathError::Invalid`] for a bad path.
pub fn keeper_stat(client: &KeeperClient, path: &str) -> Result<String, PathError> {
    check_keeper_path(path)?;
    client.query(&format!("stat {path}"))
}

fn check_keeper_path(path: &str) -> Result<(), PathError> {
    if !path.starts_with('/') || path.contains(['\'', '"', ';', '\n']) {
        return Err(PathError::Invalid(format!("bad Keeper path {path}")));
    }
    Ok(())
}

/// Runs an `ALTER TABLE` with an explicit algorithm.
///
/// # Errors
/// Returns [`PathError::Invalid`] for an empty operation, an unknown
/// algorithm, or an operation that already sets `ALGORITHM`.
pub fn mysql_alter_algorithm(
    client: &MariaClient,
    table: &str,
    operation: &str,
    algorithm: &str,
) -> Result<String, PathError> {
    if table.trim().is_empty() || operation.trim().is_empty() {
        return Err(PathError::Invalid(
            "table and operation are required".into(),
        ));
    }
    let algorithm = algorithm.to_ascii_uppercase();
    if !["INSTANT", "INPLACE", "COPY", "DEFAULT"].contains(&algorithm.as_str()) {
        return Err(PathError::Invalid(format!("unknown algorithm {algorithm}")));
    }
    let lowered = operation.to_ascii_lowercase();
    if lowered.contains(';') || lowered.contains("algorithm") {
        return Err(PathError::Invalid(
            "operation must be one clause without ALGORITHM".into(),
        ));
    }
    client.query(&format!(
        "ALTER TABLE {} {}, ALGORITHM={algorithm}",
        quote_backtick(table),
        operation.trim()
    ))
}

/// InnoDB clone prerequisites read from the server.
#[derive(Debug, Clone)]
pub struct CloneNotes {
    /// `true` when the clone plugin is active.
    pub plugin_active: bool,
    /// `true` when `innodb_file_per_table` is on.
    pub file_per_table: bool,
    /// Server data directory.
    pub datadir: String,
}

impl CloneNotes {
    /// One line per prerequisite.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        vec![
            format!("clone plugin active: {}", self.plugin_active),
            format!("innodb_file_per_table: {}", self.file_per_table),
            format!("datadir: {}", self.datadir),
        ]
    }
}

/// Reads the prerequisites for `CLONE`.
///
/// # Errors
/// Returns [`PathError`] when the queries fail.
pub fn mysql_clone_notes(client: &MariaClient) -> Result<CloneNotes, PathError> {
    let plugin = client.query(
        "SELECT PLUGIN_STATUS FROM information_schema.PLUGINS WHERE PLUGIN_NAME = 'clone'",
    )?;
    let settings = client.query("SELECT @@innodb_file_per_table, @@datadir")?;
    let mut parts = settings.split('\t');
    let file_per_table = parts.next().unwrap_or("0") == "1";
    let datadir = parts.next().unwrap_or("").to_string();
    Ok(CloneNotes {
        plugin_active: plugin.eq_ignore_ascii_case("ACTIVE"),
        file_per_table,
        datadir,
    })
}

/// Reads MariaDB GTID positions and settings.
///
/// # Errors
/// Returns [`PathError`] when the queries fail.
pub fn mariadb_gtid_status(client: &MariaClient) -> Result<String, PathError> {
    client.query(
        "SELECT @@GLOBAL.gtid_binlog_pos, @@GLOBAL.gtid_current_pos, \
         @@GLOBAL.gtid_slave_pos, @@GLOBAL.gtid_strict_mode, @@GLOBAL.gtid_domain_id",
    )
}

/// Sets the GTID domain and strict mode.
///
/// # Errors
/// Returns [`PathError`] when the server rejects the change.
pub fn mariadb_gtid_configure(
    client: &MariaClient,
    domain: u32,
    strict: bool,
) -> Result<String, PathError> {
    let strict = if strict { "ON" } else { "OFF" };
    client.query(&format!(
        "SET GLOBAL gtid_domain_id = {domain}; SET GLOBAL gtid_strict_mode = {strict}"
    ))
}

/// Runs `SAVE` or `BGSAVE`.
///
/// # Errors
/// Returns [`PathError`] when the node rejects the command.
pub fn valkey_save(node: &ValkeyNode, background: bool) -> Result<String, PathError> {
    node.call(&[if background { "BGSAVE" } else { "SAVE" }])
}

/// Runs `BGREWRITEAOF`.
///
/// # Errors
/// Returns [`PathError`] when the node rejects the command.
pub fn valkey_aof_rewrite(node: &ValkeyNode) -> Result<String, PathError> {
    node.call(&["BGREWRITEAOF"])
}

/// Reads the `persistence` section of `INFO`.
///
/// # Errors
/// Returns [`PathError`] when the node rejects the command.
pub fn valkey_persistence_status(node: &ValkeyNode) -> Result<String, PathError> {
    let info = node.call(&["INFO", "persistence"])?;
    let lines: Vec<&str> = info
        .lines()
        .filter(|line| {
            line.starts_with("rdb_")
                || line.starts_with("aof_")
                || line.starts_with("loading:")
                || line.starts_with("async_loading")
        })
        .collect();
    Ok(lines.join("\n"))
}

/// Turns AOF on or off and rewrites the config file.
///
/// # Errors
/// Returns [`PathError`] when the node rejects the command.
pub fn valkey_set_appendonly(node: &ValkeyNode, enabled: bool) -> Result<String, PathError> {
    let value = if enabled { "yes" } else { "no" };
    node.call(&["CONFIG", "SET", "appendonly", value])?;
    node.call(&["CONFIG", "REWRITE"])
}

/// Adds or replaces a MongoDB `$jsonSchema` validator.
///
/// # Errors
/// Returns [`PathError::Invalid`] for bad JSON, an empty collection, an
/// unknown level or action.
pub fn mongo_set_json_schema(
    client: &MongoClient,
    collection: &str,
    schema: &str,
    level: &str,
    action: &str,
) -> Result<String, PathError> {
    if collection.trim().is_empty() {
        return Err(PathError::Invalid("collection is required".into()));
    }
    if !collection
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(PathError::Invalid("bad collection name".into()));
    }
    let parsed: serde_json::Value = serde_json::from_str(schema)
        .map_err(|e| PathError::Invalid(format!("schema is not JSON: {e}")))?;
    if !parsed.is_object() {
        return Err(PathError::Invalid("schema must be a JSON object".into()));
    }
    let level = level.to_ascii_lowercase();
    if !["strict", "moderate", "off"].contains(&level.as_str()) {
        return Err(PathError::Invalid(format!("bad validation level {level}")));
    }
    let action = action.to_ascii_lowercase();
    if !["error", "warn"].contains(&action.as_str()) {
        return Err(PathError::Invalid(format!(
            "bad validation action {action}"
        )));
    }
    let literal = serde_json::to_string(schema)
        .map_err(|e| PathError::Invalid(format!("failed to quote schema: {e}")))?;
    client.eval(&format!(
        "const schema = EJSON.parse({literal}); \
         const r = db.runCommand({{collMod: '{collection}', validator: {{$jsonSchema: schema}}, \
         validationLevel: '{level}', validationAction: '{action}'}}); EJSON.stringify(r)",
    ))
}

/// Runs one DDL statement with `ON CLUSTER`.
///
/// # Errors
/// Returns [`PathError::Invalid`] for an empty cluster, a bad cluster name, or
/// a statement that already holds `ON CLUSTER` or a semicolon.
pub fn clickhouse_on_cluster(
    client: &ClickHouseClient,
    cluster: &str,
    statement: &str,
) -> Result<String, PathError> {
    if cluster.is_empty()
        || !cluster
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(PathError::Invalid(format!("bad cluster name {cluster}")));
    }
    if statement.trim().is_empty() || statement.contains(';') {
        return Err(PathError::Invalid(
            "statement must be one DDL without a semicolon".into(),
        ));
    }
    if statement.to_ascii_uppercase().contains("ON CLUSTER") {
        return Err(PathError::Invalid(
            "statement already holds ON CLUSTER".into(),
        ));
    }
    client.query(&format!("{statement} ON CLUSTER {cluster}"))
}
