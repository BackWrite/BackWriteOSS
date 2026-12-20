// SPDX-License-Identifier: Apache-2.0
//! Transactional physical MySQL/MariaDB PII encryption on a verified local target.
use crate::{CowError, CowResult};
use bw_gateway::{CryptoEngine, LocalKeyProvider, PiiTransformer};
use std::{
    fs,
    io::{BufRead, Write},
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout, Command},
};
fn error(message: &str) -> CowError {
    CowError::InvalidConfig(message.into())
}
fn identifier(value: &str) -> CowResult<String> {
    if value.len() > 64 || !crate::importer::is_safe_sql_identifier(value) {
        return Err(error("unsafe MySQL PII identifier"));
    }
    Ok(format!("`{value}`"))
}
fn literal(value: &str) -> String {
    format!(
        "CONVERT(UNHEX('{}') USING utf8mb4)",
        hex::encode(value.as_bytes())
    )
}
struct Session {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}
impl Session {
    async fn open(binary: &Path, port: u16, database: &str) -> CowResult<Self> {
        if port == 0 {
            return Err(error(
                "physical MySQL PII scrub requires an owned live target",
            ));
        }
        let mut child = Command::new(binary)
            .args([
                "--no-defaults",
                "--protocol=TCP",
                "--host=127.0.0.1",
                "--user=root",
                "--batch",
                "--raw",
                "--skip-column-names",
                "--unbuffered",
                "--quick",
                "--binary-mode",
                "--default-character-set=utf8mb4",
                "--connect-timeout=3",
            ])
            .arg(format!("--port={port}"))
            .arg(format!("--database={database}"))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| CowError::io("start target MySQL PII client", e))?;
        let input = child
            .stdin
            .take()
            .ok_or_else(|| error("missing MySQL PII client input"))?;
        let output = BufReader::new(
            child
                .stdout
                .take()
                .ok_or_else(|| error("missing MySQL PII client output"))?,
        );
        Ok(Self {
            child,
            input,
            output,
        })
    }
    async fn begin_query(&mut self, sql: &str) -> CowResult<String> {
        let marker = format!("bw_pii_{}", uuid::Uuid::new_v4().simple());
        let query = format!("{sql};SELECT '{marker}';\n");
        tokio::time::timeout(Duration::from_secs(10), async {
            self.input.write_all(query.as_bytes()).await?;
            self.input.flush().await
        })
        .await
        .map_err(|_| error("MySQL PII client input timed out"))?
        .map_err(|e| CowError::io("write MySQL PII command", e))?;
        Ok(marker)
    }
    async fn line(&mut self) -> CowResult<String> {
        // Bound individual values, not the number of rows: large tables stream to
        // a private encrypted update spool instead of accumulating plaintext.
        tokio::time::timeout(Duration::from_secs(10), async {
            let mut line = Vec::new();
            loop {
                let chunk = self
                    .output
                    .fill_buf()
                    .await
                    .map_err(|e| CowError::io("read MySQL PII response", e))?;
                if chunk.is_empty() {
                    return Err(error(
                        "MySQL PII statement acknowledgement failed; reconcile transaction outcome",
                    ));
                }
                let count = chunk
                    .iter()
                    .position(|b| *b == b'\n')
                    .map_or(chunk.len(), |i| i + 1);
                if line.len() + count > 2 * 1024 * 1024 {
                    return Err(error(
                        "MySQL PII cell exceeds the bounded value limit; transaction aborted",
                    ));
                }
                let complete = chunk[count - 1] == b'\n';
                line.extend_from_slice(&chunk[..count]);
                self.output.consume(count);
                if complete {
                    break;
                }
            }
            String::from_utf8(line)
                .map(|s| s.trim_end_matches(['\r', '\n']).to_string())
                .map_err(|_| error("MySQL PII response is not valid UTF-8"))
        })
        .await
        .map_err(|_| error("MySQL PII response timed out; reconcile transaction outcome"))?
    }
    async fn query(&mut self, sql: &str) -> CowResult<Vec<String>> {
        let marker = self.begin_query(sql).await?;
        let mut rows = Vec::new();
        let mut bytes = 0;
        loop {
            let line = self.line().await?;
            if line == marker {
                break;
            }
            bytes += line.len();
            if bytes > 65536 {
                return Err(error("MySQL PII metadata exceeds safe bounds"));
            }
            rows.push(line);
        }
        Ok(rows)
    }
    async fn finish(mut self) -> CowResult<()> {
        self.query("COMMIT").await.map_err(|_|error("MySQL PII COMMIT outcome is unconfirmed; reconcile authenticated row state before retry"))?;
        self.input
            .shutdown()
            .await
            .map_err(|e| CowError::io("close MySQL PII transaction client", e))?;
        drop(self.input);
        let status = tokio::time::timeout(Duration::from_secs(5), self.child.wait())
            .await
            .map_err(|_| error("MySQL PII client exit timed out"))?
            .map_err(|e| CowError::io("reap MySQL PII client", e))?;
        if !status.success() {
            return Err(error("MySQL PII commit acknowledgement failed"));
        }
        Ok(())
    }
}
fn json_row(line: &str) -> CowResult<Vec<serde_json::Value>> {
    serde_json::from_str(line).map_err(|_| error("invalid MySQL PII row encoding"))
}
fn string(value: &serde_json::Value) -> CowResult<&str> {
    value
        .as_str()
        .ok_or_else(|| error("unexpected MySQL PII metadata type"))
}

/// Encrypts actual non-NULL cells in one database, atomically across all rules.
///
/// The connection must report the canonical expected data directory. Only InnoDB
/// text columns with a stable primary key and no triggers are supported. Existing
/// envelopes are authenticated rather than re-encrypted; any SQL/crypto/identity
/// failure before COMMIT closes the held client and rolls back. A lost COMMIT
/// acknowledgement is reported as an unknown outcome, not a promised rollback.
/// Authenticated envelopes make reconciliation/retry idempotent. No row values are logged.
pub async fn scrub_mysql_database(
    home: &Path,
    client_binary: &Path,
    target_dir: &Path,
    port: u16,
    database: &str,
    columns: &[String],
) -> CowResult<u64> {
    identifier(database)?;
    let mut rules = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for spec in columns {
        let (table, column) = spec
            .split_once('.')
            .ok_or_else(|| error("MySQL PII rule must be table.column"))?;
        identifier(table)?;
        identifier(column)?;
        if !seen.insert(spec.clone()) {
            return Err(error("duplicate MySQL PII rule"));
        }
        rules.push((spec, table, column));
    }
    if rules.is_empty() {
        return Ok(0);
    }
    let mut session = Session::open(client_binary, port, database).await?;
    let identity = session.query("SELECT JSON_ARRAY(@@datadir)").await?;
    if identity.len() != 1 {
        return Err(error("cannot verify MySQL target data directory"));
    }
    let row = json_row(&identity[0])?;
    let reported = string(
        row.first()
            .ok_or_else(|| error("missing MySQL target identity"))?,
    )?;
    if !Path::new(reported).is_absolute() {
        return Err(error("MySQL target identity must be absolute"));
    }
    let actual =
        fs::canonicalize(reported).map_err(|e| CowError::io("resolve running MySQL target", e))?;
    let expected =
        fs::canonicalize(target_dir).map_err(|e| CowError::io("resolve cloned MySQL target", e))?;
    if actual != expected {
        return Err(error(
            "MySQL endpoint belongs to a different data directory; no cells changed",
        ));
    }
    let keys = LocalKeyProvider::load_or_create(home)
        .map_err(|_| error("cannot open MySQL PII encryption keyring"))?;
    let crypto = CryptoEngine::new(Arc::new(keys));
    session.query("SET SESSION sql_mode=CONCAT_WS(',',@@SESSION.sql_mode,'STRICT_ALL_TABLES');SET SESSION innodb_lock_wait_timeout=5;SET SESSION lock_wait_timeout=5;SET SESSION TRANSACTION ISOLATION LEVEL SERIALIZABLE;START TRANSACTION").await?;
    let mut total = 0u64;
    for (spec, table, column) in rules {
        let qualified = format!("{}.{}", identifier(database)?, identifier(table)?);
        let quoted = identifier(column)?;
        // Acquire a metadata lock before checking the engine/schema, preventing a
        // concurrent ALTER TABLE from converting this into a nontransactional write.
        session
            .query(&format!("SELECT 1 FROM {qualified} WHERE 1=0 FOR UPDATE"))
            .await?;
        let condition = format!(
            "TABLE_SCHEMA={} AND TABLE_NAME={}",
            literal(database),
            literal(table)
        );
        let metadata = session
            .query(&format!(
                "SELECT JSON_ARRAY(ENGINE) FROM information_schema.TABLES WHERE {condition}"
            ))
            .await?;
        if metadata.len() != 1
            || string(
                json_row(&metadata[0])?
                    .first()
                    .ok_or_else(|| error("missing MySQL table engine"))?,
            )? != "InnoDB"
        {
            return Err(error("physical MySQL PII scrub requires an InnoDB table"));
        }
        let meta=session.query(&format!("SELECT JSON_ARRAY(DATA_TYPE,COLUMN_KEY,EXTRA) FROM information_schema.COLUMNS WHERE {condition} AND COLUMN_NAME={}",literal(column))).await?;
        if meta.len() != 1 {
            return Err(error("MySQL PII column is missing or ambiguous"));
        }
        let meta = json_row(&meta[0])?;
        if meta.len() != 3
            || !matches!(
                string(&meta[0])?,
                "char" | "varchar" | "tinytext" | "text" | "mediumtext" | "longtext"
            )
            || string(&meta[1])? == "PRI"
            || !string(&meta[2])?.is_empty()
        {
            return Err(error(
                "MySQL PII target must be a writable non-key text column",
            ));
        }
        let triggers=session.query(&format!("SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA={} AND EVENT_OBJECT_TABLE={}",literal(database),literal(table))).await?;
        if triggers != ["0"] {
            return Err(error("MySQL PII scrub refuses tables with triggers"));
        }
        let primary=session.query(&format!("SELECT JSON_ARRAY(COLUMN_NAME) FROM information_schema.KEY_COLUMN_USAGE WHERE {condition} AND CONSTRAINT_NAME='PRIMARY' ORDER BY ORDINAL_POSITION")).await?;
        if primary.is_empty() {
            return Err(error("MySQL PII scrub requires a stable primary key"));
        }
        let mut pk = Vec::new();
        for line in primary {
            let row = json_row(&line)?;
            let name = string(
                row.first()
                    .ok_or_else(|| error("missing primary key identity"))?,
            )?;
            pk.push(identifier(name)?);
        }
        let fields = pk
            .iter()
            .map(|key| format!("HEX(CAST({key} AS BINARY))"))
            .chain(std::iter::once(format!(
                "HEX(CONVERT({quoted} USING utf8mb4))"
            )))
            .collect::<Vec<_>>()
            .join(",");
        let spool_aad = format!(
            "backwrite/mysql-pii/spool/{}",
            uuid::Uuid::new_v4().simple()
        );
        let mut spool = tempfile::NamedTempFile::new()
            .map_err(|e| CowError::io("create private MySQL PII update spool", e))?;
        let marker=session.begin_query(&format!("SELECT JSON_ARRAY({fields}) FROM {qualified} WHERE {quoted} IS NOT NULL FOR UPDATE")).await?;
        loop {
            let line = session.line().await?;
            if line == marker {
                break;
            }
            let values = json_row(&line)?;
            if values.len() != pk.len() + 1 {
                return Err(error("MySQL row identity changed during scrub"));
            }
            let raw = hex::decode(string(&values[pk.len()])?)
                .map_err(|_| error("invalid MySQL PII cell encoding"))?;
            let value = String::from_utf8(raw).map_err(|_| error("MySQL PII text is not UTF-8"))?;
            if value.starts_with("enc_v1:") {
                crypto
                    .decrypt_field(&value, spec)
                    .map_err(|_| error("existing MySQL PII envelope authentication failed"))?;
                continue;
            }
            let encrypted = crypto
                .encrypt_field(&value, spec)
                .map_err(|_| error("MySQL PII encryption failed"))?;
            let mut predicates = Vec::new();
            for (key, value) in pk.iter().zip(values.iter()) {
                let encoded = string(value)?;
                if encoded.len() % 2 != 0 || !encoded.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(error("invalid MySQL primary key encoding"));
                }
                predicates.push(format!("CAST({key} AS BINARY)=UNHEX('{encoded}')"));
            }
            let update = format!(
                "UPDATE {qualified} SET {quoted}={} WHERE {}",
                literal(&encrypted),
                predicates.join(" AND ")
            );
            let sealed = crypto
                .encrypt_field(&update, &spool_aad)
                .map_err(|_| error("cannot protect MySQL update spool"))?;
            writeln!(spool, "{sealed}")
                .map_err(|e| CowError::io("write private MySQL PII update spool", e))?;
        }
        spool
            .as_file_mut()
            .flush()
            .map_err(|e| CowError::io("flush private MySQL PII update spool", e))?;
        let reader = std::io::BufReader::new(
            fs::File::open(spool.path())
                .map_err(|e| CowError::io("read MySQL PII update spool", e))?,
        );
        for update in reader.lines() {
            let update = update.map_err(|e| CowError::io("read MySQL PII update", e))?;
            let update = crypto
                .decrypt_field(&update, &spool_aad)
                .map_err(|_| error("MySQL update spool authentication failed"))?;
            let changed = session
                .query(&format!("{};SELECT ROW_COUNT()", update.as_str()))
                .await?;
            if changed != ["1"] {
                return Err(error(
                    "MySQL PII row changed or update was not applied exactly once",
                ));
            }
            total = total
                .checked_add(1)
                .ok_or_else(|| error("MySQL PII row count overflow"))?;
        }
    }
    session.finish().await?;
    Ok(total)
}
