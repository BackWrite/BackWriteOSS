// SPDX-License-Identifier: Apache-2.0

//! Read-only `ATTACH` guard for SQLite and DuckDB.
//!
//! A writable `ATTACH` lets one statement change a second database file. The
//! guard scans every statement in a script, so an `ATTACH` hidden after other
//! statements is still rejected before the engine runs anything.

/// File engines that support `ATTACH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachEngine {
    /// SQLite.
    Sqlite,
    /// DuckDB.
    Duckdb,
}

impl AttachEngine {
    /// Parses an engine name.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "sqlite" | "sqlite3" => Some(Self::Sqlite),
            "duckdb" => Some(Self::Duckdb),
            _ => None,
        }
    }
}

/// Guard error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AttachError {
    /// A writable `ATTACH` was found.
    #[error("writable ATTACH is blocked: {0}")]
    Writable(&'static str),
}

/// Rejects a writable `ATTACH` in any statement of `sql`.
///
/// SQLite needs a URI with `mode=ro` or `immutable=1`. DuckDB needs the
/// `READ_ONLY` option. Statements without `ATTACH` are accepted.
///
/// # Errors
/// Returns [`AttachError::Writable`] for a writable or unclear `ATTACH`.
pub fn check_read_only_attach(engine: AttachEngine, sql: &str) -> Result<(), AttachError> {
    for statement in split_statements(sql) {
        let statement = strip_leading_comments(statement);
        let lowered = statement.to_ascii_lowercase();
        if !lowered.trim_start().starts_with("attach") {
            continue;
        }
        let ok = match engine {
            AttachEngine::Sqlite => lowered.contains("mode=ro") || lowered.contains("immutable=1"),
            AttachEngine::Duckdb => lowered.contains("read_only") || lowered.contains("readonly"),
        };
        if !ok {
            return Err(AttachError::Writable(match engine {
                AttachEngine::Sqlite => "SQLite ATTACH must use a URI with mode=ro or immutable=1",
                AttachEngine::Duckdb => "DuckDB ATTACH must use the READ_ONLY option",
            }));
        }
    }
    Ok(())
}

fn split_statements(sql: &str) -> Vec<&str> {
    let bytes = sql.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' | b'"' | b'`' => {
                let quote = bytes[i];
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == quote {
                        if i + 1 < bytes.len() && bytes[i + 1] == quote {
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            b'-' if i + 1 < bytes.len() && bytes[i + 1] == b'-' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
            }
            b';' => {
                out.push(&sql[start..i]);
                start = i + 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    if start < sql.len() {
        out.push(&sql[start..]);
    }
    out
}

fn strip_leading_comments(sql: &str) -> &str {
    let mut rest = sql.trim_start();
    loop {
        if let Some(after) = rest.strip_prefix("--") {
            rest = after.split_once('\n').map(|(_, tail)| tail).unwrap_or("");
            rest = rest.trim_start();
            continue;
        }
        if let Some(after) = rest.strip_prefix("/*") {
            if let Some((_, tail)) = after.split_once("*/") {
                rest = tail.trim_start();
                continue;
            }
            return "";
        }
        return rest;
    }
}
