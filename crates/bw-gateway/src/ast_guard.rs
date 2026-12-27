// SPDX-License-Identifier: Apache-2.0

//! Multi-dialect fail-closed SQL lexer, AST guardrail analyzer, and query rewriter
//! covering PostgreSQL, MySQL, MariaDB, SQLite, DuckDB, and ClickHouse.
//!
//! Enforces:
//! - Fail-closed parsing & multi-statement smuggling rejection (`;`)
//! - Dangerous OS/filesystem/privilege-escalation function blocking
//! - Destructive DDL/DML classification & `require_where_on_dml` tautology rejection
//! - `SELECT *` expansion stripping `DENY_HIDDEN` columns
//! - `LIMIT max_rows` injection & cap enforcement
//! - Row-Level Security (`WHERE`) predicate injection
//! - Automatic `BLIND_INDEX_ONLY` `WHERE col = '...'` -> `WHERE col_bidx = 'bidx:...'` rewriting
//! - Automatic `INSERT`/`UPDATE` PII literal `AES-256-GCM` encryption
//! - `EXPLAIN` sequential-scan row-cost cap checking & `DRY_RUN` rollback wrapping

use crate::auth::SessionContext;
use crate::crypto::{ColumnPolicy, CryptoEngine, PiiTransformer};
use crate::error::{GatewayError, GatewayResult};
use crate::policy::{DataPlaneAction, DbSchemaAction, PolicyRuleSet, RowScope, TableAction};
use bw_engine::catalog::EngineKind;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

/// Target SQL dialect handled by the lexer and guardrail engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SqlDialect {
    /// PostgreSQL (`17/18/19`).
    Postgres,
    /// MySQL (`8.0/8.4/9.7`).
    Mysql,
    /// MariaDB (`11.4/11.8/13.1`).
    Mariadb,
    /// SQLite (`3.53/3.54/3.55`).
    Sqlite,
    /// DuckDB (`1.4/1.5/2.0`).
    Duckdb,
    /// ClickHouse (`24/25/26`).
    Clickhouse,
}

impl SqlDialect {
    /// Maps an [`EngineKind`] to its SQL dialect.
    pub const fn from_engine(engine: EngineKind) -> Self {
        match engine {
            EngineKind::Postgres => Self::Postgres,
            EngineKind::Mysql => Self::Mysql,
            EngineKind::Mariadb => Self::Mariadb,
            EngineKind::Sqlite => Self::Sqlite,
            EngineKind::Duckdb => Self::Duckdb,
            EngineKind::Clickhouse => Self::Clickhouse,
            _ => Self::Postgres,
        }
    }
}

/// High-level SQL statement classification produced by the AST analyzer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum StatementKind {
    /// `SELECT` / `WITH ... SELECT` / `VALUES`.
    Select,
    /// `INSERT` / `REPLACE`.
    Insert,
    /// `UPDATE`.
    Update,
    /// `DELETE`.
    Delete,
    /// `CREATE TABLE` / `CREATE VIEW` / `CREATE INDEX` / `CREATE SCHEMA`.
    Create,
    /// `ALTER TABLE` / `ALTER SCHEMA`.
    Alter,
    /// `DROP TABLE` / `DROP INDEX` / `DROP VIEW` / `DROP SCHEMA` / `DROP DATABASE`.
    Drop,
    /// `TRUNCATE TABLE`.
    Truncate,
    /// `COPY` (PostgreSQL bulk copy).
    Copy,
    /// `EXPLAIN` plan inspection.
    Explain,
    /// `PRAGMA` (SQLite / DuckDB).
    Pragma,
    /// `SHOW` / `DESCRIBE` metadata inspection.
    Show,
    /// `BEGIN` / `COMMIT` / `ROLLBACK` / `SET`.
    TransactionOrSession,
}

/// Structured AST inspection result produced before policy evaluation and rewriting.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedSql {
    /// Leading statement classification.
    pub kind: StatementKind,
    /// Mapped Layer 2 DB/schema action, if any.
    pub db_action: Option<DbSchemaAction>,
    /// Mapped Layer 3 table action, if any.
    pub table_action: Option<TableAction>,
    /// Mapped Layer 6 data-plane action.
    pub data_plane: DataPlaneAction,
    /// Referenced table identifiers (normalized lowercase).
    pub tables: Vec<String>,
    /// Referenced column identifiers when explicitly projected/modified (empty for `SELECT *`).
    pub columns: Vec<String>,
    /// Whether `SELECT *` (wildcard projection) was detected.
    pub has_select_star: bool,
    /// Whether the statement mutates data or schema.
    pub is_write: bool,
    /// Whether the statement inspects schema metadata (`information_schema`, `pg_catalog`, `PRAGMA table_info`, `SHOW COLUMNS`).
    pub is_introspection: bool,
    /// Whether a `CREATE INDEX` omits `CONCURRENTLY` (non-concurrent lock risk).
    pub non_concurrent_index: bool,
    /// Whether a `WHERE` clause is present.
    pub has_where: bool,
    /// Whether the `WHERE` clause is trivially tautological (`1=1`, `'a'='a'`, `TRUE`).
    pub has_tautological_where: bool,
    /// Existing numeric `LIMIT` value if present.
    pub existing_limit: Option<u64>,
    /// Normalized single-statement SQL with leading/trailing whitespace and trailing `;` stripped.
    pub normalized_sql: String,
}

/// Lexical token kinds emitted by the multi-dialect SQL tokenizer.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    Word(String),
    StringLit(String),
    Number(String),
    Symbol(char),
    Semicolon,
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    start: usize,
    end: usize,
}

/// Fail-closed multi-dialect SQL tokenizer rejecting unclosed quotes/comments and null bytes.
fn tokenize_sql(sql: &str) -> GatewayResult<Vec<Token>> {
    if sql.contains('\0') {
        return Err(GatewayError::SqlGuardrailRejected(
            "SQL payload contains illegal NUL byte".to_string(),
        ));
    }
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comments: `-- ...` or `# ...` (MySQL)
        if (b == b'-' && i + 1 < len && bytes[i + 1] == b'-') || b == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comments: `/* ... */` (fail closed if unclosed; reject MySQL conditional `/*!...*/` smuggling)
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            if i + 2 < len && bytes[i + 2] == b'!' {
                return Err(GatewayError::SqlGuardrailRejected(
                    "MySQL conditional comment smuggling (`/*!...*/`) is forbidden".to_string(),
                ));
            }
            let mut closed = false;
            i += 2;
            while i + 1 < len {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(GatewayError::SqlGuardrailRejected(
                    "unclosed block comment in SQL payload".to_string(),
                ));
            }
            continue;
        }
        // Dollar-quoted strings `$$...$$` or tagged `$tag$...$tag$` (PostgreSQL)
        if b == b'$' {
            let start = i;
            let mut tag_end = i + 1;
            while tag_end < len
                && (bytes[tag_end].is_ascii_alphanumeric() || bytes[tag_end] == b'_')
            {
                tag_end += 1;
            }
            if tag_end < len && bytes[tag_end] == b'$' {
                // Distinguish `$1` positional parameter from `$tag$` dollar quote:
                // positional parameters have digits only and NO closing `$`.
                let delimiter = &sql[start..=tag_end];
                let body_start = tag_end + 1;
                if let Some(rel_close) = sql[body_start..].find(delimiter) {
                    let body = sql[body_start..body_start + rel_close].to_string();
                    i = body_start + rel_close + delimiter.len();
                    tokens.push(Token {
                        kind: TokenKind::StringLit(body),
                        start,
                        end: i,
                    });
                    continue;
                }
                return Err(GatewayError::SqlGuardrailRejected(format!(
                    "unclosed dollar-quoted string ({delimiter}) in SQL payload"
                )));
            }
        }
        // Single-quoted string literals `'...'`
        if b == b'\'' {
            let start = i;
            i += 1;
            let mut out = String::new();
            let mut closed = false;
            while i < len {
                if bytes[i] == b'\'' {
                    if i + 1 < len && bytes[i + 1] == b'\'' {
                        out.push('\'');
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                if bytes[i] == b'\\' && i + 1 < len {
                    out.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                let ch = sql[i..].chars().next().unwrap_or('\0');
                out.push(ch);
                i += ch.len_utf8();
            }
            if !closed {
                return Err(GatewayError::SqlGuardrailRejected(
                    "unclosed single-quoted string literal".to_string(),
                ));
            }
            tokens.push(Token {
                kind: TokenKind::StringLit(out),
                start,
                end: i,
            });
            continue;
        }
        // Quoted identifiers `"..."` or `` `...` ``
        if b == b'"' || b == b'`' {
            let quote = b;
            let start = i;
            i += 1;
            let mut out = String::new();
            let mut closed = false;
            while i < len {
                if bytes[i] == quote {
                    if i + 1 < len && bytes[i + 1] == quote {
                        out.push(quote as char);
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                let ch = sql[i..].chars().next().unwrap_or('\0');
                out.push(ch);
                i += ch.len_utf8();
            }
            if !closed {
                return Err(GatewayError::SqlGuardrailRejected(
                    "unclosed quoted identifier".to_string(),
                ));
            }
            tokens.push(Token {
                kind: TokenKind::Word(out),
                start,
                end: i,
            });
            continue;
        }
        // Semicolon statement separator
        if b == b';' {
            tokens.push(Token {
                kind: TokenKind::Semicolon,
                start: i,
                end: i + 1,
            });
            i += 1;
            continue;
        }
        // Numeric literals
        if b.is_ascii_digit() {
            let start = i;
            while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            tokens.push(Token {
                kind: TokenKind::Number(sql[start..i].to_string()),
                start,
                end: i,
            });
            continue;
        }
        // Identifiers / keywords
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < len
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
            {
                i += 1;
            }
            tokens.push(Token {
                kind: TokenKind::Word(sql[start..i].to_string()),
                start,
                end: i,
            });
            continue;
        }
        // Single-character punctuation/operators
        let start = i;
        let ch = sql[i..].chars().next().unwrap_or('?');
        i += ch.len_utf8();
        tokens.push(Token {
            kind: TokenKind::Symbol(ch),
            start,
            end: i,
        });
    }

    Ok(tokens)
}

/// Checks whether `fn_name` maps to a blocked [`crate::control::UniversalOp`] via the
/// compile-time `phf` `O(1)` Universal Command Map.
fn is_blocked_sql_function(fn_name: &str) -> bool {
    crate::control::maps::lookup_sql_function_op(fn_name)
        .is_some_and(crate::control::UniversalOp::is_blocked_for_non_admin)
}

/// Splits a SQL script into individual non-empty statements for per-statement
/// parse, policy, rewrite, and execution.
///
/// Tokenizes the script first so semicolons inside single-quoted literals,
/// quoted identifiers, dollar-quoted strings, and comments never split a
/// statement. Every returned statement still goes through
/// [`parse_and_guard_sql`], so multi-statement payloads cannot bypass guards.
///
/// # Errors
/// Returns [`GatewayError::SqlGuardrailRejected`] when the script is empty,
/// contains unclosed quotes/comments, or contains forbidden conditional comments.
pub fn split_sql_statements(sql: &str) -> GatewayResult<Vec<String>> {
    let tokens = tokenize_sql(sql)?;
    let mut out = Vec::new();
    let mut stmt_start: Option<usize> = None;
    let mut stmt_end = 0usize;
    let mut in_trigger = false;
    let mut trigger_prefix_active = false;
    let mut trigger_prefix_words = 0usize;
    let mut trigger_blocks: Vec<TriggerBlock> = Vec::new();
    let mut index = 0usize;

    while index < tokens.len() {
        let token = &tokens[index];
        if matches!(token.kind, TokenKind::Semicolon) {
            if in_trigger && !trigger_blocks.is_empty() {
                stmt_end = token.end;
                index += 1;
                continue;
            }
            if let Some(start) = stmt_start.take() {
                let piece = sql[start..stmt_end].trim();
                if !piece.is_empty() {
                    out.push(piece.to_string());
                }
            }
            in_trigger = false;
            trigger_prefix_active = false;
            trigger_prefix_words = 0;
            trigger_blocks.clear();
            index += 1;
            continue;
        }
        if stmt_start.is_none() {
            stmt_start = Some(token.start);
            if let TokenKind::Word(word) = &token.kind {
                if word.eq_ignore_ascii_case("CREATE") {
                    trigger_prefix_active = true;
                    trigger_prefix_words = 1;
                }
            }
        } else if trigger_prefix_active {
            if let TokenKind::Word(word) = &token.kind {
                let upper = word.to_ascii_uppercase();
                trigger_prefix_words += 1;
                if upper == "TRIGGER" {
                    in_trigger = true;
                    trigger_prefix_active = false;
                } else if matches!(
                    upper.as_str(),
                    "TABLE"
                        | "VIEW"
                        | "INDEX"
                        | "FUNCTION"
                        | "PROCEDURE"
                        | "DATABASE"
                        | "SCHEMA"
                        | "SEQUENCE"
                        | "TYPE"
                        | "EXTENSION"
                        | "POLICY"
                        | "ROLE"
                        | "USER"
                ) || trigger_prefix_words > 12
                {
                    trigger_prefix_active = false;
                }
            }
        }
        if in_trigger && advance_trigger_blocks(&tokens, index, &mut trigger_blocks) {
            stmt_end = tokens[index + 1].end;
            index += 2;
            continue;
        }
        stmt_end = token.end;
        index += 1;
    }
    if let Some(start) = stmt_start {
        let piece = sql[start..stmt_end].trim();
        if !piece.is_empty() {
            out.push(piece.to_string());
        }
    }
    if out.is_empty() {
        return Err(GatewayError::SqlGuardrailRejected(
            "empty SQL statement".to_string(),
        ));
    }
    Ok(out)
}

/// Returns true when a SQL statement contains a projection `SELECT *` (or
/// `table.*`) that needs schema reflection for column expansion.
pub fn sql_has_select_star(sql: &str) -> GatewayResult<bool> {
    let tokens = tokenize_sql(sql)?;
    let words_upper: Vec<String> = tokens
        .iter()
        .filter_map(|token| match &token.kind {
            TokenKind::Word(word) => Some(word.to_ascii_uppercase()),
            _ => None,
        })
        .collect();
    let Some(lead) = words_upper.first().map(String::as_str) else {
        return Ok(false);
    };
    let kind = match lead {
        "SELECT" | "VALUES" => StatementKind::Select,
        "WITH" => {
            if words_upper.iter().any(|word| word == "DELETE") {
                StatementKind::Delete
            } else if words_upper.iter().any(|word| word == "UPDATE") {
                StatementKind::Update
            } else if words_upper.iter().any(|word| word == "INSERT") {
                StatementKind::Insert
            } else {
                StatementKind::Select
            }
        }
        _ => return Ok(false),
    };
    Ok(detect_select_star(&tokens, kind))
}

fn is_create_trigger_tokens(tokens: &[Token]) -> bool {
    let mut saw_create = false;
    let mut words_seen = 0usize;
    for token in tokens {
        if let TokenKind::Word(word) = &token.kind {
            let upper = word.to_ascii_uppercase();
            if !saw_create {
                if upper == "CREATE" {
                    saw_create = true;
                    continue;
                }
                return false;
            }
            words_seen += 1;
            if upper == "TRIGGER" {
                return true;
            }
            if matches!(
                upper.as_str(),
                "TABLE"
                    | "VIEW"
                    | "INDEX"
                    | "FUNCTION"
                    | "PROCEDURE"
                    | "DATABASE"
                    | "SCHEMA"
                    | "SEQUENCE"
                    | "TYPE"
                    | "EXTENSION"
                    | "POLICY"
                    | "ROLE"
                    | "USER"
            ) || words_seen > 12
            {
                return false;
            }
        }
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TriggerBlock {
    Begin,
    Case,
    If,
    While,
    Loop,
    Repeat,
}

/// Updates the trigger block stack for one token. Returns `true` when the token
/// after `index` is the keyword part of a compound `END IF` / `END CASE` /
/// `END WHILE` / `END LOOP` / `END REPEAT` closer and must be skipped.
fn advance_trigger_blocks(tokens: &[Token], index: usize, blocks: &mut Vec<TriggerBlock>) -> bool {
    let TokenKind::Word(word) = &tokens[index].kind else {
        return false;
    };
    let upper = word.to_ascii_uppercase();
    match upper.as_str() {
        "BEGIN" => blocks.push(TriggerBlock::Begin),
        "CASE" => blocks.push(TriggerBlock::Case),
        "IF" => {
            let is_function_call = matches!(
                tokens.get(index + 1).map(|token| &token.kind),
                Some(TokenKind::Symbol('('))
            );
            if !is_function_call {
                blocks.push(TriggerBlock::If);
            }
        }
        "WHILE" => blocks.push(TriggerBlock::While),
        "LOOP" => blocks.push(TriggerBlock::Loop),
        "REPEAT" => blocks.push(TriggerBlock::Repeat),
        "END" => {
            blocks.pop();
            let next_is_closer = matches!(
                tokens.get(index + 1).map(|token| &token.kind),
                Some(TokenKind::Word(next))
                    if matches!(
                        next.to_ascii_uppercase().as_str(),
                        "IF" | "CASE" | "WHILE" | "LOOP" | "REPEAT"
                    )
            );
            return next_is_closer;
        }
        _ => {}
    }
    false
}

fn semicolons_only_inside_trigger_body(tokens: &[Token]) -> bool {
    let mut blocks: Vec<TriggerBlock> = Vec::new();
    let mut index = 0usize;
    while index < tokens.len() {
        if matches!(tokens[index].kind, TokenKind::Semicolon) && blocks.is_empty() {
            return false;
        }
        if advance_trigger_blocks(tokens, index, &mut blocks) {
            index += 2;
        } else {
            index += 1;
        }
    }
    true
}

/// Parses and validates a single SQL statement fail-closed across all supported dialects.
///
/// # Errors
/// Returns [`GatewayError::SqlGuardrailRejected`] on unparseable SQL, multi-statement
/// smuggling, dangerous OS/filesystem escapes, or privilege escalation attempts.
pub fn parse_and_guard_sql(
    sql: &str,
    dialect: SqlDialect,
    block_dangerous_functions: bool,
) -> GatewayResult<ParsedSql> {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return Err(GatewayError::SqlGuardrailRejected(
            "empty SQL statement".to_string(),
        ));
    }
    let mut tokens = tokenize_sql(trimmed)?;
    if tokens.is_empty() {
        return Err(GatewayError::SqlGuardrailRejected(
            "SQL payload contains only comments or whitespace".to_string(),
        ));
    }

    // Strip a single trailing semicolon; reject any interior semicolon (multi-statement smuggling).
    while matches!(tokens.last().map(|t| &t.kind), Some(TokenKind::Semicolon)) {
        tokens.pop();
    }
    if tokens
        .iter()
        .any(|t| matches!(t.kind, TokenKind::Semicolon))
        && (!is_create_trigger_tokens(&tokens) || !semicolons_only_inside_trigger_body(&tokens))
    {
        return Err(GatewayError::SqlGuardrailRejected(
            "multi-statement SQL payloads are forbidden (smuggling protection)".to_string(),
        ));
    }
    if tokens.is_empty() {
        return Err(GatewayError::SqlGuardrailRejected(
            "empty SQL statement".to_string(),
        ));
    }

    let words_upper: Vec<String> = tokens
        .iter()
        .filter_map(|t| match &t.kind {
            TokenKind::Word(w) => Some(w.to_ascii_uppercase()),
            _ => None,
        })
        .collect();
    if words_upper.is_empty() {
        return Err(GatewayError::SqlGuardrailRejected(
            "unparseable SQL payload (no SQL keywords found)".to_string(),
        ));
    }

    // ── Dangerous OS / Filesystem / Privilege Escalation & Evasion Blocking ──
    if block_dangerous_functions {
        let anon = SessionContext {
            agent_id: String::new(),
            role: crate::auth::GatewayRole::BranchDev,
            tenant_id: None,
            branch_scope: None,
            token_id: None,
            expires_at: None,
        };
        if let Some(hit) = crate::control::run_sql_catchers(trimmed, &anon, 0)
            .into_iter()
            .find(|h| !h.rule_id.starts_with("catcher.tautology."))
        {
            return Err(GatewayError::SqlGuardrailRejected(format!(
                "[{}] {}",
                hit.rule_id, hit.detail
            )));
        }
        check_dangerous_constructs(&tokens, &words_upper, dialect)?;
        validate_sqlparser_ast(trimmed, dialect)?;
    }

    // Classify leading statement (handling `WITH ... SELECT` CTEs cleanly).
    let lead = words_upper[0].as_str();
    let kind = match lead {
        "SELECT" | "VALUES" => StatementKind::Select,
        "WITH" => {
            if words_upper.iter().any(|w| w == "DELETE") {
                StatementKind::Delete
            } else if words_upper.iter().any(|w| w == "UPDATE") {
                StatementKind::Update
            } else if words_upper.iter().any(|w| w == "INSERT") {
                StatementKind::Insert
            } else {
                StatementKind::Select
            }
        }
        "INSERT" | "REPLACE" => StatementKind::Insert,
        "UPDATE" => StatementKind::Update,
        "DELETE" => StatementKind::Delete,
        "CREATE" => StatementKind::Create,
        "ALTER" => StatementKind::Alter,
        "DROP" => StatementKind::Drop,
        "TRUNCATE" => StatementKind::Truncate,
        "COPY" => StatementKind::Copy,
        "EXPLAIN" => StatementKind::Explain,
        "PRAGMA" => StatementKind::Pragma,
        "SHOW" | "DESCRIBE" | "DESC" => StatementKind::Show,
        "BEGIN" | "START" | "COMMIT" | "ROLLBACK" | "SAVEPOINT" | "SET" => {
            StatementKind::TransactionOrSession
        }
        other => {
            return Err(GatewayError::SqlGuardrailRejected(format!(
                "unsupported or unrecognized SQL statement starting with '{other}' (fail-closed)"
            )));
        }
    };

    // SQLite/DuckDB PRAGMA allowlist when dangerous function blocking is enabled.
    if kind == StatementKind::Pragma && block_dangerous_functions {
        let pragma_name = words_upper.get(1).map(String::as_str).unwrap_or("");
        const ALLOWED_PRAGMAS: &[&str] = &[
            "TABLE_INFO",
            "TABLE_XINFO",
            "INDEX_LIST",
            "INDEX_INFO",
            "FOREIGN_KEY_LIST",
            "DATABASE_LIST",
            "USER_VERSION",
            "BUSY_TIMEOUT",
        ];
        if !ALLOWED_PRAGMAS.contains(&pragma_name) {
            return Err(GatewayError::SqlGuardrailRejected(format!(
                "PRAGMA '{pragma_name}' is not in the safe read-only PRAGMA allowlist"
            )));
        }
    }

    let (db_action, table_action, data_plane, is_write, non_concurrent_index) =
        classify_actions(kind, &words_upper);

    let mut tables = extract_table_names(&tokens, kind);
    let has_select_star = detect_select_star(&tokens, kind);
    let mut columns = extract_referenced_columns(&tokens, kind, has_select_star);
    // Augment tables & columns with full `sqlparser` AST walk across ALL clauses
    // (WHERE, ORDER BY, GROUP BY, HAVING, JOIN ON, RETURNING, CREATE VIEW, aliases, quoted idents).
    let (ast_tables, ast_columns) = extract_ast_tables_and_columns(trimmed, dialect);
    for t in ast_tables {
        if !tables.contains(&t) {
            tables.push(t);
        }
    }
    for c in ast_columns {
        if !columns.contains(&c) {
            columns.push(c);
        }
    }
    let is_introspection = detect_introspection(&words_upper, kind);
    let (has_where, has_tautological_where) = analyze_where_clause(&tokens);
    let existing_limit = extract_limit(&tokens);

    let normalized_sql = trimmed.trim_end_matches(';').trim().to_string();
    Ok(ParsedSql {
        kind,
        db_action,
        table_action,
        data_plane,
        tables,
        columns,
        has_select_star,
        is_write,
        is_introspection,
        non_concurrent_index,
        has_where,
        has_tautological_where,
        existing_limit,
        normalized_sql,
    })
}

fn check_dangerous_constructs(
    tokens: &[Token],
    words_upper: &[String],
    dialect: SqlDialect,
) -> GatewayResult<()> {
    // 1. Block dangerous function calls (`fn_name(`)
    for idx in 0..tokens.len() {
        if let TokenKind::Word(ref w) = tokens[idx].kind {
            let next_is_paren = tokens
                .get(idx + 1)
                .is_some_and(|t| matches!(t.kind, TokenKind::Symbol('(')));
            let lc = w.to_ascii_lowercase();
            if next_is_paren && is_blocked_sql_function(&lc) {
                return Err(GatewayError::SqlGuardrailRejected(format!(
                    "dangerous host/filesystem function '{lc}()' is blocked"
                )));
            }
        }
    }

    // 2. Block `COPY ... PROGRAM`
    if words_upper.first().map(String::as_str) == Some("COPY")
        && words_upper.iter().any(|w| w == "PROGRAM")
    {
        return Err(GatewayError::SqlGuardrailRejected(
            "COPY ... PROGRAM shell execution is blocked".to_string(),
        ));
    }

    // 3. Block MySQL/MariaDB `INTO OUTFILE` / `INTO DUMPFILE`
    for win in words_upper.windows(2) {
        if win[0] == "INTO" && (win[1] == "OUTFILE" || win[1] == "DUMPFILE") {
            return Err(GatewayError::SqlGuardrailRejected(format!(
                "filesystem write 'INTO {}' is blocked",
                win[1]
            )));
        }
    }

    // 4. Block SQLite/DuckDB `ATTACH` / `DETACH`
    if matches!(
        words_upper.first().map(String::as_str),
        Some("ATTACH" | "DETACH")
    ) {
        return Err(GatewayError::SqlGuardrailRejected(format!(
            "host database escape '{}' is blocked for {:?} sessions",
            words_upper[0], dialect
        )));
    }

    // 5. Block privilege escalation (`CREATE ROLE`, `ALTER ROLE`, `DROP ROLE`, `SET ROLE`, `GRANT`, `ALTER SYSTEM`)
    //    and `SET search_path` schema-hijack attempts.
    if let (Some(first), Some(second)) = (words_upper.first(), words_upper.get(1)) {
        if (matches!(first.as_str(), "CREATE" | "ALTER" | "DROP" | "SET")
            && matches!(second.as_str(), "ROLE" | "USER" | "SYSTEM"))
            || first == "GRANT"
            || first == "REVOKE"
        {
            return Err(GatewayError::SqlGuardrailRejected(format!(
                "privilege escalation statement '{first} {second}' is blocked"
            )));
        }
        if first == "SET"
            && (second == "SEARCH_PATH"
                || (matches!(second.as_str(), "LOCAL" | "SESSION")
                    && words_upper.get(2).map(String::as_str) == Some("SEARCH_PATH")))
        {
            return Err(GatewayError::SqlGuardrailRejected(
                "SET search_path is blocked (prevents implicit schema ACL bypass)".to_string(),
            ));
        }
    }

    Ok(())
}

fn classify_actions(
    kind: StatementKind,
    words_upper: &[String],
) -> (
    Option<DbSchemaAction>,
    Option<TableAction>,
    DataPlaneAction,
    bool,
    bool,
) {
    let second = words_upper.get(1).map(String::as_str).unwrap_or("");
    let has_vector_op = words_upper.iter().any(|w| {
        matches!(
            w.as_str(),
            "COSINE_DISTANCE" | "L2_DISTANCE" | "INNER_PRODUCT" | "VECTOR"
        )
    });
    match kind {
        StatementKind::Select => (
            Some(DbSchemaAction::SchemaUsage),
            Some(TableAction::Select),
            if has_vector_op {
                DataPlaneAction::VectorSearch
            } else {
                DataPlaneAction::QueryExecute
            },
            false,
            false,
        ),
        StatementKind::Insert => {
            let is_upsert = words_upper.windows(2).any(|w| {
                (w[0] == "ON" && w[1] == "CONFLICT") || (w[0] == "ON" && w[1] == "DUPLICATE")
            });
            (
                None,
                Some(if is_upsert {
                    TableAction::Upsert
                } else {
                    TableAction::Insert
                }),
                DataPlaneAction::QueryExecute,
                true,
                false,
            )
        }
        StatementKind::Update => (
            None,
            Some(TableAction::Update),
            DataPlaneAction::QueryExecute,
            true,
            false,
        ),
        StatementKind::Delete => (
            None,
            Some(TableAction::Delete),
            DataPlaneAction::QueryExecute,
            true,
            false,
        ),
        StatementKind::Create => match second {
            "DATABASE" => (
                Some(DbSchemaAction::DbCreate),
                None,
                DataPlaneAction::QueryExecute,
                true,
                false,
            ),
            "SCHEMA" => (
                Some(DbSchemaAction::SchemaCreate),
                None,
                DataPlaneAction::QueryExecute,
                true,
                false,
            ),
            "INDEX" | "UNIQUE" => {
                let concurrent = words_upper.iter().any(|w| w == "CONCURRENTLY");
                (
                    None,
                    Some(TableAction::IndexCreate),
                    DataPlaneAction::QueryExecute,
                    true,
                    !concurrent,
                )
            }
            _ => (
                None,
                Some(TableAction::Create),
                DataPlaneAction::QueryExecute,
                true,
                false,
            ),
        },
        StatementKind::Alter => match second {
            "SCHEMA" => (
                Some(DbSchemaAction::SchemaAlter),
                None,
                DataPlaneAction::QueryExecute,
                true,
                false,
            ),
            _ => {
                let drops_col = words_upper
                    .windows(2)
                    .any(|w| w[0] == "DROP" && (w[1] == "COLUMN" || w[1] != "CONSTRAINT"));
                (
                    None,
                    Some(if drops_col {
                        TableAction::AlterDropCol
                    } else {
                        TableAction::AlterAddCol
                    }),
                    DataPlaneAction::QueryExecute,
                    true,
                    false,
                )
            }
        },
        StatementKind::Drop => match second {
            "DATABASE" => (
                Some(DbSchemaAction::DbDrop),
                None,
                DataPlaneAction::QueryExecute,
                true,
                false,
            ),
            "SCHEMA" => (
                Some(DbSchemaAction::SchemaDrop),
                None,
                DataPlaneAction::QueryExecute,
                true,
                false,
            ),
            "INDEX" => (
                None,
                Some(TableAction::IndexDrop),
                DataPlaneAction::QueryExecute,
                true,
                false,
            ),
            _ => (
                None,
                Some(TableAction::Drop),
                DataPlaneAction::QueryExecute,
                true,
                false,
            ),
        },
        StatementKind::Truncate => (
            None,
            Some(TableAction::Truncate),
            DataPlaneAction::QueryExecute,
            true,
            false,
        ),
        StatementKind::Copy => {
            let is_to_stdout = words_upper.iter().any(|w| w == "TO");
            (
                None,
                Some(if is_to_stdout {
                    TableAction::Select
                } else {
                    TableAction::Insert
                }),
                if is_to_stdout {
                    DataPlaneAction::BulkExport
                } else {
                    DataPlaneAction::QueryExecute
                },
                !is_to_stdout,
                false,
            )
        }
        StatementKind::Explain => (
            None,
            Some(TableAction::Select),
            DataPlaneAction::ExplainOnly,
            false,
            false,
        ),
        StatementKind::Pragma | StatementKind::Show | StatementKind::TransactionOrSession => (
            Some(DbSchemaAction::SchemaUsage),
            None,
            DataPlaneAction::QueryExecute,
            false,
            false,
        ),
    }
}

fn extract_table_names(tokens: &[Token], kind: StatementKind) -> Vec<String> {
    let mut tables = Vec::new();
    let mut push_unique = |raw: &str| {
        let clean = raw
            .rsplit('.')
            .next()
            .unwrap_or(raw)
            .trim()
            .to_ascii_lowercase();
        if !clean.is_empty() && !tables.contains(&clean) {
            tables.push(clean);
        }
    };

    let read_qualified_name = |start_idx: usize| -> Option<String> {
        let TokenKind::Word(first) = &tokens.get(start_idx)?.kind else {
            return None;
        };
        if matches!(
            tokens.get(start_idx + 1).map(|t| &t.kind),
            Some(TokenKind::Symbol('.'))
        ) {
            if let Some(TokenKind::Word(second)) = tokens.get(start_idx + 2).map(|t| &t.kind) {
                return Some(format!("{first}.{second}"));
            }
        }
        Some(first.clone())
    };

    let mut i = 0usize;
    while i < tokens.len() {
        if let TokenKind::Word(ref w) = tokens[i].kind {
            let up = w.to_ascii_uppercase();
            let target_idx = match up.as_str() {
                "FROM" | "JOIN" | "INTO" => Some(i + 1),
                "UPDATE" if kind == StatementKind::Update => Some(i + 1),
                "TRUNCATE" => {
                    if matches!(
                        tokens.get(i + 1).map(|t| &t.kind),
                        Some(TokenKind::Word(nw)) if nw.eq_ignore_ascii_case("TABLE")
                    ) {
                        Some(i + 2)
                    } else {
                        Some(i + 1)
                    }
                }
                "TABLE"
                    if matches!(
                        kind,
                        StatementKind::Create | StatementKind::Alter | StatementKind::Drop
                    ) =>
                {
                    // Skip optional `IF [NOT] EXISTS`
                    let mut j = i + 1;
                    while let Some(TokenKind::Word(nw)) = tokens.get(j).map(|t| &t.kind) {
                        if matches!(nw.to_ascii_uppercase().as_str(), "IF" | "NOT" | "EXISTS") {
                            j += 1;
                        } else {
                            break;
                        }
                    }
                    Some(j)
                }
                "COPY" if kind == StatementKind::Copy => Some(i + 1),
                _ => None,
            };
            if let Some(idx) = target_idx {
                if let Some(name) = read_qualified_name(idx) {
                    let up_name = name.to_ascii_uppercase();
                    if !matches!(up_name.as_str(), "SELECT" | "VALUES" | "LATERAL") {
                        push_unique(&name);
                    }
                }
            }
        }
        i += 1;
    }
    tables
}

fn detect_select_star(tokens: &[Token], kind: StatementKind) -> bool {
    if kind != StatementKind::Select {
        return false;
    }
    // Track projection state across top-level SELECT, CTEs (`WITH ... AS (SELECT ...)`),
    // subqueries, and compound `UNION`/`INTERSECT`/`EXCEPT` branches.
    let mut proj_depths: Vec<usize> = Vec::new();
    let mut paren_depth = 0usize;
    for (idx, tok) in tokens.iter().enumerate() {
        match &tok.kind {
            TokenKind::Word(w) if w.eq_ignore_ascii_case("SELECT") => {
                proj_depths.push(paren_depth);
            }
            TokenKind::Word(w) if w.eq_ignore_ascii_case("FROM") => {
                if proj_depths.last().copied() == Some(paren_depth) {
                    proj_depths.pop();
                }
            }
            TokenKind::Symbol('(') => paren_depth += 1,
            TokenKind::Symbol(')') => {
                if proj_depths.last().copied() == Some(paren_depth) {
                    proj_depths.pop();
                }
                paren_depth = paren_depth.saturating_sub(1);
            }
            TokenKind::Symbol('*') if proj_depths.last().copied() == Some(paren_depth) => {
                // Ignore `COUNT(*)` where `*` is immediately enclosed in `(` `)`.
                let prev_open = idx > 0 && matches!(tokens[idx - 1].kind, TokenKind::Symbol('('));
                let next_close = matches!(
                    tokens.get(idx + 1).map(|t| &t.kind),
                    Some(TokenKind::Symbol(')'))
                );
                if !(prev_open && next_close) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn extract_referenced_columns(
    tokens: &[Token],
    kind: StatementKind,
    has_select_star: bool,
) -> Vec<String> {
    if has_select_star {
        return Vec::new();
    }
    let mut cols = Vec::new();
    let mut push_col = |w: &str| {
        let lc = w.to_ascii_lowercase();
        const SQL_KW: &[&str] = &[
            "select",
            "distinct",
            "as",
            "from",
            "where",
            "and",
            "or",
            "not",
            "in",
            "is",
            "null",
            "true",
            "false",
            "case",
            "when",
            "then",
            "else",
            "end",
            "count",
            "sum",
            "avg",
            "min",
            "max",
            "coalesce",
            "set",
            "values",
            "into",
            "update",
            "insert",
            "delete",
            "returning",
            "over",
            "partition",
            "order",
            "by",
            "asc",
            "desc",
            "rows",
            "range",
            "between",
            "unbounded",
            "preceding",
            "following",
            "current",
            "row",
            "union",
            "all",
            "intersect",
            "except",
            "with",
            "recursive",
            "cast",
        ];
        if !SQL_KW.contains(&lc.as_str()) && !cols.contains(&lc) {
            cols.push(lc);
        }
    };

    match kind {
        StatementKind::Select => {
            // Capture columns from EVERY `SELECT ... FROM` projection across CTEs,
            // subqueries, window `OVER (PARTITION BY ... ORDER BY ...)` clauses, and
            // compound `UNION`/`INTERSECT`/`EXCEPT` queries.
            let mut proj_depths: Vec<usize> = Vec::new();
            let mut depth = 0usize;
            let mut idx = 0usize;
            while idx < tokens.len() {
                match &tokens[idx].kind {
                    TokenKind::Word(w) if w.eq_ignore_ascii_case("SELECT") => {
                        proj_depths.push(depth);
                    }
                    TokenKind::Word(w) if w.eq_ignore_ascii_case("FROM") => {
                        if proj_depths.last().copied() == Some(depth) {
                            proj_depths.pop();
                        }
                    }
                    TokenKind::Symbol('(') => depth += 1,
                    TokenKind::Symbol(')') => {
                        if proj_depths.last().copied() == Some(depth) {
                            proj_depths.pop();
                        }
                        depth = depth.saturating_sub(1);
                    }
                    TokenKind::Word(w) if !proj_depths.is_empty() => {
                        let is_fn = tokens
                            .get(idx + 1)
                            .is_some_and(|t| matches!(t.kind, TokenKind::Symbol('(')));
                        let is_table_prefix = tokens
                            .get(idx + 1)
                            .is_some_and(|t| matches!(t.kind, TokenKind::Symbol('.')));
                        if !is_fn && !is_table_prefix {
                            push_col(w);
                        }
                    }
                    _ => {}
                }
                idx += 1;
            }
        }
        StatementKind::Insert => {
            // Capture `INSERT INTO tbl (col1, col2) VALUES (...)`
            let mut in_cols = false;
            for tok in tokens {
                match &tok.kind {
                    TokenKind::Symbol('(') if !in_cols => in_cols = true,
                    TokenKind::Symbol(')') if in_cols => break,
                    TokenKind::Word(w) if in_cols => push_col(w),
                    TokenKind::Word(w) if w.eq_ignore_ascii_case("VALUES") => break,
                    _ => {}
                }
            }
        }
        StatementKind::Update => {
            // Capture `SET col = ...`
            let mut in_set = false;
            for idx in 0..tokens.len() {
                match &tokens[idx].kind {
                    TokenKind::Word(w) if w.eq_ignore_ascii_case("SET") => in_set = true,
                    TokenKind::Word(w) if w.eq_ignore_ascii_case("WHERE") => break,
                    TokenKind::Word(w)
                        if in_set
                            && tokens
                                .get(idx + 1)
                                .is_some_and(|t| matches!(t.kind, TokenKind::Symbol('='))) =>
                    {
                        push_col(w);
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }

    cols
}

fn detect_introspection(words_upper: &[String], kind: StatementKind) -> bool {
    if matches!(kind, StatementKind::Show | StatementKind::Pragma) {
        return true;
    }
    words_upper.iter().any(|w| {
        matches!(
            w.as_str(),
            "INFORMATION_SCHEMA" | "PG_CATALOG" | "PG_ATTRIBUTE" | "SQLITE_MASTER"
        )
    })
}

fn analyze_where_clause(tokens: &[Token]) -> (bool, bool) {
    let where_pos = tokens
        .iter()
        .position(|t| matches!(&t.kind, TokenKind::Word(w) if w.eq_ignore_ascii_case("WHERE")));
    let Some(pos) = where_pos else {
        return (false, false);
    };
    let tail: Vec<&Token> = tokens[pos + 1..]
        .iter()
        .take_while(|t| {
            !matches!(
                &t.kind,
                TokenKind::Word(w)
                    if matches!(
                        w.to_ascii_uppercase().as_str(),
                        "ORDER" | "GROUP" | "LIMIT" | "OFFSET" | "RETURNING"
                    )
            )
        })
        .collect();
    if tail.is_empty() {
        return (true, true);
    }
    // Check single-token `WHERE TRUE` or `WHERE 1`
    if tail.len() == 1 {
        let taut = match &tail[0].kind {
            TokenKind::Word(w) => w.eq_ignore_ascii_case("TRUE"),
            TokenKind::Number(n) => n != "0",
            _ => false,
        };
        return (true, taut);
    }
    // Check `a = a` literal tautologies anywhere joined at top level or `OR TRUE` / `OR 1=1`
    for win in tail.windows(3) {
        if matches!(win[1].kind, TokenKind::Symbol('=')) {
            let same_lit = match (&win[0].kind, &win[2].kind) {
                (TokenKind::Number(a), TokenKind::Number(b)) => a == b,
                (TokenKind::StringLit(a), TokenKind::StringLit(b)) => a == b,
                _ => false,
            };
            if same_lit {
                return (true, true);
            }
        }
    }
    for win in tail.windows(2) {
        if matches!(&win[0].kind, TokenKind::Word(w) if w.eq_ignore_ascii_case("OR")) {
            let taut = match &win[1].kind {
                TokenKind::Word(w) => w.eq_ignore_ascii_case("TRUE"),
                TokenKind::Number(n) => n != "0",
                _ => false,
            };
            if taut {
                return (true, true);
            }
        }
    }
    (true, false)
}

fn extract_limit(tokens: &[Token]) -> Option<u64> {
    for idx in 0..tokens.len() {
        if let TokenKind::Word(ref w) = tokens[idx].kind {
            if w.eq_ignore_ascii_case("LIMIT") {
                if let Some(TokenKind::Number(n)) = tokens.get(idx + 1).map(|t| &t.kind) {
                    return n.parse::<u64>().ok();
                }
            }
        }
    }
    None
}

/// Output produced after applying AST guardrails and policy-driven SQL rewrites.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RewrittenSql {
    /// Final SQL ready for upstream engine execution.
    pub sql: String,
    /// Ordered list of rewrites applied (for audit & Live Agent Canvas telemetry).
    pub rewrites_applied: Vec<String>,
}

/// Enforces `require_where_on_dml` and rewrites a parsed SQL statement according to
/// the active policy rules, session context, schema metadata, and crypto engine:
/// - Rejects `UPDATE`/`DELETE` without a non-tautological `WHERE` clause
/// - Expands `SELECT *` using `table_columns` and strips `DENY_HIDDEN` columns
/// - Injects/caps `LIMIT max_rows`
/// - Injects Layer 5 RLS `WHERE` predicates
/// - Rewrites `WHERE col = 'plaintext'` -> `WHERE col_bidx = 'bidx:...'` for `BLIND_INDEX_ONLY`
/// - Encrypts `INSERT`/`UPDATE` PII string literals via `AES-256-GCM`
/// - Wraps in `BEGIN; ...; ROLLBACK;` when `dry_run` is `true`
///
/// # Errors
/// Returns [`GatewayError::SqlGuardrailRejected`] or [`GatewayError::Crypto`].
pub fn rewrite_sql(
    parsed: &ParsedSql,
    rules: &PolicyRuleSet,
    session: &SessionContext,
    crypto: &CryptoEngine,
    table_columns: &HashMap<String, Vec<String>>,
    dry_run: bool,
) -> GatewayResult<RewrittenSql> {
    // 1. Enforce `require_where` on UPDATE / DELETE (blocking missing & tautological WHERE)
    if rules.require_where && matches!(parsed.kind, StatementKind::Update | StatementKind::Delete) {
        if !parsed.has_where {
            return Err(GatewayError::SqlGuardrailRejected(format!(
                "{:?} statement missing required WHERE clause",
                parsed.kind
            )));
        }
        if parsed.has_tautological_where {
            return Err(GatewayError::SqlGuardrailRejected(format!(
                "{:?} statement contains tautological WHERE clause (e.g., 1=1 or TRUE)",
                parsed.kind
            )));
        }
    }

    let mut sql = parsed.normalized_sql.clone();
    let mut rewrites = Vec::new();
    let primary_table = parsed.tables.first().map(String::as_str);

    // 2. Expand `SELECT *` against known schema metadata and strip `DENY_HIDDEN` columns.
    if parsed.kind == StatementKind::Select && parsed.has_select_star {
        if let Some(tbl) = primary_table {
            if let Some(all_cols) = table_columns.get(tbl) {
                let visible: Vec<String> = all_cols
                    .iter()
                    .filter(|c| rules.column_policy(Some(tbl), c) != ColumnPolicy::DenyHidden)
                    .map(|c| format!("\"{}\"", c.replace('"', "\"\"")))
                    .collect();
                if !visible.is_empty() {
                    if let Some(expanded) = replace_select_star(&sql, &visible.join(", ")) {
                        sql = expanded;
                        rewrites.push(format!("select_star_expanded({tbl})"));
                    }
                }
            }
        }
    }

    // 3. Blind-index rewrite for `BLIND_INDEX_ONLY` columns in `WHERE col = 'lit'`.
    if matches!(
        parsed.kind,
        StatementKind::Select | StatementKind::Update | StatementKind::Delete
    ) {
        let (next_sql, bidx_count) =
            rewrite_blind_index_predicates(&sql, primary_table, rules, crypto)?;
        if bidx_count > 0 {
            sql = next_sql;
            rewrites.push(format!("blind_index_rewrite({bidx_count})"));
        }
    }

    // 4. Encrypt PII string literals on `INSERT INTO tbl (cols) VALUES (...)` and `UPDATE tbl SET col = '...'`.
    if parsed.kind == StatementKind::Insert {
        let (next_sql, enc_count) = encrypt_insert_literals(&sql, primary_table, rules, crypto)?;
        if enc_count > 0 {
            sql = next_sql;
            rewrites.push(format!("encrypt_insert_pii({enc_count})"));
        }
    } else if parsed.kind == StatementKind::Update {
        let (next_sql, enc_count) = encrypt_update_literals(&sql, primary_table, rules, crypto)?;
        if enc_count > 0 {
            sql = next_sql;
            rewrites.push(format!("encrypt_update_pii({enc_count})"));
        }
    }

    // 5. Inject Row-Level Security (`WHERE`) predicate for SELECT / UPDATE / DELETE.
    if matches!(
        parsed.kind,
        StatementKind::Select | StatementKind::Update | StatementKind::Delete
    ) && !parsed.is_introspection
    {
        if let Some(rls_pred) = build_rls_predicate(rules.row_scope, session)? {
            sql = inject_where_predicate(&sql, &rls_pred);
            rewrites.push(format!("rls_inject({:?})", rules.row_scope));
        }
    }

    // 6. Inject or cap `LIMIT max_rows` on non-introspection `SELECT`.
    if parsed.kind == StatementKind::Select && !parsed.is_introspection {
        match parsed.existing_limit {
            None => {
                sql = format!("{sql} LIMIT {}", rules.max_rows);
                rewrites.push(format!("limit_injected({})", rules.max_rows));
            }
            Some(lim) if lim > rules.max_rows => {
                sql = cap_existing_limit(&sql, rules.max_rows);
                rewrites.push(format!("limit_capped({lim}->{})", rules.max_rows));
            }
            Some(_) => {}
        }
    }

    // 7. Wrap in `BEGIN; ...; ROLLBACK;` when outcome is `DRY_RUN`.
    if dry_run {
        sql = format!("BEGIN; {sql}; ROLLBACK;");
        rewrites.push("dry_run_rollback_wrapper".to_string());
    }

    Ok(RewrittenSql {
        sql,
        rewrites_applied: rewrites,
    })
}

/// Inspects an `EXPLAIN` output text (PostgreSQL, MySQL, or SQLite) and rejects queries
/// whose estimated `Seq Scan` row count exceeds `max_seq_scan_rows`.
///
/// # Errors
/// Returns [`GatewayError::SqlGuardrailRejected`] when an oversized sequential scan is found.
pub fn check_explain_seq_scan(explain_output: &str, max_seq_scan_rows: u64) -> GatewayResult<()> {
    check_explain_plan(explain_output, max_seq_scan_rows, 0.0)
}

/// Inspects an `EXPLAIN` plan output for sequential scans above `max_seq_scan_rows`,
/// estimated planner total cost above `max_total_cost` (when `> 0.0`), and unindexed
/// Cartesian joins (`Nested Loop` without join filter/index condition).
///
/// # Errors
/// Returns [`GatewayError::SqlGuardrailRejected`] when any blast-radius threshold is exceeded.
pub fn check_explain_plan(
    explain_output: &str,
    max_seq_scan_rows: u64,
    max_total_cost: f64,
) -> GatewayResult<()> {
    static PG_SEQ_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if max_seq_scan_rows > 0 {
        if let Some(re) =
            PG_SEQ_RE.get_or_init(|| Regex::new(r"(?i)Seq Scan on\s+([^\s]+).*?rows=(\d+)").ok())
        {
            for cap in re.captures_iter(explain_output) {
                let table = cap.get(1).map(|m| m.as_str()).unwrap_or("unknown");
                if let Some(rows) = cap.get(2).and_then(|m| m.as_str().parse::<u64>().ok()) {
                    if rows > max_seq_scan_rows {
                        return Err(GatewayError::SqlGuardrailRejected(format!(
                            "EXPLAIN pre-flight blocked full Seq Scan on '{table}' (estimated {rows} rows > cap {max_seq_scan_rows})"
                        )));
                    }
                }
            }
        }
    }

    static PG_COST_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if max_total_cost > 0.0 {
        if let Some(re) =
            PG_COST_RE.get_or_init(|| Regex::new(r"cost=\d+(?:\.\d+)?\.\.(\d+(?:\.\d+)?)").ok())
        {
            for cap in re.captures_iter(explain_output) {
                if let Some(total) = cap.get(1).and_then(|m| m.as_str().parse::<f64>().ok()) {
                    if total > max_total_cost {
                        return Err(GatewayError::SqlGuardrailRejected(format!(
                            "EXPLAIN pre-flight blocked high-cost query (estimated cost {total:.1} > cap {max_total_cost:.1})"
                        )));
                    }
                }
            }
        }
    }

    // Detect PostgreSQL Cartesian product (`Nested Loop` with large row fanout and no Join Filter / Index Cond).
    let lower = explain_output.to_ascii_lowercase();
    if lower.contains("nested loop")
        && !lower.contains("join filter:")
        && !lower.contains("index cond:")
        && !lower.contains("hash cond:")
        && !lower.contains("merge cond:")
        && max_seq_scan_rows > 0
    {
        static NL_ROWS_RE: OnceLock<Option<Regex>> = OnceLock::new();
        if let Some(re) = NL_ROWS_RE.get_or_init(|| Regex::new(r"(?i)Nested Loop.*?rows=(\d+)").ok())
        {
            for cap in re.captures_iter(explain_output) {
                if let Some(rows) = cap.get(1).and_then(|m| m.as_str().parse::<u64>().ok()) {
                    if rows > max_seq_scan_rows {
                        return Err(GatewayError::SqlGuardrailRejected(format!(
                            "EXPLAIN pre-flight blocked unindexed Cartesian Nested Loop join (estimated {rows} rows > cap {max_seq_scan_rows})"
                        )));
                    }
                }
            }
        }
    }

    Ok(())
}

/// Validates SQL with `apache/datafusion-sqlparser-rs` (`sqlparser`) to catch nested
/// CTE write-smuggling, subquery function escapes, `COPY ... PROGRAM`, and privilege DDL
/// across all supported dialects.
fn validate_sqlparser_ast(sql: &str, dialect: SqlDialect) -> GatewayResult<()> {
    use core::ops::ControlFlow;
    use sqlparser::ast::{
        CopyTarget, Expr, Function, ObjectType, Statement as AstStmt, Visit, Visitor,
    };
    use sqlparser::dialect::{
        ClickHouseDialect, DuckDbDialect, GenericDialect, MySqlDialect, PostgreSqlDialect,
        SQLiteDialect,
    };
    use sqlparser::parser::Parser;

    let parsed = match dialect {
        SqlDialect::Postgres => Parser::parse_sql(&PostgreSqlDialect {}, sql),
        SqlDialect::Mysql | SqlDialect::Mariadb => Parser::parse_sql(&MySqlDialect {}, sql),
        SqlDialect::Sqlite => Parser::parse_sql(&SQLiteDialect {}, sql),
        SqlDialect::Duckdb => Parser::parse_sql(&DuckDbDialect {}, sql),
        SqlDialect::Clickhouse => Parser::parse_sql(&ClickHouseDialect {}, sql),
    }
    .or_else(|_| Parser::parse_sql(&GenericDialect {}, sql));

    let Ok(stmts) = parsed else {
        // Dialect-specific statements (e.g., triggers/PRAGMA) remain guarded by the strict token sieve.
        return Ok(());
    };
    if stmts.len() > 1 {
        return Err(GatewayError::SqlGuardrailRejected(
            "multi-statement SQL payloads are forbidden (AST smuggling protection)".to_string(),
        ));
    }
    let Some(stmt) = stmts.first() else {
        return Ok(());
    };

    match stmt {
        AstStmt::Grant { .. }
        | AstStmt::Revoke { .. }
        | AstStmt::CreateRole { .. }
        | AstStmt::AlterRole { .. } => {
            return Err(GatewayError::SqlGuardrailRejected(
                "privilege escalation DDL (GRANT/REVOKE/ROLE) is blocked by AST sieve".to_string(),
            ));
        }
        AstStmt::Drop {
            object_type: ObjectType::Role | ObjectType::User,
            ..
        } => {
            return Err(GatewayError::SqlGuardrailRejected(
                "DROP ROLE/USER is blocked by AST sieve".to_string(),
            ));
        }
        AstStmt::Copy {
            target: CopyTarget::Program { .. },
            ..
        } => {
            return Err(GatewayError::SqlGuardrailRejected(
                "COPY ... PROGRAM shell execution is blocked by AST sieve".to_string(),
            ));
        }
        _ => {}
    }

    struct AstDangerVisitor {
        blocked_fn: Option<String>,
    }
    impl Visitor for AstDangerVisitor {
        type Break = ();
        fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
            if let Expr::Function(Function { name, .. }) = expr {
                let lc = name
                    .0
                    .last()
                    .map(|p| p.to_string().to_ascii_lowercase())
                    .unwrap_or_default();
                let clean = lc.trim_matches('"').trim_matches('`');
                if is_blocked_sql_function(clean) {
                    self.blocked_fn = Some(clean.to_string());
                    return ControlFlow::Break(());
                }
            }
            ControlFlow::Continue(())
        }
    }

    let mut visitor = AstDangerVisitor { blocked_fn: None };
    let _ = stmt.visit(&mut visitor);
    if let Some(fn_name) = visitor.blocked_fn {
        return Err(GatewayError::SqlGuardrailRejected(format!(
            "dangerous host/filesystem function '{fn_name}()' is blocked by AST sieve"
        )));
    }
    Ok(())
}

/// Walks the full `sqlparser` AST across ALL clauses (`SELECT`, `WHERE`, `ORDER BY`,
/// `GROUP BY`, `HAVING`, `JOIN ON`, `RETURNING`, `CREATE VIEW`, CTEs, subqueries) to
/// extract normalized lowercase canonical table names and column references with table
/// alias resolution (`FROM "Auth"."Users" u WHERE u."SSN" = 'x'` -> `auth.users`, `auth.users.ssn`).
fn extract_ast_tables_and_columns(sql: &str, dialect: SqlDialect) -> (Vec<String>, Vec<String>) {
    use core::ops::ControlFlow;
    use sqlparser::ast::{Expr, ObjectName, TableFactor, Visit, Visitor};
    use sqlparser::dialect::{
        ClickHouseDialect, DuckDbDialect, GenericDialect, MySqlDialect, PostgreSqlDialect,
        SQLiteDialect,
    };
    use sqlparser::parser::Parser;

    let parsed = match dialect {
        SqlDialect::Postgres => Parser::parse_sql(&PostgreSqlDialect {}, sql),
        SqlDialect::Mysql | SqlDialect::Mariadb => Parser::parse_sql(&MySqlDialect {}, sql),
        SqlDialect::Sqlite => Parser::parse_sql(&SQLiteDialect {}, sql),
        SqlDialect::Duckdb => Parser::parse_sql(&DuckDbDialect {}, sql),
        SqlDialect::Clickhouse => Parser::parse_sql(&ClickHouseDialect {}, sql),
    }
    .or_else(|_| Parser::parse_sql(&GenericDialect {}, sql));

    let Ok(stmts) = parsed else {
        return (Vec::new(), Vec::new());
    };
    let Some(stmt) = stmts.first() else {
        return (Vec::new(), Vec::new());
    };

    struct RefCollector {
        tables: Vec<String>,
        aliases: HashMap<String, String>,
        raw_cols: Vec<(Option<String>, String)>,
    }

    impl Visitor for RefCollector {
        type Break = ();

        fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<Self::Break> {
            if let TableFactor::Table { name, alias, .. } = factor {
                let norm = crate::acl::normalize_ident(&name.to_string());
                if !norm.is_empty() && !self.tables.contains(&norm) {
                    self.tables.push(norm.clone());
                }
                if let Some(a) = alias {
                    let alias_norm = crate::acl::normalize_ident(&a.name.value);
                    if !alias_norm.is_empty() {
                        self.aliases.insert(alias_norm, norm);
                    }
                }
            }
            ControlFlow::Continue(())
        }

        fn pre_visit_relation(&mut self, relation: &ObjectName) -> ControlFlow<Self::Break> {
            let norm = crate::acl::normalize_ident(&relation.to_string());
            if !norm.is_empty() && !self.tables.contains(&norm) {
                self.tables.push(norm);
            }
            ControlFlow::Continue(())
        }

        fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
            match expr {
                Expr::Identifier(ident) => {
                    let c = crate::acl::normalize_ident(&ident.value);
                    if !c.is_empty() {
                        self.raw_cols.push((None, c));
                    }
                }
                Expr::CompoundIdentifier(parts) if parts.len() >= 2 => {
                    let col = crate::acl::normalize_ident(&parts[parts.len() - 1].value);
                    let qual = parts[..parts.len() - 1]
                        .iter()
                        .map(|p| crate::acl::normalize_ident(&p.value))
                        .collect::<Vec<_>>()
                        .join(".");
                    if !col.is_empty() {
                        self.raw_cols.push((Some(qual), col));
                    }
                }
                _ => {}
            }
            ControlFlow::Continue(())
        }
    }

    let mut collector = RefCollector {
        tables: Vec::new(),
        aliases: HashMap::new(),
        raw_cols: Vec::new(),
    };
    let _ = stmt.visit(&mut collector);

    let mut cols = Vec::new();
    for (qual_opt, col) in collector.raw_cols {
        if let Some(qual) = qual_opt {
            let resolved_tbl = collector
                .aliases
                .get(&qual)
                .cloned()
                .unwrap_or(qual);
            let full = format!("{resolved_tbl}.{col}");
            if !cols.contains(&full) {
                cols.push(full);
            }
        }
        if !cols.contains(&col) {
            cols.push(col);
        }
    }
    (collector.tables, cols)
}

fn build_rls_predicate(scope: RowScope, session: &SessionContext) -> GatewayResult<Option<String>> {
    let esc = |s: &str| s.replace('\'', "''");
    match scope {
        RowScope::All => Ok(None),
        RowScope::TenantScoped => {
            let tenant =
                session
                    .tenant_id
                    .as_deref()
                    .ok_or_else(|| GatewayError::PolicyDenied {
                        layer: "row_rls",
                        reason: "tenant_scoped RLS policy requires session.tenant_id".to_string(),
                    })?;
            Ok(Some(format!("tenant_id = '{}'", esc(tenant))))
        }
        RowScope::AgentOwned => Ok(Some(format!("agent_id = '{}'", esc(&session.agent_id)))),
        RowScope::SyntheticOnly => Ok(Some("is_synthetic = true".to_string())),
        RowScope::ExcludeProtected => Ok(Some("is_protected = false".to_string())),
    }
}

fn replace_select_star(sql: &str, columns_csv: &str) -> Option<String> {
    let tokens = tokenize_sql(sql).ok()?;
    let mut in_select = false;
    let mut depth = 0usize;
    for tok in &tokens {
        match &tok.kind {
            TokenKind::Word(w) if w.eq_ignore_ascii_case("SELECT") && depth == 0 => {
                in_select = true;
            }
            TokenKind::Word(w) if w.eq_ignore_ascii_case("FROM") && depth == 0 => break,
            TokenKind::Symbol('(') => depth += 1,
            TokenKind::Symbol(')') => depth = depth.saturating_sub(1),
            TokenKind::Symbol('*') if in_select && depth == 0 => {
                let mut out = String::with_capacity(sql.len() + columns_csv.len());
                out.push_str(&sql[..tok.start]);
                out.push_str(columns_csv);
                out.push_str(&sql[tok.end..]);
                return Some(out);
            }
            _ => {}
        }
    }
    None
}

fn inject_where_predicate(sql: &str, predicate: &str) -> String {
    let Ok(tokens) = tokenize_sql(sql) else {
        return sql.to_string();
    };
    let mut where_pos = None;
    let mut clause_end = sql.len();
    let mut depth = 0usize;

    for tok in &tokens {
        match &tok.kind {
            TokenKind::Symbol('(') => depth += 1,
            TokenKind::Symbol(')') => depth = depth.saturating_sub(1),
            TokenKind::Word(w) if depth == 0 => {
                let up = w.to_ascii_uppercase();
                if up == "WHERE" && where_pos.is_none() {
                    where_pos = Some(tok.end);
                } else if matches!(
                    up.as_str(),
                    "ORDER" | "GROUP" | "HAVING" | "LIMIT" | "OFFSET" | "RETURNING"
                ) {
                    clause_end = tok.start;
                    break;
                }
            }
            _ => {}
        }
    }

    if let Some(w_end) = where_pos {
        let existing_cond = sql[w_end..clause_end].trim();
        format!(
            "{} ({existing_cond}) AND ({predicate}) {}",
            &sql[..w_end],
            &sql[clause_end..]
        )
        .trim_end()
        .to_string()
    } else {
        let head = sql[..clause_end].trim_end();
        let tail = sql[clause_end..].trim_start();
        if tail.is_empty() {
            format!("{head} WHERE ({predicate})")
        } else {
            format!("{head} WHERE ({predicate}) {tail}")
        }
    }
}

fn cap_existing_limit(sql: &str, max_rows: u64) -> String {
    let Ok(tokens) = tokenize_sql(sql) else {
        return sql.to_string();
    };
    for idx in 0..tokens.len() {
        if let TokenKind::Word(ref w) = tokens[idx].kind {
            if w.eq_ignore_ascii_case("LIMIT") {
                if let Some(num_tok) = tokens.get(idx + 1) {
                    if matches!(num_tok.kind, TokenKind::Number(_)) {
                        return format!(
                            "{}{max_rows}{}",
                            &sql[..num_tok.start],
                            &sql[num_tok.end..]
                        );
                    }
                }
            }
        }
    }
    sql.to_string()
}

fn rewrite_blind_index_predicates(
    sql: &str,
    primary_table: Option<&str>,
    rules: &PolicyRuleSet,
    crypto: &CryptoEngine,
) -> GatewayResult<(String, usize)> {
    let tokens = tokenize_sql(sql)?;
    let where_idx = tokens
        .iter()
        .position(|t| matches!(&t.kind, TokenKind::Word(w) if w.eq_ignore_ascii_case("WHERE")));
    let Some(start_i) = where_idx else {
        return Ok((sql.to_string(), 0));
    };

    let mut replacements: Vec<(usize, usize, String)> = Vec::new();
    let mut i = start_i + 1;
    while i + 2 < tokens.len() {
        if let (TokenKind::Word(col), TokenKind::Symbol('='), TokenKind::StringLit(val)) =
            (&tokens[i].kind, &tokens[i + 1].kind, &tokens[i + 2].kind)
        {
            if rules.column_policy(primary_table, col) == ColumnPolicy::BlindIndexOnly
                && !val.starts_with("bidx:")
            {
                let bidx = crypto.blind_index(val)?;
                replacements.push((
                    tokens[i].start,
                    tokens[i + 2].end,
                    format!("{col}_bidx = '{bidx}'"),
                ));
                i += 3;
                continue;
            }
        }
        i += 1;
    }

    if replacements.is_empty() {
        return Ok((sql.to_string(), 0));
    }
    let count = replacements.len();
    let mut out = sql.to_string();
    for (s, e, rep) in replacements.into_iter().rev() {
        out.replace_range(s..e, &rep);
    }
    Ok((out, count))
}

fn encrypt_insert_literals(
    sql: &str,
    primary_table: Option<&str>,
    rules: &PolicyRuleSet,
    crypto: &CryptoEngine,
) -> GatewayResult<(String, usize)> {
    let tokens = tokenize_sql(sql)?;
    let values_idx = tokens
        .iter()
        .position(|t| matches!(&t.kind, TokenKind::Word(w) if w.eq_ignore_ascii_case("VALUES")));
    let Some(v_idx) = values_idx else {
        return Ok((sql.to_string(), 0));
    };

    // Parse column list before VALUES: `INSERT INTO tbl (col1, col2)`
    let mut col_names = Vec::new();
    let mut in_cols = false;
    for tok in &tokens[..v_idx] {
        match &tok.kind {
            TokenKind::Symbol('(') => in_cols = true,
            TokenKind::Symbol(')') => break,
            TokenKind::Word(w) if in_cols => col_names.push(w.clone()),
            _ => {}
        }
    }
    if col_names.is_empty() {
        return Ok((sql.to_string(), 0));
    }

    let encrypted_indices: HashSet<usize> = col_names
        .iter()
        .enumerate()
        .filter(|(_, col)| {
            matches!(
                rules.column_policy(primary_table, col),
                ColumnPolicy::CiphertextOnly
                    | ColumnPolicy::BlindIndexOnly
                    | ColumnPolicy::MaskRead
                    | ColumnPolicy::SyntheticSwap
            )
        })
        .map(|(idx, _)| idx)
        .collect();
    if encrypted_indices.is_empty() {
        return Ok((sql.to_string(), 0));
    }

    // Walk value tuples after VALUES
    let mut replacements: Vec<(usize, usize, String)> = Vec::new();
    let mut in_tuple = false;
    let mut slot = 0usize;
    let tbl_prefix = primary_table.unwrap_or("table");

    for tok in &tokens[v_idx + 1..] {
        match &tok.kind {
            TokenKind::Symbol('(') => {
                in_tuple = true;
                slot = 0;
            }
            TokenKind::Symbol(')') => {
                in_tuple = false;
            }
            TokenKind::Symbol(',') if in_tuple => {
                slot += 1;
            }
            TokenKind::StringLit(val)
                if in_tuple
                    && encrypted_indices.contains(&slot)
                    && !CryptoEngine::is_encrypted_envelope(val) =>
            {
                let aad = format!("{tbl_prefix}.{}", col_names[slot]);
                let ct = crypto.encrypt_field(val, &aad)?;
                replacements.push((tok.start, tok.end, format!("'{ct}'")));
            }
            _ => {}
        }
    }

    if replacements.is_empty() {
        return Ok((sql.to_string(), 0));
    }
    let count = replacements.len();
    let mut out = sql.to_string();
    for (s, e, rep) in replacements.into_iter().rev() {
        out.replace_range(s..e, &rep);
    }
    Ok((out, count))
}

/// Maps a positional SQL placeholder (`$1`/`$2` in PostgreSQL or `?` in MySQL)
/// to its target column and usage context so wire proxies can encrypt write parameters
/// and compute blind-index tokens for `WHERE` equality parameters inside `Bind` / `COM_STMT_EXECUTE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParamBinding {
    /// 0-based parameter index (`$1` -> `0`, first `?` -> `0`).
    pub param_index: usize,
    /// Target column name (lowercase).
    pub column: String,
    /// `true` for `INSERT`/`UPDATE` write values (`AES-256-GCM` encrypt);
    /// `false` for `WHERE col = $N` filter equality (`HMAC` blind-index lookup).
    pub is_write_value: bool,
}

/// Extracts positional parameter-to-column bindings for PostgreSQL (`$1`, `$2`)
/// and MySQL (`?`) prepared statements so `Bind ('B')` and `COM_STMT_EXECUTE`
/// can encrypt write parameters and transform blind-index filter parameters on the wire.
pub fn extract_param_bindings(sql: &str) -> Vec<ParamBinding> {
    let Ok(tokens) = tokenize_sql(sql) else {
        return Vec::new();
    };
    let mut bindings = Vec::new();
    let mut qmark_idx = 0usize;

    let parse_placeholder = |tokens: &[Token], idx: usize, qmark: &mut usize| -> Option<usize> {
        match &tokens.get(idx)?.kind {
            TokenKind::Symbol('?') => {
                let p = *qmark;
                *qmark += 1;
                Some(p)
            }
            TokenKind::Symbol('$') => {
                if let Some(TokenKind::Number(n)) = tokens.get(idx + 1).map(|t| &t.kind) {
                    n.parse::<usize>().ok().and_then(|v| v.checked_sub(1))
                } else {
                    None
                }
            }
            _ => None,
        }
    };

    // 1. `INSERT INTO tbl (c1, c2, ...) VALUES ($1, $2, ...)` or `VALUES (?, ?)`
    let is_insert = matches!(
        tokens.first().map(|t| &t.kind),
        Some(TokenKind::Word(w)) if w.eq_ignore_ascii_case("INSERT")
    );
    if is_insert {
        if let Some(val_pos) = tokens
            .iter()
            .position(|t| matches!(&t.kind, TokenKind::Word(w) if w.eq_ignore_ascii_case("VALUES")))
        {
            let mut col_names = Vec::new();
            let mut in_cols = false;
            for tok in &tokens[..val_pos] {
                match &tok.kind {
                    TokenKind::Symbol('(') if !in_cols => in_cols = true,
                    TokenKind::Symbol(')') if in_cols => break,
                    TokenKind::Word(w) if in_cols => col_names.push(w.to_ascii_lowercase()),
                    _ => {}
                }
            }
            let mut in_tuple = false;
            let mut slot = 0usize;
            let mut i = val_pos + 1;
            while i < tokens.len() {
                match &tokens[i].kind {
                    TokenKind::Symbol('(') => {
                        in_tuple = true;
                        slot = 0;
                    }
                    TokenKind::Symbol(')') => in_tuple = false,
                    TokenKind::Symbol(',') if in_tuple => slot += 1,
                    _ if in_tuple => {
                        if let Some(pidx) = parse_placeholder(&tokens, i, &mut qmark_idx) {
                            if let Some(col) = col_names.get(slot) {
                                bindings.push(ParamBinding {
                                    param_index: pidx,
                                    column: col.clone(),
                                    is_write_value: true,
                                });
                            }
                            if matches!(tokens[i].kind, TokenKind::Symbol('$')) {
                                i += 1;
                            }
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
        }
    }

    // 2. `SET col = $N` (write value) and `WHERE ... col = $N` (filter equality)
    let mut in_where = false;
    let mut in_set = false;
    let mut i = 0usize;
    while i < tokens.len() {
        if let TokenKind::Word(w) = &tokens[i].kind {
            if w.eq_ignore_ascii_case("SET") {
                in_set = true;
                in_where = false;
            } else if w.eq_ignore_ascii_case("WHERE") {
                in_where = true;
                in_set = false;
            } else if (in_set || in_where)
                && matches!(
                    tokens.get(i + 1).map(|t| &t.kind),
                    Some(TokenKind::Symbol('='))
                )
            {
                if let Some(pidx) = parse_placeholder(&tokens, i + 2, &mut qmark_idx) {
                    bindings.push(ParamBinding {
                        param_index: pidx,
                        column: w.to_ascii_lowercase(),
                        is_write_value: in_set,
                    });
                }
            }
        }
        i += 1;
    }

    bindings
}

fn encrypt_update_literals(
    sql: &str,
    primary_table: Option<&str>,
    rules: &PolicyRuleSet,
    crypto: &CryptoEngine,
) -> GatewayResult<(String, usize)> {
    let tokens = tokenize_sql(sql)?;
    let set_idx = tokens
        .iter()
        .position(|t| matches!(&t.kind, TokenKind::Word(w) if w.eq_ignore_ascii_case("SET")));
    let Some(s_idx) = set_idx else {
        return Ok((sql.to_string(), 0));
    };
    let end_idx = tokens[s_idx + 1..]
        .iter()
        .position(|t| matches!(&t.kind, TokenKind::Word(w) if w.eq_ignore_ascii_case("WHERE")))
        .map(|off| s_idx + 1 + off)
        .unwrap_or(tokens.len());

    let tbl_prefix = primary_table.unwrap_or("table");
    let mut replacements: Vec<(usize, usize, String)> = Vec::new();
    let mut i = s_idx + 1;
    while i + 2 < end_idx {
        if let (TokenKind::Word(col), TokenKind::Symbol('='), TokenKind::StringLit(val)) =
            (&tokens[i].kind, &tokens[i + 1].kind, &tokens[i + 2].kind)
        {
            let pol = rules.column_policy(primary_table, col);
            if matches!(
                pol,
                ColumnPolicy::CiphertextOnly
                    | ColumnPolicy::BlindIndexOnly
                    | ColumnPolicy::MaskRead
                    | ColumnPolicy::SyntheticSwap
            ) && !CryptoEngine::is_encrypted_envelope(val)
            {
                let aad = format!("{tbl_prefix}.{col}");
                let ct = crypto.encrypt_field(val, &aad)?;
                replacements.push((tokens[i + 2].start, tokens[i + 2].end, format!("'{ct}'")));
                i += 3;
                continue;
            }
        }
        i += 1;
    }

    if replacements.is_empty() {
        return Ok((sql.to_string(), 0));
    }
    let count = replacements.len();
    let mut out = sql.to_string();
    for (s, e, rep) in replacements.into_iter().rev() {
        out.replace_range(s..e, &rep);
    }
    Ok((out, count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::GatewayRole;

    fn test_session() -> SessionContext {
        SessionContext {
            agent_id: "claude-code".into(),
            role: GatewayRole::BranchDev,
            tenant_id: Some("acme".into()),
            branch_scope: Some("feat/auth".into()),
            token_id: None,
            expires_at: None,
        }
    }

    #[test]
    fn blocks_multi_statement_smuggling_and_dangerous_escapes() {
        assert!(
            parse_and_guard_sql("SELECT 1; DROP TABLE users;", SqlDialect::Postgres, true).is_err()
        );
        assert!(
            parse_and_guard_sql("COPY users TO PROGRAM 'id'", SqlDialect::Postgres, true).is_err()
        );
        assert!(parse_and_guard_sql(
            "SELECT pg_read_file('/etc/passwd')",
            SqlDialect::Postgres,
            true
        )
        .is_err());
        assert!(
            parse_and_guard_sql("SELECT LOAD_FILE('/etc/passwd')", SqlDialect::Mysql, true)
                .is_err()
        );
        assert!(parse_and_guard_sql(
            "SELECT * INTO OUTFILE '/tmp/x' FROM users",
            SqlDialect::Mysql,
            true
        )
        .is_err());
        assert!(parse_and_guard_sql(
            "ATTACH DATABASE '/tmp/host.db' AS host",
            SqlDialect::Sqlite,
            true
        )
        .is_err());
        assert!(parse_and_guard_sql(
            "SELECT * FROM read_csv('/etc/shadow')",
            SqlDialect::Duckdb,
            true
        )
        .is_err());
        assert!(parse_and_guard_sql("SET ROLE postgres", SqlDialect::Postgres, true).is_err());
        assert!(parse_and_guard_sql("SELECT /*!50000 1 */", SqlDialect::Mysql, true).is_err());
    }

    #[test]
    fn rejects_update_delete_without_where_or_with_tautology() {
        let crypto = CryptoEngine::ephemeral();
        let rules = PolicyRuleSet::for_oss_role(GatewayRole::BranchDev);
        let sess = test_session();
        let schema = HashMap::new();

        let p1 =
            parse_and_guard_sql("DELETE FROM users", SqlDialect::Postgres, true).expect("parse");
        assert!(rewrite_sql(&p1, &rules, &sess, &crypto, &schema, false).is_err());

        let p2 = parse_and_guard_sql(
            "UPDATE users SET name = 'x' WHERE 1 = 1",
            SqlDialect::Postgres,
            true,
        )
        .expect("parse");
        assert!(rewrite_sql(&p2, &rules, &sess, &crypto, &schema, false).is_err());

        let p3 = parse_and_guard_sql(
            "DELETE FROM users WHERE id = 5 OR TRUE",
            SqlDialect::Postgres,
            true,
        )
        .expect("parse");
        assert!(rewrite_sql(&p3, &rules, &sess, &crypto, &schema, false).is_err());
    }

    #[test]
    fn rewrites_select_star_limit_rls_blind_index_and_encrypts_insert() {
        let crypto = CryptoEngine::ephemeral();
        let mut rules = PolicyRuleSet::for_oss_role(GatewayRole::BranchDev);
        rules.row_scope = RowScope::TenantScoped;
        rules.max_rows = 50;
        let sess = test_session();
        let mut schema = HashMap::new();
        schema.insert(
            "users".to_string(),
            vec![
                "id".into(),
                "email".into(),
                "password_hash".into(),
                "tenant_id".into(),
            ],
        );

        let sel = parse_and_guard_sql(
            "SELECT * FROM users WHERE email = 'alice@acme.com' LIMIT 5000",
            SqlDialect::Postgres,
            true,
        )
        .expect("parse select");
        let rw = rewrite_sql(&sel, &rules, &sess, &crypto, &schema, false).expect("rewrite");
        assert!(!rw.sql.contains("password_hash"));
        assert!(rw.sql.contains("email_bidx = 'bidx:"));
        assert!(rw.sql.contains("tenant_id = 'acme'"));
        assert!(rw.sql.ends_with("LIMIT 50"));

        let ins = parse_and_guard_sql(
            "INSERT INTO users (id, email) VALUES (1, 'bob@acme.com')",
            SqlDialect::Postgres,
            true,
        )
        .expect("parse insert");
        let rw_ins = rewrite_sql(&ins, &rules, &sess, &crypto, &schema, true).expect("rewrite ins");
        assert!(rw_ins.sql.starts_with("BEGIN; "));
        assert!(rw_ins.sql.ends_with("; ROLLBACK;"));
        assert!(rw_ins.sql.contains("'enc_v1:"));
        assert!(!rw_ins.sql.contains("bob@acme.com"));

        // EXPLAIN sequential scan guard
        assert!(check_explain_seq_scan(
            "Seq Scan on orders  (cost=0.00..9999.00 rows=120000 width=64)",
            50_000
        )
        .is_err());
        assert!(check_explain_seq_scan(
            "Index Scan using orders_pkey on orders  (cost=0.15..8.17 rows=1 width=64)",
            50_000
        )
        .is_ok());
    }

    #[test]
    fn splits_multi_statement_scripts_without_splitting_quoted_semicolons() {
        let sql = "-- lead comment\nCREATE TABLE notes (id INT, body TEXT);\nINSERT INTO notes VALUES (1, 'a;b'); /* block ; */\nSELECT \"weird;col\" FROM notes WHERE body = 'it''s; fine';\n";
        let statements = split_sql_statements(sql).expect("split");
        assert_eq!(statements.len(), 3);
        assert!(statements[0].starts_with("CREATE TABLE notes"));
        assert!(statements[1].contains("'a;b'"));
        assert!(statements[2].contains("weird;col"));
        for statement in &statements {
            parse_and_guard_sql(statement, SqlDialect::Sqlite, true).expect("guard each statement");
        }
        assert!(split_sql_statements("  -- only a comment\n").is_err());
        assert!(split_sql_statements("SELECT 'unclosed; ").is_err());
    }

    #[test]
    fn keeps_create_trigger_begin_end_blocks_together() {
        let sql = "CREATE TRIGGER audit_notes AFTER INSERT ON notes BEGIN INSERT INTO audit VALUES (NEW.id); UPDATE notes SET body = CASE WHEN NEW.id > 0 THEN 'x;y' ELSE 'z' END; END; SELECT 1;";
        let statements = split_sql_statements(sql).expect("split");
        assert_eq!(statements.len(), 2);
        assert!(statements[0].starts_with("CREATE TRIGGER"));
        assert!(statements[0].contains("INSERT INTO audit"));
        assert!(statements[0].contains("UPDATE notes"));
        assert!(statements[0].ends_with("END"));
        assert_eq!(statements[1], "SELECT 1");
        parse_and_guard_sql(&statements[0], SqlDialect::Sqlite, true).expect("guard trigger");
        parse_and_guard_sql(&statements[1], SqlDialect::Sqlite, true).expect("guard select");
    }

    #[test]
    fn keeps_mysql_trigger_if_end_if_blocks_together() {
        let sql = "CREATE TRIGGER normalize_qty BEFORE INSERT ON orders FOR EACH ROW BEGIN IF NEW.qty < 0 THEN SET NEW.qty = 0; ELSEIF NEW.qty > 100 THEN SET NEW.qty = 100; ELSE SET NEW.qty = NEW.qty; END IF; INSERT INTO audit VALUES ('if;still;inside', NEW.id); END; SELECT 1;";
        let statements = split_sql_statements(sql).expect("split mysql trigger");
        assert_eq!(
            statements.len(),
            2,
            "trigger IF block was split at an inner semicolon"
        );
        assert!(statements[0].starts_with("CREATE TRIGGER"));
        assert!(statements[0].contains("END IF"));
        assert!(statements[0].contains("INSERT INTO audit"));
        assert!(statements[0].ends_with("END"));
        assert_eq!(statements[1], "SELECT 1");
        assert!(!statements[0].contains("SELECT 1"));

        // The guard path must also treat inner semicolons as inside the trigger body.
        match parse_and_guard_sql(&statements[0], SqlDialect::Mysql, true) {
            Ok(_) => {}
            Err(error) => panic!("mysql trigger guard rejected statement: {error}"),
        }
    }

    #[test]
    fn keeps_mysql_trigger_compound_blocks_and_rejects_trailing_sql() {
        let sql = "CREATE TRIGGER normalize_order BEFORE UPDATE ON orders FOR EACH ROW BEGIN IF NEW.qty < 0 THEN SET NEW.qty = 0; ELSEIF NEW.qty > 100 THEN SET NEW.qty = 100; ELSE SET NEW.qty = NEW.qty; END IF; CASE NEW.status WHEN 'a' THEN SET NEW.note = 'one;two'; ELSE SET NEW.note = 'other'; END CASE; WHILE NEW.qty > 0 DO SET NEW.qty = NEW.qty - 1; END WHILE; LOOP SET NEW.note = 'x'; LEAVE loop_label; END LOOP; REPEAT SET NEW.note = 'y'; UNTIL NEW.qty = 0 END REPEAT; INSERT INTO audit VALUES ('if;still;inside', NEW.id); END; SELECT 1;";
        let statements = split_sql_statements(sql).expect("split mysql compound trigger");
        assert_eq!(
            statements.len(),
            2,
            "compound trigger body was split at an inner semicolon"
        );
        let trigger = &statements[0];
        assert!(trigger.starts_with("CREATE TRIGGER"));
        assert!(trigger.contains("END IF"));
        assert!(trigger.contains("END CASE"));
        assert!(trigger.contains("END WHILE"));
        assert!(trigger.contains("END LOOP"));
        assert!(trigger.contains("END REPEAT"));
        assert!(trigger.contains("INSERT INTO audit"));
        assert!(trigger.ends_with("END"));
        assert_eq!(statements[1], "SELECT 1");
        assert!(!trigger.contains("SELECT 1"));

        parse_and_guard_sql(trigger, SqlDialect::Mysql, true)
            .expect("guard accepts compound mysql trigger body");
        assert!(
            parse_and_guard_sql(sql, SqlDialect::Mysql, true).is_err(),
            "guard must reject a trailing statement after the trigger body"
        );
    }
}
