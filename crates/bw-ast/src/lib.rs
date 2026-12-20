// SPDX-License-Identifier: Apache-2.0

//! Fast statement guardrails for the Backwrite wire proxy.
//!
//! [`parse`] tokenizes one SQL or MongoDB statement and classifies it.
//! [`Policy::check`] turns that classification into an allow, block or
//! `route_to_branch` decision. The tokenizer handles comments, quoted strings
//! and dollar-quoted PostgreSQL bodies, so a keyword inside a string cannot
//! hide or fake a dangerous statement.

pub mod attach;

use serde::{Deserialize, Serialize};

/// Statement family recognized by the guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatementKind {
    /// Read query.
    Select,
    /// Row insert.
    Insert,
    /// Row update.
    Update,
    /// Row delete.
    Delete,
    /// Schema or object creation.
    Create,
    /// Schema change.
    Alter,
    /// Object removal.
    Drop,
    /// Full table removal.
    Truncate,
    /// Server-wide flush (Valkey `FLUSHALL`, MySQL `FLUSH`).
    Flush,
    /// Key scan (`KEYS *`).
    Keys,
    /// MongoDB `db.dropDatabase()`.
    MongoDropDatabase,
    /// Text the guard cannot classify.
    Unknown,
}

/// One parsed statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Statement {
    /// Statement family.
    pub kind: StatementKind,
    /// Object name after the verb, when present (`users`, `app.items`).
    pub object: Option<String>,
    /// `true` when a top-level `WHERE` clause exists.
    pub has_where: bool,
    /// Lowercase keyword list, used for diagnostics.
    pub keywords: Vec<String>,
}

/// Guard decision for one statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verdict {
    /// `true` when the statement may run on the current target.
    pub allowed: bool,
    /// Rule that produced the decision.
    pub rule: &'static str,
    /// `true` when the statement should run on a disposable CoW branch.
    pub route_to_branch: bool,
}

/// Parses one SQL or MongoDB statement.
///
/// # Errors
/// Returns [`AstError::Empty`] when the text holds no statement.
pub fn parse(text: &str) -> Result<Statement, AstError> {
    let tokens = tokenize(text);
    if tokens.is_empty() {
        return Err(AstError::Empty);
    }
    let mut words: Vec<String> = Vec::new();
    for token in &tokens {
        if let Token::Word(w) = token {
            words.push(w.to_ascii_uppercase());
        }
    }
    let kind = classify(&words, text);
    let object = object_name(&tokens, kind);
    let has_where = top_level_word(&tokens, "WHERE");
    Ok(Statement {
        kind,
        object,
        has_where,
        keywords: words,
    })
}

/// Statement classifier with no configuration.
#[derive(Debug, Clone, Copy, Default)]
pub struct Policy;

impl Policy {
    /// Checks one statement against the default guardrails.
    ///
    /// # Errors
    /// Returns [`AstError::Empty`] when the text holds no statement.
    pub fn check(text: &str) -> Result<Verdict, AstError> {
        let statement = parse(text)?;
        let verdict = match statement.kind {
            StatementKind::Drop => Verdict {
                allowed: false,
                rule: if statement.keywords.iter().any(|w| w == "DATABASE") {
                    "drop_database_blocked"
                } else {
                    "drop_blocked"
                },
                route_to_branch: true,
            },
            StatementKind::Truncate => Verdict {
                allowed: false,
                rule: "truncate_blocked",
                route_to_branch: true,
            },
            StatementKind::Alter => Verdict {
                allowed: false,
                rule: "alter_drop_blocked",
                route_to_branch: true,
            },
            StatementKind::MongoDropDatabase => Verdict {
                allowed: false,
                rule: "drop_database_blocked",
                route_to_branch: true,
            },
            StatementKind::Flush => Verdict {
                allowed: false,
                rule: "flush_blocked",
                route_to_branch: false,
            },
            StatementKind::Keys => Verdict {
                allowed: false,
                rule: "keys_scan_blocked",
                route_to_branch: false,
            },
            StatementKind::Delete | StatementKind::Update if !statement.has_where => Verdict {
                allowed: false,
                rule: "unguarded_write_blocked",
                route_to_branch: true,
            },
            _ => Verdict {
                allowed: true,
                rule: "allowed",
                route_to_branch: false,
            },
        };
        Ok(verdict)
    }
}

/// Guardrail error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AstError {
    /// The input held no statement.
    #[error("empty statement")]
    Empty,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    Symbol(char),
}

fn tokenize(text: &str) -> Vec<Token> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i] as char;
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == '/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if c == '\'' || c == '"' {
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
            continue;
        }
        if c == '$' {
            if let Some(end) = text[i + 1..].find('$') {
                {
                    let end = end + 1;
                    let tag = &text[i..=i + end];
                    if tag[1..].chars().all(|ch| ch.is_ascii_alphanumeric()) {
                        if let Some(close) = text[i + tag.len()..].find(tag) {
                            i += tag.len() + close + tag.len();
                            continue;
                        }
                    }
                }
            }
        }
        if c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '$' {
            let start = i;
            while i < bytes.len() {
                let ch = bytes[i] as char;
                if ch.is_ascii_alphanumeric() || ch == '_' || ch == '.' || ch == '$' {
                    i += 1;
                } else {
                    break;
                }
            }
            out.push(Token::Word(text[start..i].to_string()));
            continue;
        }
        out.push(Token::Symbol(c));
        i += 1;
    }
    out
}

fn classify(words: &[String], text: &str) -> StatementKind {
    if text.to_ascii_lowercase().contains("dropdatabase") {
        return StatementKind::MongoDropDatabase;
    }
    let first = words.first().map(String::as_str).unwrap_or("");
    match first {
        "SELECT" | "WITH" | "SHOW" | "EXPLAIN" | "PRAGMA" => StatementKind::Select,
        "INSERT" | "REPLACE" | "UPSERT" | "COPY" => StatementKind::Insert,
        "UPDATE" => StatementKind::Update,
        "DELETE" => StatementKind::Delete,
        "CREATE" => StatementKind::Create,
        "ALTER" => StatementKind::Alter,
        "DROP" => StatementKind::Drop,
        "TRUNCATE" => StatementKind::Truncate,
        "FLUSH" | "FLUSHALL" | "FLUSHDB" => StatementKind::Flush,
        "KEYS" => StatementKind::Keys,
        _ => StatementKind::Unknown,
    }
}

fn object_name(tokens: &[Token], kind: StatementKind) -> Option<String> {
    let words: Vec<&str> = tokens
        .iter()
        .filter_map(|t| match t {
            Token::Word(w) => Some(w.as_str()),
            Token::Symbol(_) => None,
        })
        .collect();
    let skip = |list: &[&str], start: usize| -> usize {
        words
            .iter()
            .enumerate()
            .skip(start)
            .find(|(_, w)| !list.contains(&w.to_ascii_uppercase().as_str()))
            .map(|(i, _)| i)
            .unwrap_or(words.len())
    };
    let index = match kind {
        StatementKind::Select => skip(&["DISTINCT", "ALL"], 1),
        StatementKind::Delete => skip(&["FROM"], 1),
        StatementKind::Update => skip(&[], 1),
        StatementKind::Insert => skip(&["INTO"], 1),
        StatementKind::Create | StatementKind::Drop | StatementKind::Alter => {
            skip(&["TABLE", "INDEX", "VIEW", "DATABASE", "SCHEMA"], 1)
        }
        _ => 1,
    };
    words.get(index).map(|w| (*w).to_string())
}

fn top_level_word(tokens: &[Token], word: &str) -> bool {
    let mut depth = 0i32;
    for token in tokens {
        match token {
            Token::Symbol('(') => depth += 1,
            Token::Symbol(')') => depth -= 1,
            Token::Word(w) if depth == 0 && w.eq_ignore_ascii_case(word) => return true,
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_dangerous_statements_and_routes_ddl() {
        for (sql, rule) in [
            ("DROP TABLE users", "drop_blocked"),
            ("drop database app", "drop_database_blocked"),
            ("TRUNCATE TABLE users", "truncate_blocked"),
            ("ALTER TABLE users DROP COLUMN email", "alter_drop_blocked"),
            ("DELETE FROM users", "unguarded_write_blocked"),
            ("UPDATE users SET admin = true", "unguarded_write_blocked"),
            ("FLUSHALL", "flush_blocked"),
            ("KEYS *", "keys_scan_blocked"),
            ("db.dropDatabase()", "drop_database_blocked"),
        ] {
            let verdict = Policy::check(sql).expect("parse");
            assert!(!verdict.allowed, "{sql}");
            assert_eq!(verdict.rule, rule, "{sql}");
        }
    }

    #[test]
    fn allows_guarded_writes_and_reads() {
        for sql in [
            "SELECT id FROM users WHERE id = 1",
            "UPDATE users SET name = 'x' WHERE id = 4",
            "DELETE FROM users WHERE id = 4",
            "INSERT INTO users (id) VALUES (4)",
            "CREATE TABLE t (id INT)",
        ] {
            let verdict = Policy::check(sql).expect("parse");
            assert!(verdict.allowed, "{sql}: {verdict:?}");
        }
    }

    #[test]
    fn ignores_keywords_inside_strings_and_comments() {
        let statement =
            parse("SELECT 'DROP TABLE users' AS note -- DELETE FROM x\n").expect("parse");
        assert_eq!(statement.kind, StatementKind::Select);
        assert!(!statement.has_where);
        let statement = parse("SELECT $$DROP TABLE users$$").expect("parse");
        assert_eq!(statement.kind, StatementKind::Select);
    }
}
