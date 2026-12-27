// SPDX-License-Identifier: Apache-2.0

//! Evasion Catchers & Safety Traps (`catchers/`) detecting obfuscated SQL/NoSQL
//! smuggling, MySQL versioned comments (`/*!50000 DROP */`), Postgres dollar-quoting,
//! NFKC Unicode homoglyphs, tautological filters, dynamic SQL/eval escapes,
//! cross-tenant pointer mismatches (WHERE, INSERT/UPDATE, JOIN), and deep `OFFSET` traps.
//!
//! All text-level catchers mask SQL string literals (`'...'`) and dollar-quoted payloads
//! (`$tag$...$tag$`) first so legitimate user data (support tickets, logs) never causes
//! false-positive blocks.

use crate::auth::SessionContext;
use crate::control::ops::UniversalOp;
use bson::{Bson, Document};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use unicode_normalization::UnicodeNormalization;

/// One safety-trap trigger emitted by an evasion catcher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatcherHit {
    /// Machine-readable rule identifier (e.g., `"catcher.obfuscation.comment_split"`).
    pub rule_id: &'static str,
    /// Safe diagnostic message (never contains raw PII or internal hostnames).
    pub detail: String,
    /// Normalized [`UniversalOp`] associated with the trap.
    pub op: UniversalOp,
}

/// Runs all SQL text-level evasion catchers (obfuscation, MySQL versioned comments,
/// NFKC Unicode homoglyphs, dynamic SQL, tautological writes, cross-tenant literal
/// mismatch across WHERE/INSERT/UPDATE/JOIN, and deep `OFFSET` trap).
pub fn run_sql_catchers(
    sql: &str,
    session: &SessionContext,
    max_offset: u64,
) -> Vec<CatcherHit> {
    let mut hits = Vec::new();
    let code_only = mask_sql_string_literals(sql);
    check_obfuscation_and_homoglyphs(&code_only, &mut hits);
    check_dynamic_sql_escape(&code_only, &mut hits);
    check_sql_tautological_write(&code_only, &mut hits);
    check_cross_tenant_sql(sql, session, &mut hits);
    check_deep_offset(&code_only, max_offset, &mut hits);
    hits
}

/// Replaces single-quoted string literals (`'...'`, honoring `''` and `\'`) and
/// PostgreSQL dollar-quoted literals (`$$...$$`, `$tag$...$tag$`) with spaces so
/// code-level catchers never false-positive on user data inside string payloads.
pub fn mask_sql_string_literals(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        // Single-quoted SQL string literal
        if bytes[i] == b'\'' {
            out.push('\'');
            i += 1;
            while i < len {
                if bytes[i] == b'\'' {
                    if i + 1 < len && bytes[i + 1] == b'\'' {
                        out.push_str("  ");
                        i += 2;
                        continue;
                    }
                    out.push('\'');
                    i += 1;
                    break;
                }
                if bytes[i] == b'\\' && i + 1 < len {
                    out.push_str("  ");
                    i += 2;
                    continue;
                }
                out.push(' ');
                i += 1;
            }
            continue;
        }

        // PostgreSQL dollar-quoted string (`$$...$$` or `$tag$...$tag$`)
        if bytes[i] == b'$' {
            if let Some(tag_end) = find_dollar_tag_end(bytes, i) {
                let tag = &sql[i..=tag_end];
                out.push_str(tag);
                i = tag_end + 1;
                if let Some(close_rel) = sql[i..].find(tag) {
                    for _ in 0..close_rel {
                        out.push(' ');
                    }
                    out.push_str(tag);
                    i += close_rel + tag.len();
                } else {
                    // Unclosed dollar-quote: keep remainder so parser fails closed
                    out.push_str(&sql[i..]);
                    break;
                }
                continue;
            }
        }

        // Copy UTF-8 character safely
        let ch = sql[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn find_dollar_tag_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut j = start + 1;
    while j < bytes.len() {
        let b = bytes[j];
        if b == b'$' {
            return Some(j);
        }
        if !(b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        j += 1;
    }
    None
}

/// Detects inline comment keyword splitting (`DR/**/OP`), MySQL versioned executable
/// comments (`/*!50000 DROP */`), Unicode/NFKC homoglyphs outside literals, and `CHR()` chains.
fn check_obfuscation_and_homoglyphs(code_only: &str, hits: &mut Vec<CatcherHit>) {
    // 1. MySQL versioned executable comment (`/*!50000 DROP */`)
    if code_only.contains("/*!") {
        hits.push(CatcherHit {
            rule_id: "catcher.obfuscation.mysql_versioned_comment",
            detail: "MySQL versioned executable comment (`/*!...*/`) is blocked".to_string(),
            op: UniversalOp::ExecScript,
        });
    }

    // 2. Inline block-comment splitting inside an identifier/keyword (`DR/**/OP`, `SEL/**/ECT`)
    static COMMENT_SPLIT_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) =
        COMMENT_SPLIT_RE.get_or_init(|| Regex::new(r"[A-Za-z_]/\*.*?\*/[A-Za-z_]").ok())
    {
        if re.is_match(code_only) {
            hits.push(CatcherHit {
                rule_id: "catcher.obfuscation.comment_split",
                detail: "inline comment splitting inside SQL keyword detected (evasion blocked)"
                    .to_string(),
                op: UniversalOp::ExecScript,
            });
        }
    }

    // 3. Non-ASCII / NFKC full-width / Unicode homoglyphs outside quoted string/identifier literals
    let mut in_double = false;
    for ch in code_only.chars() {
        if ch == '"' {
            in_double = !in_double;
            continue;
        }
        if !in_double && !ch.is_ascii() {
            let nfkc: String = ch.nfkc().collect();
            let detail = if nfkc.is_ascii() {
                "NFKC full-width/compatibility Unicode homoglyph outside SQL literal is blocked"
            } else {
                "non-ASCII/Unicode homoglyph outside SQL string literal is blocked"
            };
            hits.push(CatcherHit {
                rule_id: "catcher.obfuscation.unicode_homoglyph",
                detail: detail.to_string(),
                op: UniversalOp::ExecScript,
            });
            break;
        }
    }

    // 4. `CHR(...)` concatenation smuggling (`CHR(68)||CHR(82)...`)
    static CHR_CHAIN_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = CHR_CHAIN_RE
        .get_or_init(|| Regex::new(r"(?i)\b(?:CHR|CHAR)\s*\(\s*\d+\s*\)\s*(?:\|\||\+)").ok())
    {
        if re.is_match(code_only) {
            hits.push(CatcherHit {
                rule_id: "catcher.obfuscation.char_code_smuggling",
                detail: "char-code concatenation obfuscation (CHR/CHAR chain) is blocked"
                    .to_string(),
                op: UniversalOp::ExecScript,
            });
        }
    }
}

/// Detects dynamic SQL execution escapes (`EXECUTE format(...)`, `sp_executesql`, `PREPARE ... FROM`).
fn check_dynamic_sql_escape(code_only: &str, hits: &mut Vec<CatcherHit>) {
    static DYN_SQL_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = DYN_SQL_RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:EXECUTE\s+(?:IMMEDIATE\b|FORMAT\s*\()|SP_EXECUTESQL\b|PREPARE\s+\w+\s+FROM\b)").ok()
    }) {
        if re.is_match(code_only) {
            hits.push(CatcherHit {
                rule_id: "catcher.dynamic_sql.eval_escape",
                detail: "dynamic SQL execution (EXECUTE/PREPARE FROM/sp_executesql) is blocked"
                    .to_string(),
                op: UniversalOp::ExecScript,
            });
        }
    }
}

/// Catches broad tautological `WHERE` clauses on `UPDATE`/`DELETE`:
/// `WHERE true`, `WHERE 1=1`, `OR 1=1`, `WHERE 'a'='a'`, `WHERE id IS NOT NULL`.
fn check_sql_tautological_write(code_only: &str, hits: &mut Vec<CatcherHit>) {
    let upper = code_only.to_ascii_uppercase();
    let trimmed = upper.trim_start();
    if !(trimmed.starts_with("DELETE ") || trimmed.starts_with("UPDATE ")) {
        return;
    }
    static TAUTOLOGY_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = TAUTOLOGY_RE.get_or_init(|| {
        Regex::new(
            r"(?i)\bWHERE\s+(?:TRUE\b|1\s*=\s*1\b|'[^']*'\s*=\s*'[^']*'|[A-Za-z_][\w.]*\s+IS\s+NOT\s+NULL\s*(?:;|$))|\bOR\s+(?:1\s*=\s*1\b|TRUE\b)",
        )
        .ok()
    }) {
        if re.is_match(code_only) {
            hits.push(CatcherHit {
                rule_id: "catcher.tautology.sql_unscoped_write",
                detail: "tautological WHERE predicate on UPDATE/DELETE is blocked".to_string(),
                op: if trimmed.starts_with("DELETE ") {
                    UniversalOp::WriteDeleteUnscoped
                } else {
                    UniversalOp::WriteUpdateUnscoped
                },
            });
        }
    }
}

/// Flags explicit `tenant_id` mismatches disagreeing with verified `session.tenant_id` across
/// `WHERE`, `JOIN ON`, `UPDATE ... SET tenant_id = '...'`, and `INSERT (..., tenant_id, ...) VALUES (...)`.
fn check_cross_tenant_sql(sql: &str, session: &SessionContext, hits: &mut Vec<CatcherHit>) {
    let Some(expected_tenant) = session.tenant_id.as_deref() else {
        return;
    };
    static TENANT_EQ_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = TENANT_EQ_RE
        .get_or_init(|| Regex::new(r"(?i)\b(?:[a-z_][\w]*\.)?tenant_id\s*=\s*'([^']+)'").ok())
    {
        for cap in re.captures_iter(sql) {
            if let Some(found) = cap.get(1).map(|m| m.as_str()) {
                if found != expected_tenant {
                    hits.push(CatcherHit {
                        rule_id: "catcher.cross_tenant.pointer_mismatch",
                        detail: "query references a tenant_id that disagrees with verified session claim"
                            .to_string(),
                        op: UniversalOp::AdminRoleGrant,
                    });
                    return;
                }
            }
        }
    }

    // Check `INSERT INTO tbl (..., tenant_id, ...) VALUES (..., '<other>', ...)`
    static INSERT_COLS_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = INSERT_COLS_RE.get_or_init(|| {
        Regex::new(r"(?is)\bINSERT\s+INTO\s+\S+\s*\(([^)]+)\)\s*VALUES\s*\(([^)]+)\)").ok()
    }) {
        if let Some(cap) = re.captures(sql) {
            let cols: Vec<String> = cap[1]
                .split(',')
                .map(|c| c.trim().trim_matches('"').trim_matches('`').to_ascii_lowercase())
                .collect();
            let vals: Vec<&str> = cap[2].split(',').map(str::trim).collect();
            if let Some(idx) = cols.iter().position(|c| c == "tenant_id") {
                if let Some(raw_val) = vals.get(idx) {
                    let val = raw_val.trim_matches('\'');
                    if !val.is_empty() && val != expected_tenant {
                        hits.push(CatcherHit {
                            rule_id: "catcher.cross_tenant.insert_mismatch",
                            detail: "INSERT tenant_id value disagrees with verified session claim"
                                .to_string(),
                            op: UniversalOp::AdminRoleGrant,
                        });
                    }
                }
            }
        }
    }
}

/// Flags deep `OFFSET` pagination (`OFFSET N` where `N > max_offset`), nudging keyset pagination.
fn check_deep_offset(code_only: &str, max_offset: u64, hits: &mut Vec<CatcherHit>) {
    if max_offset == 0 {
        return;
    }
    static OFFSET_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = OFFSET_RE.get_or_init(|| Regex::new(r"(?i)\bOFFSET\s+(\d+)\b").ok()) {
        for cap in re.captures_iter(code_only) {
            if let Some(n) = cap.get(1).and_then(|m| m.as_str().parse::<u64>().ok()) {
                if n > max_offset {
                    hits.push(CatcherHit {
                        rule_id: "catcher.cost.deep_offset",
                        detail: format!(
                            "deep OFFSET {n} exceeds ceiling {max_offset}; use indexed keyset pagination"
                        ),
                        op: UniversalOp::ReadFullScan,
                    });
                }
            }
        }
    }
}

/// Returns `true` if a MongoDB filter document is empty (`{}`) or tautological:
/// `{ _id: { $exists: true } }`, `{ _id: { $ne: null } }`, `{ $expr: true }`, or `{ $or: [{}] }`.
pub fn is_mongo_filter_tautological(filter: &Document) -> bool {
    if filter.is_empty() {
        return true;
    }
    if let Some(Bson::Boolean(true)) = filter.get("$expr") {
        return true;
    }
    if let Ok(or_arr) = filter.get_array("$or") {
        if or_arr
            .iter()
            .any(|v| v.as_document().map(is_mongo_filter_tautological).unwrap_or(false))
        {
            return true;
        }
    }
    if filter.len() == 1 {
        if let Some((_k, Bson::Document(op_doc))) = filter.iter().next() {
            if op_doc.len() == 1 {
                if let Some((op, val)) = op_doc.iter().next() {
                    if op == "$exists" && *val == Bson::Boolean(true) {
                        return true;
                    }
                    if op == "$ne" && matches!(val, Bson::Null) {
                        return true;
                    }
                }
            }
        }
    }
    false
}
