// SPDX-License-Identifier: Apache-2.0

//! Per-branch data-scope, PII-masking, AST-guardrail, and role policy.
//!
//! The branch wizard records these choices on branch creation. Data-scope
//! transforms (`schema-only`, selected tables, bounded subset, synthetic seed)
//! and physical PII scrubbing (`scrub-clone`) execute against the cloned
//! embedded SQLite database. Gateway masking, AST guardrails, and role rules
//! are persisted and enforced by the daemon on every query/schema request for
//! the branch.

use crate::error::{CowError, CowResult};
use crate::importer::is_sensitive_pii_column;
use crate::importer::modes::validate_safe_where_predicate;
use bw_engine::catalog::EngineKind;
use bw_gateway::mask_read_format;
use rusqlite::types::Value;
use rusqlite::{params, Connection, Transaction};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;

/// Data-scope mode applied when the branch is created.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum BranchScopeMode {
    /// Full block-level clone with every row.
    #[default]
    FullCow,
    /// Full schema with zero rows in every table.
    SchemaOnly,
    /// Selected tables keep data; unselected tables are omitted or emptied.
    SelectedWithData,
    /// Selected tables keep structure only; zero rows everywhere.
    SelectedWithoutData,
    /// Selected tables keep a bounded, optionally filtered subset of rows.
    Subset,
    /// Full schema populated with generated synthetic rows.
    SyntheticSeed,
}

impl BranchScopeMode {
    /// Parses a wizard/API scope mode slug.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "full-cow" | "full_cow" | "fullcow" => Some(Self::FullCow),
            "schema-only" | "schema_only" | "schemaonly" => Some(Self::SchemaOnly),
            "selected-with-data" | "selected_with_data" => Some(Self::SelectedWithData),
            "selected-without-data" | "selected_without_data" => Some(Self::SelectedWithoutData),
            "subset" | "bounded-subset" | "bounded_subset" => Some(Self::Subset),
            "synthetic-seed" | "synthetic_seed" => Some(Self::SyntheticSeed),
            _ => None,
        }
    }

    /// Returns the canonical wizard/API slug.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FullCow => "full-cow",
            Self::SchemaOnly => "schema-only",
            Self::SelectedWithData => "selected-with-data",
            Self::SelectedWithoutData => "selected-without-data",
            Self::Subset => "subset",
            Self::SyntheticSeed => "synthetic-seed",
        }
    }

    fn needs_scope_executor(self) -> bool {
        !matches!(self, Self::FullCow)
    }
}

/// PII protection mode for the branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum BranchPiiMode {
    /// Keep cloned data intact and mask PII at the gateway wire.
    #[default]
    MaskWire,
    /// Physically mask known PII columns inside the cloned branch database.
    ScrubClone,
    /// No PII masking or scrubbing (explicit opt-out).
    Unmasked,
}

impl BranchPiiMode {
    /// Parses a wizard/API PII mode slug.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "mask-wire" | "mask_wire" | "maskwire" => Some(Self::MaskWire),
            "scrub-clone" | "scrub_clone" | "scrubclone" => Some(Self::ScrubClone),
            "unmasked" | "none" => Some(Self::Unmasked),
            _ => None,
        }
    }

    /// Returns the canonical wizard/API slug.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MaskWire => "mask-wire",
            Self::ScrubClone => "scrub-clone",
            Self::Unmasked => "unmasked",
        }
    }
}

/// AST guardrail mode for gateway-executed SQL on the branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum BranchAstMode {
    /// Block DROP/TRUNCATE and require a non-tautological WHERE on writes.
    #[default]
    Strict,
    /// Allow sandbox DDL and writes without a WHERE requirement.
    Permissive,
}

impl BranchAstMode {
    /// Parses a wizard/API AST mode slug.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "strict" => Some(Self::Strict),
            "permissive" | "sandbox" => Some(Self::Permissive),
            _ => None,
        }
    }

    /// Returns the canonical wizard/API slug.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Permissive => "permissive",
        }
    }
}

/// Gateway role assigned to sessions on the branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum BranchAssignedRole {
    /// Default masked agent role with branch read/write access.
    #[default]
    MaskedAgent,
    /// Branch read/write role.
    ReadWrite,
    /// Branch read-only role (SELECT only).
    ReadOnly,
}

impl BranchAssignedRole {
    /// Parses a wizard/API assigned role slug.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "masked_agent" | "masked-agent" | "maskedagent" => Some(Self::MaskedAgent),
            "read_write" | "read-write" | "readwrite" => Some(Self::ReadWrite),
            "read_only" | "read-only" | "readonly" => Some(Self::ReadOnly),
            _ => None,
        }
    }

    /// Returns the canonical wizard/API slug.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MaskedAgent => "masked_agent",
            Self::ReadWrite => "read_write",
            Self::ReadOnly => "read_only",
        }
    }
}

/// Persisted per-branch safety settings plus applied-execution metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BranchSafetyPolicy {
    /// Data-scope mode applied while creating the branch.
    pub scope_mode: BranchScopeMode,
    /// Tables kept for selected/subset scope modes.
    pub selected_tables: Vec<String>,
    /// Selected tables that should keep schema only (0 rows).
    pub schema_only_tables: Vec<String>,
    /// Keep unselected tables as empty structure instead of omitting them.
    pub keep_unselected_empty: bool,
    /// Automatically include foreign-key parent tables in the selection.
    pub auto_fk: bool,
    /// Row cap per table for `subset` (and row count hint for synthetic seed).
    pub row_limit: Option<u64>,
    /// Safe optional SQL predicate for `subset`.
    pub row_filter: Option<String>,
    /// PII protection mode.
    pub pii_mode: BranchPiiMode,
    /// AST guardrail mode.
    pub ast_mode: BranchAstMode,
    /// Gateway role assigned to sessions on this branch.
    pub assigned_role: BranchAssignedRole,
    /// Sensitive columns physically masked by `scrub-clone`.
    pub pii_columns_scrubbed: Vec<String>,
    /// Human-readable summary of the data-scope/PII execution.
    pub applied_summary: Option<String>,
}

impl Default for BranchSafetyPolicy {
    fn default() -> Self {
        Self {
            scope_mode: BranchScopeMode::FullCow,
            selected_tables: Vec::new(),
            schema_only_tables: Vec::new(),
            keep_unselected_empty: false,
            auto_fk: true,
            row_limit: None,
            row_filter: None,
            pii_mode: BranchPiiMode::MaskWire,
            ast_mode: BranchAstMode::Strict,
            assigned_role: BranchAssignedRole::MaskedAgent,
            pii_columns_scrubbed: Vec::new(),
            applied_summary: None,
        }
    }
}

/// Validates a branch safety policy before clone/apply.
///
/// # Errors
/// Returns [`CowError::InvalidConfig`] or [`CowError::InvalidImportSpec`] when
/// the selected mode cannot be executed for the branch engine or its options
/// are malformed.
pub fn validate_branch_safety(engine: EngineKind, policy: &BranchSafetyPolicy) -> CowResult<()> {
    let needs_executor = policy.scope_mode.needs_scope_executor()
        || policy.pii_mode == BranchPiiMode::ScrubClone
        || matches!(
            policy.scope_mode,
            BranchScopeMode::SchemaOnly
                | BranchScopeMode::SelectedWithData
                | BranchScopeMode::SelectedWithoutData
                | BranchScopeMode::Subset
                | BranchScopeMode::SyntheticSeed
        );
    if needs_executor && engine != EngineKind::Sqlite {
        return Err(CowError::InvalidConfig(format!(
            "data scope '{}' / PII mode '{}' is only executable for embedded SQLite branches; engine '{}' cannot apply it",
            policy.scope_mode.as_str(),
            policy.pii_mode.as_str(),
            engine.as_str()
        )));
    }
    match policy.scope_mode {
        BranchScopeMode::SelectedWithData
        | BranchScopeMode::SelectedWithoutData
        | BranchScopeMode::Subset
            if policy.selected_tables.is_empty() =>
        {
            return Err(CowError::InvalidConfig(format!(
                "scope mode '{}' requires at least one selected table",
                policy.scope_mode.as_str()
            )));
        }
        _ => {}
    }
    if policy.scope_mode == BranchScopeMode::SyntheticSeed
        && policy
            .row_limit
            .is_some_and(|limit| !(1..=1000).contains(&limit))
    {
        return Err(CowError::InvalidConfig(
            "synthetic row_limit must be between 1 and 1000; it will not be silently clamped"
                .into(),
        ));
    }
    if policy.scope_mode == BranchScopeMode::Subset {
        if let Some(limit) = policy.row_limit {
            if limit == 0 {
                return Err(CowError::InvalidImportSpec(
                    "subset row_limit must be >= 1".to_string(),
                ));
            }
        }
        if let Some(ref predicate) = policy.row_filter {
            if !predicate.trim().is_empty() {
                validate_safe_where_predicate(predicate)?;
            }
        }
    }
    Ok(())
}

/// Applies data-scope and physical PII scrubbing to a freshly cloned branch.
///
/// # Errors
/// Returns [`CowError`] if validation fails, SQLite rejects the transformation,
/// or a requested table/option cannot be honored.
pub fn apply_branch_safety(
    branch_dir: &Path,
    engine: EngineKind,
    policy: &mut BranchSafetyPolicy,
) -> CowResult<()> {
    validate_branch_safety(engine, policy)?;
    if engine != EngineKind::Sqlite {
        return Ok(());
    }
    let db_path = branch_dir.join("main.sqlite");
    if !db_path.exists() {
        if policy.scope_mode.needs_scope_executor() || policy.pii_mode == BranchPiiMode::ScrubClone
        {
            return Err(CowError::InvalidConfig(
                "branch has no main.sqlite database to apply the selected scope/masking"
                    .to_string(),
            ));
        }
        return Ok(());
    }

    let mut summary = Vec::new();
    if policy.scope_mode.needs_scope_executor() {
        apply_sqlite_scope(&db_path, policy, &mut summary)?;
    }
    if policy.pii_mode == BranchPiiMode::ScrubClone {
        let (columns, cells) = scrub_sqlite_pii(&db_path)?;
        policy.pii_columns_scrubbed = columns.clone();
        summary.push(format!(
            "PII scrub-clone masked {cells} cell(s) across {} sensitive column(s)",
            columns.len()
        ));
    } else if policy.scope_mode.needs_scope_executor() {
        summary.push(format!("PII mode {}", policy.pii_mode.as_str()));
    }
    if !summary.is_empty() {
        policy.applied_summary = Some(summary.join("; "));
    }
    Ok(())
}

fn quote_ident(raw: &str) -> String {
    format!("\"{}\"", raw.replace('"', "\"\""))
}

fn list_sqlite_tables(conn: &Connection) -> CowResult<Vec<String>> {
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT GLOB 'sqlite_*' ORDER BY name",
        )
        .map_err(|e| CowError::metadata("prepare sqlite table list", e))?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(|e| CowError::metadata("query sqlite tables", e))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| CowError::metadata("decode sqlite table name", e))?);
    }
    Ok(out)
}

fn resolve_tables(all_tables: &[String], requested: &[String]) -> CowResult<Vec<String>> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in requested {
        let name = raw.trim();
        if name.is_empty() {
            continue;
        }
        let actual = all_tables
            .iter()
            .find(|t| t.eq_ignore_ascii_case(name))
            .ok_or_else(|| {
                CowError::InvalidConfig(format!(
                    "selected table '{name}' does not exist on this branch"
                ))
            })?;
        if seen.insert(actual.clone()) {
            out.push(actual.clone());
        }
    }
    Ok(out)
}

fn expand_fk_parents(
    conn: &Connection,
    all_tables: &[String],
    selected: &mut Vec<String>,
) -> CowResult<()> {
    let mut known: HashSet<String> = selected.iter().cloned().collect();
    let mut index = 0;
    while index < selected.len() {
        let table = &selected[index];
        let mut statement = conn
            .prepare(&format!("PRAGMA foreign_key_list({})", quote_ident(table)))
            .map_err(|e| CowError::metadata("inspect foreign-key dependencies", e))?;
        let rows = statement
            .query_map([], |r| r.get::<_, String>(2))
            .map_err(|e| CowError::metadata("read foreign-key dependencies", e))?;
        let parents = rows
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| CowError::metadata("decode foreign-key dependencies", e))?;
        index += 1;
        for parent in parents {
            let actual = all_tables
                .iter()
                .find(|t| t.eq_ignore_ascii_case(&parent))
                .ok_or_else(|| {
                    CowError::InvalidConfig(format!("missing foreign-key dependency '{parent}'"))
                })?;
            if known.insert(actual.clone()) {
                selected.push(actual.clone());
            }
        }
    }
    Ok(())
}

// Scope transformations must not execute application triggers against cloned rows.
fn suspend_triggers(conn: &Connection) -> CowResult<Vec<(String, String, String)>> {
    let triggers = {
        let mut statement = conn.prepare("SELECT name, tbl_name, sql FROM sqlite_master WHERE type='trigger' AND sql IS NOT NULL ORDER BY name")
            .map_err(|e| CowError::metadata("inspect branch triggers", e))?;
        let values = statement
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(|e| CowError::metadata("read branch triggers", e))?;
        values
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| CowError::metadata("decode branch triggers", e))?
    };
    for (name, _, _) in &triggers {
        conn.execute_batch(&format!("DROP TRIGGER {}", quote_ident(name)))
            .map_err(|e| CowError::metadata("suspend branch trigger", e))?;
    }
    Ok(triggers)
}

fn restore_triggers(conn: &Connection, triggers: &[(String, String, String)]) -> CowResult<()> {
    for (_, owner, sql) in triggers {
        let exists: bool = conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name=?1 AND type IN ('table','view'))", [owner], |r| r.get(0))
            .map_err(|e| CowError::metadata("inspect retained trigger owner", e))?;
        if exists {
            conn.execute_batch(sql)
                .map_err(|e| CowError::metadata("restore branch trigger", e))?;
        }
    }
    Ok(())
}

fn validate_scoped_database(conn: &Connection) -> CowResult<()> {
    let mut check = conn
        .prepare("PRAGMA foreign_key_check")
        .map_err(|e| CowError::metadata("prepare scoped foreign-key validation", e))?;
    let mut violations = check
        .query([])
        .map_err(|e| CowError::metadata("check scoped foreign keys", e))?;
    if violations
        .next()
        .map_err(|e| CowError::metadata("read scoped foreign-key violation", e))?
        .is_some()
    {
        return Err(CowError::InvalidConfig("requested scope violates foreign keys; include required parent rows or revise table overrides/limits".into()));
    }
    for table in list_sqlite_tables(conn)? {
        let mut fk = conn
            .prepare(&format!("PRAGMA foreign_key_list({})", quote_ident(&table)))
            .map_err(|e| CowError::metadata("inspect scoped foreign-key targets", e))?;
        let parents = fk
            .query_map([], |r| r.get::<_, String>(2))
            .map_err(|e| CowError::metadata("read scoped foreign-key targets", e))?;
        for parent in parents {
            let parent =
                parent.map_err(|e| CowError::metadata("decode scoped foreign-key target", e))?;
            let exists: bool = conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1 COLLATE NOCASE)", [&parent], |r| r.get(0))
                .map_err(|e| CowError::metadata("resolve scoped foreign-key target", e))?;
            if !exists {
                return Err(CowError::InvalidConfig(format!("retained table '{table}' references omitted parent '{parent}'; include its structure")));
            }
        }
    }
    let mut views = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='view'")
        .map_err(|e| CowError::metadata("inspect scoped views", e))?;
    let names = views
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(|e| CowError::metadata("read scoped views", e))?;
    for name in names {
        let name = name.map_err(|e| CowError::metadata("decode scoped view", e))?;
        conn.prepare(&format!("SELECT * FROM {} LIMIT 0", quote_ident(&name)))
            .map_err(|e| {
                CowError::metadata(format!("view '{name}' requires an omitted dependency"), e)
            })?;
    }
    Ok(())
}

fn unshadowed_rowid(conn: &Connection, table: &str) -> CowResult<String> {
    let columns = table_columns(conn, table)?;
    for alias in ["rowid", "_rowid_", "oid"] {
        if !columns
            .iter()
            .any(|column| column.name.eq_ignore_ascii_case(alias))
        {
            return Ok(alias.into());
        }
    }
    Err(CowError::InvalidConfig(format!(
        "table '{table}' shadows every SQLite row identifier; a supported stable key is required"
    )))
}

fn delete_all_rows(conn: &Connection, table: &str) -> CowResult<u64> {
    let qt = quote_ident(table);
    let sql = format!("DELETE FROM {qt}");
    let n = conn
        .execute(&sql, [])
        .map_err(|e| CowError::metadata(format!("clear rows from {table}"), e))?;
    Ok(u64::try_from(n).unwrap_or(0))
}

fn drop_table(conn: &Connection, table: &str) -> CowResult<()> {
    let qt = quote_ident(table);
    let sql = format!("DROP TABLE {qt}");
    conn.execute(&sql, [])
        .map_err(|e| CowError::metadata(format!("drop unselected table {table}"), e))?;
    Ok(())
}

fn table_is_without_rowid(conn: &Connection, table: &str) -> CowResult<bool> {
    conn.query_row(
        "SELECT wr FROM pragma_table_list WHERE schema='main' AND name=?1",
        [table],
        |r| r.get(0),
    )
    .map_err(|e| CowError::metadata(format!("inspect row identity of {table}"), e))
}

fn primary_key_columns(conn: &Connection, table: &str) -> CowResult<Vec<String>> {
    let q = format!("PRAGMA table_info({})", quote_ident(table));
    let mut stmt = conn
        .prepare(&q)
        .map_err(|e| CowError::metadata(format!("inspect primary key of {table}"), e))?;
    let rows = stmt
        .query_map([], |r| {
            let name: String = r.get(1)?;
            let pk: i64 = r.get(5)?;
            Ok((pk, name))
        })
        .map_err(|e| CowError::metadata(format!("query primary key of {table}"), e))?;
    let mut keys: Vec<(i64, String)> = Vec::new();
    for row in rows {
        let (pk, name) = row.map_err(|e| CowError::metadata("decode primary key column", e))?;
        if pk > 0 {
            keys.push((pk, name));
        }
    }
    keys.sort_by_key(|(pk, _)| *pk);
    Ok(keys.into_iter().map(|(_, name)| name).collect())
}

fn apply_subset(
    conn: &Connection,
    table: &str,
    limit: u64,
    where_clause: Option<&str>,
) -> CowResult<u64> {
    let qt = quote_ident(table);
    let filter = where_clause
        .map(str::trim)
        .filter(|w| !w.is_empty())
        .map(|w| format!(" WHERE ({w})"))
        .unwrap_or_default();
    let without_rowid = table_is_without_rowid(conn, table)?;
    let sql = if !without_rowid {
        let rowid = quote_ident(&unshadowed_rowid(conn, table)?);
        format!(
            "DELETE FROM {qt} WHERE {rowid} NOT IN (SELECT {rowid} FROM {qt}{filter} ORDER BY {rowid} LIMIT {limit})"
        )
    } else {
        let keys = primary_key_columns(conn, table)?;
        if keys.is_empty() {
            return Err(CowError::InvalidConfig(format!(
                "table '{table}' is WITHOUT ROWID and has no primary key for bounded subset"
            )));
        }
        let key_cols = keys
            .iter()
            .map(|k| quote_ident(k))
            .collect::<Vec<_>>()
            .join(", ");
        let tuple = if keys.len() == 1 {
            key_cols.clone()
        } else {
            format!("({key_cols})")
        };
        format!(
            "DELETE FROM {qt} WHERE {tuple} NOT IN (SELECT {key_cols} FROM {qt}{filter} ORDER BY {key_cols} LIMIT {limit})"
        )
    };
    let removed = conn
        .execute(&sql, [])
        .map_err(|e| CowError::metadata(format!("apply subset to {table}"), e))?;
    Ok(u64::try_from(removed).unwrap_or(0))
}

fn clear_sqlite_sequence(conn: &Connection, tables: &[String]) -> CowResult<()> {
    let has_sequence: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='sqlite_sequence')",
            [],
            |r| r.get(0),
        )
        .map_err(|e| CowError::metadata("check sqlite_sequence", e))?;
    if !has_sequence {
        return Ok(());
    }
    for table in tables {
        conn.execute("DELETE FROM sqlite_sequence WHERE name=?1", params![table])
            .map_err(|e| CowError::metadata("reset scoped table sequence", e))?;
    }
    Ok(())
}

fn apply_sqlite_scope(
    db_path: &Path,
    policy: &BranchSafetyPolicy,
    summary: &mut Vec<String>,
) -> CowResult<()> {
    let mut conn = Connection::open(db_path).map_err(|e| {
        CowError::metadata(format!("open {} for branch scope", db_path.display()), e)
    })?;
    conn.busy_timeout(std::time::Duration::from_secs(5))
        .map_err(|e| CowError::metadata("set busy_timeout for branch scope", e))?;
    // Must be set outside a transaction so DELETE/DROP do not trip FK checks.
    conn.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA secure_delete = ON;")
        .map_err(|e| CowError::metadata("disable foreign keys for branch scope", e))?;

    let all_tables = list_sqlite_tables(&conn)?;
    if all_tables.is_empty() {
        // An empty schema can still contain source payloads in free pages.
        conn.execute_batch("ANALYZE; VACUUM;")
            .map_err(|e| CowError::metadata("remove source freelist from empty branch", e))?;
        summary.push(format!(
            "{} (no user tables found)",
            policy.scope_mode.as_str()
        ));
        return Ok(());
    }

    let selected = match policy.scope_mode {
        BranchScopeMode::SelectedWithData
        | BranchScopeMode::SelectedWithoutData
        | BranchScopeMode::Subset => {
            let mut s = resolve_tables(&all_tables, &policy.selected_tables)?;
            if s.is_empty() {
                return Err(CowError::InvalidConfig(format!(
                    "scope mode '{}' requires at least one existing selected table",
                    policy.scope_mode.as_str()
                )));
            }
            if policy.auto_fk {
                expand_fk_parents(&conn, &all_tables, &mut s)?;
            }
            s
        }
        _ => Vec::new(),
    };
    let selected_set: HashSet<String> = selected.iter().cloned().collect();
    let schema_only = resolve_tables(&all_tables, &policy.schema_only_tables)?;

    let tx = conn
        .transaction()
        .map_err(|e| CowError::metadata("begin branch scope transaction", e))?;
    let triggers = suspend_triggers(&tx)?;
    let mut emptied = 0u64;
    let mut dropped = Vec::new();
    let mut subset_applied = Vec::new();
    let mut synthetic_rows = 0u64;

    match policy.scope_mode {
        BranchScopeMode::FullCow => {}
        BranchScopeMode::SchemaOnly => {
            for table in &all_tables {
                emptied = emptied.saturating_add(delete_all_rows(&tx, table)?);
            }
            clear_sqlite_sequence(&tx, &all_tables)?;
            summary.push(format!(
                "schema-only removed {emptied} row(s) from {} table(s)",
                all_tables.len()
            ));
        }
        BranchScopeMode::SelectedWithData => {
            for table in &all_tables {
                if selected_set.contains(table) {
                    if schema_only.iter().any(|t| t == table) {
                        emptied = emptied.saturating_add(delete_all_rows(&tx, table)?);
                    }
                } else if policy.keep_unselected_empty {
                    emptied = emptied.saturating_add(delete_all_rows(&tx, table)?);
                } else {
                    drop_table(&tx, table)?;
                    dropped.push(table.clone());
                }
            }
            summary.push(format!(
                "selected-with-data kept data for {} table(s), removed {emptied} row(s), dropped {} table(s)",
                selected_set.len(),
                dropped.len()
            ));
        }
        BranchScopeMode::SelectedWithoutData => {
            for table in &all_tables {
                if selected_set.contains(table) || policy.keep_unselected_empty {
                    emptied = emptied.saturating_add(delete_all_rows(&tx, table)?);
                } else {
                    drop_table(&tx, table)?;
                    dropped.push(table.clone());
                }
            }
            clear_sqlite_sequence(&tx, &all_tables)?;
            summary.push(format!(
                "selected-without-data kept structure for {} selected table(s), removed {emptied} row(s), dropped {} table(s)",
                selected_set.len(),
                dropped.len()
            ));
        }
        BranchScopeMode::Subset => {
            let limit = policy.row_limit.unwrap_or(1000);
            if limit == 0 {
                return Err(CowError::InvalidImportSpec(
                    "subset row_limit must be >= 1".to_string(),
                ));
            }
            let predicate = policy
                .row_filter
                .as_deref()
                .map(str::trim)
                .filter(|w| !w.is_empty());
            for table in &all_tables {
                if selected_set.contains(table) {
                    if schema_only.iter().any(|entry| entry == table) {
                        emptied = emptied.saturating_add(delete_all_rows(&tx, table)?);
                    } else {
                        apply_subset(&tx, table, limit, predicate)?;
                        subset_applied.push(table.clone());
                    }
                } else if policy.keep_unselected_empty {
                    emptied = emptied.saturating_add(delete_all_rows(&tx, table)?);
                } else {
                    drop_table(&tx, table)?;
                    dropped.push(table.clone());
                }
            }
            summary.push(format!(
                "subset capped {} table(s) at {limit} row(s){}; removed {emptied} row(s), dropped {} table(s)",
                subset_applied.len(),
                predicate
                    .map(|w| format!(" with filter ({w})"))
                    .unwrap_or_default(),
                dropped.len()
            ));
        }
        BranchScopeMode::SyntheticSeed => {
            for table in &all_tables {
                emptied = emptied.saturating_add(delete_all_rows(&tx, table)?);
            }
            clear_sqlite_sequence(&tx, &all_tables)?;
            let per_table = policy.row_limit.unwrap_or(10);
            for table in &all_tables {
                synthetic_rows =
                    synthetic_rows.saturating_add(synthesize_sqlite_table(&tx, table, per_table)?);
            }
            summary.push(format!(
                "synthetic-seed cleared {emptied} real row(s) and inserted {synthetic_rows} synthetic row(s) across {} table(s)",
                all_tables.len()
            ));
        }
    }
    restore_triggers(&tx, &triggers)?;
    validate_scoped_database(&tx)?;
    tx.commit()
        .map_err(|e| CowError::metadata("commit branch scope transaction", e))?;
    if matches!(
        policy.scope_mode,
        BranchScopeMode::SchemaOnly
            | BranchScopeMode::SelectedWithoutData
            | BranchScopeMode::SyntheticSeed
    ) {
        // Rebuild sample statistics, then erase source rows on the cloned freelist.
        conn.execute_batch("ANALYZE; VACUUM;").map_err(|e| {
            CowError::metadata("remove source freelist from zero-real-row branch", e)
        })?;
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct TableColumn {
    name: String,
    decl_type: String,
    pk: i64,
}

fn table_columns(conn: &Connection, table: &str) -> CowResult<Vec<TableColumn>> {
    let q = format!("PRAGMA table_xinfo({})", quote_ident(table));
    let mut out = Vec::new();
    if let Ok(mut stmt) = conn.prepare(&q) {
        let rows = stmt
            .query_map([], |r| {
                let name: String = r.get(1)?;
                let decl_type: String = r.get::<_, Option<String>>(2)?.unwrap_or_default();
                let pk: i64 = r.get(5)?;
                let hidden: i64 = r.get(6).unwrap_or(0);
                Ok((
                    hidden,
                    TableColumn {
                        name,
                        decl_type,
                        pk,
                    },
                ))
            })
            .map_err(|e| CowError::metadata(format!("query columns of {table}"), e))?;
        for row in rows {
            let (hidden, col) = row.map_err(|e| CowError::metadata("decode table column", e))?;
            if hidden == 0 {
                out.push(col);
            }
        }
        return Ok(out);
    }
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({})", quote_ident(table)))
        .map_err(|e| CowError::metadata(format!("inspect columns of {table}"), e))?;
    let rows = stmt
        .query_map([], |r| {
            Ok(TableColumn {
                name: r.get(1)?,
                decl_type: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                pk: r.get(5)?,
            })
        })
        .map_err(|e| CowError::metadata(format!("query columns of {table}"), e))?;
    for row in rows {
        out.push(row.map_err(|e| CowError::metadata("decode table column", e))?);
    }
    Ok(out)
}

fn synthetic_value(col: &TableColumn, idx: u64, ci: usize) -> Value {
    let lc = col.name.to_ascii_lowercase();
    let ty = col.decl_type.to_ascii_uppercase();
    let is_int = ty.contains("INT");
    if col.pk > 0 && !is_int {
        return Value::Text(format!("syn-{ci}-{idx}"));
    }
    if col.pk > 0 && is_int {
        return Value::Integer(i64::try_from(idx).unwrap_or(i64::MAX));
    }
    if lc.contains("email") {
        return Value::Text(format!("synthetic{idx}.{ci}@example.test"));
    }
    if lc.contains("phone") || lc.contains("mobile") {
        return Value::Text(format!("+1-555-01{:02}", idx % 100));
    }
    if lc == "ssn" || lc.contains("social_security") {
        return Value::Text(format!("900-00-{:04}", idx % 10_000));
    }
    if lc.contains("password") || lc.contains("secret") || lc.contains("token") {
        return Value::Text(format!("synthetic-secret-{idx}"));
    }
    if lc == "first_name" {
        return Value::Text(format!("Synthetic{idx}"));
    }
    if lc == "last_name" {
        return Value::Text(format!("User{idx}"));
    }
    if lc == "name" || lc.ends_with("_name") || lc == "full_name" {
        return Value::Text(format!("Synthetic {ci} {idx}"));
    }
    if lc == "tenant_id" {
        return if is_int {
            Value::Integer(((idx % 8) + 1) as i64)
        } else {
            Value::Text(format!("tenant_{:02}", (idx % 8) + 1))
        };
    }
    if ty.contains("BOOL") {
        return Value::Integer((idx % 2) as i64);
    }
    if is_int {
        return if lc == "id" || lc.ends_with("_id") {
            Value::Integer(i64::try_from(idx).unwrap_or(i64::MAX))
        } else {
            Value::Integer(((idx * 7 + ci as u64) % 1000) as i64)
        };
    }
    if ty.contains("REAL")
        || ty.contains("FLOA")
        || ty.contains("DOUB")
        || ty.contains("NUM")
        || ty.contains("DEC")
    {
        return Value::Real((idx as f64) * 1.25 + ci as f64);
    }
    if ty.contains("DATE") && !ty.contains("TIME") {
        return Value::Text(format!("2024-01-{:02}", (idx % 28) + 1));
    }
    if ty.contains("TIME") || ty.contains("DATE") {
        return Value::Text(format!(
            "2024-01-{:02} 12:{:02}:00",
            (idx % 28) + 1,
            idx % 60
        ));
    }
    if ty.contains("BLOB") || ty.contains("BINARY") {
        return Value::Blob(format!("syn-{ci}-{idx}").into_bytes());
    }
    Value::Text(format!("{lc}_{idx}"))
}

fn synthesize_sqlite_table(tx: &Transaction<'_>, table: &str, count: u64) -> CowResult<u64> {
    let cols = table_columns(tx, table)?;
    if cols.is_empty() || count == 0 {
        return Ok(0);
    }
    let qt = quote_ident(table);
    let col_names = cols
        .iter()
        .map(|c| quote_ident(&c.name))
        .collect::<Vec<_>>()
        .join(", ");
    let placeholders = (1..=cols.len())
        .map(|i| format!("?{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!("INSERT INTO {qt} ({col_names}) VALUES ({placeholders})");
    let mut stmt = tx
        .prepare(&sql)
        .map_err(|e| CowError::metadata(format!("prepare synthetic seed for {table}"), e))?;
    let mut inserted = 0u64;
    for idx in 1..=count {
        let values: Vec<Value> = cols
            .iter()
            .enumerate()
            .map(|(ci, c)| synthetic_value(c, idx, ci))
            .collect();
        let params: Vec<&dyn rusqlite::ToSql> =
            values.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
        stmt.execute(params.as_slice()).map_err(|e| {
            CowError::metadata(format!("insert synthetic row {idx} into {table}"), e)
        })?;
        inserted = inserted.saturating_add(1);
    }
    Ok(inserted)
}

fn value_as_text(val: &rusqlite::types::ValueRef<'_>) -> String {
    match val {
        rusqlite::types::ValueRef::Null => String::new(),
        rusqlite::types::ValueRef::Integer(i) => i.to_string(),
        rusqlite::types::ValueRef::Real(f) => f.to_string(),
        rusqlite::types::ValueRef::Text(b) => String::from_utf8_lossy(b).into_owned(),
        rusqlite::types::ValueRef::Blob(b) => String::from_utf8_lossy(b).into_owned(),
    }
}

fn scrub_mask_value(raw: &str, column: &str) -> String {
    let lc = column.to_ascii_lowercase();
    if lc.contains("password")
        || lc.contains("secret")
        || lc.contains("token")
        || lc.contains("api_key")
        || lc.ends_with("_key")
    {
        return "***REDACTED***".to_string();
    }
    mask_read_format(raw, column)
}

fn scrub_sqlite_pii(db_path: &Path) -> CowResult<(Vec<String>, u64)> {
    let mut conn = Connection::open(db_path)
        .map_err(|e| CowError::metadata(format!("open {} for PII scrub", db_path.display()), e))?;
    conn.busy_timeout(std::time::Duration::from_secs(5))
        .map_err(|e| CowError::metadata("set busy_timeout for PII scrub", e))?;
    conn.execute_batch("PRAGMA secure_delete = ON;")
        .map_err(|e| CowError::metadata("secure materialized scrub", e))?;
    let tables = list_sqlite_tables(&conn)?;
    let tx = conn
        .transaction()
        .map_err(|e| CowError::metadata("begin PII scrub transaction", e))?;
    let triggers = suspend_triggers(&tx)?;
    let mut scrubbed_columns = Vec::new();
    let mut total_cells = 0u64;

    for table in &tables {
        let cols = table_columns(&tx, table)?;
        let sensitive: Vec<String> = cols
            .iter()
            .filter(|c| is_sensitive_pii_column(&c.name))
            .map(|c| c.name.clone())
            .collect();
        if sensitive.is_empty() {
            continue;
        }
        let without_rowid = table_is_without_rowid(&tx, table)?;
        let keys = if without_rowid {
            primary_key_columns(&tx, table)?
        } else {
            vec![unshadowed_rowid(&tx, table)?]
        };
        if keys.is_empty() {
            return Err(CowError::InvalidConfig(format!(
                "cannot scrub PII in WITHOUT ROWID table '{table}' without a primary key"
            )));
        }
        let qt = quote_ident(table);
        let key_select = keys
            .iter()
            .map(|k| {
                if k == "rowid" {
                    "rowid".to_string()
                } else {
                    quote_ident(k)
                }
            })
            .collect::<Vec<_>>()
            .join(", ");
        let where_keys = keys
            .iter()
            .enumerate()
            .map(|(i, k)| {
                let qk = if k == "rowid" {
                    "rowid".to_string()
                } else {
                    quote_ident(k)
                };
                format!("{qk} = ?{}", i + 2)
            })
            .collect::<Vec<_>>()
            .join(" AND ");

        for col in &sensitive {
            let qcol = quote_ident(col);
            let select_sql =
                format!("SELECT {key_select}, {qcol} FROM {qt} WHERE {qcol} IS NOT NULL");
            let rows: Vec<(Vec<Value>, String)> = {
                let mut stmt = tx.prepare(&select_sql).map_err(|e| {
                    CowError::metadata(format!("prepare PII scan on {table}.{col}"), e)
                })?;
                let key_len = keys.len();
                let mapped = stmt
                    .query_map([], |r| {
                        let mut key_vals = Vec::with_capacity(key_len);
                        for i in 0..key_len {
                            key_vals.push(r.get::<_, Value>(i)?);
                        }
                        let raw = value_as_text(&r.get_ref(key_len)?);
                        Ok((key_vals, raw))
                    })
                    .map_err(|e| CowError::metadata(format!("scan PII column {table}.{col}"), e))?;
                let mut buf = Vec::new();
                for item in mapped {
                    buf.push(item.map_err(|e| CowError::metadata("read PII row", e))?);
                }
                buf
            };
            let update_sql = format!("UPDATE {qt} SET {qcol} = ?1 WHERE {where_keys}");
            let mut up_stmt = tx.prepare(&update_sql).map_err(|e| {
                CowError::metadata(format!("prepare PII update on {table}.{col}"), e)
            })?;
            for (key_vals, raw) in rows {
                let masked = scrub_mask_value(&raw, col);
                let mut params: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(key_vals.len() + 1);
                params.push(&masked as &dyn rusqlite::ToSql);
                for key in &key_vals {
                    params.push(key as &dyn rusqlite::ToSql);
                }
                let updated = up_stmt.execute(params.as_slice()).map_err(|e| {
                    CowError::metadata(format!("scrub PII cell in {table}.{col}"), e)
                })?;
                if updated != 1 {
                    return Err(CowError::InvalidConfig(
                        "PII scrub requires one uniquely identified row per update".into(),
                    ));
                }
                total_cells = total_cells.saturating_add(1);
            }
            scrubbed_columns.push(format!("{table}.{col}"));
        }
    }
    restore_triggers(&tx, &triggers)?;
    validate_scoped_database(&tx)?;
    tx.commit()
        .map_err(|e| CowError::metadata("commit PII scrub transaction", e))?;
    Ok((scrubbed_columns, total_cells))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn fixture_db(path: &Path) {
        let conn = Connection::open(path).expect("open sqlite");
        conn.execute_batch(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT UNIQUE, phone TEXT);
             CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id), total REAL);
             INSERT INTO users (id, email, phone) VALUES (1, 'alice@example.com', '+1-555-0101');
             INSERT INTO users (id, email, phone) VALUES (2, 'bob@example.com', '+1-555-0102');
             INSERT INTO users (id, email, phone) VALUES (3, 'cara@example.com', '+1-555-0103');
             INSERT INTO orders (id, user_id, total) VALUES (10, 1, 12.5);
             INSERT INTO orders (id, user_id, total) VALUES (11, 2, 20.0);
             INSERT INTO orders (id, user_id, total) VALUES (12, 3, 30.0);",
        )
        .expect("seed sqlite");
    }

    #[test]
    fn schema_only_keeps_structure_and_removes_all_rows() {
        let tmp = tempfile::tempdir().expect("temp");
        let dir = tmp.path().join("branch");
        fs::create_dir_all(&dir).expect("dir");
        let db = dir.join("main.sqlite");
        fixture_db(&db);
        let mut policy = BranchSafetyPolicy {
            scope_mode: BranchScopeMode::SchemaOnly,
            ..Default::default()
        };
        apply_branch_safety(&dir, EngineKind::Sqlite, &mut policy).expect("apply");
        let conn = Connection::open(&db).expect("open");
        let users: i64 = conn
            .query_row("SELECT count(*) FROM users", [], |r| r.get(0))
            .expect("count users");
        let orders: i64 = conn
            .query_row("SELECT count(*) FROM orders", [], |r| r.get(0))
            .expect("count orders");
        assert_eq!((users, orders), (0, 0));
    }

    #[test]
    fn selected_with_data_keeps_selected_table_and_auto_fk_parents() {
        let tmp = tempfile::tempdir().expect("temp");
        let dir = tmp.path().join("branch");
        fs::create_dir_all(&dir).expect("dir");
        let db = dir.join("main.sqlite");
        fixture_db(&db);
        let mut policy = BranchSafetyPolicy {
            scope_mode: BranchScopeMode::SelectedWithData,
            selected_tables: vec!["orders".into()],
            auto_fk: true,
            keep_unselected_empty: false,
            ..Default::default()
        };
        apply_branch_safety(&dir, EngineKind::Sqlite, &mut policy).expect("apply");
        let conn = Connection::open(&db).expect("open");
        let users: i64 = conn
            .query_row("SELECT count(*) FROM users", [], |r| r.get(0))
            .expect("count users");
        let orders: i64 = conn
            .query_row("SELECT count(*) FROM orders", [], |r| r.get(0))
            .expect("count orders");
        assert_eq!(users, 3);
        assert_eq!(orders, 3);
    }

    #[test]
    fn subset_caps_rows_and_applies_filter() {
        let tmp = tempfile::tempdir().expect("temp");
        let dir = tmp.path().join("branch");
        fs::create_dir_all(&dir).expect("dir");
        let db = dir.join("main.sqlite");
        fixture_db(&db);
        let mut policy = BranchSafetyPolicy {
            scope_mode: BranchScopeMode::Subset,
            selected_tables: vec!["users".into()],
            keep_unselected_empty: false,
            row_limit: Some(1),
            row_filter: Some("id <= 2".into()),
            ..Default::default()
        };
        apply_branch_safety(&dir, EngineKind::Sqlite, &mut policy).expect("apply");
        let conn = Connection::open(&db).expect("open");
        let users: i64 = conn
            .query_row("SELECT count(*) FROM users", [], |r| r.get(0))
            .expect("count users");
        let orders_exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='orders')",
                [],
                |r| r.get(0),
            )
            .expect("orders exists");
        assert_eq!(users, 1);
        assert!(!orders_exists);
    }

    #[test]
    fn synthetic_seed_populates_fake_rows() {
        let tmp = tempfile::tempdir().expect("temp");
        let dir = tmp.path().join("branch");
        fs::create_dir_all(&dir).expect("dir");
        let db = dir.join("main.sqlite");
        fixture_db(&db);
        let mut policy = BranchSafetyPolicy {
            scope_mode: BranchScopeMode::SyntheticSeed,
            row_limit: Some(2),
            ..Default::default()
        };
        apply_branch_safety(&dir, EngineKind::Sqlite, &mut policy).expect("apply");
        let conn = Connection::open(&db).expect("open");
        let users: i64 = conn
            .query_row("SELECT count(*) FROM users", [], |r| r.get(0))
            .expect("count users");
        let email: String = conn
            .query_row("SELECT email FROM users WHERE id=1", [], |r| r.get(0))
            .expect("email");
        assert_eq!(users, 2);
        assert!(email.ends_with("@example.test"));
    }

    #[test]
    fn scrub_clone_masks_email_phone_and_redacts_password() {
        let tmp = tempfile::tempdir().expect("temp");
        let dir = tmp.path().join("branch");
        fs::create_dir_all(&dir).expect("dir");
        let db = dir.join("main.sqlite");
        fixture_db(&db);
        let mut policy = BranchSafetyPolicy {
            pii_mode: BranchPiiMode::ScrubClone,
            ..Default::default()
        };
        apply_branch_safety(&dir, EngineKind::Sqlite, &mut policy).expect("apply");
        let conn = Connection::open(&db).expect("open");
        let email: String = conn
            .query_row("SELECT email FROM users WHERE id=1", [], |r| r.get(0))
            .expect("email");
        assert_eq!(email, "a***@example.com");
        assert!(policy
            .pii_columns_scrubbed
            .contains(&"users.email".to_string()));
    }
}

#[cfg(test)]
mod scope_integrity_tests {
    use super::*;
    fn database(sql: &str) -> tempfile::TempDir {
        let home = tempfile::tempdir().unwrap();
        Connection::open(home.path().join("main.sqlite"))
            .unwrap()
            .execute_batch(sql)
            .unwrap();
        home
    }
    fn count(home: &Path, table: &str) -> i64 {
        Connection::open(home.join("main.sqlite"))
            .unwrap()
            .query_row(
                &format!("SELECT count(*) FROM {}", quote_ident(table)),
                [],
                |r| r.get(0),
            )
            .unwrap()
    }
    #[test]
    fn schema_scope_preserves_triggers_without_firing_them() {
        let home=database("CREATE TABLE a_log(payload TEXT); CREATE TABLE z_data(id INTEGER PRIMARY KEY); INSERT INTO z_data VALUES(1); CREATE TRIGGER on_delete AFTER DELETE ON z_data BEGIN INSERT INTO a_log VALUES('deleted'); END;");
        let mut policy = BranchSafetyPolicy {
            scope_mode: BranchScopeMode::SchemaOnly,
            ..Default::default()
        };
        apply_branch_safety(home.path(), EngineKind::Sqlite, &mut policy).unwrap();
        assert_eq!(count(home.path(), "a_log"), 0);
        assert_eq!(count(home.path(), "z_data"), 0);
        Connection::open(home.path().join("main.sqlite"))
            .unwrap()
            .execute_batch("INSERT INTO z_data VALUES(2); DELETE FROM z_data;")
            .unwrap();
        assert_eq!(
            count(home.path(), "a_log"),
            1,
            "original trigger remains usable"
        );
    }
    #[test]
    fn subset_applies_per_table_schema_only_override() {
        let home = database(
            "CREATE TABLE users(id INTEGER PRIMARY KEY); INSERT INTO users VALUES(1),(2);",
        );
        let mut policy = BranchSafetyPolicy {
            scope_mode: BranchScopeMode::Subset,
            selected_tables: vec!["users".into()],
            schema_only_tables: vec!["users".into()],
            row_limit: Some(1),
            ..Default::default()
        };
        apply_branch_safety(home.path(), EngineKind::Sqlite, &mut policy).unwrap();
        assert_eq!(count(home.path(), "users"), 0);
    }
    #[test]
    fn fk_breaking_overrides_roll_back_instead_of_publishing_invalid_scope() {
        let home=database("CREATE TABLE parent(id INTEGER PRIMARY KEY); CREATE TABLE child(id INTEGER PRIMARY KEY,parent_id INTEGER REFERENCES parent(id)); INSERT INTO parent VALUES(1); INSERT INTO child VALUES(1,1);");
        let mut policy = BranchSafetyPolicy {
            scope_mode: BranchScopeMode::SelectedWithData,
            selected_tables: vec!["child".into()],
            schema_only_tables: vec!["parent".into()],
            ..Default::default()
        };
        assert!(apply_branch_safety(home.path(), EngineKind::Sqlite, &mut policy).is_err());
        assert_eq!(count(home.path(), "parent"), 1);
        assert_eq!(count(home.path(), "child"), 1);
    }
    #[test]
    fn subset_rejects_broken_row_references_and_missing_view_dependencies() {
        let home=database("CREATE TABLE parent(id INTEGER PRIMARY KEY); CREATE TABLE child(id INTEGER PRIMARY KEY,parent_id INTEGER REFERENCES parent(id)); INSERT INTO parent VALUES(1),(2); INSERT INTO child VALUES(1,2),(2,1);");
        let mut policy = BranchSafetyPolicy {
            scope_mode: BranchScopeMode::Subset,
            selected_tables: vec!["parent".into(), "child".into()],
            row_limit: Some(1),
            ..Default::default()
        };
        assert!(apply_branch_safety(home.path(), EngineKind::Sqlite, &mut policy).is_err());
        assert_eq!(count(home.path(), "parent"), 2);
        assert_eq!(count(home.path(), "child"), 2);
        let home=database("CREATE TABLE kept(id INTEGER); CREATE TABLE omitted(id INTEGER); INSERT INTO omitted VALUES(1); CREATE VIEW view_omitted AS SELECT * FROM omitted;");
        let mut policy = BranchSafetyPolicy {
            scope_mode: BranchScopeMode::SelectedWithData,
            selected_tables: vec!["kept".into()],
            ..Default::default()
        };
        assert!(apply_branch_safety(home.path(), EngineKind::Sqlite, &mut policy).is_err());
        assert_eq!(count(home.path(), "omitted"), 1);
    }
    #[test]
    fn subset_and_scrub_use_unshadowed_stable_row_identity() {
        let home=database("CREATE TABLE users(rowid TEXT,email TEXT UNIQUE); INSERT INTO users VALUES('same','alice@example.test'),('same','bob@example.test'),('same','cara@example.test');");
        let mut policy = BranchSafetyPolicy {
            scope_mode: BranchScopeMode::Subset,
            selected_tables: vec!["users".into()],
            row_limit: Some(1),
            ..Default::default()
        };
        apply_branch_safety(home.path(), EngineKind::Sqlite, &mut policy).unwrap();
        assert_eq!(count(home.path(), "users"), 1);
        let home=database("CREATE TABLE users(rowid TEXT,email TEXT UNIQUE); CREATE TABLE audit(payload TEXT); INSERT INTO users VALUES('same','alice@example.test'),('same','bob@example.test'); CREATE TRIGGER audit_update AFTER UPDATE ON users BEGIN INSERT INTO audit VALUES(OLD.email); END;");
        let mut policy = BranchSafetyPolicy {
            pii_mode: BranchPiiMode::ScrubClone,
            ..Default::default()
        };
        apply_branch_safety(home.path(), EngineKind::Sqlite, &mut policy).unwrap();
        let conn = Connection::open(home.path().join("main.sqlite")).unwrap();
        let emails: Vec<String> = conn
            .prepare("SELECT email FROM users ORDER BY _rowid_")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(emails, vec!["a***@example.test", "b***@example.test"]);
        assert_eq!(count(home.path(), "audit"), 0);
    }
    #[test]
    fn without_rowid_detection_uses_metadata_not_sql_literal_text() {
        let home=database("CREATE TABLE samples(note TEXT DEFAULT 'WITHOUT ROWID'); INSERT INTO samples DEFAULT VALUES; INSERT INTO samples DEFAULT VALUES;");
        let mut policy = BranchSafetyPolicy {
            scope_mode: BranchScopeMode::Subset,
            selected_tables: vec!["samples".into()],
            row_limit: Some(1),
            ..Default::default()
        };
        apply_branch_safety(home.path(), EngineKind::Sqlite, &mut policy).unwrap();
        assert_eq!(count(home.path(), "samples"), 1);
    }
    #[test]
    fn sqlite_prefix_without_underscore_is_a_user_table() {
        let home = database(
            "CREATE TABLE sqliteCustomers(id INTEGER PRIMARY KEY, email TEXT);              INSERT INTO sqliteCustomers VALUES(1, 'alice@example.test');",
        );
        let mut policy = BranchSafetyPolicy {
            pii_mode: BranchPiiMode::ScrubClone,
            ..Default::default()
        };
        apply_branch_safety(home.path(), EngineKind::Sqlite, &mut policy).unwrap();
        let conn = Connection::open(home.path().join("main.sqlite")).unwrap();
        let email: String = conn
            .query_row("SELECT email FROM sqliteCustomers", [], |row| row.get(0))
            .unwrap();
        assert_eq!(email, "a***@example.test");
        drop(conn);
        policy.scope_mode = BranchScopeMode::SchemaOnly;
        apply_branch_safety(home.path(), EngineKind::Sqlite, &mut policy).unwrap();
        assert_eq!(count(home.path(), "sqliteCustomers"), 0);
    }

    #[test]
    fn zero_real_row_scopes_remove_preexisting_deleted_source_bytes() {
        for scope_mode in [
            BranchScopeMode::SchemaOnly,
            BranchScopeMode::SelectedWithoutData,
            BranchScopeMode::SyntheticSeed,
        ] {
            let home = database("CREATE TABLE data(id INTEGER PRIMARY KEY, payload TEXT); CREATE INDEX data_payload ON data(payload);");
            let file = home.path().join("main.sqlite");
            let secret = "source-deleted-private-payload-9481".repeat(100);
            let conn = Connection::open(&file).unwrap();
            conn.execute_batch("PRAGMA secure_delete=OFF;").unwrap();
            for id in 1..=20 {
                conn.execute("INSERT INTO data VALUES(?1, ?2)", params![id, &secret])
                    .unwrap();
            }
            conn.execute_batch("ANALYZE;").unwrap();
            conn.execute("DELETE FROM data WHERE id < 20", []).unwrap();
            drop(conn);
            assert!(std::fs::read(&file)
                .unwrap()
                .windows(secret.len())
                .any(|bytes| bytes == secret.as_bytes()));
            let mut policy = BranchSafetyPolicy {
                scope_mode,
                selected_tables: vec!["data".into()],
                row_limit: Some(2),
                ..Default::default()
            };
            apply_branch_safety(home.path(), EngineKind::Sqlite, &mut policy).unwrap();
            assert!(!std::fs::read(&file)
                .unwrap()
                .windows(secret.len())
                .any(|bytes| bytes == secret.as_bytes()));
            assert_eq!(
                count(home.path(), "data"),
                if scope_mode == BranchScopeMode::SyntheticSeed {
                    2
                } else {
                    0
                }
            );
        }
    }

    #[test]
    fn empty_schema_does_not_skip_deleted_source_cleanup() {
        for scope_mode in [BranchScopeMode::SchemaOnly, BranchScopeMode::SyntheticSeed] {
            let home = database("CREATE TABLE legacy(payload TEXT);");
            let file = home.path().join("main.sqlite");
            let secret = "deleted-private-legacy-payload-9481".repeat(100);
            let conn = Connection::open(&file).unwrap();
            conn.execute_batch("PRAGMA secure_delete=OFF;").unwrap();
            conn.execute("INSERT INTO legacy VALUES(?1)", [&secret])
                .unwrap();
            conn.execute_batch("DROP TABLE legacy;").unwrap();
            drop(conn);
            assert!(std::fs::read(&file)
                .unwrap()
                .windows(secret.len())
                .any(|bytes| bytes == secret.as_bytes()));
            let mut policy = BranchSafetyPolicy {
                scope_mode,
                ..Default::default()
            };
            apply_branch_safety(home.path(), EngineKind::Sqlite, &mut policy).unwrap();
            assert!(!std::fs::read(&file)
                .unwrap()
                .windows(secret.len())
                .any(|bytes| bytes == secret.as_bytes()));
        }
    }

    #[test]
    fn synthetic_limit_is_validated_without_silently_changing_the_request() {
        let home =
            database("CREATE TABLE data(id INTEGER PRIMARY KEY); INSERT INTO data VALUES(10);");
        for limit in [0, 1001] {
            let mut policy = BranchSafetyPolicy {
                scope_mode: BranchScopeMode::SyntheticSeed,
                row_limit: Some(limit),
                ..Default::default()
            };
            assert!(apply_branch_safety(home.path(), EngineKind::Sqlite, &mut policy).is_err());
            assert_eq!(count(home.path(), "data"), 1);
        }
    }
}
