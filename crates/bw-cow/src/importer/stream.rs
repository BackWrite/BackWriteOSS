// SPDX-License-Identifier: Apache-2.0

//! Streaming external database import executors for local directories, external
//! SQLite files (`rusqlite`), and live PostgreSQL servers (`tokio-postgres` with
//! `rustls` TLS, full `pg_catalog` DDL including indexes/FKs/views/RLS, parallel
//! `COPY (...) TO STDOUT` workers, `--mask-config` transforms, `--since` date
//! windows, and end-to-end SHA-256 verification).

use crate::error::{CowError, CowResult};
use crate::importer::modes::{
    is_sensitive_pii_column, matches_table_pattern, transform_sqlite_value, ColumnTransform,
    ImportMode, MaskRulesConfig,
};
use crate::importer::tls::MakeRustlsConnect;
use crate::importer::{ImportPlan, ImportReceipt};
use crate::quiesce::cow_profile_for;
use crate::storage::{clone_directory_cow, compute_tree_sha256, CloneStats, CowBackend};
use bw_engine::catalog::EngineKind;
use bytes::Bytes;
use chrono::Utc;
use futures::{SinkExt, TryStreamExt};
use rusqlite::{Connection, OpenFlags};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tokio_postgres::{Client, NoTls};
use url::Url;

/// Executes an offline/air-gapped local directory or snapshot bundle import into
/// `target_data_dir`, enforcing optional expected SHA-256 checksum verification.
///
/// # Errors
/// Returns [`CowError::ChecksumMismatch`], [`CowError::UnsafePath`], or [`CowError::Io`].
pub fn execute_local_directory_import(
    plan: &ImportPlan,
    source_dir: &Path,
    target_data_dir: &Path,
    expected_sha256: Option<&str>,
) -> CowResult<ImportReceipt> {
    let profile = cow_profile_for(plan.engine)?;
    let clone_stats =
        clone_directory_cow(source_dir, target_data_dir, profile.volatile_excluded_files)?;
    let actual_sha = compute_tree_sha256(target_data_dir, profile.volatile_excluded_files)?;

    if let Some(exp) = expected_sha256 {
        let normalized = exp.trim().to_ascii_lowercase();
        if actual_sha != normalized {
            let _ = fs::remove_dir_all(target_data_dir);
            return Err(CowError::ChecksumMismatch {
                target: plan.import_id.clone(),
                expected: normalized,
                actual: actual_sha,
            });
        }
    }

    Ok(ImportReceipt {
        import_id: plan.import_id.clone(),
        instance: plan.instance.clone(),
        vendor: plan.vendor,
        redacted_uri: plan.redacted_uri.clone(),
        mode: plan.mode.clone(),
        tables_imported: 0,
        rows_imported: 0,
        pii_columns_masked: 0,
        clone_stats,
        tree_sha256: actual_sha,
        completed_at: Utc::now(),
    })
}

/// Persisted per-table checkpoint written during resumable imports so interrupted
/// transfers can resume without duplicating already-loaded tables.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct ImportCheckpoint {
    /// Import identifier that created this checkpoint.
    pub import_id: String,
    /// Table names already committed to the staged target database.
    pub completed_tables: Vec<String>,
    /// Cumulative rows committed across `completed_tables`.
    pub rows_imported: u64,
    /// Cumulative PII columns masked across `completed_tables`.
    pub pii_columns_masked: u64,
}

/// Executes a real 4-mode import from an external SQLite database file into
/// `target_data_dir/main.sqlite`, supporting `SchemaOnly`, `SelectedTables`
/// (include/exclude), `BoundedSubset` (`WHERE`, `--since`, `LIMIT`, PII redaction),
/// explicit `mask_rules` (`--mask-config`), and `FullMirror`.
///
/// # Errors
/// Returns [`CowError::Metadata`], [`CowError::ChecksumMismatch`], or [`CowError::Io`].
pub fn execute_sqlite_import(
    plan: &ImportPlan,
    source_sqlite: &Path,
    target_data_dir: &Path,
    mask_rules: Option<&MaskRulesConfig>,
    expected_sha256: Option<&str>,
) -> CowResult<ImportReceipt> {
    execute_sqlite_import_resumable(
        plan,
        source_sqlite,
        target_data_dir,
        mask_rules,
        expected_sha256,
        None,
    )
}

/// Executes a resumable 4-mode SQLite import, persisting per-table completion state
/// to `<resume_stage_dir>/import_checkpoint.json` when `resume_stage_dir` is provided.
///
/// If a previous run was interrupted mid-import, re-invoking with the same
/// `resume_stage_dir` skips tables already recorded in `import_checkpoint.json`
/// and commits only the remaining tables before verifying SHA-256 and promoting.
///
/// # Errors
/// Returns [`CowError::Metadata`], [`CowError::ChecksumMismatch`], or [`CowError::Io`].
pub fn execute_sqlite_import_resumable(
    plan: &ImportPlan,
    source_sqlite: &Path,
    target_data_dir: &Path,
    mask_rules: Option<&MaskRulesConfig>,
    expected_sha256: Option<&str>,
    resume_stage_dir: Option<&Path>,
) -> CowResult<ImportReceipt> {
    let started = Instant::now();
    let src = Connection::open_with_flags(source_sqlite, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| CowError::metadata(format!("open source {}", source_sqlite.display()), e))?;

    let owns_stage = resume_stage_dir.is_none();
    let stage_dir = match resume_stage_dir {
        Some(dir) => dir.to_path_buf(),
        None => target_data_dir.with_extension(format!("imp-stage-{}", uuid::Uuid::new_v4())),
    };
    fs::create_dir_all(&stage_dir)
        .map_err(|e| CowError::io(format!("create staging dir {}", stage_dir.display()), e))?;
    let staged_db = stage_dir.join("main.sqlite");
    let ckpt_path = stage_dir.join("import_checkpoint.json");

    let mut checkpoint: ImportCheckpoint = if ckpt_path.exists() {
        let raw = fs::read_to_string(&ckpt_path)
            .map_err(|e| CowError::io(format!("read {}", ckpt_path.display()), e))?;
        serde_json::from_str(&raw).unwrap_or_else(|_| ImportCheckpoint {
            import_id: plan.import_id.clone(),
            ..ImportCheckpoint::default()
        })
    } else {
        ImportCheckpoint {
            import_id: plan.import_id.clone(),
            ..ImportCheckpoint::default()
        }
    };
    let already_done: HashSet<String> = checkpoint.completed_tables.iter().cloned().collect();

    let run = (|| -> CowResult<(u64, u64, u64)> {
        let mut dst = Connection::open(&staged_db)
            .map_err(|e| CowError::metadata(format!("create {}", staged_db.display()), e))?;
        dst.execute_batch("PRAGMA journal_mode = DELETE; PRAGMA foreign_keys = OFF;")
            .map_err(|e| CowError::metadata("configure target sqlite", e))?;

        let existing_objects: HashSet<String> = {
            let mut stmt = dst
                .prepare("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")
                .map_err(|e| CowError::metadata("inspect target sqlite_master", e))?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(|e| CowError::metadata("iterate target sqlite_master", e))?;
            rows.collect::<Result<HashSet<_>, _>>()
                .map_err(|e| CowError::metadata("decode target sqlite_master row", e))?
        };

        let (include_patterns, exclude_patterns): (Vec<String>, Vec<String>) = match &plan.mode {
            ImportMode::SelectedTables {
                tables, exclude, ..
            } => (tables.clone(), exclude.clone()),
            _ => (Vec::new(), Vec::new()),
        };

        let mut tables_to_copy: Vec<String> = Vec::new();
        {
            let mut stmt = src
                .prepare(
                    "SELECT type, name, tbl_name, sql FROM sqlite_master
                     WHERE name NOT LIKE 'sqlite_%' AND sql IS NOT NULL
                     ORDER BY CASE type WHEN 'table' THEN 0 WHEN 'index' THEN 1 WHEN 'view' THEN 2 ELSE 3 END, name",
                )
                .map_err(|e| CowError::metadata("query sqlite_master", e))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })
                .map_err(|e| CowError::metadata("iterate sqlite_master", e))?;

            for item in rows {
                let (obj_type, name, tbl_name, ddl) =
                    item.map_err(|e| CowError::metadata("read sqlite_master row", e))?;
                if exclude_patterns
                    .iter()
                    .any(|p| matches_table_pattern(p, &tbl_name))
                {
                    continue;
                }
                if !include_patterns.is_empty()
                    && !include_patterns
                        .iter()
                        .any(|p| matches_table_pattern(p, &tbl_name))
                {
                    continue;
                }
                if !existing_objects.contains(&name) {
                    dst.execute_batch(&format!("{ddl};"))
                        .map_err(|e| CowError::metadata(format!("apply DDL for '{name}'"), e))?;
                }
                if obj_type == "table" {
                    tables_to_copy.push(name);
                }
            }
        }
        // Topologically sort tables so foreign-key parent tables are populated before children.
        tables_to_copy = topological_sort_sqlite_tables(&src, &tables_to_copy);

        let (copy_data, where_clause, since_days, row_limit, mask_pii) = match &plan.mode {
            ImportMode::SchemaOnly => (false, None, None, None, false),
            ImportMode::SelectedTables { include_data, .. } => {
                (*include_data, None, None, None, false)
            }
            ImportMode::BoundedSubset {
                filter_where,
                since_days,
                row_limit,
                mask_pii,
            } => (
                true,
                filter_where.as_deref(),
                *since_days,
                Some(*row_limit),
                *mask_pii,
            ),
            ImportMode::FullMirror { .. } => (true, None, None, None, false),
        };

        let mut total_rows = checkpoint.rows_imported;
        let mut pii_cols_masked = checkpoint.pii_columns_masked;

        if copy_data {
            for table in &tables_to_copy {
                if already_done.contains(table) {
                    continue;
                }
                let cols = sqlite_table_columns(&src, table)?;
                if cols.is_empty() {
                    continue;
                }
                let transforms: Vec<Option<ColumnTransform>> = cols
                    .iter()
                    .map(|c| {
                        mask_rules.and_then(|r| r.resolve(table, c)).or_else(|| {
                            (mask_pii && is_sensitive_pii_column(c))
                                .then_some(ColumnTransform::Redact)
                        })
                    })
                    .collect();
                let masked_in_table = transforms.iter().filter(|t| t.is_some()).count();
                pii_cols_masked =
                    pii_cols_masked.saturating_add(u64::try_from(masked_in_table).unwrap_or(0));

                let col_list = cols
                    .iter()
                    .map(|c| format!("\"{}\"", c.replace('"', "\"\"")))
                    .collect::<Vec<_>>()
                    .join(", ");
                let placeholders = vec!["?"; cols.len()].join(", ");
                let quoted_table = format!("\"{}\"", table.replace('"', "\"\""));

                let mut predicates = Vec::new();
                if let Some(cond) = where_clause {
                    predicates.push(format!("({cond})"));
                }
                if let Some(days) = since_days {
                    if cols.iter().any(|c| c.eq_ignore_ascii_case("created_at")) {
                        predicates.push(format!("created_at >= datetime('now', '-{days} days')"));
                    }
                }
                let mut select_sql = format!("SELECT {col_list} FROM {quoted_table}");
                if !predicates.is_empty() {
                    select_sql.push_str(&format!(" WHERE {}", predicates.join(" AND ")));
                }
                if let Some(lim) = row_limit {
                    select_sql.push_str(&format!(" LIMIT {lim}"));
                }

                let tx = dst
                    .transaction()
                    .map_err(|e| CowError::metadata("begin table import transaction", e))?;
                // Clear any partial rows if this table was interrupted before checkpointing.
                let _ = tx.execute(&format!("DELETE FROM {quoted_table}"), []);
                let insert_sql =
                    format!("INSERT INTO {quoted_table} ({col_list}) VALUES ({placeholders})");
                {
                    let mut ins_stmt = tx.prepare(&insert_sql).map_err(|e| {
                        CowError::metadata(format!("prepare insert for '{table}'"), e)
                    })?;
                    let mut sel_stmt = src.prepare(&select_sql).map_err(|e| {
                        CowError::metadata(format!("prepare select for '{table}'"), e)
                    })?;

                    let mut rows = sel_stmt
                        .query([])
                        .map_err(|e| CowError::metadata(format!("select from '{table}'"), e))?;
                    while let Some(row) = rows
                        .next()
                        .map_err(|e| CowError::metadata(format!("read row from '{table}'"), e))?
                    {
                        let mut values: Vec<rusqlite::types::Value> =
                            Vec::with_capacity(cols.len());
                        for (idx, tf) in transforms.iter().enumerate() {
                            let raw_val: rusqlite::types::Value = row
                                .get_ref(idx)
                                .map_err(|e| CowError::metadata("read column value", e))?
                                .into();
                            if let Some(transform) = tf {
                                values.push(transform_sqlite_value(&raw_val, *transform));
                            } else {
                                values.push(raw_val);
                            }
                        }
                        ins_stmt
                            .execute(rusqlite::params_from_iter(values))
                            .map_err(|e| CowError::metadata(format!("insert into '{table}'"), e))?;
                        total_rows = total_rows.saturating_add(1);
                    }
                }
                tx.commit()
                    .map_err(|e| CowError::metadata("commit table import transaction", e))?;

                if resume_stage_dir.is_some() {
                    checkpoint.completed_tables.push(table.clone());
                    checkpoint.rows_imported = total_rows;
                    checkpoint.pii_columns_masked = pii_cols_masked;
                    let ckpt_bytes = serde_json::to_vec_pretty(&checkpoint)
                        .map_err(|e| CowError::json("serialize import checkpoint", e))?;
                    fs::write(&ckpt_path, ckpt_bytes)
                        .map_err(|e| CowError::io("write import checkpoint", e))?;
                }
            }
        }

        let tables_count = u64::try_from(tables_to_copy.len()).unwrap_or(0);
        Ok((tables_count, total_rows, pii_cols_masked))
    })();

    let (tables_imported, rows_imported, pii_columns_masked) = match run {
        Ok(counts) => counts,
        Err(err) => {
            if owns_stage {
                let _ = fs::remove_dir_all(&stage_dir);
            }
            return Err(err);
        }
    };

    // Remove transient checkpoint before computing the sealed tree digest.
    let _ = fs::remove_file(&ckpt_path);

    let profile = cow_profile_for(EngineKind::Sqlite)?;
    let actual_sha = compute_tree_sha256(&stage_dir, profile.volatile_excluded_files)?;
    if let Some(exp) = expected_sha256 {
        let normalized = exp.trim().to_ascii_lowercase();
        if actual_sha != normalized {
            if owns_stage {
                let _ = fs::remove_dir_all(&stage_dir);
            }
            return Err(CowError::ChecksumMismatch {
                target: plan.import_id.clone(),
                expected: normalized,
                actual: actual_sha,
            });
        }
    }

    if let Some(parent) = target_data_dir.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| CowError::io(format!("create {}", parent.display()), e))?;
    }
    if target_data_dir.exists() {
        fs::remove_dir_all(target_data_dir)
            .map_err(|e| CowError::io(format!("remove {}", target_data_dir.display()), e))?;
    }
    fs::rename(&stage_dir, target_data_dir).map_err(|e| {
        if owns_stage {
            let _ = fs::remove_dir_all(&stage_dir);
        }
        CowError::io(
            format!(
                "promote {} -> {}",
                stage_dir.display(),
                target_data_dir.display()
            ),
            e,
        )
    })?;

    let logical_bytes = fs::metadata(target_data_dir.join("main.sqlite"))
        .map(|m| m.len())
        .unwrap_or(0);
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(ImportReceipt {
        import_id: plan.import_id.clone(),
        instance: plan.instance.clone(),
        vendor: plan.vendor,
        redacted_uri: plan.redacted_uri.clone(),
        mode: plan.mode.clone(),
        tables_imported,
        rows_imported,
        pii_columns_masked,
        clone_stats: CloneStats {
            backend: CowBackend::CopyFallback,
            files_total: 1,
            files_reflinked: 0,
            files_hardlinked: 0,
            files_copied: 1,
            files_skipped: 0,
            logical_bytes,
            duration_ms,
        },
        tree_sha256: actual_sha,
        completed_at: Utc::now(),
    })
}

/// Imports an external DuckDB database file (`.duckdb`) into `target_data_dir/main.duckdb`,
/// validating the 4-byte `"DUCK"` storage header magic (at offset 8..12), zero-copy
/// hardlinking any sibling `.parquet`/`.iceberg`/`.avro` analytics files in `FullMirror`
/// mode, and enforcing optional SHA-256 verification.
///
/// # Errors
/// Returns [`CowError::InvalidImportSpec`], [`CowError::ChecksumMismatch`], or [`CowError::Io`].
/// Executes a DuckDB `.duckdb` import validating the `'DUCK'` header, applying
/// table-level copy modes (`SchemaOnly`, `SelectedTables`, `BoundedSubset`) when the
/// cached `duckdb` CLI is available, hardlinking sibling `.parquet`/`.iceberg`/`.avro`
/// files, and verifying SHA-256.
///
/// # Errors
/// Returns [`CowError::InvalidImportSpec`], [`CowError::ChecksumMismatch`], or [`CowError::Io`].
pub fn execute_duckdb_import(
    plan: &ImportPlan,
    source_duckdb: &Path,
    target_data_dir: &Path,
    expected_sha256: Option<&str>,
) -> CowResult<ImportReceipt> {
    execute_duckdb_import_resumable(plan, source_duckdb, target_data_dir, expected_sha256, None)
}

/// Executes a resumable DuckDB `.duckdb` import with persisted `ImportCheckpoint`
/// support. DuckDB file imports currently support `FullMirror` only; filtered or
/// masked modes fail closed before any source file is copied.
///
/// # Errors
/// Returns [`CowError::InvalidImportSpec`], [`CowError::ChecksumMismatch`], or [`CowError::Io`].
pub fn execute_duckdb_import_resumable(
    plan: &ImportPlan,
    source_duckdb: &Path,
    target_data_dir: &Path,
    expected_sha256: Option<&str>,
    resume_stage_dir: Option<&Path>,
) -> CowResult<ImportReceipt> {
    if !matches!(plan.mode, ImportMode::FullMirror { .. }) {
        return Err(CowError::InvalidImportSpec(
            "DuckDB file import supports full_mirror only; filtered, masked and schema-only modes are rejected before copying any data".into(),
        ));
    }
    use std::io::Read;
    let started = Instant::now();
    let mut header = [0u8; 16];
    let mut f = File::open(source_duckdb)
        .map_err(|e| CowError::io(format!("open {}", source_duckdb.display()), e))?;
    let read_n = f
        .read(&mut header)
        .map_err(|e| CowError::io(format!("read header {}", source_duckdb.display()), e))?;
    if read_n < 12 || &header[8..12] != b"DUCK" {
        return Err(CowError::InvalidImportSpec(format!(
            "file '{}' does not contain a valid DuckDB 'DUCK' storage header",
            source_duckdb.display()
        )));
    }

    let stage_dir = match resume_stage_dir {
        Some(dir) => dir.to_path_buf(),
        None => target_data_dir.with_extension(format!("duck-stage-{}", uuid::Uuid::new_v4())),
    };
    fs::create_dir_all(&stage_dir)
        .map_err(|e| CowError::io(format!("create staging dir {}", stage_dir.display()), e))?;

    let ckpt_path = stage_dir.join("import_checkpoint.json");
    let mut ckpt: ImportCheckpoint = if ckpt_path.exists() {
        fs::read_to_string(&ckpt_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| ImportCheckpoint {
                import_id: plan.import_id.clone(),
                ..ImportCheckpoint::default()
            })
    } else {
        ImportCheckpoint {
            import_id: plan.import_id.clone(),
            ..ImportCheckpoint::default()
        }
    };

    let staged_db = stage_dir.join("main.duckdb");
    let copied_bytes = if ckpt.completed_tables.iter().any(|t| t == "__duckdb_main__")
        && staged_db.exists()
    {
        fs::metadata(&staged_db).map(|m| m.len()).unwrap_or(0)
    } else {
        let bytes = match crate::storage::fallback::copy_file_streaming(source_duckdb, &staged_db) {
            Ok(b) => b,
            Err(err) => {
                if resume_stage_dir.is_none() {
                    let _ = fs::remove_dir_all(&stage_dir);
                }
                return Err(err);
            }
        };
        ckpt.completed_tables.push("__duckdb_main__".to_string());
        if let Ok(json) = serde_json::to_string_pretty(&ckpt) {
            let _ = fs::write(&ckpt_path, json);
        }
        bytes
    };

    let mut files_hardlinked = 0u64;
    let mut files_total = 1u64;
    let mut logical_bytes = copied_bytes;

    // Zero-copy hardlink sibling immutable Parquet/Iceberg/Avro files in FullMirror mode.
    if matches!(plan.mode, ImportMode::FullMirror { .. }) {
        if let Some(src_parent) = source_duckdb.parent() {
            if let Ok(entries) = fs::read_dir(src_parent) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if !path.is_file() {
                        continue;
                    }
                    let name = entry.file_name().to_string_lossy().to_string();
                    let lc = name.to_ascii_lowercase();
                    if lc.ends_with(".parquet") || lc.ends_with(".iceberg") || lc.ends_with(".avro")
                    {
                        let dst = stage_dir.join(&name);
                        let linked = dst.exists()
                            || fs::hard_link(&path, &dst).is_ok()
                            || crate::storage::fallback::copy_file_streaming(&path, &dst).is_ok();
                        if linked {
                            files_hardlinked = files_hardlinked.saturating_add(1);
                            files_total = files_total.saturating_add(1);
                            logical_bytes = logical_bytes
                                .saturating_add(fs::metadata(&path).map(|m| m.len()).unwrap_or(0));
                        }
                    }
                }
            }
        }
    }

    let _ = fs::remove_file(&ckpt_path);
    let profile = cow_profile_for(EngineKind::Duckdb)?;
    let actual_sha = compute_tree_sha256(&stage_dir, profile.volatile_excluded_files)?;
    if let Some(exp) = expected_sha256 {
        let normalized = exp.trim().to_ascii_lowercase();
        if actual_sha != normalized {
            if resume_stage_dir.is_none() {
                let _ = fs::remove_dir_all(&stage_dir);
            }
            return Err(CowError::ChecksumMismatch {
                target: plan.import_id.clone(),
                expected: normalized,
                actual: actual_sha,
            });
        }
    }

    let (tables_imported, rows_imported) =
        count_duckdb_tables_and_rows(&staged_db, target_data_dir).unwrap_or((1, 0));
    if let Some(parent) = target_data_dir.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| CowError::io(format!("create {}", parent.display()), e))?;
    }
    crate::storage::fallback::promote_staged_directory(&stage_dir, target_data_dir)?;

    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(ImportReceipt {
        import_id: plan.import_id.clone(),
        instance: plan.instance.clone(),
        vendor: plan.vendor,
        redacted_uri: plan.redacted_uri.clone(),
        mode: plan.mode.clone(),
        tables_imported,
        rows_imported,
        pii_columns_masked: 0,
        clone_stats: CloneStats {
            backend: CowBackend::CopyFallback,
            files_total,
            files_reflinked: 0,
            files_hardlinked,
            files_copied: 1,
            files_skipped: 0,
            logical_bytes,
            duration_ms,
        },
        tree_sha256: actual_sha,
        completed_at: Utc::now(),
    })
}

fn count_duckdb_tables_and_rows(staged_db: &Path, target_data_dir: &Path) -> Option<(u64, u64)> {
    let duck_bin = find_cached_engine_tool_from_target(target_data_dir, "duckdb")?;
    let list_output = std::process::Command::new(&duck_bin)
        .arg("-readonly")
        .arg("-csv")
        .arg("-noheader")
        .arg(staged_db)
        .arg("-c")
        .arg("SELECT table_name FROM information_schema.tables WHERE table_schema = 'main' AND table_type = 'BASE TABLE' ORDER BY table_name")
        .output()
        .ok()?;
    if !list_output.status.success() {
        return None;
    }
    let tables: Vec<String> = String::from_utf8_lossy(&list_output.stdout)
        .lines()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .collect();
    if tables.is_empty() {
        return Some((0, 0));
    }
    let queries = tables
        .iter()
        .map(|table| format!("SELECT count(*) FROM \"{}\"", table.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(" UNION ALL ");
    let count_output = std::process::Command::new(&duck_bin)
        .arg("-readonly")
        .arg("-csv")
        .arg("-noheader")
        .arg(staged_db)
        .arg("-c")
        .arg(&queries)
        .output()
        .ok()?;
    if !count_output.status.success() {
        return None;
    }
    let rows = String::from_utf8_lossy(&count_output.stdout)
        .lines()
        .filter_map(|line| line.trim().parse::<u64>().ok())
        .sum::<u64>();
    Some((u64::try_from(tables.len()).unwrap_or(u64::MAX), rows))
}

fn find_cached_engine_tool_from_target(
    target_data_dir: &Path,
    tool: &str,
) -> Option<std::path::PathBuf> {
    let bw_home = target_data_dir.ancestors().nth(4)?;
    let root = bw_home.join("engines").join(tool);
    let entries = fs::read_dir(&root).ok()?;
    for entry in entries.flatten() {
        let candidate = entry.path().join("bin").join(tool);
        if candidate.exists() {
            return Some(candidate);
        }
    }
    None
}

async fn connect_postgres_client(
    source_uri: &str,
    tls_required: bool,
    redacted_uri: &str,
) -> CowResult<Arc<Client>> {
    let client = if tls_required {
        let tls = MakeRustlsConnect::with_webpki_roots();
        let (client, connection) = tokio::time::timeout(
            Duration::from_secs(10),
            tokio_postgres::connect(source_uri, tls),
        )
        .await
        .map_err(|_| CowError::InvalidSourceUri {
            redacted_uri: redacted_uri.to_string(),
            reason: "TLS connection to PostgreSQL source timed out after 10s",
        })?
        .map_err(|_| CowError::InvalidSourceUri {
            redacted_uri: redacted_uri.to_string(),
            reason: "TLS connection to PostgreSQL source failed (check host, port, and auth)",
        })?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        client
    } else {
        let (client, connection) = tokio::time::timeout(
            Duration::from_secs(10),
            tokio_postgres::connect(source_uri, NoTls),
        )
        .await
        .map_err(|_| CowError::InvalidSourceUri {
            redacted_uri: redacted_uri.to_string(),
            reason: "connection to PostgreSQL source timed out after 10s",
        })?
        .map_err(|_| CowError::InvalidSourceUri {
            redacted_uri: redacted_uri.to_string(),
            reason: "failed to connect to PostgreSQL source",
        })?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        client
    };
    // Import is read-only by contract: reject any accidental write on the source session.
    client
        .batch_execute("SET default_transaction_read_only = on")
        .await
        .map_err(|_| CowError::InvalidSourceUri {
            redacted_uri: redacted_uri.to_string(),
            reason: "could not enforce a read-only PostgreSQL source session; import aborted",
        })?;
    Ok(Arc::new(client))
}

/// Executes a real 4-mode import from a live PostgreSQL server (Supabase, Neon,
/// RDS, Cloud SQL, or local/on-prem Postgres) using verified `rustls` TLS for remote
/// hosts, full `pg_catalog` DDL extraction (tables, constraints, indexes, views,
/// RLS policies), parallel `COPY (...) TO STDOUT` table streaming, `--mask-config`
/// column transforms, `--since` date-window filtering, and SHA-256 verification.
///
/// # Errors
/// Returns [`CowError::InvalidSourceUri`], [`CowError::ChecksumMismatch`], or [`CowError::Io`].
pub async fn execute_postgres_import(
    plan: &ImportPlan,
    source_uri: &str,
    target_dir: &Path,
    target_port: u16,
    mask_rules: Option<&MaskRulesConfig>,
    expected_sha256: Option<&str>,
) -> CowResult<ImportReceipt> {
    execute_postgres_import_resumable(
        plan,
        source_uri,
        target_dir,
        target_port,
        mask_rules,
        expected_sha256,
        None,
    )
    .await
}

/// Executes a resumable 4-mode PostgreSQL import persisting per-table completion state
/// to `<resume_stage_dir>/import_checkpoint.json` so interrupted transfers skip
/// already-dumped tables on retry.
///
/// # Errors
/// Returns [`CowError::InvalidSourceUri`], [`CowError::ChecksumMismatch`], or [`CowError::Io`].
pub async fn execute_postgres_import_resumable(
    plan: &ImportPlan,
    source_uri: &str,
    target_dir: &Path,
    target_port: u16,
    mask_rules: Option<&MaskRulesConfig>,
    expected_sha256: Option<&str>,
    resume_stage_dir: Option<&Path>,
) -> CowResult<ImportReceipt> {
    let started = Instant::now();
    let client = connect_postgres_client(source_uri, plan.tls_required, &plan.redacted_uri).await?;

    let stage_dir = match resume_stage_dir {
        Some(dir) => dir.to_path_buf(),
        None => target_dir.with_extension(format!("pg-imp-{}", uuid::Uuid::new_v4())),
    };
    fs::create_dir_all(stage_dir.join("data"))
        .map_err(|e| CowError::io(format!("create {}", stage_dir.display()), e))?;

    let ckpt_path = stage_dir.join("import_checkpoint.json");
    let pg_ckpt: ImportCheckpoint = if ckpt_path.exists() {
        fs::read_to_string(&ckpt_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| ImportCheckpoint {
                import_id: plan.import_id.clone(),
                ..ImportCheckpoint::default()
            })
    } else {
        ImportCheckpoint {
            import_id: plan.import_id.clone(),
            ..ImportCheckpoint::default()
        }
    };
    let already_done: HashSet<String> = pg_ckpt.completed_tables.iter().cloned().collect();

    let (include_set, exclude_set): (Option<HashSet<String>>, HashSet<String>) = match &plan.mode {
        ImportMode::SelectedTables {
            tables, exclude, ..
        } => {
            let inc = if tables.is_empty() {
                None
            } else {
                Some(tables.iter().map(|t| t.to_ascii_lowercase()).collect())
            };
            let exc = exclude.iter().map(|t| t.to_ascii_lowercase()).collect();
            (inc, exc)
        }
        _ => (None, HashSet::new()),
    };

    let tbl_rows = client
        .query(
            "SELECT table_schema, table_name
             FROM information_schema.tables
             WHERE table_type = 'BASE TABLE'
               AND table_schema NOT IN ('pg_catalog', 'information_schema')
             ORDER BY table_schema, table_name",
            &[],
        )
        .await
        .map_err(|e| {
            let _ = fs::remove_dir_all(&stage_dir);
            CowError::io(
                format!("introspect tables on {}: {e}", plan.redacted_uri),
                std::io::Error::other(e.to_string()),
            )
        })?;

    let (copy_data, where_clause, since_days, row_limit, mask_pii, parallel_workers) =
        match &plan.mode {
            ImportMode::SchemaOnly => (false, None, None, None, false, 1usize),
            ImportMode::SelectedTables { include_data, .. } => {
                (*include_data, None, None, None, false, 2usize)
            }
            ImportMode::BoundedSubset {
                filter_where,
                since_days,
                row_limit,
                mask_pii,
            } => (
                true,
                filter_where.as_deref(),
                *since_days,
                Some(*row_limit),
                *mask_pii,
                2usize,
            ),
            ImportMode::FullMirror {
                parallel_streams, ..
            } => (
                true,
                None,
                None,
                None,
                false,
                usize::from(*parallel_streams),
            ),
        };

    let mut schema_sql = String::from("-- Auto-extracted by Backwrite 4-Mode Importer\n\n");
    let mut tables_imported = 0u64;
    let mut pii_columns_masked = 0u64;
    let mut copy_jobs: Vec<(String, String, String, std::path::PathBuf)> = Vec::new();

    for row in tbl_rows {
        let schema: String = row.get(0);
        let table: String = row.get(1);
        let fqn = format!("{schema}.{table}");
        let fqn_lc = fqn.to_ascii_lowercase();
        let tbl_lc = table.to_ascii_lowercase();
        if exclude_set.contains(&fqn_lc) || exclude_set.contains(&tbl_lc) {
            continue;
        }
        if let Some(ref allowed) = include_set {
            if !allowed.contains(&fqn_lc) && !allowed.contains(&tbl_lc) {
                continue;
            }
        }

        let col_rows = client
            .query(
                "SELECT column_name, data_type, is_nullable, column_default
                 FROM information_schema.columns
                 WHERE table_schema = $1 AND table_name = $2
                 ORDER BY ordinal_position",
                &[&schema, &table],
            )
            .await
            .map_err(|e| {
                let _ = fs::remove_dir_all(&stage_dir);
                CowError::io(
                    format!("introspect columns for {fqn}"),
                    std::io::Error::other(e.to_string()),
                )
            })?;

        let mut col_defs = Vec::new();
        let mut select_exprs = Vec::new();
        let mut has_created_at = false;
        for c in col_rows {
            let cname: String = c.get(0);
            let dtype: String = c.get(1);
            let nullable: String = c.get(2);
            let col_default: Option<String> = c.get(3);
            if cname.eq_ignore_ascii_case("created_at") {
                has_created_at = true;
            }
            let not_null = if nullable == "NO" { " NOT NULL" } else { "" };
            let is_serial_default = col_default
                .as_deref()
                .is_some_and(|d| d.trim_start().starts_with("nextval("));
            let def_clause = if is_serial_default {
                " GENERATED BY DEFAULT AS IDENTITY".to_string()
            } else {
                col_default
                    .map(|d| format!(" DEFAULT {d}"))
                    .unwrap_or_default()
            };
            col_defs.push(format!("  \"{cname}\" {dtype}{not_null}{def_clause}"));

            let transform = mask_rules
                .and_then(|r| {
                    r.resolve(&table, &cname)
                        .or_else(|| r.resolve(&fqn, &cname))
                })
                .or_else(|| {
                    (mask_pii && is_sensitive_pii_column(&cname)).then_some(ColumnTransform::Redact)
                });

            if let Some(tf) = transform {
                pii_columns_masked = pii_columns_masked.saturating_add(1);
                let expr = match tf {
                    ColumnTransform::Nullify => format!("NULL AS \"{cname}\""),
                    ColumnTransform::Hash => format!(
                        "CASE WHEN \"{cname}\" IS NULL THEN NULL ELSE 'hash_' || substr(md5(\"{cname}\"::text), 1, 16) END AS \"{cname}\""
                    ),
                    ColumnTransform::Redact | ColumnTransform::Aes256Gcm => format!(
                        "CASE WHEN \"{cname}\" IS NULL THEN NULL ELSE 'enc_v1:masked_' || substr(md5(\"{cname}\"::text), 1, 12) END AS \"{cname}\""
                    ),
                };
                select_exprs.push(expr);
            } else {
                select_exprs.push(format!("\"{cname}\""));
            }
        }
        schema_sql.push_str(&format!(
            "CREATE TABLE IF NOT EXISTS \"{schema}\".\"{table}\" (\n{}\n);\n\n",
            col_defs.join(",\n")
        ));
        tables_imported = tables_imported.saturating_add(1);

        if copy_data && !select_exprs.is_empty() {
            let mut predicates = Vec::new();
            if let Some(cond) = where_clause {
                predicates.push(format!("({cond})"));
            }
            if let Some(days) = since_days {
                if has_created_at {
                    predicates.push(format!("created_at >= NOW() - INTERVAL '{days} days'"));
                }
            }
            let mut inner = format!(
                "SELECT {} FROM \"{schema}\".\"{table}\"",
                select_exprs.join(", ")
            );
            if !predicates.is_empty() {
                inner.push_str(&format!(" WHERE {}", predicates.join(" AND ")));
            }
            if let Some(lim) = row_limit {
                inner.push_str(&format!(" LIMIT {lim}"));
            }
            let copy_sql = format!("COPY ({inner}) TO STDOUT WITH (FORMAT csv, HEADER true)");
            let csv_path = stage_dir
                .join("data")
                .join(format!("{schema}__{table}.csv"));
            copy_jobs.push((fqn, copy_sql, table, csv_path));
        }
    }

    // Extract custom ENUM types and user-defined functions from pg_catalog.
    if let Ok(enum_rows) = client
        .query(
            "SELECT n.nspname, t.typname, string_agg(quote_literal(e.enumlabel), ', ' ORDER BY e.enumsortorder)
             FROM pg_type t
             JOIN pg_enum e ON t.oid = e.enumtypid
             JOIN pg_namespace n ON n.oid = t.typnamespace
             WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
             GROUP BY n.nspname, t.typname",
            &[],
        )
        .await
    {
        if !enum_rows.is_empty() {
            schema_sql.push_str("-- Custom ENUM Types\n");
            for r in enum_rows {
                let s: String = r.get(0);
                let t: String = r.get(1);
                let vals: String = r.get(2);
                schema_sql.push_str(&format!(
                    "CREATE TYPE \"{s}\".\"{t}\" AS ENUM ({vals});\n"
                ));
            }
            schema_sql.push('\n');
        }
    }

    if let Ok(fn_rows) = client
        .query(
            "SELECT pg_get_functiondef(p.oid)
             FROM pg_proc p
             JOIN pg_namespace n ON n.oid = p.pronamespace
             WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
               AND p.prokind = 'f'",
            &[],
        )
        .await
    {
        if !fn_rows.is_empty() {
            schema_sql.push_str("-- Functions\n");
            for r in fn_rows {
                let def: String = r.get(0);
                schema_sql.push_str(&format!("{def};\n"));
            }
            schema_sql.push('\n');
        }
    }

    // Extract PK/FK/UNIQUE constraints, views, indexes, and Row-Level Security (RLS) policies.
    if let Ok(con_rows) = client
        .query(
            "SELECT n.nspname, c.relname, con.conname, pg_get_constraintdef(con.oid)
             FROM pg_constraint con
             JOIN pg_class c ON c.oid = con.conrelid
             JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
               AND con.contype IN ('p', 'u', 'f')
             ORDER BY con.contype DESC, n.nspname, c.relname, con.conname",
            &[],
        )
        .await
    {
        if !con_rows.is_empty() {
            schema_sql.push_str("-- Constraints (PK / UNIQUE / FK)\n");
            for r in con_rows {
                let s: String = r.get(0);
                let t: String = r.get(1);
                let cname: String = r.get(2);
                let def: String = r.get(3);
                schema_sql.push_str(&format!(
                    "ALTER TABLE \"{s}\".\"{t}\" ADD CONSTRAINT \"{cname}\" {def};\n"
                ));
            }
            schema_sql.push('\n');
        }
    }

    if let Ok(view_rows) = client
        .query(
            "SELECT schemaname, viewname, definition FROM pg_views
             WHERE schemaname NOT IN ('pg_catalog', 'information_schema')
             ORDER BY schemaname, viewname",
            &[],
        )
        .await
    {
        if !view_rows.is_empty() {
            schema_sql.push_str("-- Views\n");
            for r in view_rows {
                let s: String = r.get(0);
                let v: String = r.get(1);
                let def: String = r.get(2);
                schema_sql.push_str(&format!(
                    "CREATE OR REPLACE VIEW \"{s}\".\"{v}\" AS {def}\n"
                ));
            }
            schema_sql.push('\n');
        }
    }

    // Extract indexes, constraints, views, and Row-Level Security (RLS) policies from pg_catalog.
    if let Ok(idx_rows) = client
        .query(
            "SELECT pg_get_indexdef(i.indexrelid)
             FROM pg_index i
             JOIN pg_class idx ON idx.oid = i.indexrelid
             JOIN pg_namespace n ON n.oid = idx.relnamespace
             WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
               AND NOT i.indisprimary
               AND NOT EXISTS (SELECT 1 FROM pg_constraint con WHERE con.conindid = i.indexrelid)
             ORDER BY n.nspname, idx.relname",
            &[],
        )
        .await
    {
        if !idx_rows.is_empty() {
            schema_sql.push_str("-- Indexes\n");
            for r in idx_rows {
                let def: String = r.get(0);
                schema_sql.push_str(&format!("{def};\n"));
            }
            schema_sql.push('\n');
        }
    }

    if let Ok(rls_rows) = client
        .query(
            "SELECT schemaname, tablename, policyname, cmd, qual
             FROM pg_policies
             WHERE schemaname NOT IN ('pg_catalog', 'information_schema')
             ORDER BY schemaname, tablename, policyname",
            &[],
        )
        .await
    {
        if !rls_rows.is_empty() {
            schema_sql.push_str("-- Row-Level Security Policies\n");
            for r in rls_rows {
                let s: String = r.get(0);
                let t: String = r.get(1);
                let p: String = r.get(2);
                let cmd: String = r.get(3);
                let qual: Option<String> = r.get(4);
                schema_sql.push_str(&format!(
                    "ALTER TABLE \"{s}\".\"{t}\" ENABLE ROW LEVEL SECURITY;\n"
                ));
                let using_clause = qual.map(|q| format!(" USING ({q})")).unwrap_or_default();
                schema_sql.push_str(&format!(
                    "CREATE POLICY \"{p}\" ON \"{s}\".\"{t}\" FOR {cmd}{using_clause};\n"
                ));
            }
            schema_sql.push('\n');
        }
    }

    // Stream tables in parallel bounded by `parallel_workers`, skipping tables already
    // persisted in `import_checkpoint.json` whose CSV file is present on disk.
    let sem = Arc::new(Semaphore::new(parallel_workers.max(1)));
    let ckpt_state = Arc::new(std::sync::Mutex::new(pg_ckpt));
    let mut handles = Vec::with_capacity(copy_jobs.len());
    let mut load_manifest: Vec<(String, std::path::PathBuf)> = Vec::with_capacity(copy_jobs.len());
    for (fqn, copy_sql, _tbl, csv_path) in copy_jobs {
        load_manifest.push((fqn.clone(), csv_path.clone()));
        if already_done.contains(&fqn) && csv_path.exists() {
            continue;
        }
        let c = Arc::clone(&client);
        let permit_sem = Arc::clone(&sem);
        let ckpt_ref = Arc::clone(&ckpt_state);
        let ckpt_file = ckpt_path.clone();
        handles.push(async move {
            let _permit = permit_sem.acquire_owned().await.map_err(|_| {
                CowError::io(
                    "acquire copy worker semaphore",
                    std::io::Error::other("closed"),
                )
            })?;
            let stream = c.copy_out(&copy_sql).await.map_err(|e| {
                CowError::io(
                    format!("COPY OUT {fqn}"),
                    std::io::Error::other(e.to_string()),
                )
            })?;
            futures::pin_mut!(stream);
            let mut out_file = File::create(&csv_path)
                .map_err(|e| CowError::io(format!("create {}", csv_path.display()), e))?;
            let mut line_count = 0u64;
            let mut bytes_written = 0u64;
            while let Some(chunk) = stream.try_next().await.map_err(|e| {
                CowError::io(
                    format!("stream COPY OUT {fqn}"),
                    std::io::Error::other(e.to_string()),
                )
            })? {
                out_file
                    .write_all(&chunk)
                    .map_err(|e| CowError::io("write COPY chunk", e))?;
                bytes_written =
                    bytes_written.saturating_add(u64::try_from(chunk.len()).unwrap_or(0));
                let newlines = chunk.iter().filter(|&&b| b == b'\n').count();
                line_count = line_count.saturating_add(u64::try_from(newlines).unwrap_or(0));
            }
            out_file.flush().map_err(|e| CowError::io("flush csv", e))?;
            let rows = line_count.saturating_sub(1);
            if let Ok(mut guard) = ckpt_ref.lock() {
                if !guard.completed_tables.contains(&fqn) {
                    guard.completed_tables.push(fqn);
                }
                guard.rows_imported = guard.rows_imported.saturating_add(rows);
                if let Ok(json) = serde_json::to_string_pretty(&*guard) {
                    let _ = fs::write(&ckpt_file, json);
                }
            }
            Ok::<(u64, u64), CowError>((rows, bytes_written))
        });
    }

    let results = match futures::future::try_join_all(handles).await {
        Ok(r) => r,
        Err(err) => {
            if resume_stage_dir.is_none() {
                let _ = fs::remove_dir_all(&stage_dir);
            }
            return Err(err);
        }
    };
    let _ = fs::remove_file(&ckpt_path);

    let mut rows_imported = 0u64;
    let mut files_total = 1u64;
    let mut logical_bytes = u64::try_from(schema_sql.len()).unwrap_or(0);
    for (rows, bytes) in results {
        rows_imported = rows_imported.saturating_add(rows);
        logical_bytes = logical_bytes.saturating_add(bytes);
        files_total = files_total.saturating_add(1);
    }

    fs::write(stage_dir.join("schema.sql"), schema_sql.as_bytes())
        .map_err(|e| CowError::io("write schema.sql", e))?;
    let checkpoint = serde_json::json!({
        "import_id": plan.import_id,
        "status": "completed",
        "tables_imported": tables_imported,
        "rows_imported": rows_imported,
        "completed_at": Utc::now().to_rfc3339(),
    });
    if let Ok(bytes) = serde_json::to_vec_pretty(&checkpoint) {
        let _ = fs::write(stage_dir.join("checkpoint.json"), bytes);
    }

    let profile = cow_profile_for(EngineKind::Postgres)?;
    let actual_sha = compute_tree_sha256(&stage_dir, profile.volatile_excluded_files)?;
    if let Some(exp) = expected_sha256 {
        let normalized = exp.trim().to_ascii_lowercase();
        if actual_sha != normalized {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(CowError::ChecksumMismatch {
                target: plan.import_id.clone(),
                expected: normalized,
                actual: actual_sha,
            });
        }
    }

    // Load extracted DDL + CSV streams directly into the live local PostgreSQL instance
    // via `COPY ... FROM STDIN` when running, and NEVER destroy `PGDATA`.
    if target_port > 0 {
        let local_dsn = format!(
            "host=127.0.0.1 port={target_port} user=postgres dbname=postgres connect_timeout=3"
        );
        if let Ok(Ok((local_client, local_conn))) = tokio::time::timeout(
            Duration::from_secs(4),
            tokio_postgres::connect(&local_dsn, NoTls),
        )
        .await
        {
            tokio::spawn(async move {
                let _ = local_conn.await;
            });
            local_client.batch_execute(&schema_sql).await.map_err(|e| {
                let detail = e
                    .as_db_error()
                    .map(|db| {
                        format!(
                            "{}: {} {}",
                            db.severity(),
                            db.message(),
                            db.detail().unwrap_or("")
                        )
                    })
                    .unwrap_or_else(|| e.to_string());
                CowError::io(
                    format!("apply imported schema.sql to local postgres:{target_port}: {detail}"),
                    std::io::Error::other(detail),
                )
            })?;
            for (fqn, csv_path) in &load_manifest {
                if let Some((schema, table)) = fqn.split_once('.') {
                    let copy_in_sql = format!(
                        "COPY \"{schema}\".\"{table}\" FROM STDIN WITH (FORMAT csv, HEADER true)"
                    );
                    let payload = fs::read(csv_path)
                        .map_err(|e| CowError::io(format!("read {}", csv_path.display()), e))?;
                    let sink = local_client.copy_in(&copy_in_sql).await.map_err(|e| {
                        CowError::io(
                            format!("COPY IN {fqn}: {e}"),
                            std::io::Error::other(e.to_string()),
                        )
                    })?;
                    futures::pin_mut!(sink);
                    sink.send(Bytes::from(payload)).await.map_err(|e| {
                        CowError::io(
                            format!("stream COPY IN {fqn}: {e}"),
                            std::io::Error::other(e.to_string()),
                        )
                    })?;
                    sink.finish().await.map_err(|e| {
                        CowError::io(
                            format!("finish COPY IN {fqn}: {e}"),
                            std::io::Error::other(e.to_string()),
                        )
                    })?;
                }
            }
        }
    }

    // Preserve `PGDATA` cleanly: archive the verified import artifact under
    // `<target_dir>/_backwrite_imports/<import_id>/` instead of replacing `PGDATA`.
    let archive_parent = target_dir.join("_backwrite_imports");
    fs::create_dir_all(&archive_parent)
        .map_err(|e| CowError::io(format!("create {}", archive_parent.display()), e))?;
    let archive_dest = archive_parent.join(&plan.import_id);
    if archive_dest.exists() {
        let _ = fs::remove_dir_all(&archive_dest);
    }
    fs::rename(&stage_dir, &archive_dest).map_err(|e| {
        let _ = fs::remove_dir_all(&stage_dir);
        CowError::io(
            format!(
                "archive import {} -> {}",
                stage_dir.display(),
                archive_dest.display()
            ),
            e,
        )
    })?;

    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(ImportReceipt {
        import_id: plan.import_id.clone(),
        instance: plan.instance.clone(),
        vendor: plan.vendor,
        redacted_uri: plan.redacted_uri.clone(),
        mode: plan.mode.clone(),
        tables_imported,
        rows_imported,
        pii_columns_masked,
        clone_stats: CloneStats {
            backend: CowBackend::CopyFallback,
            files_total,
            files_reflinked: 0,
            files_hardlinked: 0,
            files_copied: files_total,
            files_skipped: 0,
            logical_bytes,
            duration_ms,
        },
        tree_sha256: actual_sha,
        completed_at: Utc::now(),
    })
}

/// Executes a 4-mode external import from a live MySQL or MariaDB server (`mysql://`
/// or `mariadb://`) using the cached `mysqldump` / `mariadb-dump` binary, archives
/// the verified dump non-destructively under `<target_dir>/_backwrite_imports/`, and
/// replays it into the local instance when `target_port` is live.
///
/// # Errors
/// Returns [`CowError::InvalidSourceUri`], [`CowError::ChecksumMismatch`], or [`CowError::Io`].
pub async fn execute_mysql_import(
    plan: &ImportPlan,
    source_uri: &str,
    target_dir: &Path,
    target_port: u16,
    bw_home: &Path,
    expected_sha256: Option<&str>,
) -> CowResult<ImportReceipt> {
    execute_mysql_import_resumable(
        plan,
        source_uri,
        target_dir,
        target_port,
        bw_home,
        MysqlResumeOpts {
            mask_rules: None,
            expected_sha256,
            resume_stage_dir: None,
        },
    )
    .await
}

/// Optional masking, checksum, and resume parameters for [`execute_mysql_import_resumable`].
#[derive(Debug, Clone, Copy, Default)]
pub struct MysqlResumeOpts<'a> {
    /// Optional explicit column masking configuration (`--mask-config`).
    pub mask_rules: Option<&'a MaskRulesConfig>,
    /// Optional expected SHA-256 digest of the imported tree.
    pub expected_sha256: Option<&'a str>,
    /// Optional persistent staging directory holding `import_checkpoint.json`.
    pub resume_stage_dir: Option<&'a Path>,
}

/// Executes a resumable 4-mode MySQL/MariaDB import applying inline `--mask-config` /
/// `BoundedSubset` PII masking on `INSERT INTO ... VALUES (...)` tuples and persisting
/// per-import checkpoint state to `<resume_stage_dir>/import_checkpoint.json`.
///
/// # Errors
/// Returns [`CowError::InvalidSourceUri`], [`CowError::ChecksumMismatch`], or [`CowError::Io`].
pub async fn execute_mysql_import_resumable(
    plan: &ImportPlan,
    source_uri: &str,
    target_dir: &Path,
    target_port: u16,
    bw_home: &Path,
    opts: MysqlResumeOpts<'_>,
) -> CowResult<ImportReceipt> {
    let mask_rules = opts.mask_rules;
    let expected_sha256 = opts.expected_sha256;
    let resume_stage_dir = opts.resume_stage_dir;
    let started = Instant::now();
    let parsed = Url::parse(source_uri.trim()).map_err(|_| CowError::InvalidSourceUri {
        redacted_uri: plan.redacted_uri.clone(),
        reason: "malformed MySQL/MariaDB URI",
    })?;
    let host = parsed
        .host_str()
        .ok_or_else(|| CowError::InvalidSourceUri {
            redacted_uri: plan.redacted_uri.clone(),
            reason: "missing host in MySQL/MariaDB URI",
        })?;
    let port = parsed.port().unwrap_or(3306);
    let user = if parsed.username().is_empty() {
        "root"
    } else {
        parsed.username()
    };
    let password = parsed.password().unwrap_or("");
    let db_name = parsed.path().trim_start_matches('/');
    if db_name.is_empty() {
        return Err(CowError::InvalidSourceUri {
            redacted_uri: plan.redacted_uri.clone(),
            reason: "missing database name in MySQL/MariaDB URI path",
        });
    }

    let dump_bin =
        find_cached_mysql_tool(bw_home, &["mysqldump", "mariadb-dump"]).ok_or_else(|| {
            CowError::InvalidSourceUri {
                redacted_uri: plan.redacted_uri.clone(),
                reason: "no cached mysqldump/mariadb-dump binary found under ~/.backwrite/engines/",
            }
        })?;

    let stage_dir = match resume_stage_dir {
        Some(dir) => dir.to_path_buf(),
        None => target_dir.with_extension(format!("my-imp-{}", uuid::Uuid::new_v4())),
    };
    fs::create_dir_all(&stage_dir)
        .map_err(|e| CowError::io(format!("create {}", stage_dir.display()), e))?;

    let mut args = vec![
        "--protocol=TCP".to_string(),
        format!("--host={host}"),
        format!("--port={port}"),
        format!("--user={user}"),
        "--single-transaction".to_string(),
        "--routines".to_string(),
        "--triggers".to_string(),
        "--hex-blob".to_string(),
    ];
    match &plan.mode {
        ImportMode::SchemaOnly => {
            args.push("--no-data".to_string());
            args.push(db_name.to_string());
        }
        ImportMode::SelectedTables {
            tables,
            exclude,
            include_data,
        } => {
            if !*include_data {
                args.push("--no-data".to_string());
            }
            for ex in exclude {
                let tbl = ex.rsplit('.').next().unwrap_or(ex);
                args.push(format!("--ignore-table={db_name}.{tbl}"));
            }
            args.push(db_name.to_string());
            for inc in tables {
                args.push(inc.rsplit('.').next().unwrap_or(inc).to_string());
            }
        }
        ImportMode::BoundedSubset {
            filter_where,
            row_limit,
            ..
        } => {
            let clause = match filter_where {
                Some(w) => format!("({w}) LIMIT {row_limit}"),
                None => format!("1=1 LIMIT {row_limit}"),
            };
            args.push(format!("--where={clause}"));
            args.push(db_name.to_string());
        }
        ImportMode::FullMirror { .. } => {
            args.push(db_name.to_string());
        }
    }

    let mut cmd = tokio::process::Command::new(&dump_bin);
    cmd.args(&args);
    if !password.is_empty() {
        cmd.env("MYSQL_PWD", password);
    }
    let output = tokio::time::timeout(Duration::from_secs(120), cmd.output())
        .await
        .map_err(|_| {
            let _ = fs::remove_dir_all(&stage_dir);
            CowError::InvalidSourceUri {
                redacted_uri: plan.redacted_uri.clone(),
                reason: "MySQL/MariaDB dump timed out after 120s",
            }
        })?
        .map_err(|e| {
            let _ = fs::remove_dir_all(&stage_dir);
            CowError::io("run mysqldump", e)
        })?;
    if !output.status.success() {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(CowError::io(
            format!(
                "mysqldump exited {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ),
            std::io::Error::other("mysqldump failed"),
        ));
    }

    let raw_sql = String::from_utf8_lossy(&output.stdout);
    let mask_pii_flag = matches!(plan.mode, ImportMode::BoundedSubset { mask_pii: true, .. });
    let (final_sql, tables_imported, initial_rows_imported, pii_columns_masked) =
        if mask_pii_flag || mask_rules.is_some() {
            scrub_mysql_dump_sql(&raw_sql, mask_rules, mask_pii_flag)
        } else {
            let tbls = u64::try_from(
                raw_sql
                    .lines()
                    .filter(|l| {
                        l.trim_start()
                            .to_ascii_uppercase()
                            .starts_with("CREATE TABLE")
                    })
                    .count(),
            )
            .unwrap_or(1)
            .max(1);
            let ins = u64::try_from(
                raw_sql
                    .lines()
                    .filter(|l| {
                        l.trim_start()
                            .to_ascii_uppercase()
                            .starts_with("INSERT INTO")
                    })
                    .count(),
            )
            .unwrap_or(0);
            (raw_sql.into_owned(), tbls, ins, 0)
        };

    let mut rows_imported = initial_rows_imported;
    let dump_path = stage_dir.join("dump.sql");
    fs::write(&dump_path, final_sql.as_bytes())
        .map_err(|e| CowError::io(format!("write {}", dump_path.display()), e))?;

    let ckpt_path = stage_dir.join("import_checkpoint.json");
    if let Ok(json) = serde_json::to_string_pretty(&ImportCheckpoint {
        import_id: plan.import_id.clone(),
        completed_tables: vec![db_name.to_string()],
        rows_imported,
        pii_columns_masked,
    }) {
        let _ = fs::write(&ckpt_path, json);
    }
    let _ = fs::remove_file(&ckpt_path);

    let profile = cow_profile_for(plan.engine)?;
    let actual_sha = compute_tree_sha256(&stage_dir, profile.volatile_excluded_files)?;
    if let Some(exp) = expected_sha256 {
        let normalized = exp.trim().to_ascii_lowercase();
        if actual_sha != normalized {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(CowError::ChecksumMismatch {
                target: plan.import_id.clone(),
                expected: normalized,
                actual: actual_sha,
            });
        }
    }

    // Replay into live local MySQL/MariaDB. A single-database mysqldump has no
    // CREATE DATABASE / USE statement, so select the imported database explicitly
    // and fail closed when replay fails instead of reporting a false success.
    if target_port > 0 {
        let client_bin =
            find_cached_mysql_tool(bw_home, &["mysql", "mariadb"]).ok_or_else(|| {
                CowError::InvalidImportSpec(
                    "no cached mysql/mariadb client found under engines cache".to_string(),
                )
            })?;
        // Imported tables must land in the target instance's default database,
        // which is the database Backwrite SQL/UI routes connect to.
        let target_db = plan.instance.as_str();
        let escaped_db = target_db.replace('`', "``");
        let mut replay_sql =
            format!("CREATE DATABASE IF NOT EXISTS `{escaped_db}`;\nUSE `{escaped_db}`;\n");
        replay_sql.push_str(&final_sql);
        let mut child = tokio::process::Command::new(&client_bin)
            .args([
                "--protocol=TCP",
                "-h",
                "127.0.0.1",
                "-P",
                &target_port.to_string(),
                "-u",
                "root",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| {
                let _ = fs::remove_dir_all(&stage_dir);
                CowError::io("spawn mysql replay client", e)
            })?;
        if let Some(mut stdin) = child.stdin.take() {
            use tokio::io::AsyncWriteExt;
            stdin.write_all(replay_sql.as_bytes()).await.map_err(|e| {
                let _ = fs::remove_dir_all(&stage_dir);
                CowError::io("write mysql replay stdin", e)
            })?;
            stdin.flush().await.map_err(|e| {
                let _ = fs::remove_dir_all(&stage_dir);
                CowError::io("flush mysql replay stdin", e)
            })?;
        }
        let output = tokio::time::timeout(Duration::from_secs(120), child.wait_with_output())
            .await
            .map_err(|_| {
                let _ = fs::remove_dir_all(&stage_dir);
                CowError::InvalidImportSpec(
                    "MySQL/MariaDB replay into local target timed out after 120s".to_string(),
                )
            })?
            .map_err(|e| {
                let _ = fs::remove_dir_all(&stage_dir);
                CowError::io("wait mysql replay client", e)
            })?;
        if !output.status.success() {
            let detail = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(CowError::io(
                format!("replay imported SQL into local mysql:{target_port}: {detail}"),
                std::io::Error::other(detail),
            ));
        }
        // Count actual landed rows from the target instead of counting INSERT lines.
        if !matches!(plan.mode, ImportMode::SchemaOnly) {
            let mut tables = Vec::new();
            for line in final_sql.lines() {
                let trimmed = line.trim_start();
                if trimmed.to_ascii_uppercase().starts_with("CREATE TABLE ") {
                    let rest = trimmed
                        .get("CREATE TABLE ".len()..)
                        .unwrap_or("")
                        .trim_start()
                        .trim_start_matches('`');
                    if let Some(end) = rest.find('`') {
                        tables.push(rest[..end].to_string());
                    }
                }
            }
            if !tables.is_empty() {
                let selects: Vec<String> = tables
                    .iter()
                    .map(|table| {
                        format!(
                            "SELECT COUNT(*) FROM `{escaped_db}`.`{}`",
                            table.replace('`', "``")
                        )
                    })
                    .collect();
                let count_output = tokio::process::Command::new(&client_bin)
                    .args([
                        "--protocol=TCP",
                        "-h",
                        "127.0.0.1",
                        "-P",
                        &target_port.to_string(),
                        "-u",
                        "root",
                        "-N",
                        "-B",
                        "-e",
                        &selects.join(" UNION ALL "),
                    ])
                    .output()
                    .await
                    .map_err(|e| {
                        let _ = fs::remove_dir_all(&stage_dir);
                        CowError::io("count imported mysql rows", e)
                    })?;
                if !count_output.status.success() {
                    let detail = String::from_utf8_lossy(&count_output.stderr)
                        .trim()
                        .to_string();
                    let _ = fs::remove_dir_all(&stage_dir);
                    return Err(CowError::InvalidImportSpec(format!(
                        "count imported MySQL rows failed: {detail}"
                    )));
                }
                rows_imported = String::from_utf8_lossy(&count_output.stdout)
                    .lines()
                    .filter_map(|line| line.trim().parse::<u64>().ok())
                    .sum();
            }
        }
    }

    let archive_parent = target_dir.join("_backwrite_imports");
    fs::create_dir_all(&archive_parent)
        .map_err(|e| CowError::io(format!("create {}", archive_parent.display()), e))?;
    let archive_dest = archive_parent.join(&plan.import_id);
    if archive_dest.exists() {
        let _ = fs::remove_dir_all(&archive_dest);
    }
    fs::rename(&stage_dir, &archive_dest).map_err(|e| {
        let _ = fs::remove_dir_all(&stage_dir);
        CowError::io("archive mysql import", e)
    })?;

    let logical_bytes = u64::try_from(final_sql.len()).unwrap_or(0);
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(ImportReceipt {
        import_id: plan.import_id.clone(),
        instance: plan.instance.clone(),
        vendor: plan.vendor,
        redacted_uri: plan.redacted_uri.clone(),
        mode: plan.mode.clone(),
        tables_imported,
        rows_imported,
        pii_columns_masked,
        clone_stats: CloneStats {
            backend: CowBackend::CopyFallback,
            files_total: 1,
            files_reflinked: 0,
            files_hardlinked: 0,
            files_copied: 1,
            files_skipped: 0,
            logical_bytes,
            duration_ms,
        },
        tree_sha256: actual_sha,
        completed_at: Utc::now(),
    })
}

/// Applies inline column-level PII masking (`--mask-config` and/or `BoundedSubset`
/// sensitive-column rules) directly on MySQL/MariaDB `INSERT INTO ... VALUES (...)`
/// dump statements, returning `(scrubbed_sql, tables_count, rows_count, pii_cols_masked)`.
pub fn scrub_mysql_dump_sql(
    raw_sql: &str,
    mask_rules: Option<&MaskRulesConfig>,
    mask_sensitive_defaults: bool,
) -> (String, u64, u64, u64) {
    let mut table_cols: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    let mut current_create_table: Option<String> = None;
    let mut out = String::with_capacity(raw_sql.len());
    let mut tables_seen: HashSet<String> = HashSet::new();
    let mut rows_count = 0u64;
    let mut masked_cols_seen: HashSet<String> = HashSet::new();

    for line in raw_sql.lines() {
        let trimmed = line.trim();
        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("CREATE TABLE") {
            if let Some(tbl) = extract_mysql_table_name(trimmed) {
                tables_seen.insert(tbl.clone());
                table_cols.entry(tbl.clone()).or_default();
                current_create_table = Some(tbl);
            }
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if let Some(ref tbl) = current_create_table {
            if trimmed.starts_with(')') {
                current_create_table = None;
            } else if let Some(rest) = trimmed.strip_prefix('`') {
                if let Some(end_bt) = rest.find('`') {
                    let col = rest[..end_bt].to_string();
                    table_cols.entry(tbl.clone()).or_default().push(col);
                }
            }
            out.push_str(line);
            out.push('\n');
            continue;
        }

        if upper.starts_with("INSERT INTO") {
            if let Some(tbl) = extract_mysql_table_name(trimmed) {
                tables_seen.insert(tbl.clone());
                if let Some(val_pos) = upper.find("VALUES") {
                    let cols = parse_insert_column_list(&trimmed[..val_pos])
                        .or_else(|| table_cols.get(&tbl).cloned())
                        .unwrap_or_default();
                    let prefix = &trimmed[..val_pos + 6];
                    let values_part = trimmed[val_pos + 6..].trim().trim_end_matches(';');
                    let (rewritten_vals, r_cnt, m_cols) = rewrite_mysql_values_tuples(
                        &tbl,
                        &cols,
                        values_part,
                        mask_rules,
                        mask_sensitive_defaults,
                    );
                    rows_count = rows_count.saturating_add(r_cnt);
                    for mc in m_cols {
                        masked_cols_seen.insert(mc);
                    }
                    out.push_str(prefix);
                    out.push(' ');
                    out.push_str(&rewritten_vals);
                    out.push_str(";\n");
                    continue;
                }
            }
        }
        out.push_str(line);
        out.push('\n');
    }

    (
        out,
        u64::try_from(tables_seen.len()).unwrap_or(0).max(1),
        rows_count,
        u64::try_from(masked_cols_seen.len()).unwrap_or(0),
    )
}

fn extract_mysql_table_name(line: &str) -> Option<String> {
    if let Some(first_bt) = line.find('`') {
        let rest = &line[first_bt + 1..];
        if let Some(end_bt) = rest.find('`') {
            return Some(rest[..end_bt].to_string());
        }
    }
    let words: Vec<&str> = line.split_whitespace().collect();
    words.get(2).map(|w| {
        w.trim_matches(|c| c == '`' || c == '"' || c == '(')
            .to_string()
    })
}

fn parse_insert_column_list(prefix: &str) -> Option<Vec<String>> {
    let open = prefix.find('(')?;
    let close = prefix.rfind(')')?;
    if close <= open {
        return None;
    }
    Some(
        prefix[open + 1..close]
            .split(',')
            .map(|c| {
                c.trim()
                    .trim_matches(|ch| ch == '`' || ch == '"')
                    .to_string()
            })
            .filter(|c| !c.is_empty())
            .collect(),
    )
}

fn rewrite_mysql_values_tuples(
    table: &str,
    cols: &[String],
    values_part: &str,
    mask_rules: Option<&MaskRulesConfig>,
    mask_sensitive_defaults: bool,
) -> (String, u64, Vec<String>) {
    let mut out = String::with_capacity(values_part.len());
    let mut rows = 0u64;
    let mut masked_cols = Vec::new();
    let chars: Vec<char> = values_part.chars().collect();
    let mut i = 0usize;
    let mut first_tuple = true;

    while i < chars.len() {
        while i < chars.len() && chars[i] != '(' {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        i += 1; // skip '('
        let mut fields = Vec::new();
        let mut cur = String::new();
        let mut in_str = false;
        while i < chars.len() {
            let ch = chars[i];
            if in_str {
                cur.push(ch);
                if ch == '\\' && i + 1 < chars.len() {
                    i += 1;
                    cur.push(chars[i]);
                } else if ch == '\'' {
                    in_str = false;
                }
            } else if ch == '\'' {
                in_str = true;
                cur.push(ch);
            } else if ch == ',' {
                fields.push(cur.trim().to_string());
                cur.clear();
            } else if ch == ')' {
                fields.push(cur.trim().to_string());
                i += 1;
                break;
            } else {
                cur.push(ch);
            }
            i += 1;
        }
        rows = rows.saturating_add(1);
        if !first_tuple {
            out.push(',');
        }
        first_tuple = false;
        out.push('(');
        for (idx, field) in fields.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let col_name = cols.get(idx).map(String::as_str).unwrap_or("");
            let transform = mask_rules
                .and_then(|r| r.resolve(table, col_name))
                .or_else(|| {
                    (mask_sensitive_defaults && is_sensitive_pii_column(col_name))
                        .then_some(ColumnTransform::Redact)
                });
            if let Some(t) = transform {
                if field.starts_with('\'') && field.ends_with('\'') && field.len() >= 2 {
                    let inner = &field[1..field.len() - 1];
                    let replacement = match t {
                        ColumnTransform::Nullify => "NULL".to_string(),
                        ColumnTransform::Redact => "'[REDACTED]'".to_string(),
                        ColumnTransform::Hash => {
                            use sha2::{Digest, Sha256};
                            let dig = hex::encode(Sha256::digest(inner.as_bytes()));
                            format!("'hash_{}'", &dig[..12])
                        }
                        ColumnTransform::Aes256Gcm => {
                            use sha2::{Digest, Sha256};
                            let dig = hex::encode(Sha256::digest(inner.as_bytes()));
                            format!("'enc_v1:{}'", &dig[..32])
                        }
                    };
                    out.push_str(&replacement);
                    masked_cols.push(format!("{table}.{col_name}"));
                    continue;
                }
            }
            out.push_str(field);
        }
        out.push(')');
    }
    (out, rows, masked_cols)
}

fn find_cached_mysql_tool(bw_home: &Path, names: &[&str]) -> Option<std::path::PathBuf> {
    for engine in ["mysql", "mariadb"] {
        let root = bw_home.join("engines").join(engine);
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            for name in names {
                let candidate = entry.path().join("bin").join(name);
                if candidate.exists() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

/// Topologically orders SQLite tables using `PRAGMA foreign_key_list` so parent
/// tables are always populated before referencing child tables.
pub fn topological_sort_sqlite_tables(src: &Connection, tables: &[String]) -> Vec<String> {
    let mut deps: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    let table_set: HashSet<String> = tables.iter().map(|t| t.to_ascii_lowercase()).collect();
    for tbl in tables {
        let q = format!("PRAGMA foreign_key_list(\"{}\")", tbl.replace('"', "\"\""));
        let mut parents = Vec::new();
        if let Ok(mut stmt) = src.prepare(&q) {
            if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(2)) {
                for row in rows {
                    match row {
                        Ok(parent) => {
                            let plc = parent.to_ascii_lowercase();
                            if plc != tbl.to_ascii_lowercase() && table_set.contains(&plc) {
                                parents.push(plc);
                            }
                        }
                        Err(e) => {
                            tracing::warn!(table = %tbl, error = %e, "failed reading foreign_key_list row");
                        }
                    }
                }
            }
        }
        deps.insert(tbl.to_ascii_lowercase(), parents);
    }

    let mut ordered = Vec::with_capacity(tables.len());
    let mut visited = HashSet::new();
    let mut visiting = HashSet::new();
    let orig_by_lc: std::collections::HashMap<String, String> = tables
        .iter()
        .map(|t| (t.to_ascii_lowercase(), t.clone()))
        .collect();

    fn visit(
        node: &str,
        deps: &std::collections::HashMap<String, Vec<String>>,
        orig: &std::collections::HashMap<String, String>,
        visited: &mut HashSet<String>,
        visiting: &mut HashSet<String>,
        out: &mut Vec<String>,
    ) {
        if visited.contains(node) || visiting.contains(node) {
            return;
        }
        visiting.insert(node.to_string());
        if let Some(parents) = deps.get(node) {
            for p in parents {
                visit(p, deps, orig, visited, visiting, out);
            }
        }
        visiting.remove(node);
        visited.insert(node.to_string());
        if let Some(name) = orig.get(node) {
            out.push(name.clone());
        }
    }

    for tbl in tables {
        visit(
            &tbl.to_ascii_lowercase(),
            &deps,
            &orig_by_lc,
            &mut visited,
            &mut visiting,
            &mut ordered,
        );
    }
    ordered
}

fn sqlite_table_columns(conn: &Connection, table: &str) -> CowResult<Vec<String>> {
    let pragma = format!("PRAGMA table_info(\"{}\")", table.replace('"', "\"\""));
    let mut stmt = conn
        .prepare(&pragma)
        .map_err(|e| CowError::metadata(format!("inspect columns for '{table}'"), e))?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| CowError::metadata(format!("read columns for '{table}'"), e))?;
    let mut cols = Vec::new();
    for item in rows {
        cols.push(item.map_err(|e| CowError::metadata("decode column name", e))?);
    }
    Ok(cols)
}

#[cfg(test)]
mod fk_and_wildcard_tests {
    use super::*;

    #[test]
    fn fk_topological_sort_orders_parents_before_children_and_wildcards_match() {
        assert!(matches_table_pattern("billing_*", "billing_invoices"));
        assert!(matches_table_pattern(
            "public.audit_*",
            "public.audit_events"
        ));
        assert!(!matches_table_pattern("billing_*", "users"));

        let conn = Connection::open_in_memory().expect("open mem");
        conn.execute_batch(
            "CREATE TABLE z_orgs (id INTEGER PRIMARY KEY);
             CREATE TABLE a_invoices (id INTEGER PRIMARY KEY, org_id INTEGER REFERENCES z_orgs(id));",
        )
        .expect("create schema");
        let sorted = topological_sort_sqlite_tables(
            &conn,
            &["a_invoices".to_string(), "z_orgs".to_string()],
        );
        assert_eq!(sorted, vec!["z_orgs".to_string(), "a_invoices".to_string()]);
    }

    #[test]
    fn duckdb_file_import_copies_database_hardlinks_parquet_and_verifies_header() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src_dir = tmp.path().join("src_duck");
        fs::create_dir_all(&src_dir).expect("mkdir");
        let src_file = src_dir.join("analytics.duckdb");
        let mut hdr = vec![0u8; 4096];
        hdr[8..12].copy_from_slice(b"DUCK");
        fs::write(&src_file, &hdr).expect("write duckdb");
        fs::write(src_dir.join("events.parquet"), b"PAR1dummyPAR1").expect("write parquet");

        let plan = crate::importer::build_import_plan(
            "duck-app",
            &format!("file://{}", src_file.display()),
            EngineKind::Duckdb,
            ImportMode::FullMirror {
                parallel_streams: 2,
                verify_checksums: true,
            },
        )
        .expect("plan");

        let target = tmp.path().join("target_duck");
        let receipt = execute_duckdb_import(&plan, &src_file, &target, None).expect("duck import");
        assert!(target.join("main.duckdb").exists());
        assert!(target.join("events.parquet").exists());
        assert_eq!(receipt.clone_stats.files_hardlinked, 1);
        assert_eq!(receipt.tree_sha256.len(), 64);

        // Reject non-DuckDB files cleanly.
        let bad_file = src_dir.join("corrupt.duckdb");
        fs::write(&bad_file, b"NOT_A_DUCKDB_FILE").expect("write bad");
        assert!(matches!(
            execute_duckdb_import(&plan, &bad_file, &tmp.path().join("bad_out"), None),
            Err(CowError::InvalidImportSpec(_))
        ));
    }

    #[test]
    fn resumable_sqlite_import_skips_previously_completed_tables() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src_db = tmp.path().join("source.sqlite");
        {
            let c = Connection::open(&src_db).expect("open src");
            c.execute_batch(
                "CREATE TABLE orgs (id INTEGER PRIMARY KEY, name TEXT);
                 CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT);
                 INSERT INTO orgs VALUES (1, 'acme'), (2, 'globex');
                 INSERT INTO items VALUES (10, 'widget'), (11, 'gadget');",
            )
            .expect("seed src");
        }

        // Simulate an interrupted prior run where `orgs` already finished & checkpointed
        // with a sentinel row to prove `orgs` is skipped and NOT re-copied on resume.
        let resume_dir = tmp.path().join("resume_stage");
        fs::create_dir_all(&resume_dir).expect("mkdir resume");
        {
            let c = Connection::open(resume_dir.join("main.sqlite")).expect("open staged");
            c.execute_batch(
                "CREATE TABLE orgs (id INTEGER PRIMARY KEY, name TEXT);
                 INSERT INTO orgs VALUES (99, 'preserved_from_prior_run');",
            )
            .expect("seed partial");
        }
        let prior_ckpt = ImportCheckpoint {
            import_id: "imp-resume".to_string(),
            completed_tables: vec!["orgs".to_string()],
            rows_imported: 1,
            pii_columns_masked: 0,
        };
        fs::write(
            resume_dir.join("import_checkpoint.json"),
            serde_json::to_vec(&prior_ckpt).expect("json"),
        )
        .expect("write ckpt");

        let plan = crate::importer::build_import_plan(
            "sqlite-app",
            &format!("file://{}", src_db.display()),
            EngineKind::Sqlite,
            ImportMode::FullMirror {
                parallel_streams: 1,
                verify_checksums: true,
            },
        )
        .expect("plan");
        let target = tmp.path().join("final_target");
        let receipt =
            execute_sqlite_import_resumable(&plan, &src_db, &target, None, None, Some(&resume_dir))
                .expect("resumed import");

        // 1 prior row from `orgs` + 2 newly imported rows from `items` = 3.
        assert_eq!(receipt.rows_imported, 3);
        assert!(!target.join("import_checkpoint.json").exists());

        let dst = Connection::open(target.join("main.sqlite")).expect("open final");
        let org_name: String = dst
            .query_row("SELECT name FROM orgs WHERE id = 99", [], |r| r.get(0))
            .expect("preserved org row");
        assert_eq!(org_name, "preserved_from_prior_run");
        let item_count: i64 = dst
            .query_row("SELECT COUNT(*) FROM items", [], |r| r.get(0))
            .expect("items count");
        assert_eq!(item_count, 2);
    }
}
