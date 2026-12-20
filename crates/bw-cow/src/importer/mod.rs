// SPDX-License-Identifier: Apache-2.0

//! External database connector and 4-mode importer (`SchemaOnly`, `SelectedTables`,
//! `BoundedSubset`, `FullMirror`) for Supabase, Neon, AWS RDS, Cloud SQL, on-prem
//! databases, and air-gapped local files/directories.

pub mod engines;
pub mod modes;
pub mod stream;
pub mod tls;

pub use engines::{execute_clickhouse_import, execute_mongodb_import, execute_valkey_import};
pub use modes::{
    is_safe_sql_identifier, is_sensitive_pii_column, validate_import_mode, ColumnTransform,
    ImportMode, ImportVendor, MaskRulesConfig,
};
pub use stream::{
    execute_duckdb_import, execute_duckdb_import_resumable, execute_local_directory_import,
    execute_mysql_import, execute_mysql_import_resumable, execute_postgres_import,
    execute_postgres_import_resumable, execute_sqlite_import, execute_sqlite_import_resumable,
    scrub_mysql_dump_sql, ImportCheckpoint, MysqlResumeOpts,
};

use crate::error::{CowError, CowResult};
use crate::storage::CloneStats;
use bw_engine::catalog::EngineKind;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use url::Url;

/// Validated, credential-safe import plan generated prior to pulling data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportPlan {
    /// Unique import operation identifier.
    pub import_id: String,
    /// Target local Backwrite instance name.
    pub instance: String,
    /// Detected external vendor.
    pub vendor: ImportVendor,
    /// Target engine family.
    pub engine: EngineKind,
    /// Credential-redacted source URI safe for logging and UI display.
    pub redacted_uri: String,
    /// Selected copy mode.
    pub mode: ImportMode,
    /// Whether TLS (`sslmode=require` or equivalent) is enforced for remote vendors.
    pub tls_required: bool,
    /// Ordered execution steps describing how Backwrite pulls this copy with 0ms prod locks.
    pub steps: Vec<String>,
}

/// Durable receipt produced after completing an import into a local instance branch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportReceipt {
    /// Unique import identifier.
    pub import_id: String,
    /// Target Backwrite instance name.
    pub instance: String,
    /// Detected vendor.
    pub vendor: ImportVendor,
    /// Credential-redacted source URI.
    pub redacted_uri: String,
    /// Copy mode applied.
    pub mode: ImportMode,
    /// Number of user tables imported.
    #[serde(default)]
    pub tables_imported: u64,
    /// Number of rows imported (`0` for `SchemaOnly`).
    #[serde(default)]
    pub rows_imported: u64,
    /// Number of PII columns masked during `BoundedSubset` import.
    #[serde(default)]
    pub pii_columns_masked: u64,
    /// Storage clone metrics.
    pub clone_stats: CloneStats,
    /// Deterministic SHA-256 checksum over the imported target tree.
    pub tree_sha256: String,
    /// Completion timestamp (UTC).
    pub completed_at: DateTime<Utc>,
}

/// Validates an external database source URI, redacts credentials, validates the
/// requested [`ImportMode`], and produces a deterministic [`ImportPlan`].
///
/// # Errors
/// Returns [`CowError::InvalidSourceUri`] or [`CowError::InvalidImportSpec`] on invalid input.
pub fn build_import_plan(
    instance: &str,
    source_uri: &str,
    engine: EngineKind,
    mode: ImportMode,
) -> CowResult<ImportPlan> {
    let trimmed = source_uri.trim();
    let redacted = redact_uri(trimmed);
    let parsed = Url::parse(trimmed).map_err(|_| CowError::InvalidSourceUri {
        redacted_uri: redacted.clone(),
        reason: "malformed database URI",
    })?;

    let (vendor, tls_required) = classify_source(&parsed, &redacted)?;
    validate_import_mode(&mode)?;

    let mut steps = Vec::new();
    steps.push(format!(
        "Connect read-only to {vendor} ({redacted}) with 0ms production table locks"
    ));
    match &mode {
        ImportMode::SchemaOnly => {
            steps.push(
                "Extract canonical DDL, indexes, constraints, RLS policies, and functions (0 rows)"
                    .to_string(),
            );
        }
        ImportMode::SelectedTables {
            tables,
            exclude,
            include_data,
        } => {
            steps.push(format!(
                "Extract DDL for selected tables (include={:?}, exclude={:?})",
                tables, exclude
            ));
            if *include_data {
                steps.push(
                    "Stream table rows using binary/CSV COPY consistent snapshot".to_string(),
                );
            }
        }
        ImportMode::BoundedSubset {
            filter_where,
            since_days,
            row_limit,
            mask_pii,
        } => {
            steps.push(format!(
                "Stream bounded subset (limit={row_limit} rows/table, since_days={since_days:?}, filter={filter_where:?})"
            ));
            if *mask_pii {
                steps.push(
                    "Apply wire-level gateway AES-256-GCM / masking transforms on sensitive PII columns"
                        .to_string(),
                );
            }
        }
        ImportMode::FullMirror {
            parallel_streams,
            verify_checksums,
        } => {
            steps.push(format!(
                "Stream full schema + data using {parallel_streams} parallel snapshot worker(s)"
            ));
            if *verify_checksums {
                steps.push("Compute and verify end-to-end SHA-256 checksum manifest".to_string());
            }
        }
    }
    steps.push(format!(
        "Seal immutable base snapshot on instance '{instance}' ({engine}) for 5-15s CoW branching"
    ));

    Ok(ImportPlan {
        import_id: format!("imp-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]),
        instance: instance.to_string(),
        vendor,
        engine,
        redacted_uri: redacted,
        mode,
        tls_required,
        steps,
    })
}

/// Rejects importing one engine family into a local target that cannot load its schema.
pub fn validate_import_target_compatibility(
    engine: EngineKind,
    source_scheme: &str,
    redacted_uri: &str,
) -> CowResult<()> {
    let scheme = source_scheme.to_ascii_lowercase();
    let compatible = match scheme.as_str() {
        "postgres" | "postgresql" => engine == EngineKind::Postgres,
        "mysql" => matches!(engine, EngineKind::Mysql | EngineKind::Mariadb),
        "mariadb" => matches!(engine, EngineKind::Mariadb | EngineKind::Mysql),
        "mongodb" | "mongodb+srv" => engine == EngineKind::Mongodb,
        "valkey" | "redis" => engine == EngineKind::Valkey,
        "clickhouse" | "http" | "https" => engine == EngineKind::Clickhouse,
        "file" => matches!(engine, EngineKind::Sqlite | EngineKind::Duckdb),
        _ => false,
    };
    if compatible {
        Ok(())
    } else {
        Err(CowError::InvalidImportSpec(format!(
            "source '{}' ({}) cannot be imported into a {} target; create a matching local engine instance first",
            redacted_uri,
            scheme,
            engine.as_str()
        )))
    }
}

fn classify_source(url: &Url, redacted: &str) -> CowResult<(ImportVendor, bool)> {
    match url.scheme() {
        "file" => Ok((ImportVendor::LocalDirectory, false)),
        "postgres" | "postgresql" | "mysql" | "mariadb" | "mongodb" | "mongodb+srv" | "valkey" | "redis" | "clickhouse" => {
            let Some(host) = url.host_str() else {
                return Err(CowError::InvalidSourceUri {
                    redacted_uri: redacted.to_string(),
                    reason: "source URI must include a non-empty hostname",
                });
            };
            let host_lc = host.to_ascii_lowercase();
            let vendor = if host_lc.ends_with(".supabase.co")
                || host_lc.ends_with(".supabase.com")
            {
                ImportVendor::Supabase
            } else if host_lc.ends_with(".neon.tech") {
                ImportVendor::Neon
            } else if host_lc.ends_with(".rds.amazonaws.com") {
                ImportVendor::AwsRds
            } else if host_lc.contains(".cloudsql.") || host_lc.ends_with(".goog") {
                ImportVendor::CloudSql
            } else {
                ImportVendor::OnPrem
            };
            let is_local = matches!(host_lc.as_str(), "localhost" | "127.0.0.1" | "::1");
            Ok((vendor, !is_local))
        }
        _ => Err(CowError::InvalidSourceUri {
            redacted_uri: redacted.to_string(),
            reason: "unsupported scheme; use postgres://, mysql://, mariadb://, mongodb://, valkey://, clickhouse://, or file://",
        }),
    }
}

/// Strips any `user:pass@` segment before storing a database URI in errors, logs, or SQLite.
pub fn redact_uri(raw: &str) -> String {
    if let Ok(mut parsed) = Url::parse(raw) {
        if !parsed.username().is_empty() || parsed.password().is_some() {
            let _ = parsed.set_username("redacted");
            let _ = parsed.set_password(None);
        }
        return parsed.to_string();
    }
    if let Some((scheme, rest)) = raw.split_once("://") {
        if let Some((_, after_at)) = rest.split_once('@') {
            return format!("{scheme}://redacted@{after_at}");
        }
    }
    raw.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    #[test]
    fn classifies_vendors_and_redacts_credentials_strictly() {
        let plan = build_import_plan(
            "app-db",
            "postgres://postgres:super_secret_pw@db.abcd.supabase.co:5432/postgres",
            EngineKind::Postgres,
            ImportMode::SchemaOnly,
        )
        .unwrap();
        assert_eq!(plan.vendor, ImportVendor::Supabase);
        assert!(plan.tls_required);
        assert!(!plan.redacted_uri.contains("super_secret_pw"));
        assert!(plan.redacted_uri.contains("redacted@db.abcd.supabase.co"));

        let neon = build_import_plan(
            "app-db",
            "postgresql://user:pw@ep-cool-123.us-east-2.aws.neon.tech/neondb",
            EngineKind::Postgres,
            ImportMode::BoundedSubset {
                filter_where: Some("org_id = 'acme'".into()),
                since_days: Some(30),
                row_limit: 5_000,
                mask_pii: true,
            },
        )
        .unwrap();
        assert_eq!(neon.vendor, ImportVendor::Neon);
        assert!(!neon.redacted_uri.contains("pw"));

        let rds = build_import_plan(
            "app-db",
            "mysql://admin:secret@prod.c9akciq32.us-east-1.rds.amazonaws.com:3306/app",
            EngineKind::Mysql,
            ImportMode::FullMirror {
                parallel_streams: 4,
                verify_checksums: true,
            },
        )
        .unwrap();
        assert_eq!(rds.vendor, ImportVendor::AwsRds);
    }

    #[test]
    fn rejects_unsafe_tables_sql_injection_and_bad_streams() {
        let bad_table = build_import_plan(
            "app-db",
            "postgres://localhost:5432/app",
            EngineKind::Postgres,
            ImportMode::SelectedTables {
                tables: vec!["users; DROP TABLE users".into()],
                exclude: vec![],
                include_data: true,
            },
        );
        assert!(matches!(bad_table, Err(CowError::InvalidImportSpec(_))));

        let bad_where = build_import_plan(
            "app-db",
            "postgres://localhost:5432/app",
            EngineKind::Postgres,
            ImportMode::BoundedSubset {
                filter_where: Some("1=1; DROP TABLE users".into()),
                since_days: None,
                row_limit: 100,
                mask_pii: true,
            },
        );
        assert!(matches!(bad_where, Err(CowError::InvalidImportSpec(_))));

        let bad_streams = build_import_plan(
            "app-db",
            "postgres://localhost:5432/app",
            EngineKind::Postgres,
            ImportMode::FullMirror {
                parallel_streams: 0,
                verify_checksums: true,
            },
        );
        assert!(matches!(bad_streams, Err(CowError::InvalidImportSpec(_))));
    }

    #[test]
    fn sqlite_4_mode_import_executes_include_exclude_bounded_pii_and_full_mirror() {
        let tmp = tempfile::tempdir().unwrap();
        let src_db = tmp.path().join("external_prod.sqlite");
        {
            let conn = Connection::open(&src_db).unwrap();
            conn.execute_batch(
                "CREATE TABLE users (id INTEGER PRIMARY KEY, org_id TEXT, email TEXT, ssn TEXT);
                 CREATE TABLE plans (id INTEGER PRIMARY KEY, name TEXT);
                 CREATE TABLE logs (id INTEGER PRIMARY KEY, msg TEXT);
                 INSERT INTO users VALUES (1, 'acme', 'alice@acme.com', '111-11-1111');
                 INSERT INTO users VALUES (2, 'acme', 'bob@acme.com', '222-22-2222');
                 INSERT INTO plans VALUES (1, 'pro');
                 INSERT INTO logs VALUES (1, 'audit');",
            )
            .unwrap();
        }
        let uri = format!("file://{}", src_db.display());

        let p1 = build_import_plan("d", &uri, EngineKind::Sqlite, ImportMode::SchemaOnly).unwrap();
        let r1 = execute_sqlite_import(&p1, &src_db, &tmp.path().join("o1"), None, None).unwrap();
        assert_eq!(r1.tables_imported, 3);
        assert_eq!(r1.rows_imported, 0);

        let p2 = build_import_plan(
            "d",
            &uri,
            EngineKind::Sqlite,
            ImportMode::SelectedTables {
                tables: vec![],
                exclude: vec!["logs".into()],
                include_data: true,
            },
        )
        .unwrap();
        let r2 = execute_sqlite_import(&p2, &src_db, &tmp.path().join("o2"), None, None).unwrap();
        assert_eq!(r2.tables_imported, 2);
        assert_eq!(r2.rows_imported, 3);

        // Explicit --mask-config rules: hash users.email, nullify users.ssn!
        let mut rules = MaskRulesConfig::default();
        rules
            .columns
            .insert("users.email".into(), ColumnTransform::Hash);
        rules
            .columns
            .insert("users.ssn".into(), ColumnTransform::Nullify);
        let p3 = build_import_plan(
            "d",
            &uri,
            EngineKind::Sqlite,
            ImportMode::BoundedSubset {
                filter_where: None,
                since_days: None,
                row_limit: 1,
                mask_pii: true,
            },
        )
        .unwrap();
        let d3 = tmp.path().join("o3");
        let r3 = execute_sqlite_import(&p3, &src_db, &d3, Some(&rules), None).unwrap();
        assert_eq!(r3.pii_columns_masked, 2);
        let verify_conn = Connection::open(d3.join("main.sqlite")).unwrap();
        let (email, ssn): (String, Option<String>) = verify_conn
            .query_row("SELECT email, ssn FROM users LIMIT 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert!(email.starts_with("hash_"));
        assert!(ssn.is_none(), "Nullify transform must write NULL");

        let p4 = build_import_plan(
            "d",
            &uri,
            EngineKind::Sqlite,
            ImportMode::FullMirror {
                parallel_streams: 2,
                verify_checksums: true,
            },
        )
        .unwrap();
        let r4 = execute_sqlite_import(&p4, &src_db, &tmp.path().join("o4"), None, None).unwrap();
        assert_eq!(r4.rows_imported, 4);
        assert_eq!(r4.tree_sha256.len(), 64);
    }

    #[test]
    fn rejects_cross_family_import_targets_before_connecting() {
        assert!(validate_import_target_compatibility(
            EngineKind::Postgres,
            "postgresql",
            "postgresql://redacted@db.example.neon.tech/app"
        )
        .is_ok());
        assert!(validate_import_target_compatibility(
            EngineKind::Sqlite,
            "postgresql",
            "postgresql://redacted@db.example.neon.tech/app"
        )
        .is_err());
        assert!(validate_import_target_compatibility(
            EngineKind::Duckdb,
            "mysql",
            "mysql://redacted@db.example/app"
        )
        .is_err());
        assert!(validate_import_target_compatibility(
            EngineKind::Sqlite,
            "file",
            "file:///tmp/source.sqlite"
        )
        .is_ok());
        assert!(validate_import_target_compatibility(
            EngineKind::Valkey,
            "postgresql",
            "postgresql://redacted@db.example/app"
        )
        .is_err());
    }
}
