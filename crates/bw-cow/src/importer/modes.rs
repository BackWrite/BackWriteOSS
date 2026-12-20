// SPDX-License-Identifier: Apache-2.0

//! External database import copy modes (`SchemaOnly`, `SelectedTables`,
//! `BoundedSubset`, `FullMirror`), column transform rules, vendor classification,
//! and strict SQL identifier / `WHERE` predicate validation.

use crate::error::{CowError, CowResult};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Recognized external database hosting vendor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ImportVendor {
    /// Supabase Postgres (`*.supabase.co` / `*.pooler.supabase.com`).
    Supabase,
    /// Neon serverless Postgres (`*.neon.tech`).
    Neon,
    /// Amazon RDS / Aurora (`*.rds.amazonaws.com`).
    AwsRds,
    /// Google Cloud SQL (`*.cloudsql.*`).
    CloudSql,
    /// Self-hosted / on-prem PostgreSQL, MySQL, or MariaDB.
    OnPrem,
    /// Local air-gapped filesystem directory or SQLite file (`file://`).
    LocalDirectory,
}

impl ImportVendor {
    /// Returns the canonical vendor slug.
    pub const fn as_str(self) -> &'static str {
        match self {
            ImportVendor::Supabase => "supabase",
            ImportVendor::Neon => "neon",
            ImportVendor::AwsRds => "aws_rds",
            ImportVendor::CloudSql => "cloud_sql",
            ImportVendor::OnPrem => "on_prem",
            ImportVendor::LocalDirectory => "local_directory",
        }
    }
}

impl std::fmt::Display for ImportVendor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Optional manual column transform applied during external database import.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ColumnTransform {
    /// Replace plaintext value with deterministic SHA-256 prefix hash (`hash_...`).
    Hash,
    /// Replace plaintext value with a redacted marker (`enc_v1:masked_...`).
    Redact,
    /// Set column values to `NULL`.
    Nullify,
    /// Tag column for `bw-gateway` wire-level `AES-256-GCM` encryption.
    Aes256Gcm,
}

/// Explicit per-column transform rules loaded from `--mask-config rules.json`.
///
/// Keys are `"table.column"` or `"column"` (case-insensitive).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaskRulesConfig {
    /// Map of `"table.column"` (or `"column"`) -> [`ColumnTransform`].
    #[serde(default)]
    pub columns: std::collections::HashMap<String, ColumnTransform>,
}

impl MaskRulesConfig {
    /// Loads a JSON mask-rules file (`{"columns": {"users.email": "hash", "users.ssn": "nullify"}}`).
    ///
    /// # Errors
    /// Returns [`CowError::Io`] or [`CowError::Json`] if the file cannot be read or parsed.
    pub fn from_file(path: &std::path::Path) -> CowResult<Self> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| CowError::io(format!("read mask config {}", path.display()), e))?;
        serde_json::from_str(&raw)
            .map_err(|e| CowError::json(format!("parse mask config {}", path.display()), e))
    }

    /// Resolves the transform for `(table, column)` if configured.
    pub fn resolve(&self, table: &str, column: &str) -> Option<ColumnTransform> {
        let fqn = format!("{table}.{column}");
        let fqn_lc = fqn.to_ascii_lowercase();
        let col_lc = column.to_ascii_lowercase();
        for (k, v) in &self.columns {
            let k_lc = k.to_ascii_lowercase();
            if k_lc == fqn_lc || k_lc == col_lc {
                return Some(*v);
            }
        }
        None
    }
}

/// The 4 supported copy modes for importing an external database into Backwrite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
#[non_exhaustive]
pub enum ImportMode {
    /// Pulls DDL, types, indexes, constraints, views, functions, and RLS policies with `0` rows.
    SchemaOnly,
    /// Pulls explicitly included/excluded tables (with or without row data).
    SelectedTables {
        /// Validated table include list (e.g., `["public.plans", "public.users"]`).
        tables: Vec<String>,
        /// Optional validated table exclude list.
        #[serde(default)]
        exclude: Vec<String>,
        /// When `true`, streams row data for the selected tables; otherwise DDL only.
        include_data: bool,
    },
    /// Pulls a bounded, optionally PII-masked subset of rows.
    BoundedSubset {
        /// Optional safe `WHERE` predicate (e.g., `org_id = 'acme'`).
        filter_where: Option<String>,
        /// Optional rolling recency window in days (e.g., `30`).
        since_days: Option<u32>,
        /// Hard upper bound on rows per table (must be `>= 1`).
        row_limit: u64,
        /// Mask sensitive PII columns (`email`, `ssn`, `phone`, etc.) during import.
        mask_pii: bool,
    },
    /// Pulls full schema and complete data via parallel streaming with checksum verification.
    FullMirror {
        /// Number of parallel streaming workers (`1..=16`).
        parallel_streams: u8,
        /// Verify deterministic SHA-256 checksums across all mirrored artifacts.
        verify_checksums: bool,
    },
}

/// Validates every parameter of an [`ImportMode`], rejecting unsafe SQL identifiers,
/// injection predicates, zero limits, or invalid worker counts.
///
/// # Errors
/// Returns [`CowError::InvalidImportSpec`] if validation fails.
pub fn validate_import_mode(mode: &ImportMode) -> CowResult<()> {
    match mode {
        ImportMode::SchemaOnly => Ok(()),
        ImportMode::SelectedTables {
            tables, exclude, ..
        } => {
            if tables.is_empty() && exclude.is_empty() {
                return Err(CowError::InvalidImportSpec(
                    "selected_tables mode requires at least one --tables or --exclude table name"
                        .to_string(),
                ));
            }
            for table in tables.iter().chain(exclude.iter()) {
                if !is_safe_table_pattern(table) {
                    return Err(CowError::InvalidImportSpec(format!(
                        "unsafe table pattern '{table}'; use schema.table or table with [a-zA-Z0-9_*]"
                    )));
                }
            }
            Ok(())
        }
        ImportMode::BoundedSubset {
            filter_where,
            row_limit,
            ..
        } => {
            if *row_limit == 0 {
                return Err(CowError::InvalidImportSpec(
                    "bounded_subset row_limit must be >= 1".to_string(),
                ));
            }
            if let Some(predicate) = filter_where {
                validate_safe_where_predicate(predicate)?;
            }
            Ok(())
        }
        ImportMode::FullMirror {
            parallel_streams, ..
        } => {
            if !(1..=16).contains(parallel_streams) {
                return Err(CowError::InvalidImportSpec(format!(
                    "full_mirror parallel_streams must be between 1 and 16 (got {parallel_streams})"
                )));
            }
            Ok(())
        }
    }
}

/// Validates `table` or `schema.table` SQL identifiers with zero quoting/injection risk.
pub fn is_safe_sql_identifier(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return false;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if !(1..=2).contains(&parts.len()) {
        return false;
    }
    parts.into_iter().all(|part| {
        !part.is_empty()
            && part.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// Validates a safe table include/exclude pattern allowing trailing/inline `*` wildcards
/// (e.g., `"billing_*"`, `"public.audit_*"`) while blocking SQL metacharacters.
pub fn is_safe_table_pattern(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return false;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if !(1..=2).contains(&parts.len()) {
        return false;
    }
    parts.into_iter().all(|part| {
        !part.is_empty()
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '*')
    })
}

/// Case-insensitive wildcard matcher supporting `*` (e.g., `"billing_*"` matches `"billing_invoices"`).
pub fn matches_table_pattern(pattern: &str, candidate: &str) -> bool {
    let p = pattern.trim().to_ascii_lowercase();
    let c = candidate.trim().to_ascii_lowercase();
    let p_short = p.rsplit('.').next().unwrap_or(&p);
    let c_short = c.rsplit('.').next().unwrap_or(&c);
    wildcard_match(p_short.as_bytes(), c_short.as_bytes())
        || wildcard_match(p.as_bytes(), c.as_bytes())
}

fn wildcard_match(pat: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);
    while ti < text.len() {
        if pi < pat.len() && pat[pi] == text[ti] {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

/// Returns `true` if a column name matches common sensitive PII/credential patterns.
pub fn is_sensitive_pii_column(col_name: &str) -> bool {
    let lc = col_name.trim().to_ascii_lowercase();
    matches!(
        lc.as_str(),
        "email"
            | "email_address"
            | "phone"
            | "phone_number"
            | "ssn"
            | "social_security"
            | "password"
            | "password_hash"
            | "secret"
            | "api_key"
            | "access_token"
            | "credit_card"
            | "card_number"
            | "dob"
            | "date_of_birth"
            | "tax_id"
            | "iban"
            | "mrn"
    ) || lc.ends_with("_email")
        || lc.ends_with("_phone")
        || lc.ends_with("_ssn")
        || lc.ends_with("_secret")
        || lc.ends_with("_token")
}

/// Applies a [`ColumnTransform`] to a SQLite value, using `bw-gateway`'s real
/// `AES-256-GCM` [`bw_gateway::CryptoEngine`] when `transform` is [`ColumnTransform::Aes256Gcm`].
pub fn transform_sqlite_value(
    val: &rusqlite::types::Value,
    transform: ColumnTransform,
) -> rusqlite::types::Value {
    transform_sqlite_value_with_crypto(val, transform, None, "import.column")
}

/// Applies a [`ColumnTransform`] to a SQLite value with an optional persistent
/// [`bw_gateway::CryptoEngine`] and AAD (`"table.column"`).
pub fn transform_sqlite_value_with_crypto(
    val: &rusqlite::types::Value,
    transform: ColumnTransform,
    crypto: Option<&bw_gateway::CryptoEngine>,
    aad: &str,
) -> rusqlite::types::Value {
    use bw_gateway::PiiTransformer;
    if matches!(val, rusqlite::types::Value::Null) || transform == ColumnTransform::Nullify {
        return rusqlite::types::Value::Null;
    }
    let text = match val {
        rusqlite::types::Value::Text(s) => s.clone(),
        rusqlite::types::Value::Integer(i) => i.to_string(),
        rusqlite::types::Value::Real(f) => f.to_string(),
        rusqlite::types::Value::Blob(b) => hex::encode(b),
        rusqlite::types::Value::Null => String::new(),
    };
    let digest = hex::encode(Sha256::digest(text.as_bytes()));
    match transform {
        ColumnTransform::Hash => rusqlite::types::Value::Text(format!("hash_{}", &digest[..16])),
        ColumnTransform::Redact => {
            rusqlite::types::Value::Text(bw_gateway::mask_read_format(&text, aad))
        }
        ColumnTransform::Aes256Gcm => {
            let enc = if let Some(engine) = crypto {
                engine.encrypt_field(&text, aad)
            } else {
                bw_gateway::CryptoEngine::ephemeral().encrypt_field(&text, aad)
            };
            match enc {
                Ok(ct) => rusqlite::types::Value::Text(ct),
                Err(_) => rusqlite::types::Value::Text(format!("enc_v1:masked_{}", &digest[..12])),
            }
        }
        ColumnTransform::Nullify => rusqlite::types::Value::Null,
    }
}

/// Rejects multi-statement separators, comments, and mutating SQL keywords in
/// user-supplied `WHERE` predicates for bounded imports.
pub fn validate_safe_where_predicate(predicate: &str) -> CowResult<()> {
    let trimmed = predicate.trim();
    if trimmed.is_empty() {
        return Err(CowError::InvalidImportSpec(
            "filter_where cannot be blank when provided".to_string(),
        ));
    }
    if trimmed.contains(';') || trimmed.contains("--") || trimmed.contains("/*") {
        return Err(CowError::InvalidImportSpec(
            "filter_where must not contain ';', '--', or '/*'".to_string(),
        ));
    }
    let upper = trimmed.to_ascii_uppercase();
    for forbidden in [
        "DROP ",
        "DELETE ",
        "TRUNCATE ",
        "ALTER ",
        "INSERT ",
        "UPDATE ",
        "GRANT ",
        "COPY ",
    ] {
        if upper.contains(forbidden) {
            return Err(CowError::InvalidImportSpec(format!(
                "filter_where contains forbidden keyword '{}'",
                forbidden.trim()
            )));
        }
    }
    Ok(())
}
