// SPDX-License-Identifier: Apache-2.0

//! Canonical Data Pointers (`sql://`, `doc://`, `kv://`, `olap://`) providing uniform
//! resource addressing across SQL, document, KV, and analytical engines.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;

/// Canonical resource address used to bind RBAC, tenant scoping, and PII masking rules.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DataPointer {
    /// `sql://<alias>/<schema>/<table>#<column>`
    Sql {
        alias: String,
        schema: String,
        table: String,
        column: Option<String>,
    },
    /// `doc://<alias>/<db>/<collection>#$.<json_path>`
    Doc {
        alias: String,
        db: String,
        collection: String,
        json_path: Option<String>,
    },
    /// `kv://<alias>/<db_index>/<key_prefix>*`
    Kv {
        alias: String,
        db_index: u32,
        key: String,
    },
    /// `olap://<alias>/<dataset>/<table>#<column>`
    Olap {
        alias: String,
        dataset: String,
        table: String,
        column: Option<String>,
    },
}

impl DataPointer {
    /// Creates a normalized SQL pointer.
    pub fn sql(alias: &str, schema: &str, table: &str, column: Option<&str>) -> Self {
        Self::Sql {
            alias: alias.to_ascii_lowercase(),
            schema: schema.to_ascii_lowercase(),
            table: table.to_ascii_lowercase(),
            column: column.map(|c| c.to_ascii_lowercase()),
        }
    }

    /// Creates a normalized Document pointer (MongoDB, Firestore, DynamoDB).
    pub fn doc(alias: &str, db: &str, collection: &str, json_path: Option<&str>) -> Self {
        Self::Doc {
            alias: alias.to_ascii_lowercase(),
            db: db.to_ascii_lowercase(),
            collection: collection.to_ascii_lowercase(),
            json_path: json_path.map(|p| {
                let p = p.trim();
                if p.starts_with("$.") {
                    p.to_ascii_lowercase()
                } else {
                    format!("$.{}", p.to_ascii_lowercase())
                }
            }),
        }
    }

    /// Creates a normalized KV pointer (Valkey / Redis).
    pub fn kv(alias: &str, db_index: u32, key: &str) -> Self {
        Self::Kv {
            alias: alias.to_ascii_lowercase(),
            db_index,
            key: key.to_string(),
        }
    }

    /// Returns `true` when this pointer matches a canonical pattern string supporting `*` wildcards
    /// (e.g., `doc://prod/app/customers#$.kyc.*`, `sql://*/auth/*`, `kv://*/0/tenant_1:*`).
    pub fn matches_pattern(&self, pattern: &str) -> bool {
        let rendered = self.to_string();
        wildcard_match(&pattern.to_ascii_lowercase(), &rendered.to_ascii_lowercase())
    }
}

impl fmt::Display for DataPointer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sql {
                alias,
                schema,
                table,
                column: Some(col),
            } => write!(f, "sql://{alias}/{schema}/{table}#{col}"),
            Self::Sql {
                alias,
                schema,
                table,
                column: None,
            } => write!(f, "sql://{alias}/{schema}/{table}"),
            Self::Doc {
                alias,
                db,
                collection,
                json_path: Some(path),
            } => write!(f, "doc://{alias}/{db}/{collection}#{path}"),
            Self::Doc {
                alias,
                db,
                collection,
                json_path: None,
            } => write!(f, "doc://{alias}/{db}/{collection}"),
            Self::Kv {
                alias,
                db_index,
                key,
            } => write!(f, "kv://{alias}/{db_index}/{key}"),
            Self::Olap {
                alias,
                dataset,
                table,
                column: Some(col),
            } => write!(f, "olap://{alias}/{dataset}/{table}#{col}"),
            Self::Olap {
                alias,
                dataset,
                table,
                column: None,
            } => write!(f, "olap://{alias}/{dataset}/{table}"),
        }
    }
}

/// Resolves SQL table aliases (`FROM users u`), views, and synonyms to canonical table names.
#[derive(Debug, Default)]
pub struct PointerResolver {
    aliases: HashMap<String, (String, String)>,
}

impl PointerResolver {
    /// Registers an alias mapping `alias -> (schema, table)`.
    pub fn register_alias(&mut self, alias: &str, schema: &str, table: &str) {
        self.aliases.insert(
            alias.to_ascii_lowercase(),
            (schema.to_ascii_lowercase(), table.to_ascii_lowercase()),
        );
    }

    /// Resolves a possibly-aliased identifier `(qualifier, column)` to a canonical SQL [`DataPointer`].
    pub fn resolve_sql_column(
        &self,
        instance_alias: &str,
        qualifier: &str,
        column: &str,
    ) -> DataPointer {
        let q = qualifier.to_ascii_lowercase();
        if let Some((schema, table)) = self.aliases.get(&q) {
            return DataPointer::sql(instance_alias, schema, table, Some(column));
        }
        let (schema, table) = match q.split_once('.') {
            Some((s, t)) => (s, t),
            None => ("public", q.as_str()),
        };
        DataPointer::sql(instance_alias, schema, table, Some(column))
    }
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == t[ti] || p[pi] == '?') {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}
