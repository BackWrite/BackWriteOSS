// SPDX-License-Identifier: Apache-2.0

//! Live catalog introspection, deterministic canonical `SHA-256` schema hashing,
//! forward & rollback DDL diff synthesis, allowlisted reference/seed-table diffing,
//! and green/red unified diff formatters.

use crate::config::ChangesConfig;
use crate::error::{GitError, GitResult};
use crate::traits::{
    ColumnDef, DiffEngine, DiffHunk, ForeignKeyDef, FunctionDef, HunkLine, HunkLineKind, IndexDef,
    RlsPolicyDef, SchemaAst, SchemaDiff, SchemaIntrospector, SeedRowDelta, SeedTableDiff,
    TableSchema, TriggerDef, ViewDef,
};
use async_trait::async_trait;
use bw_engine::catalog::EngineKind;
use rusqlite::{Connection, OpenFlags};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Known high-volume or sensitive user tables strictly forbidden from seed/reference data capture.
const BLOCKED_USER_TABLES: &[&str] = &[
    "users",
    "customers",
    "accounts",
    "orders",
    "payments",
    "invoices",
    "transactions",
    "patients",
    "sessions",
    "tokens",
    "credentials",
    "secrets",
    "audit_logs",
    "gateway_audit",
    "messages",
    "emails",
];

/// Column name fragments indicating PII/PHI/secrets that block seed-table row capture.
const SENSITIVE_COLUMN_FRAGMENTS: &[&str] = &[
    "email",
    "ssn",
    "social_security",
    "phone",
    "mobile",
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "credit_card",
    "card_number",
    "iban",
    "bank_account",
    "tax_id",
    "passport",
    "mrn",
    "dob",
    "birth_date",
];

/// Returns `true` if a table name looks like a high-volume or sensitive user table.
pub fn is_blocked_user_table(table: &str) -> bool {
    let lc = table.trim().to_ascii_lowercase();
    BLOCKED_USER_TABLES.iter().any(|b| *b == lc)
}

/// Returns `true` if a column name matches sensitive PII/PHI/credential patterns.
pub fn is_sensitive_column_name(col: &str) -> bool {
    let lc = col.trim().to_ascii_lowercase();
    SENSITIVE_COLUMN_FRAGMENTS
        .iter()
        .any(|frag| lc.contains(frag))
}

/// Computes a deterministic, ordering-independent canonical `SHA-256` digest of a [`SchemaAst`].
///
/// Tables, columns, indexes, foreign keys, views, triggers, RLS policies, and functions are
/// canonically sorted and length-prefixed before hashing so harmless catalog ordering noise
/// never causes false schema drift.
pub fn compute_schema_hash(ast: &SchemaAst) -> String {
    let mut h = Sha256::new();
    hash_str(&mut h, "bw-schema-ast-v1");
    hash_str(&mut h, ast.engine.as_str());

    hash_u64(&mut h, ast.tables.len() as u64);
    for (key, tbl) in &ast.tables {
        hash_str(&mut h, "T");
        hash_str(&mut h, &key.to_ascii_lowercase());
        hash_str(&mut h, &tbl.schema.to_ascii_lowercase());
        hash_str(&mut h, &tbl.name.to_ascii_lowercase());

        // Sort columns by lowercase name for order-independent canonical hash.
        let mut cols: Vec<&ColumnDef> = tbl.columns.iter().collect();
        cols.sort_by(|a, b| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
        });
        hash_u64(&mut h, cols.len() as u64);
        for c in cols {
            hash_str(&mut h, "C");
            hash_str(&mut h, &c.name.to_ascii_lowercase());
            hash_str(&mut h, &normalize_sql_type(&c.data_type));
            hash_str(&mut h, if c.nullable { "NULL" } else { "NOT_NULL" });
            hash_str(&mut h, if c.primary_key { "PK" } else { "" });
            hash_str(
                &mut h,
                &c.default_expr
                    .as_deref()
                    .map(normalize_ws)
                    .unwrap_or_default(),
            );
        }

        let mut idxs: Vec<&IndexDef> = tbl.indexes.iter().collect();
        idxs.sort_by(|a, b| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
        });
        hash_u64(&mut h, idxs.len() as u64);
        for idx in idxs {
            hash_str(&mut h, "I");
            hash_str(&mut h, &idx.name.to_ascii_lowercase());
            hash_str(&mut h, if idx.unique { "UNIQUE" } else { "INDEX" });
            for col in &idx.columns {
                hash_str(&mut h, &col.to_ascii_lowercase());
            }
            hash_str(
                &mut h,
                &idx.definition_sql
                    .as_deref()
                    .map(normalize_ws)
                    .unwrap_or_default()
                    .to_ascii_lowercase(),
            );
        }

        let mut fks: Vec<&ForeignKeyDef> = tbl.foreign_keys.iter().collect();
        fks.sort_by(|a, b| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
        });
        hash_u64(&mut h, fks.len() as u64);
        for fk in fks {
            hash_str(&mut h, "FK");
            hash_str(&mut h, &fk.name.to_ascii_lowercase());
            hash_str(&mut h, &fk.ref_table.to_ascii_lowercase());
            hash_str(&mut h, &fk.on_delete.to_ascii_uppercase());
            for col in &fk.columns {
                hash_str(&mut h, &col.to_ascii_lowercase());
            }
            for col in &fk.ref_columns {
                hash_str(&mut h, &col.to_ascii_lowercase());
            }
        }
    }

    hash_u64(&mut h, ast.views.len() as u64);
    for (k, v) in &ast.views {
        hash_str(&mut h, "V");
        hash_str(&mut h, &k.to_ascii_lowercase());
        hash_str(&mut h, &normalize_ws(&v.definition_sql));
    }

    hash_u64(&mut h, ast.triggers.len() as u64);
    for (k, tr) in &ast.triggers {
        hash_str(&mut h, "TR");
        hash_str(&mut h, &k.to_ascii_lowercase());
        hash_str(&mut h, &tr.table.to_ascii_lowercase());
        hash_str(&mut h, &normalize_ws(&tr.definition_sql));
    }

    hash_u64(&mut h, ast.rls_policies.len() as u64);
    for (k, pol) in &ast.rls_policies {
        hash_str(&mut h, "RLS");
        hash_str(&mut h, &k.to_ascii_lowercase());
        hash_str(&mut h, &pol.command.to_ascii_uppercase());
        hash_str(
            &mut h,
            &pol.using_expr
                .as_deref()
                .map(normalize_ws)
                .unwrap_or_default(),
        );
        hash_str(
            &mut h,
            &pol.with_check_expr
                .as_deref()
                .map(normalize_ws)
                .unwrap_or_default(),
        );
    }

    hash_u64(&mut h, ast.functions.len() as u64);
    for (k, f) in &ast.functions {
        hash_str(&mut h, "FN");
        hash_str(&mut h, &k.to_ascii_lowercase());
        hash_str(&mut h, &normalize_ws(&f.definition_sql));
    }

    hex::encode(h.finalize())
}

fn hash_u64(h: &mut Sha256, val: u64) {
    h.update(val.to_be_bytes());
}

fn hash_str(h: &mut Sha256, s: &str) {
    hash_u64(h, u64::try_from(s.len()).unwrap_or(u64::MAX));
    h.update(s.as_bytes());
}

fn normalize_ws(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn normalize_sql_type(raw: &str) -> String {
    let trimmed = normalize_ws(raw).to_ascii_uppercase();
    if trimmed.is_empty() {
        "TEXT".to_string()
    } else {
        trimmed
    }
}

/// Live SQLite catalog introspector backed by read-only `rusqlite`.
#[derive(Debug, Clone)]
pub struct SqliteIntrospector {
    db_path: PathBuf,
}

impl SqliteIntrospector {
    /// Creates a new introspector targeting `db_path`.
    pub fn new(db_path: impl Into<PathBuf>) -> Self {
        Self {
            db_path: db_path.into(),
        }
    }

    /// Synchronously extracts a canonical [`SchemaAst`] from the SQLite database file.
    ///
    /// # Errors
    /// Returns [`GitError::Introspection`] on read or catalog query failure.
    pub fn introspect_sync(&self) -> GitResult<SchemaAst> {
        let conn = Connection::open_with_flags(&self.db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| GitError::Introspection {
                context: format!("open sqlite {}", self.db_path.display()),
                detail: e.to_string(),
            })?;
        introspect_sqlite_conn(&conn)
    }
}

#[async_trait]
impl SchemaIntrospector for SqliteIntrospector {
    async fn introspect(&self) -> GitResult<SchemaAst> {
        let me = self.clone();
        tokio::task::spawn_blocking(move || me.introspect_sync())
            .await
            .map_err(|e| GitError::Introspection {
                context: "join sqlite introspect task".to_string(),
                detail: e.to_string(),
            })?
    }
}

/// Extracts a canonical [`SchemaAst`] from an already-open SQLite [`Connection`].
///
/// # Errors
/// Returns [`GitError::Introspection`] on catalog query failure.
pub fn introspect_sqlite_conn(conn: &Connection) -> GitResult<SchemaAst> {
    let mut ast = SchemaAst::empty(EngineKind::Sqlite);

    // 1. Tables
    let table_names: Vec<String> = {
        let mut stmt = conn
            .prepare(
                "SELECT name FROM sqlite_master
                 WHERE type = 'table'
                   AND name NOT LIKE 'sqlite_%'
                   AND name != '_backwrite_migrations'
                   AND name != '_backwrite_mutation_fence'
                 ORDER BY name ASC",
            )
            .map_err(|e| GitError::Introspection {
                context: "list sqlite tables".to_string(),
                detail: e.to_string(),
            })?;
        let iter =
            stmt.query_map([], |r| r.get::<_, String>(0))
                .map_err(|e| GitError::Introspection {
                    context: "query sqlite tables".to_string(),
                    detail: e.to_string(),
                })?;
        iter.collect::<Result<Vec<_>, _>>()
            .map_err(|e| GitError::Introspection {
                context: "decode sqlite table name".to_string(),
                detail: e.to_string(),
            })?
    };

    for table in table_names {
        let q_tbl = quote_ident(&table);
        let columns: Vec<ColumnDef> = {
            let mut stmt = conn
                .prepare(&format!("PRAGMA table_info({q_tbl})"))
                .map_err(|e| GitError::Introspection {
                    context: format!("PRAGMA table_info({table})"),
                    detail: e.to_string(),
                })?;
            let iter = stmt
                .query_map([], |r| {
                    let name: String = r.get(1)?;
                    let data_type: String = r.get(2)?;
                    let notnull: i64 = r.get(3)?;
                    let dflt: Option<String> = r.get(4)?;
                    let pk: i64 = r.get(5)?;
                    Ok(ColumnDef {
                        name,
                        data_type: normalize_sql_type(&data_type),
                        nullable: notnull == 0 && pk == 0,
                        default_expr: dflt,
                        primary_key: pk > 0,
                    })
                })
                .map_err(|e| GitError::Introspection {
                    context: format!("query table_info({table})"),
                    detail: e.to_string(),
                })?;
            iter.collect::<Result<Vec<_>, _>>()
                .map_err(|e| GitError::Introspection {
                    context: format!("decode column of {table}"),
                    detail: e.to_string(),
                })?
        };

        let indexes = introspect_sqlite_indexes(conn, &table)?;
        let foreign_keys = introspect_sqlite_fks(conn, &table)?;

        ast.tables.insert(
            table.to_ascii_lowercase(),
            TableSchema {
                schema: "main".to_string(),
                name: table,
                columns,
                indexes,
                foreign_keys,
            },
        );
    }

    // 2. Views
    {
        let mut stmt = conn
            .prepare(
                "SELECT name, COALESCE(sql, '') FROM sqlite_master
                 WHERE type = 'view' AND name NOT LIKE 'sqlite_%'
                 ORDER BY name ASC",
            )
            .map_err(|e| GitError::Introspection {
                context: "list sqlite views".to_string(),
                detail: e.to_string(),
            })?;
        let iter = stmt
            .query_map([], |r| {
                Ok(ViewDef {
                    schema: "main".to_string(),
                    name: r.get(0)?,
                    definition_sql: r.get(1)?,
                })
            })
            .map_err(|e| GitError::Introspection {
                context: "query sqlite views".to_string(),
                detail: e.to_string(),
            })?;
        for row in iter {
            let v = row.map_err(|e| GitError::Introspection {
                context: "decode sqlite view".to_string(),
                detail: e.to_string(),
            })?;
            ast.views.insert(v.name.to_ascii_lowercase(), v);
        }
    }

    // 3. Triggers
    {
        let mut stmt = conn
            .prepare(
                "SELECT name, tbl_name, COALESCE(sql, '') FROM sqlite_master
                 WHERE type = 'trigger' AND name NOT LIKE 'sqlite_%'
                 ORDER BY name ASC",
            )
            .map_err(|e| GitError::Introspection {
                context: "list sqlite triggers".to_string(),
                detail: e.to_string(),
            })?;
        let iter = stmt
            .query_map([], |r| {
                Ok(TriggerDef {
                    name: r.get(0)?,
                    table: r.get(1)?,
                    definition_sql: r.get(2)?,
                })
            })
            .map_err(|e| GitError::Introspection {
                context: "query sqlite triggers".to_string(),
                detail: e.to_string(),
            })?;
        for row in iter {
            let tr = row.map_err(|e| GitError::Introspection {
                context: "decode sqlite trigger".to_string(),
                detail: e.to_string(),
            })?;
            ast.triggers.insert(tr.name.to_ascii_lowercase(), tr);
        }
    }

    Ok(ast)
}

fn introspect_sqlite_indexes(conn: &Connection, table: &str) -> GitResult<Vec<IndexDef>> {
    let q_tbl = quote_ident(table);
    let raw_indexes: Vec<(String, bool)> = {
        let mut stmt = conn
            .prepare(&format!("PRAGMA index_list({q_tbl})"))
            .map_err(|e| GitError::Introspection {
                context: format!("PRAGMA index_list({table})"),
                detail: e.to_string(),
            })?;
        let iter = stmt
            .query_map([], |r| {
                let name: String = r.get(1)?;
                let unique: i64 = r.get(2)?;
                let origin: String = r.get(3)?;
                Ok((name, unique != 0, origin))
            })
            .map_err(|e| GitError::Introspection {
                context: format!("query index_list({table})"),
                detail: e.to_string(),
            })?;
        let mut out = Vec::new();
        for item in iter {
            let (name, unique, origin) = item.map_err(|e| GitError::Introspection {
                context: format!("decode index_list({table})"),
                detail: e.to_string(),
            })?;
            // Skip SQLite internal autoindexes generated for PRIMARY KEY / inline UNIQUE.
            if origin == "c" && !name.starts_with("sqlite_autoindex_") {
                out.push((name, unique));
            }
        }
        out
    };

    let mut out = Vec::new();
    for (idx_name, unique) in raw_indexes {
        let q_idx = quote_ident(&idx_name);
        let cols: Vec<String> = {
            let mut stmt = conn
                .prepare(&format!("PRAGMA index_info({q_idx})"))
                .map_err(|e| GitError::Introspection {
                    context: format!("PRAGMA index_info({idx_name})"),
                    detail: e.to_string(),
                })?;
            let iter = stmt.query_map([], |r| r.get::<_, String>(2)).map_err(|e| {
                GitError::Introspection {
                    context: format!("query index_info({idx_name})"),
                    detail: e.to_string(),
                }
            })?;
            iter.collect::<Result<Vec<_>, _>>()
                .map_err(|e| GitError::Introspection {
                    context: format!("decode index_info({idx_name})"),
                    detail: e.to_string(),
                })?
        };
        let def_sql: Option<String> = conn
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = ?1",
                [&idx_name],
                |r| r.get(0),
            )
            .ok()
            .flatten();
        out.push(IndexDef {
            name: idx_name,
            table: table.to_string(),
            columns: cols,
            unique,
            definition_sql: def_sql,
        });
    }
    out.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
    });
    Ok(out)
}

fn introspect_sqlite_fks(conn: &Connection, table: &str) -> GitResult<Vec<ForeignKeyDef>> {
    let q_tbl = quote_ident(table);
    let mut grouped: BTreeMap<i64, ForeignKeyDef> = BTreeMap::new();
    let mut stmt = conn
        .prepare(&format!("PRAGMA foreign_key_list({q_tbl})"))
        .map_err(|e| GitError::Introspection {
            context: format!("PRAGMA foreign_key_list({table})"),
            detail: e.to_string(),
        })?;
    let iter = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(6)?,
            ))
        })
        .map_err(|e| GitError::Introspection {
            context: format!("query foreign_key_list({table})"),
            detail: e.to_string(),
        })?;

    for item in iter {
        let (id, ref_table, from_col, to_col, on_delete) =
            item.map_err(|e| GitError::Introspection {
                context: format!("decode foreign_key_list({table})"),
                detail: e.to_string(),
            })?;
        let entry = grouped.entry(id).or_insert_with(|| ForeignKeyDef {
            name: format!("fk_{table}_{ref_table}_{id}"),
            columns: Vec::new(),
            ref_table: ref_table.clone(),
            ref_columns: Vec::new(),
            on_delete: on_delete.to_ascii_uppercase(),
        });
        entry.columns.push(from_col);
        entry.ref_columns.push(to_col);
    }
    Ok(grouped.into_values().collect())
}

/// Live PostgreSQL catalog introspector backed by `tokio-postgres`.
#[derive(Debug, Clone)]
pub struct PostgresIntrospector {
    uri: String,
    schema: String,
}

impl PostgresIntrospector {
    /// Creates a PostgreSQL introspector targeting `uri` and schema namespace (default `"public"`).
    pub fn new(uri: impl Into<String>, schema: impl Into<String>) -> Self {
        Self {
            uri: uri.into(),
            schema: schema.into(),
        }
    }
}

#[async_trait]
impl SchemaIntrospector for PostgresIntrospector {
    async fn introspect(&self) -> GitResult<SchemaAst> {
        let client =
            crate::pg_conn::connect_postgres(&self.uri, "introspect postgres catalog").await?;
        introspect_postgres_client(&client, &self.schema).await
    }
}

/// Extracts a canonical [`SchemaAst`] (tables, columns, PKs, FKs, indexes with exact columns,
/// views, triggers, RLS policies, and functions) from an already-connected PostgreSQL client.
///
/// # Errors
/// Returns [`GitError::Introspection`] on catalog query failure.
pub async fn introspect_postgres_client(
    client: &tokio_postgres::Client,
    schema: &str,
) -> GitResult<SchemaAst> {
    let mut ast = SchemaAst::empty(EngineKind::Postgres);

    // 1. Tables & columns
    let col_rows = client
        .query(
            "SELECT c.table_name, c.column_name, c.data_type, c.is_nullable, c.column_default,
                        EXISTS (
                            SELECT 1
                            FROM information_schema.table_constraints tc
                            JOIN information_schema.key_column_usage kcu
                              ON tc.constraint_name = kcu.constraint_name
                             AND tc.table_schema = kcu.table_schema
                            WHERE tc.constraint_type = 'PRIMARY KEY'
                              AND tc.table_schema = c.table_schema
                              AND tc.table_name = c.table_name
                              AND kcu.column_name = c.column_name
                        ) AS is_pk
                 FROM information_schema.columns c
                 JOIN information_schema.tables t
                   ON t.table_schema = c.table_schema AND t.table_name = c.table_name
                 WHERE c.table_schema = $1
                   AND t.table_type = 'BASE TABLE'
                   AND c.table_name != '_backwrite_migrations'
                 ORDER BY c.table_name ASC, c.ordinal_position ASC",
            &[&schema],
        )
        .await
        .map_err(|e| GitError::Introspection {
            context: "query pg columns".to_string(),
            detail: e.to_string(),
        })?;

    for row in col_rows {
        let table_name: String = row.get(0);
        let key = format!("{schema}.{table_name}").to_ascii_lowercase();
        let entry = ast.tables.entry(key).or_insert_with(|| TableSchema {
            schema: schema.to_string(),
            name: table_name.clone(),
            columns: Vec::new(),
            indexes: Vec::new(),
            foreign_keys: Vec::new(),
        });
        let nullable_str: String = row.get(3);
        entry.columns.push(ColumnDef {
            name: row.get(1),
            data_type: normalize_sql_type(row.get(2)),
            nullable: nullable_str.eq_ignore_ascii_case("YES"),
            default_expr: row.get(4),
            primary_key: row.get(5),
        });
    }

    // 2. Indexes (with exact ordered columns + full indexdef)
    let idx_rows = client
        .query(
            "SELECT t.relname AS tablename,
                        i.relname AS indexname,
                        ix.indisunique,
                        pg_get_indexdef(ix.indexrelid) AS indexdef,
                        COALESCE(ARRAY(
                            SELECT a.attname
                            FROM unnest(ix.indkey) WITH ORDINALITY AS k(attnum, ord)
                            JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = k.attnum
                            ORDER BY k.ord
                        ), ARRAY[]::text[]) AS cols
                 FROM pg_index ix
                 JOIN pg_class t ON t.oid = ix.indrelid
                 JOIN pg_class i ON i.oid = ix.indexrelid
                 JOIN pg_namespace n ON n.oid = t.relnamespace
                 WHERE n.nspname = $1
                   AND NOT ix.indisprimary
                   AND t.relname != '_backwrite_migrations'
                 ORDER BY t.relname ASC, i.relname ASC",
            &[&schema],
        )
        .await
        .map_err(|e| GitError::Introspection {
            context: "query pg_index".to_string(),
            detail: e.to_string(),
        })?;
    for row in idx_rows {
        let tbl: String = row.get(0);
        let idx_name: String = row.get(1);
        let unique: bool = row.get(2);
        let def: String = row.get(3);
        let cols: Vec<String> = row.get(4);
        let key = format!("{schema}.{tbl}").to_ascii_lowercase();
        if let Some(table) = ast.tables.get_mut(&key) {
            table.indexes.push(IndexDef {
                name: idx_name,
                table: tbl,
                columns: cols,
                unique,
                definition_sql: Some(def),
            });
        }
    }

    // 2b. Foreign Keys (`pg_constraint` contype = 'f')
    let fk_rows = client
            .query(
                "SELECT con.conname,
                        src.relname AS src_table,
                        dst.relname AS ref_table,
                        CASE con.confdeltype
                            WHEN 'a' THEN 'NO ACTION'
                            WHEN 'r' THEN 'RESTRICT'
                            WHEN 'c' THEN 'CASCADE'
                            WHEN 'n' THEN 'SET NULL'
                            WHEN 'd' THEN 'SET DEFAULT'
                            ELSE 'NO ACTION'
                        END AS on_delete,
                        ARRAY(
                            SELECT a.attname
                            FROM unnest(con.conkey) WITH ORDINALITY AS k(attnum, ord)
                            JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.attnum
                            ORDER BY k.ord
                        ) AS local_cols,
                        ARRAY(
                            SELECT a.attname
                            FROM unnest(con.confkey) WITH ORDINALITY AS k(attnum, ord)
                            JOIN pg_attribute a ON a.attrelid = con.confrelid AND a.attnum = k.attnum
                            ORDER BY k.ord
                        ) AS ref_cols
                 FROM pg_constraint con
                 JOIN pg_class src ON src.oid = con.conrelid
                 JOIN pg_class dst ON dst.oid = con.confrelid
                 JOIN pg_namespace n ON n.oid = src.relnamespace
                 WHERE con.contype = 'f'
                   AND n.nspname = $1
                   AND src.relname != '_backwrite_migrations'
                 ORDER BY src.relname ASC, con.conname ASC",
                &[&schema],
            )
            .await
            .map_err(|e| GitError::Introspection {
                context: "query pg foreign keys".to_string(),
                detail: e.to_string(),
            })?;
    for row in fk_rows {
        let conname: String = row.get(0);
        let src_tbl: String = row.get(1);
        let ref_table: String = row.get(2);
        let on_delete: String = row.get(3);
        let columns: Vec<String> = row.get(4);
        let ref_columns: Vec<String> = row.get(5);
        let key = format!("{schema}.{src_tbl}").to_ascii_lowercase();
        if let Some(table) = ast.tables.get_mut(&key) {
            table.foreign_keys.push(ForeignKeyDef {
                name: conname,
                columns,
                ref_table,
                ref_columns,
                on_delete,
            });
        }
    }

    // 3. Views
    let view_rows = client
        .query(
            "SELECT table_name, COALESCE(view_definition, '')
                 FROM information_schema.views
                 WHERE table_schema = $1
                 ORDER BY table_name ASC",
            &[&schema],
        )
        .await
        .map_err(|e| GitError::Introspection {
            context: "query pg views".to_string(),
            detail: e.to_string(),
        })?;
    for row in view_rows {
        let name: String = row.get(0);
        let body: String = row.get(1);
        let key = format!("{schema}.{name}").to_ascii_lowercase();
        ast.views.insert(
            key,
            ViewDef {
                schema: schema.to_string(),
                name: name.clone(),
                definition_sql: format!("CREATE VIEW {} AS {body}", quote_ident(&name)),
            },
        );
    }

    // 3b. Triggers (`pg_trigger`, excluding internal constraint triggers)
    let trig_rows = client
        .query(
            "SELECT tg.tgname, c.relname, pg_get_triggerdef(tg.oid)
                 FROM pg_trigger tg
                 JOIN pg_class c ON c.oid = tg.tgrelid
                 JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE NOT tg.tgisinternal
                   AND n.nspname = $1
                   AND c.relname != '_backwrite_migrations'
                 ORDER BY c.relname ASC, tg.tgname ASC",
            &[&schema],
        )
        .await
        .map_err(|e| GitError::Introspection {
            context: "query pg triggers".to_string(),
            detail: e.to_string(),
        })?;
    for row in trig_rows {
        let name: String = row.get(0);
        let table: String = row.get(1);
        let def: String = row.get(2);
        let key = format!("{table}.{name}").to_ascii_lowercase();
        ast.triggers.insert(
            key,
            TriggerDef {
                name,
                table,
                definition_sql: def,
            },
        );
    }

    // 4. RLS policies
    let rls_rows = client
        .query(
            "SELECT tablename, policyname, cmd, qual, with_check
                 FROM pg_policies
                 WHERE schemaname = $1
                 ORDER BY tablename ASC, policyname ASC",
            &[&schema],
        )
        .await
        .map_err(|e| GitError::Introspection {
            context: "query pg_policies".to_string(),
            detail: e.to_string(),
        })?;
    for row in rls_rows {
        let table: String = row.get(0);
        let name: String = row.get(1);
        let key = format!("{table}.{name}").to_ascii_lowercase();
        ast.rls_policies.insert(
            key,
            RlsPolicyDef {
                name,
                table,
                command: row.get(2),
                using_expr: row.get(3),
                with_check_expr: row.get(4),
            },
        );
    }

    // 5. Functions
    let fn_rows = client
        .query(
            "SELECT p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')' AS sig,
                        pg_get_functiondef(p.oid) AS def
                 FROM pg_proc p
                 JOIN pg_namespace n ON n.oid = p.pronamespace
                 WHERE n.nspname = $1 AND p.prokind = 'f'
                 ORDER BY sig ASC",
            &[&schema],
        )
        .await
        .map_err(|e| GitError::Introspection {
            context: "query pg_proc".to_string(),
            detail: e.to_string(),
        })?;
    for row in fn_rows {
        let sig: String = row.get(0);
        let def: String = row.get(1);
        let key = format!("{schema}.{sig}").to_ascii_lowercase();
        ast.functions.insert(
            key,
            FunctionDef {
                schema: schema.to_string(),
                signature: sig,
                definition_sql: def,
            },
        );
    }

    Ok(ast)
}

/// Default deterministic DDL diff engine synthesizing ordered forward and rollback SQL.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultDiffEngine;

impl DiffEngine for DefaultDiffEngine {
    fn diff_schemas(&self, base: &SchemaAst, target: &SchemaAst) -> GitResult<SchemaDiff> {
        let base_hash = compute_schema_hash(base);
        let target_hash = compute_schema_hash(target);

        let mut forward = Vec::new();
        let mut rollback_rev = Vec::new();
        let mut irreversible = Vec::new();
        let mut touched_columns = Vec::new();
        let mut hunks = Vec::new();

        // 1. Added tables in topological FK dependency order (parents before children)
        let added_tables: Vec<&TableSchema> = target
            .tables
            .iter()
            .filter(|(k, _)| !base.tables.contains_key(*k))
            .map(|(_, tbl)| tbl)
            .collect();
        for tbl in sort_tables_topologically(&added_tables) {
            let create_sql = render_create_table(tbl);
            let drop_sql = format!("DROP TABLE IF EXISTS {};", quote_ident(&tbl.name));
            for col in &tbl.columns {
                touched_columns.push((tbl.name.clone(), col.name.clone()));
            }
            hunks.push(DiffHunk {
                object: format!("table:{}", tbl.name),
                header: format!("CREATE TABLE {}", tbl.name),
                irreversible: false,
                lines: create_sql
                    .lines()
                    .map(|l| HunkLine {
                        kind: HunkLineKind::Added,
                        text: l.to_string(),
                    })
                    .collect(),
            });
            forward.push(create_sql);
            rollback_rev.push(drop_sql);

            for idx in &tbl.indexes {
                let c_idx = render_create_index(idx);
                let d_idx = format!("DROP INDEX IF EXISTS {};", quote_ident(&idx.name));
                hunks.push(DiffHunk {
                    object: format!("index:{}", idx.name),
                    header: format!("CREATE INDEX {}", idx.name),
                    irreversible: false,
                    lines: vec![HunkLine {
                        kind: HunkLineKind::Added,
                        text: c_idx.clone(),
                    }],
                });
                forward.push(c_idx);
                rollback_rev.push(d_idx);
            }
        }

        // 2. Modified tables (added/dropped/altered columns & indexes)
        for (key, target_tbl) in &target.tables {
            let Some(base_tbl) = base.tables.get(key) else {
                continue;
            };
            let base_cols: BTreeMap<String, &ColumnDef> = base_tbl
                .columns
                .iter()
                .map(|c| (c.name.to_ascii_lowercase(), c))
                .collect();
            let target_cols: BTreeMap<String, &ColumnDef> = target_tbl
                .columns
                .iter()
                .map(|c| (c.name.to_ascii_lowercase(), c))
                .collect();

            // Added columns
            for col in &target_tbl.columns {
                let ck = col.name.to_ascii_lowercase();
                if !base_cols.contains_key(&ck) {
                    let add_sql = format!(
                        "ALTER TABLE {} ADD COLUMN {};",
                        quote_ident(&target_tbl.name),
                        render_column_def(col, false)
                    );
                    let drop_sql = format!(
                        "ALTER TABLE {} DROP COLUMN {};",
                        quote_ident(&target_tbl.name),
                        quote_ident(&col.name)
                    );
                    touched_columns.push((target_tbl.name.clone(), col.name.clone()));
                    hunks.push(DiffHunk {
                        object: format!("table:{}.{}", target_tbl.name, col.name),
                        header: format!("ADD COLUMN {}.{}", target_tbl.name, col.name),
                        irreversible: false,
                        lines: vec![HunkLine {
                            kind: HunkLineKind::Added,
                            text: add_sql.clone(),
                        }],
                    });
                    forward.push(add_sql);
                    rollback_rev.push(drop_sql);
                }
            }

            // Altered columns
            for col in &target_tbl.columns {
                let ck = col.name.to_ascii_lowercase();
                let Some(old_col) = base_cols.get(&ck) else {
                    continue;
                };
                if normalize_sql_type(&old_col.data_type) != normalize_sql_type(&col.data_type)
                    || old_col.nullable != col.nullable
                    || old_col.default_expr != col.default_expr
                {
                    let mut lines = Vec::new();
                    let old_desc = render_column_def(old_col, false);
                    let new_desc = render_column_def(col, false);
                    lines.push(HunkLine {
                        kind: HunkLineKind::Removed,
                        text: old_desc,
                    });
                    lines.push(HunkLine {
                        kind: HunkLineKind::Added,
                        text: new_desc,
                    });
                    touched_columns.push((target_tbl.name.clone(), col.name.clone()));

                    let type_changed = normalize_sql_type(&old_col.data_type)
                        != normalize_sql_type(&col.data_type);
                    let mut op_irreversible = false;

                    if matches!(target.engine, EngineKind::Sqlite) {
                        // SQLite does not support `ALTER TABLE ... ALTER COLUMN ...`; flag as
                        // requiring explicit 12-step table-rebuild migration SQL rather than
                        // emitting invalid PostgreSQL syntax.
                        op_irreversible = true;
                        irreversible.push(format!(
                            "SQLITE ALTER COLUMN {}.{} (requires explicit table-rebuild SQL)",
                            target_tbl.name, col.name
                        ));
                    } else {
                        if type_changed {
                            let fwd = format!(
                                "ALTER TABLE {} ALTER COLUMN {} TYPE {};",
                                quote_ident(&target_tbl.name),
                                quote_ident(&col.name),
                                col.data_type
                            );
                            forward.push(fwd);
                            if is_narrowing_type_change(&old_col.data_type, &col.data_type) {
                                op_irreversible = true;
                                irreversible.push(format!(
                                    "ALTER COLUMN TYPE {}.{} ({} -> {})",
                                    target_tbl.name, col.name, old_col.data_type, col.data_type
                                ));
                            } else {
                                rollback_rev.push(format!(
                                    "ALTER TABLE {} ALTER COLUMN {} TYPE {};",
                                    quote_ident(&target_tbl.name),
                                    quote_ident(&col.name),
                                    old_col.data_type
                                ));
                            }
                        }
                        if old_col.nullable != col.nullable {
                            if col.nullable {
                                forward.push(format!(
                                    "ALTER TABLE {} ALTER COLUMN {} DROP NOT NULL;",
                                    quote_ident(&target_tbl.name),
                                    quote_ident(&col.name)
                                ));
                                rollback_rev.push(format!(
                                    "ALTER TABLE {} ALTER COLUMN {} SET NOT NULL;",
                                    quote_ident(&target_tbl.name),
                                    quote_ident(&col.name)
                                ));
                            } else {
                                forward.push(format!(
                                    "ALTER TABLE {} ALTER COLUMN {} SET NOT NULL;",
                                    quote_ident(&target_tbl.name),
                                    quote_ident(&col.name)
                                ));
                                rollback_rev.push(format!(
                                    "ALTER TABLE {} ALTER COLUMN {} DROP NOT NULL;",
                                    quote_ident(&target_tbl.name),
                                    quote_ident(&col.name)
                                ));
                            }
                        }
                        if old_col.default_expr != col.default_expr {
                            match &col.default_expr {
                                Some(d) => forward.push(format!(
                                    "ALTER TABLE {} ALTER COLUMN {} SET DEFAULT {d};",
                                    quote_ident(&target_tbl.name),
                                    quote_ident(&col.name)
                                )),
                                None => forward.push(format!(
                                    "ALTER TABLE {} ALTER COLUMN {} DROP DEFAULT;",
                                    quote_ident(&target_tbl.name),
                                    quote_ident(&col.name)
                                )),
                            }
                            match &old_col.default_expr {
                                Some(d) => rollback_rev.push(format!(
                                    "ALTER TABLE {} ALTER COLUMN {} SET DEFAULT {d};",
                                    quote_ident(&target_tbl.name),
                                    quote_ident(&col.name)
                                )),
                                None => rollback_rev.push(format!(
                                    "ALTER TABLE {} ALTER COLUMN {} DROP DEFAULT;",
                                    quote_ident(&target_tbl.name),
                                    quote_ident(&col.name)
                                )),
                            }
                        }
                    }
                    hunks.push(DiffHunk {
                        object: format!("table:{}.{}", target_tbl.name, col.name),
                        header: format!("ALTER COLUMN {}.{}", target_tbl.name, col.name),
                        irreversible: op_irreversible,
                        lines,
                    });
                }
            }

            // Dropped columns (IRREVERSIBLE!)
            for old_col in &base_tbl.columns {
                let ck = old_col.name.to_ascii_lowercase();
                if !target_cols.contains_key(&ck) {
                    let drop_sql = format!(
                        "ALTER TABLE {} DROP COLUMN {};",
                        quote_ident(&target_tbl.name),
                        quote_ident(&old_col.name)
                    );
                    irreversible.push(format!("DROP COLUMN {}.{}", target_tbl.name, old_col.name));
                    hunks.push(DiffHunk {
                        object: format!("table:{}.{}", target_tbl.name, old_col.name),
                        header: format!(
                            "DROP COLUMN {}.{} [IRREVERSIBLE]",
                            target_tbl.name, old_col.name
                        ),
                        irreversible: true,
                        lines: vec![HunkLine {
                            kind: HunkLineKind::Removed,
                            text: drop_sql.clone(),
                        }],
                    });
                    forward.push(drop_sql);
                }
            }

            // Added / dropped indexes
            let base_idxs: BTreeMap<String, &IndexDef> = base_tbl
                .indexes
                .iter()
                .map(|i| (i.name.to_ascii_lowercase(), i))
                .collect();
            let target_idxs: BTreeMap<String, &IndexDef> = target_tbl
                .indexes
                .iter()
                .map(|i| (i.name.to_ascii_lowercase(), i))
                .collect();

            for idx in &target_tbl.indexes {
                let ik = idx.name.to_ascii_lowercase();
                match base_idxs.get(&ik) {
                    None => {
                        let c_idx = render_create_index(idx);
                        let d_idx = format!("DROP INDEX IF EXISTS {};", quote_ident(&idx.name));
                        hunks.push(DiffHunk {
                            object: format!("index:{}", idx.name),
                            header: format!("CREATE INDEX {}", idx.name),
                            irreversible: false,
                            lines: vec![HunkLine {
                                kind: HunkLineKind::Added,
                                text: c_idx.clone(),
                            }],
                        });
                        forward.push(c_idx);
                        rollback_rev.push(d_idx);
                    }
                    Some(old_idx) if !indexes_equivalent(old_idx, idx) => {
                        let drop_sql = format!("DROP INDEX IF EXISTS {};", quote_ident(&idx.name));
                        let new_sql = render_create_index(idx);
                        let old_sql = render_create_index(old_idx);
                        hunks.push(DiffHunk {
                            object: format!("index:{}", idx.name),
                            header: format!("RECREATE INDEX {}", idx.name),
                            irreversible: false,
                            lines: vec![
                                HunkLine {
                                    kind: HunkLineKind::Removed,
                                    text: old_sql.clone(),
                                },
                                HunkLine {
                                    kind: HunkLineKind::Added,
                                    text: new_sql.clone(),
                                },
                            ],
                        });
                        forward.push(drop_sql.clone());
                        forward.push(new_sql);
                        rollback_rev.push(old_sql);
                        rollback_rev.push(drop_sql);
                    }
                    Some(_) => {}
                }
            }
            for old_idx in &base_tbl.indexes {
                if !target_idxs.contains_key(&old_idx.name.to_ascii_lowercase()) {
                    let d_idx = format!("DROP INDEX IF EXISTS {};", quote_ident(&old_idx.name));
                    let c_idx = render_create_index(old_idx);
                    hunks.push(DiffHunk {
                        object: format!("index:{}", old_idx.name),
                        header: format!("DROP INDEX {}", old_idx.name),
                        irreversible: false,
                        lines: vec![HunkLine {
                            kind: HunkLineKind::Removed,
                            text: d_idx.clone(),
                        }],
                    });
                    forward.push(d_idx);
                    rollback_rev.push(c_idx);
                }
            }

            // Added / modified / dropped foreign keys on existing tables
            let base_fks: BTreeMap<String, &ForeignKeyDef> = base_tbl
                .foreign_keys
                .iter()
                .map(|fk| (fk.name.to_ascii_lowercase(), fk))
                .collect();
            let target_fks: BTreeMap<String, &ForeignKeyDef> = target_tbl
                .foreign_keys
                .iter()
                .map(|fk| (fk.name.to_ascii_lowercase(), fk))
                .collect();

            for fk in &target_tbl.foreign_keys {
                let fk_key = fk.name.to_ascii_lowercase();
                let changed = base_fks.get(&fk_key).is_none_or(|old| *old != fk);
                if !changed {
                    continue;
                }
                if matches!(target.engine, EngineKind::Sqlite) {
                    irreversible.push(format!(
                        "SQLITE ALTER FK {}.{} (requires explicit table-rebuild SQL)",
                        target_tbl.name, fk.name
                    ));
                    hunks.push(DiffHunk {
                        object: format!("fk:{}.{}", target_tbl.name, fk.name),
                        header: format!(
                            "ALTER FK {}.{} [REQUIRES REBUILD]",
                            target_tbl.name, fk.name
                        ),
                        irreversible: true,
                        lines: vec![HunkLine {
                            kind: HunkLineKind::Added,
                            text: render_add_fk_pg(&target_tbl.name, fk),
                        }],
                    });
                    continue;
                }
                if base_fks.contains_key(&fk_key) {
                    forward.push(format!(
                        "ALTER TABLE {} DROP CONSTRAINT IF EXISTS {};",
                        quote_ident(&target_tbl.name),
                        quote_ident(&fk.name)
                    ));
                }
                // Safe non-blocking two-step PostgreSQL FK addition (`NOT VALID` + `VALIDATE`).
                let add_sql = render_add_fk_pg(&target_tbl.name, fk);
                let val_sql = format!(
                    "ALTER TABLE {} VALIDATE CONSTRAINT {};",
                    quote_ident(&target_tbl.name),
                    quote_ident(&fk.name)
                );
                hunks.push(DiffHunk {
                    object: format!("fk:{}.{}", target_tbl.name, fk.name),
                    header: format!("ADD FOREIGN KEY {}.{}", target_tbl.name, fk.name),
                    irreversible: false,
                    lines: vec![
                        HunkLine {
                            kind: HunkLineKind::Added,
                            text: add_sql.clone(),
                        },
                        HunkLine {
                            kind: HunkLineKind::Added,
                            text: val_sql.clone(),
                        },
                    ],
                });
                forward.push(add_sql);
                forward.push(val_sql);
                if let Some(old_fk) = base_fks.get(&fk_key) {
                    rollback_rev.push(format!(
                        "ALTER TABLE {} VALIDATE CONSTRAINT {};",
                        quote_ident(&target_tbl.name),
                        quote_ident(&old_fk.name)
                    ));
                    rollback_rev.push(render_add_fk_pg(&target_tbl.name, old_fk));
                }
                rollback_rev.push(format!(
                    "ALTER TABLE {} DROP CONSTRAINT IF EXISTS {};",
                    quote_ident(&target_tbl.name),
                    quote_ident(&fk.name)
                ));
            }
            for old_fk in &base_tbl.foreign_keys {
                if !target_fks.contains_key(&old_fk.name.to_ascii_lowercase()) {
                    if matches!(target.engine, EngineKind::Sqlite) {
                        irreversible.push(format!(
                            "SQLITE DROP FK {}.{} (requires explicit table-rebuild SQL)",
                            target_tbl.name, old_fk.name
                        ));
                        continue;
                    }
                    let drop_sql = format!(
                        "ALTER TABLE {} DROP CONSTRAINT IF EXISTS {};",
                        quote_ident(&target_tbl.name),
                        quote_ident(&old_fk.name)
                    );
                    hunks.push(DiffHunk {
                        object: format!("fk:{}.{}", target_tbl.name, old_fk.name),
                        header: format!("DROP FOREIGN KEY {}.{}", target_tbl.name, old_fk.name),
                        irreversible: false,
                        lines: vec![HunkLine {
                            kind: HunkLineKind::Removed,
                            text: drop_sql.clone(),
                        }],
                    });
                    forward.push(drop_sql);
                    rollback_rev.push(format!(
                        "ALTER TABLE {} VALIDATE CONSTRAINT {};",
                        quote_ident(&target_tbl.name),
                        quote_ident(&old_fk.name)
                    ));
                    rollback_rev.push(render_add_fk_pg(&target_tbl.name, old_fk));
                }
            }
        }

        // 3. Dropped tables in reverse topological FK order (children before parents, IRREVERSIBLE!)
        let dropped_tables: Vec<&TableSchema> = base
            .tables
            .iter()
            .filter(|(k, _)| !target.tables.contains_key(*k))
            .map(|(_, tbl)| tbl)
            .collect();
        let mut drop_order = sort_tables_topologically(&dropped_tables);
        drop_order.reverse();
        for old_tbl in drop_order {
            let drop_sql = format!("DROP TABLE {};", quote_ident(&old_tbl.name));
            irreversible.push(format!("DROP TABLE {}", old_tbl.name));
            hunks.push(DiffHunk {
                object: format!("table:{}", old_tbl.name),
                header: format!("DROP TABLE {} [IRREVERSIBLE]", old_tbl.name),
                irreversible: true,
                lines: vec![HunkLine {
                    kind: HunkLineKind::Removed,
                    text: drop_sql.clone(),
                }],
            });
            forward.push(drop_sql);
        }

        // 4. Views (drop-before-recreate on modifications)
        for (key, v) in &target.views {
            if base.views.get(key) != Some(v) {
                let create_sql = ensure_semicolon(&v.definition_sql);
                let drop_sql = format!("DROP VIEW IF EXISTS {};", quote_ident(&v.name));
                let mut lines = Vec::new();
                if let Some(prev) = base.views.get(key) {
                    lines.push(HunkLine {
                        kind: HunkLineKind::Removed,
                        text: ensure_semicolon(&prev.definition_sql),
                    });
                    forward.push(drop_sql.clone());
                    rollback_rev.push(ensure_semicolon(&prev.definition_sql));
                    rollback_rev.push(drop_sql);
                } else {
                    rollback_rev.push(drop_sql);
                }
                lines.push(HunkLine {
                    kind: HunkLineKind::Added,
                    text: create_sql.clone(),
                });
                hunks.push(DiffHunk {
                    object: format!("view:{}", v.name),
                    header: format!("CREATE/REPLACE VIEW {}", v.name),
                    irreversible: false,
                    lines,
                });
                forward.push(create_sql);
            }
        }
        for (key, old_v) in &base.views {
            if !target.views.contains_key(key) {
                let drop_sql = format!("DROP VIEW IF EXISTS {};", quote_ident(&old_v.name));
                let create_sql = ensure_semicolon(&old_v.definition_sql);
                hunks.push(DiffHunk {
                    object: format!("view:{}", old_v.name),
                    header: format!("DROP VIEW {}", old_v.name),
                    irreversible: false,
                    lines: vec![HunkLine {
                        kind: HunkLineKind::Removed,
                        text: drop_sql.clone(),
                    }],
                });
                forward.push(drop_sql);
                rollback_rev.push(create_sql);
            }
        }

        // 5. Triggers (drop-before-recreate on modifications + restore old definition on rollback)
        for (key, tr) in &target.triggers {
            if base.triggers.get(key) != Some(tr) {
                let create_sql = ensure_semicolon(&tr.definition_sql);
                let drop_sql = render_drop_trigger(target.engine, tr);
                let mut lines = Vec::new();
                if let Some(prev) = base.triggers.get(key) {
                    lines.push(HunkLine {
                        kind: HunkLineKind::Removed,
                        text: ensure_semicolon(&prev.definition_sql),
                    });
                    forward.push(drop_sql.clone());
                    rollback_rev.push(ensure_semicolon(&prev.definition_sql));
                    rollback_rev.push(drop_sql);
                } else {
                    rollback_rev.push(drop_sql);
                }
                lines.push(HunkLine {
                    kind: HunkLineKind::Added,
                    text: create_sql.clone(),
                });
                hunks.push(DiffHunk {
                    object: format!("trigger:{}", tr.name),
                    header: format!("CREATE TRIGGER {}", tr.name),
                    irreversible: false,
                    lines,
                });
                forward.push(create_sql);
            }
        }
        for (key, old_tr) in &base.triggers {
            if !target.triggers.contains_key(key) {
                let drop_sql = render_drop_trigger(base.engine, old_tr);
                let create_sql = ensure_semicolon(&old_tr.definition_sql);
                hunks.push(DiffHunk {
                    object: format!("trigger:{}", old_tr.name),
                    header: format!("DROP TRIGGER {}", old_tr.name),
                    irreversible: false,
                    lines: vec![HunkLine {
                        kind: HunkLineKind::Removed,
                        text: drop_sql.clone(),
                    }],
                });
                forward.push(drop_sql);
                rollback_rev.push(create_sql);
            }
        }

        // 6. RLS Policies (drop-before-recreate on modifications + restore previous policy on rollback)
        for (key, pol) in &target.rls_policies {
            if base.rls_policies.get(key) != Some(pol) {
                let create_sql = render_create_policy(pol);
                let drop_sql = format!(
                    "DROP POLICY IF EXISTS {} ON {};",
                    quote_ident(&pol.name),
                    quote_ident(&pol.table)
                );
                let mut lines = Vec::new();
                if let Some(prev) = base.rls_policies.get(key) {
                    lines.push(HunkLine {
                        kind: HunkLineKind::Removed,
                        text: render_create_policy(prev),
                    });
                    forward.push(drop_sql.clone());
                    rollback_rev.push(render_create_policy(prev));
                    rollback_rev.push(drop_sql);
                } else {
                    rollback_rev.push(drop_sql);
                }
                lines.push(HunkLine {
                    kind: HunkLineKind::Added,
                    text: create_sql.clone(),
                });
                hunks.push(DiffHunk {
                    object: format!("policy:{}.{}", pol.table, pol.name),
                    header: format!("CREATE POLICY {} ON {}", pol.name, pol.table),
                    irreversible: false,
                    lines,
                });
                forward.push(create_sql);
            }
        }
        for (key, old_pol) in &base.rls_policies {
            if !target.rls_policies.contains_key(key) {
                let drop_sql = format!(
                    "DROP POLICY IF EXISTS {} ON {};",
                    quote_ident(&old_pol.name),
                    quote_ident(&old_pol.table)
                );
                let create_sql = render_create_policy(old_pol);
                hunks.push(DiffHunk {
                    object: format!("policy:{}.{}", old_pol.table, old_pol.name),
                    header: format!("DROP POLICY {} ON {}", old_pol.name, old_pol.table),
                    irreversible: false,
                    lines: vec![HunkLine {
                        kind: HunkLineKind::Removed,
                        text: drop_sql.clone(),
                    }],
                });
                forward.push(drop_sql);
                rollback_rev.push(create_sql);
            }
        }

        // 7. Functions (added, modified, dropped with full rollback restoration)
        for (key, func) in &target.functions {
            if base.functions.get(key) != Some(func) {
                let create_sql = ensure_semicolon(&func.definition_sql);
                let drop_sql = format!("DROP FUNCTION IF EXISTS {};", func.signature);
                let mut lines = Vec::new();
                if let Some(prev) = base.functions.get(key) {
                    lines.push(HunkLine {
                        kind: HunkLineKind::Removed,
                        text: ensure_semicolon(&prev.definition_sql),
                    });
                    rollback_rev.push(ensure_semicolon(&prev.definition_sql));
                } else {
                    rollback_rev.push(drop_sql);
                }
                lines.push(HunkLine {
                    kind: HunkLineKind::Added,
                    text: create_sql.clone(),
                });
                hunks.push(DiffHunk {
                    object: format!("function:{}", func.signature),
                    header: format!("CREATE/REPLACE FUNCTION {}", func.signature),
                    irreversible: false,
                    lines,
                });
                forward.push(create_sql);
            }
        }
        for (key, old_func) in &base.functions {
            if !target.functions.contains_key(key) {
                let drop_sql = format!("DROP FUNCTION IF EXISTS {};", old_func.signature);
                let create_sql = ensure_semicolon(&old_func.definition_sql);
                hunks.push(DiffHunk {
                    object: format!("function:{}", old_func.signature),
                    header: format!("DROP FUNCTION {}", old_func.signature),
                    irreversible: false,
                    lines: vec![HunkLine {
                        kind: HunkLineKind::Removed,
                        text: drop_sql.clone(),
                    }],
                });
                forward.push(drop_sql);
                rollback_rev.push(create_sql);
            }
        }

        // Reverse rollback statements so teardown occurs in exact inverse dependency order.
        rollback_rev.reverse();

        Ok(SchemaDiff {
            base_schema_hash: base_hash,
            target_schema_hash: target_hash,
            forward_statements: forward,
            rollback_statements: rollback_rev,
            irreversible_operations: irreversible,
            touched_columns,
            hunks,
        })
    }
}

/// Diffs rows of one explicitly allowlisted reference/seed SQLite table (`plans`, `roles`,
/// `feature_flags`, etc.), generating PK-keyed `INSERT`/`UPDATE`/`DELETE` forward and rollback SQL.
///
/// Strictly blocks any table not in `cfg.seed_table_allowlist`, any known user/PII table
/// (`customers`, `orders`, `users`, etc.), any table with sensitive PII columns, or tables
/// exceeding `cfg.max_seed_rows`.
///
/// # Errors
/// Returns [`GitError::SeedTableBlocked`] or [`GitError::Introspection`] on violation.
pub fn diff_sqlite_seed_table(
    base_db: &Path,
    branch_db: &Path,
    table: &str,
    cfg: &ChangesConfig,
) -> GitResult<SeedTableDiff> {
    let table_trimmed = table.trim();
    if table_trimmed.is_empty() {
        return Err(GitError::SeedTableBlocked {
            table: table.to_string(),
            reason: "table name cannot be empty".to_string(),
        });
    }
    if is_blocked_user_table(table_trimmed) {
        return Err(GitError::SeedTableBlocked {
            table: table_trimmed.to_string(),
            reason: "user/transactional tables are blocked from seed-data capture to prevent PII leaks and bloat".to_string(),
        });
    }
    let allowlisted = cfg
        .seed_table_allowlist
        .iter()
        .any(|t| t.trim().eq_ignore_ascii_case(table_trimmed));
    if !allowlisted {
        return Err(GitError::SeedTableBlocked {
            table: table_trimmed.to_string(),
            reason: "table is not listed in changes.seed_table_allowlist".to_string(),
        });
    }

    let base_conn = Connection::open_with_flags(base_db, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| GitError::Introspection {
            context: format!("open base sqlite {}", base_db.display()),
            detail: e.to_string(),
        })?;
    let branch_conn = Connection::open_with_flags(branch_db, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| GitError::Introspection {
            context: format!("open branch sqlite {}", branch_db.display()),
            detail: e.to_string(),
        })?;

    let branch_ast = introspect_sqlite_conn(&branch_conn)?;
    let Some(tbl_schema) = branch_ast.tables.get(&table_trimmed.to_ascii_lowercase()) else {
        return Err(GitError::NotFound {
            kind: "table",
            id: table_trimmed.to_string(),
        });
    };

    for col in &tbl_schema.columns {
        if is_sensitive_column_name(&col.name) {
            return Err(GitError::SeedTableBlocked {
                table: table_trimmed.to_string(),
                reason: format!(
                    "table contains sensitive PII column '{}' and cannot be captured as seed data",
                    col.name
                ),
            });
        }
    }

    let pk_col = tbl_schema
        .columns
        .iter()
        .find(|c| c.primary_key)
        .map(|c| c.name.clone())
        .ok_or_else(|| GitError::SeedTableBlocked {
            table: table_trimmed.to_string(),
            reason: "seed table must declare an explicit PRIMARY KEY for deterministic row diffing"
                .to_string(),
        })?;

    let col_names: Vec<String> = tbl_schema.columns.iter().map(|c| c.name.clone()).collect();
    let base_rows = read_sqlite_rows(
        &base_conn,
        &tbl_schema.name,
        &col_names,
        &pk_col,
        cfg.max_seed_rows,
    )?;
    let branch_rows = read_sqlite_rows(
        &branch_conn,
        &tbl_schema.name,
        &col_names,
        &pk_col,
        cfg.max_seed_rows,
    )?;

    let mut all_pks: BTreeSet<String> = BTreeSet::new();
    all_pks.extend(base_rows.keys().cloned());
    all_pks.extend(branch_rows.keys().cloned());

    let mut deltas = Vec::new();
    let mut lines = Vec::new();
    let q_tbl = quote_ident(&tbl_schema.name);
    let q_pk = quote_ident(&pk_col);
    let cols_sql = col_names
        .iter()
        .map(|c| quote_ident(c))
        .collect::<Vec<_>>()
        .join(", ");

    for pk in all_pks {
        match (base_rows.get(&pk), branch_rows.get(&pk)) {
            (None, Some(new_row)) => {
                let vals = new_row.join(", ");
                let fwd = format!("INSERT INTO {q_tbl} ({cols_sql}) VALUES ({vals});");
                let rb = format!("DELETE FROM {q_tbl} WHERE {q_pk} = {pk};");
                lines.push(HunkLine {
                    kind: HunkLineKind::Added,
                    text: fwd.clone(),
                });
                deltas.push(SeedRowDelta {
                    primary_key: pk,
                    forward_sql: fwd,
                    rollback_sql: rb,
                });
            }
            (Some(old_row), None) => {
                let vals = old_row.join(", ");
                let fwd = format!("DELETE FROM {q_tbl} WHERE {q_pk} = {pk};");
                let rb = format!("INSERT INTO {q_tbl} ({cols_sql}) VALUES ({vals});");
                lines.push(HunkLine {
                    kind: HunkLineKind::Removed,
                    text: fwd.clone(),
                });
                deltas.push(SeedRowDelta {
                    primary_key: pk,
                    forward_sql: fwd,
                    rollback_sql: rb,
                });
            }
            (Some(old_row), Some(new_row)) if old_row != new_row => {
                let set_fwd = col_names
                    .iter()
                    .zip(new_row.iter())
                    .filter(|(c, _)| *c != &pk_col)
                    .map(|(c, v)| format!("{} = {v}", quote_ident(c)))
                    .collect::<Vec<_>>()
                    .join(", ");
                let set_rb = col_names
                    .iter()
                    .zip(old_row.iter())
                    .filter(|(c, _)| *c != &pk_col)
                    .map(|(c, v)| format!("{} = {v}", quote_ident(c)))
                    .collect::<Vec<_>>()
                    .join(", ");
                let fwd = format!("UPDATE {q_tbl} SET {set_fwd} WHERE {q_pk} = {pk};");
                let rb = format!("UPDATE {q_tbl} SET {set_rb} WHERE {q_pk} = {pk};");
                lines.push(HunkLine {
                    kind: HunkLineKind::Removed,
                    text: format!("-- before pk={pk}: ({})", old_row.join(", ")),
                });
                lines.push(HunkLine {
                    kind: HunkLineKind::Added,
                    text: fwd.clone(),
                });
                deltas.push(SeedRowDelta {
                    primary_key: pk,
                    forward_sql: fwd,
                    rollback_sql: rb,
                });
            }
            _ => {}
        }
    }

    Ok(SeedTableDiff {
        table: tbl_schema.name.clone(),
        hunk: DiffHunk {
            object: format!("seed:{}", tbl_schema.name),
            header: format!(
                "SEED DATA {} ({} row deltas)",
                tbl_schema.name,
                deltas.len()
            ),
            irreversible: false,
            lines,
        },
        deltas,
    })
}

fn read_sqlite_rows(
    conn: &Connection,
    table: &str,
    columns: &[String],
    pk_col: &str,
    max_rows: usize,
) -> GitResult<BTreeMap<String, Vec<String>>> {
    let exists: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND LOWER(name) = LOWER(?1)",
            [table],
            |r| r.get(0),
        )
        .map_err(|e| GitError::Introspection {
            context: format!("check seed table {table}"),
            detail: e.to_string(),
        })?;
    if exists == 0 {
        return Ok(BTreeMap::new());
    }

    let pk_idx =
        columns
            .iter()
            .position(|c| c == pk_col)
            .ok_or_else(|| GitError::SeedTableBlocked {
                table: table.to_string(),
                reason: format!("primary key column '{pk_col}' missing"),
            })?;

    let cols_sql = columns
        .iter()
        .map(|c| quote_ident(c))
        .collect::<Vec<_>>()
        .join(", ");
    let q_tbl = quote_ident(table);
    let q_pk = quote_ident(pk_col);
    let limit = max_rows.saturating_add(1);
    let sql = format!("SELECT {cols_sql} FROM {q_tbl} ORDER BY {q_pk} ASC LIMIT {limit}");

    let mut stmt = conn.prepare(&sql).map_err(|e| GitError::Introspection {
        context: format!("prepare seed scan {table}"),
        detail: e.to_string(),
    })?;
    let col_count = columns.len();
    let mut out = BTreeMap::new();
    let iter = stmt
        .query_map([], |row| {
            let mut vals = Vec::with_capacity(col_count);
            for idx in 0..col_count {
                vals.push(sqlite_value_to_sql_literal(row.get_ref(idx)?));
            }
            Ok(vals)
        })
        .map_err(|e| GitError::Introspection {
            context: format!("query seed table {table}"),
            detail: e.to_string(),
        })?;

    for item in iter {
        let row_vals = item.map_err(|e| GitError::Introspection {
            context: format!("decode seed row {table}"),
            detail: e.to_string(),
        })?;
        if out.len() >= max_rows {
            return Err(GitError::SeedTableBlocked {
                table: table.to_string(),
                reason: format!(
                    "table exceeds changes.max_seed_rows ({max_rows}); only small reference tables may be captured"
                ),
            });
        }
        let pk_val = row_vals.get(pk_idx).cloned().unwrap_or_default();
        out.insert(pk_val, row_vals);
    }
    Ok(out)
}

fn sqlite_value_to_sql_literal(val: rusqlite::types::ValueRef<'_>) -> String {
    match val {
        rusqlite::types::ValueRef::Null => "NULL".to_string(),
        rusqlite::types::ValueRef::Integer(i) => i.to_string(),
        rusqlite::types::ValueRef::Real(f) => format!("{f}"),
        rusqlite::types::ValueRef::Text(bytes) => {
            let s = String::from_utf8_lossy(bytes);
            format!("'{}'", s.replace('\'', "''"))
        }
        rusqlite::types::ValueRef::Blob(bytes) => format!("X'{}'", hex::encode(bytes)),
    }
}

/// Formats a [`SchemaDiff`] into a green/red unified diff string for CLI display.
pub fn format_unified_ansi(diff: &SchemaDiff, color: bool) -> String {
    if diff.hunks.is_empty() {
        return "No schema differences.".to_string();
    }
    let (green, red, cyan, reset) = if color {
        ("\x1b[32m", "\x1b[31m", "\x1b[36m", "\x1b[0m")
    } else {
        ("", "", "", "")
    };
    let mut out = String::new();
    out.push_str(&format!(
        "{cyan}--- base ({})\n+++ target ({}){reset}\n",
        &diff.base_schema_hash[..12.min(diff.base_schema_hash.len())],
        &diff.target_schema_hash[..12.min(diff.target_schema_hash.len())]
    ));
    for hunk in &diff.hunks {
        out.push_str(&format!(
            "{cyan}@@ {} — {} @@{reset}\n",
            hunk.object, hunk.header
        ));
        for line in &hunk.lines {
            match line.kind {
                HunkLineKind::Added => out.push_str(&format!("{green}+ {}{reset}\n", line.text)),
                HunkLineKind::Removed => out.push_str(&format!("{red}- {}{reset}\n", line.text)),
                HunkLineKind::Context => out.push_str(&format!("  {}\n", line.text)),
            }
        }
    }
    out
}

fn quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

fn ensure_semicolon(sql: &str) -> String {
    let trimmed = sql.trim();
    if trimmed.ends_with(';') {
        trimmed.to_string()
    } else {
        format!("{trimmed};")
    }
}

fn render_column_def(col: &ColumnDef, include_pk: bool) -> String {
    let mut parts = vec![quote_ident(&col.name), col.data_type.clone()];
    if include_pk && col.primary_key {
        parts.push("PRIMARY KEY".to_string());
    }
    if !col.nullable && !(include_pk && col.primary_key) {
        parts.push("NOT NULL".to_string());
    }
    if let Some(ref dflt) = col.default_expr {
        parts.push(format!("DEFAULT {dflt}"));
    }
    parts.join(" ")
}

fn render_create_table(tbl: &TableSchema) -> String {
    let pk_cols: Vec<String> = tbl
        .columns
        .iter()
        .filter(|c| c.primary_key)
        .map(|c| quote_ident(&c.name))
        .collect();
    let inline_pk = pk_cols.len() == 1;
    let mut defs: Vec<String> = tbl
        .columns
        .iter()
        .map(|c| format!("  {}", render_column_def(c, inline_pk)))
        .collect();
    if pk_cols.len() > 1 {
        defs.push(format!("  PRIMARY KEY ({})", pk_cols.join(", ")));
    }
    for fk in &tbl.foreign_keys {
        let local = fk
            .columns
            .iter()
            .map(|c| quote_ident(c))
            .collect::<Vec<_>>()
            .join(", ");
        let remote = fk
            .ref_columns
            .iter()
            .map(|c| quote_ident(c))
            .collect::<Vec<_>>()
            .join(", ");
        defs.push(format!(
            "  FOREIGN KEY ({local}) REFERENCES {} ({remote}) ON DELETE {}",
            quote_ident(&fk.ref_table),
            fk.on_delete
        ));
    }
    format!(
        "CREATE TABLE {} (\n{}\n);",
        quote_ident(&tbl.name),
        defs.join(",\n")
    )
}

fn render_create_index(idx: &IndexDef) -> String {
    if let Some(ref raw) = idx.definition_sql {
        return ensure_semicolon(raw);
    }
    let uniq = if idx.unique { "UNIQUE " } else { "" };
    let cols = idx
        .columns
        .iter()
        .map(|c| quote_ident(c))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "CREATE {uniq}INDEX {} ON {} ({cols});",
        quote_ident(&idx.name),
        quote_ident(&idx.table)
    )
}

fn render_create_policy(pol: &RlsPolicyDef) -> String {
    let mut out = format!(
        "CREATE POLICY {} ON {} FOR {}",
        quote_ident(&pol.name),
        quote_ident(&pol.table),
        pol.command
    );
    if let Some(ref u) = pol.using_expr {
        out.push_str(&format!(" USING ({u})"));
    }
    if let Some(ref wc) = pol.with_check_expr {
        out.push_str(&format!(" WITH CHECK ({wc})"));
    }
    out.push(';');
    out
}

fn is_narrowing_type_change(from_ty: &str, to_ty: &str) -> bool {
    let f = normalize_sql_type(from_ty);
    let t = normalize_sql_type(to_ty);
    if f == t {
        return false;
    }
    matches!(
        (f.as_str(), t.as_str()),
        (
            "BIGINT" | "INT8",
            "INTEGER" | "INT" | "INT4" | "SMALLINT" | "INT2"
        ) | (
            "TEXT",
            "VARCHAR" | "CHAR" | "INTEGER" | "BIGINT" | "BOOLEAN"
        ) | ("DOUBLE PRECISION" | "REAL" | "NUMERIC", "INTEGER" | "INT")
    ) || (f == "TEXT" && t.starts_with("VARCHAR("))
}

/// Topologically orders tables so referenced parent tables come before child tables.
/// Breaks any cyclic FK graph deterministically by alphabetical table name.
fn sort_tables_topologically<'a>(tables: &[&'a TableSchema]) -> Vec<&'a TableSchema> {
    let by_name: BTreeMap<String, &'a TableSchema> = tables
        .iter()
        .map(|t| (t.name.to_ascii_lowercase(), *t))
        .collect();
    let mut visited = BTreeSet::new();
    let mut visiting = BTreeSet::new();
    let mut ordered = Vec::with_capacity(tables.len());

    fn visit<'a>(
        name: &str,
        by_name: &BTreeMap<String, &'a TableSchema>,
        visiting: &mut BTreeSet<String>,
        visited: &mut BTreeSet<String>,
        ordered: &mut Vec<&'a TableSchema>,
    ) {
        if visited.contains(name) || !visiting.insert(name.to_string()) {
            return;
        }
        if let Some(tbl) = by_name.get(name) {
            for fk in &tbl.foreign_keys {
                let dep = fk.ref_table.to_ascii_lowercase();
                if dep != name && by_name.contains_key(&dep) {
                    visit(&dep, by_name, visiting, visited, ordered);
                }
            }
            ordered.push(*tbl);
        }
        visiting.remove(name);
        visited.insert(name.to_string());
    }

    for name in by_name.keys() {
        visit(name, &by_name, &mut visiting, &mut visited, &mut ordered);
    }
    ordered
}

fn indexes_equivalent(a: &IndexDef, b: &IndexDef) -> bool {
    let norm_cols =
        |cols: &[String]| -> Vec<String> { cols.iter().map(|c| c.to_ascii_lowercase()).collect() };
    let norm_def = |d: &Option<String>| -> String {
        d.as_deref()
            .map(normalize_ws)
            .unwrap_or_default()
            .to_ascii_lowercase()
    };
    a.unique == b.unique
        && norm_cols(&a.columns) == norm_cols(&b.columns)
        && norm_def(&a.definition_sql) == norm_def(&b.definition_sql)
}

fn render_add_fk_pg(table: &str, fk: &ForeignKeyDef) -> String {
    let local = fk
        .columns
        .iter()
        .map(|c| quote_ident(c))
        .collect::<Vec<_>>()
        .join(", ");
    let remote = fk
        .ref_columns
        .iter()
        .map(|c| quote_ident(c))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "ALTER TABLE {} ADD CONSTRAINT {} FOREIGN KEY ({local}) REFERENCES {} ({remote}) ON DELETE {} NOT VALID;",
        quote_ident(table),
        quote_ident(&fk.name),
        quote_ident(&fk.ref_table),
        fk.on_delete
    )
}

fn render_drop_trigger(engine: EngineKind, tr: &TriggerDef) -> String {
    if matches!(engine, EngineKind::Postgres) {
        format!(
            "DROP TRIGGER IF EXISTS {} ON {};",
            quote_ident(&tr.name),
            quote_ident(&tr.table)
        )
    } else {
        format!("DROP TRIGGER IF EXISTS {};", quote_ident(&tr.name))
    }
}
