// SPDX-License-Identifier: Apache-2.0

//! Phase 8.2 — AST-Backed Zero-Downtime Migration Lock Linter & Inverse Generator.
//!
//! Uses `sqlparser` (`PostgreSqlDialect`) to inspect real DDL AST nodes—never
//! naive string splitting—so SQL comments, dollar-quoted strings, and string
//! literals never cause false positives or bypasses.

use serde::{Deserialize, Serialize};
use sqlparser::ast::{
    AlterColumnOperation, AlterTableOperation, ColumnOption, CreateIndex, Statement,
    TableConstraint,
};
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::parser::Parser;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockLintFinding {
    pub rule_id: String,
    pub severity: LockSeverity,
    pub table: Option<String>,
    pub message: String,
    pub safe_rewrite: String,
}

/// Lints a SQL migration script using real `sqlparser` AST inspection for
/// production table-locking anti-patterns, emitting lock-safe expand-and-contract rewrites.
pub fn lint_migration_locks(sql: &str) -> Vec<LockLintFinding> {
    let mut findings = Vec::new();
    let stmts = match Parser::parse_sql(&PostgreSqlDialect {}, sql) {
        Ok(s) => s,
        Err(err) => {
            findings.push(LockLintFinding {
                rule_id: "lock.parse_failed".into(),
                severity: LockSeverity::Error,
                table: None,
                message: format!("Migration SQL failed AST parsing (fail-closed): {err}"),
                safe_rewrite: "Fix SQL syntax before running zero-downtime lock checks.".into(),
            });
            return findings;
        }
    };

    for stmt in &stmts {
        match stmt {
            Statement::CreateIndex(CreateIndex {
                name,
                table_name,
                concurrently,
                unique,
                ..
            }) if !*concurrently => {
                let idx_name = name
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_else(|| "<index_name>".into());
                let kw = if *unique {
                    "CREATE UNIQUE INDEX CONCURRENTLY"
                } else {
                    "CREATE INDEX CONCURRENTLY"
                };
                findings.push(LockLintFinding {
                    rule_id: "lock.index_not_concurrent".into(),
                    severity: LockSeverity::Error,
                    table: Some(table_name.to_string()),
                    message: format!(
                        "Index '{idx_name}' on '{table_name}' without CONCURRENTLY acquires SHARE lock and blocks writes"
                    ),
                    safe_rewrite: format!("{kw} {idx_name} ON {table_name} (...);"),
                });
            }
            Statement::AlterTable(alter) => {
                let tbl = alter.name.to_string();
                for op in &alter.operations {
                    match op {
                        AlterTableOperation::AlterColumn {
                            column_name,
                            op: AlterColumnOperation::SetNotNull,
                        } => {
                            findings.push(LockLintFinding {
                                rule_id: "lock.set_not_null_full_scan".into(),
                                severity: LockSeverity::Error,
                                table: Some(tbl.clone()),
                                message: format!(
                                    "ALTER TABLE {tbl} ALTER COLUMN {column_name} SET NOT NULL scans the full table under ACCESS EXCLUSIVE lock"
                                ),
                                safe_rewrite: format!(
                                    "ALTER TABLE {tbl} ADD CONSTRAINT chk_{column_name}_nn CHECK ({column_name} IS NOT NULL) NOT VALID;\nALTER TABLE {tbl} VALIDATE CONSTRAINT chk_{column_name}_nn;"
                                ),
                            });
                        }
                        AlterTableOperation::AlterColumn {
                            column_name,
                            op: AlterColumnOperation::SetDataType { data_type, .. },
                        } => {
                            findings.push(LockLintFinding {
                                rule_id: "lock.column_type_rewrite".into(),
                                severity: LockSeverity::Error,
                                table: Some(tbl.clone()),
                                message: format!(
                                    "ALTER TABLE {tbl} ALTER COLUMN {column_name} TYPE {data_type} rewrites the entire table under ACCESS EXCLUSIVE lock"
                                ),
                                safe_rewrite: format!(
                                    "Expand-and-contract: add {column_name}_v2 {data_type} -> dual-write + batched backfill -> swap -> drop {column_name}."
                                ),
                            });
                        }
                        AlterTableOperation::AddConstraint {
                            constraint,
                            not_valid,
                        } if !*not_valid
                            && matches!(
                                constraint,
                                TableConstraint::ForeignKey(_) | TableConstraint::Check(_)
                            ) =>
                        {
                            findings.push(LockLintFinding {
                                rule_id: "lock.constraint_missing_not_valid".into(),
                                severity: LockSeverity::Error,
                                table: Some(tbl.clone()),
                                message: format!(
                                    "Adding CHECK/FOREIGN KEY constraint on '{tbl}' without NOT VALID holds ACCESS EXCLUSIVE/SHARE ROW EXCLUSIVE lock during full scan"
                                ),
                                safe_rewrite: format!(
                                    "ALTER TABLE {tbl} ADD {constraint} NOT VALID;\n-- Then: ALTER TABLE {tbl} VALIDATE CONSTRAINT <name>;"
                                ),
                            });
                        }
                        AlterTableOperation::AddColumn { column_def, .. } => {
                            for opt in &column_def.options {
                                if let ColumnOption::Default(expr) = &opt.option {
                                    let expr_upper = expr.to_string().to_ascii_uppercase();
                                    if expr_upper.contains("NOW()")
                                        || expr_upper.contains("RANDOM()")
                                        || expr_upper.contains("GEN_RANDOM_UUID()")
                                        || expr_upper.contains("UUID_GENERATE")
                                    {
                                        findings.push(LockLintFinding {
                                            rule_id: "lock.volatile_default_rewrite".into(),
                                            severity: LockSeverity::Warning,
                                            table: Some(tbl.clone()),
                                            message: format!(
                                                "ADD COLUMN {}.{} with volatile DEFAULT ({expr}) can trigger a full table rewrite",
                                                tbl, column_def.name
                                            ),
                                            safe_rewrite: format!(
                                                "ALTER TABLE {tbl} ADD COLUMN {} {};\nALTER TABLE {tbl} ALTER COLUMN {} SET DEFAULT {expr};",
                                                column_def.name, column_def.data_type, column_def.name
                                            ),
                                        });
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    findings
}

/// Auto-generates inverse down-migration SQL from real parsed AST statements
/// (in reverse dependency order).
pub fn generate_down_migration(up_sql: &str) -> String {
    let Ok(stmts) = Parser::parse_sql(&PostgreSqlDialect {}, up_sql) else {
        return String::new();
    };
    let mut downs = Vec::new();
    for stmt in &stmts {
        match stmt {
            Statement::CreateTable(ct) => {
                downs.push(format!("DROP TABLE IF EXISTS {};", ct.name));
            }
            Statement::CreateIndex(ci) => {
                if let Some(name) = &ci.name {
                    downs.push(format!("DROP INDEX CONCURRENTLY IF EXISTS {name};"));
                }
            }
            Statement::AlterTable(alter) => {
                for op in &alter.operations {
                    if let AlterTableOperation::AddColumn { column_def, .. } = op {
                        downs.push(format!(
                            "ALTER TABLE {} DROP COLUMN IF EXISTS {};",
                            alter.name, column_def.name
                        ));
                    }
                }
            }
            _ => {}
        }
    }
    downs.reverse();
    downs.join("\n")
}
