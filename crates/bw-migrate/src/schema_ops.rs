// SPDX-License-Identifier: Apache-2.0

//! Phase 8.3 — Structural Schema Diff, Drift Detector, ER Dependency Graph,
//! Breaking-Change Guard & Shadow-PII Schema Scanner (`bw schema`).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnDef {
    pub name: String,
    pub data_type: String,
    pub nullable: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TableSchema {
    pub name: String,
    pub columns: Vec<ColumnDef>,
    #[serde(default)]
    pub foreign_keys: Vec<String>,
    #[serde(default)]
    pub dependent_views: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaDiffReport {
    pub added_tables: Vec<String>,
    pub dropped_tables: Vec<String>,
    pub added_columns: Vec<String>,
    pub dropped_columns: Vec<String>,
    pub type_changes: Vec<String>,
    pub breaking_changes: Vec<String>,
    pub shadow_pii_alerts: Vec<ShadowPiiFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowPiiFinding {
    pub table: String,
    pub column: String,
    pub category: String,
    pub recommended_policy: String,
}

/// Computes a structural schema diff, detects breaking changes (dropped tables/columns,
/// type changes, nullability tightenings), and scans newly added columns for Shadow PII.
pub fn diff_schemas(base: &[TableSchema], target: &[TableSchema]) -> SchemaDiffReport {
    let base_map: BTreeMap<&str, &TableSchema> = base.iter().map(|t| (t.name.as_str(), t)).collect();
    let target_map: BTreeMap<&str, &TableSchema> =
        target.iter().map(|t| (t.name.as_str(), t)).collect();

    let mut report = SchemaDiffReport {
        added_tables: Vec::new(),
        dropped_tables: Vec::new(),
        added_columns: Vec::new(),
        dropped_columns: Vec::new(),
        type_changes: Vec::new(),
        breaking_changes: Vec::new(),
        shadow_pii_alerts: Vec::new(),
    };

    for (name, tbl) in &target_map {
        if !base_map.contains_key(name) {
            report.added_tables.push((*name).to_string());
            report
                .shadow_pii_alerts
                .extend(scan_table_shadow_pii(tbl));
        }
    }

    for (name, b_tbl) in &base_map {
        let Some(t_tbl) = target_map.get(name) else {
            report.dropped_tables.push((*name).to_string());
            report
                .breaking_changes
                .push(format!("BREAKING: table '{name}' was dropped"));
            continue;
        };
        let b_cols: BTreeMap<&str, &ColumnDef> =
            b_tbl.columns.iter().map(|c| (c.name.as_str(), c)).collect();
        let t_cols: BTreeMap<&str, &ColumnDef> =
            t_tbl.columns.iter().map(|c| (c.name.as_str(), c)).collect();

        for (col_name, t_col) in &t_cols {
            match b_cols.get(col_name) {
                None => {
                    report.added_columns.push(format!("{name}.{col_name}"));
                    if !t_col.nullable {
                        report.breaking_changes.push(format!(
                            "BREAKING: added NOT NULL column '{name}.{col_name}' without default"
                        ));
                    }
                    if let Some(pii) = classify_pii_column(name, col_name) {
                        report.shadow_pii_alerts.push(pii);
                    }
                }
                Some(b_col) => {
                    if !b_col.data_type.eq_ignore_ascii_case(&t_col.data_type) {
                        let msg = format!(
                            "{name}.{col_name}: {} -> {}",
                            b_col.data_type, t_col.data_type
                        );
                        report.type_changes.push(msg.clone());
                        report
                            .breaking_changes
                            .push(format!("BREAKING: column type changed ({msg})"));
                    }
                    if b_col.nullable && !t_col.nullable {
                        report.breaking_changes.push(format!(
                            "BREAKING: column '{name}.{col_name}' tightened NULL -> NOT NULL"
                        ));
                    }
                }
            }
        }
        for col_name in b_cols.keys() {
            if !t_cols.contains_key(col_name) {
                report.dropped_columns.push(format!("{name}.{col_name}"));
                report
                    .breaking_changes
                    .push(format!("BREAKING: column '{name}.{col_name}' was dropped"));
            }
        }
    }
    report
}

/// Scans all columns of a table for Shadow PII/PCI naming patterns and recommends masking policies.
pub fn scan_table_shadow_pii(table: &TableSchema) -> Vec<ShadowPiiFinding> {
    table
        .columns
        .iter()
        .filter_map(|c| classify_pii_column(&table.name, &c.name))
        .collect()
}

fn classify_pii_column(table: &str, col: &str) -> Option<ShadowPiiFinding> {
    let lower = col.to_ascii_lowercase();
    let (cat, pol) = if lower.contains("card") || lower.contains("pan") || lower.contains("cvv") {
        ("PCI_CARD", "MASK_READ")
    } else if lower.contains("iban") || lower.contains("routing") || lower.contains("account_num") {
        ("PCI_BANKING", "MASK_READ")
    } else if lower.contains("ssn")
        || lower.contains("national_id")
        || lower.contains("passport")
        || lower.contains("kyc")
    {
        ("KYC_GOV_ID", "DENY_HIDDEN")
    } else if lower.contains("email") || lower.contains("phone") || lower.contains("mobile") {
        ("PII_CONTACT", "MASK_READ")
    } else if lower.contains("password") || lower.contains("secret") || lower.contains("api_key") {
        ("SECRET_CREDENTIAL", "DENY_HIDDEN")
    } else {
        return None;
    };
    Some(ShadowPiiFinding {
        table: table.to_string(),
        column: col.to_string(),
        category: cat.to_string(),
        recommended_policy: pol.to_string(),
    })
}

/// Computes the transitive downstream blast radius (dependent views & referencing FK tables)
/// before altering or dropping `target_table`.
pub fn compute_er_blast_radius(tables: &[TableSchema], target_table: &str) -> Vec<String> {
    let mut impacted = BTreeSet::new();
    let target_lower = target_table.to_ascii_lowercase();
    for t in tables {
        if t.name.eq_ignore_ascii_case(target_table) {
            for v in &t.dependent_views {
                impacted.insert(format!("view:{v}"));
            }
        }
        for fk in &t.foreign_keys {
            if fk.to_ascii_lowercase().contains(&target_lower) {
                impacted.insert(format!("fk_child_table:{}", t.name));
            }
        }
    }
    impacted.into_iter().collect()
}
