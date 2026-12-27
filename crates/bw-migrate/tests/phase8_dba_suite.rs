// SPDX-License-Identifier: Apache-2.0
//! Phase 8 Advanced DBA, Operations & Developer Command Suite Integration Tests.

use bw_migrate::explain::{
    analyze_explain, diff_explain_plans, estimate_cloud_query_cost, ExplainEngine,
};
use bw_migrate::lock_linter::{generate_down_migration, lint_migration_locks, LockSeverity};
use bw_migrate::perf_verify::{
    analyze_blocking_tree, checksum_rows, compare_replay_latencies, detect_n_plus_one,
    fingerprint_sql, generate_fintech_seed_rows, plan_batched_backfill, verify_ledger_invariants,
    LedgerEntry, LockEdge,
};
use bw_migrate::schema_ops::{
    compute_er_blast_radius, diff_schemas, scan_table_shadow_pii, ColumnDef, TableSchema,
};

#[test]
fn explain_analyzer_cloud_cost_and_plan_regression_diff() {
    let main_plan = analyze_explain(
        ExplainEngine::Postgres,
        r#"[{"Plan":{"Node Type":"Index Scan","Plan Rows":50,"Total Cost":12.5}}]"#,
    );
    let branch_plan = analyze_explain(
        ExplainEngine::Postgres,
        r#"[{"Plan":{"Node Type":"Seq Scan","Plan Rows":250000,"Total Cost":42000.0}}]"#,
    );
    assert!(branch_plan.blast_radius_score > main_plan.blast_radius_score);
    assert!(branch_plan.flags.contains(&"full_table_scan".to_string()));
    assert!(!branch_plan.suggestions.is_empty());

    let diff = diff_explain_plans(&main_plan, &branch_plan);
    assert!(diff.regressed);
    assert!(diff.new_risk_flags.contains(&"full_table_scan".to_string()));

    let bq = estimate_cloud_query_cost("bigquery", Some(1024 * 1024 * 1024 * 1024), None);
    assert!((bq.estimated_usd - 6.25).abs() < 0.01);

    // MySQL FORMAT=JSON & MongoDB executionStats & BigQuery dry-run JSON parsing
    let mysql_plan = analyze_explain(
        ExplainEngine::Mysql,
        r#"{"query_block":{"cost_info":{"query_cost":"18500.5"},"ordering_operation":{"using_filesort":true,"table":{"access_type":"ALL","rows_examined_per_scan":120000}}}}"#,
    );
    assert!(mysql_plan.flags.contains(&"full_table_scan".to_string()));
    assert!(mysql_plan.flags.contains(&"temp_disk_spill".to_string()));

    let mongo_plan = analyze_explain(
        ExplainEngine::Mongodb,
        r#"{"queryPlanner":{"winningPlan":{"stage":"COLLSCAN"}},"executionStats":{"totalDocsExamined":50000,"nReturned":10}}"#,
    );
    assert!(mongo_plan.flags.contains(&"full_table_scan".to_string()));
    assert!(mongo_plan.flags.contains(&"low_scan_selectivity".to_string()));

    let bq_plan = analyze_explain(
        ExplainEngine::BigQuery,
        r#"{"statistics":{"totalBytesProcessed":"5368709120"}}"#,
    );
    assert_eq!(bq_plan.bytes_processed, Some(5_368_709_120));
}

#[test]
fn lock_linter_catches_blocking_ddl_and_generates_down_migration() {
    let sql = "CREATE INDEX idx_orders_user ON orders(user_id);
               ALTER TABLE orders ALTER COLUMN amount TYPE NUMERIC(18,2);
               ALTER TABLE orders ADD COLUMN risk_tier TEXT;";
    let findings = lint_migration_locks(sql);
    assert!(findings.iter().any(|f| f.rule_id == "lock.index_not_concurrent" && f.severity == LockSeverity::Error));
    assert!(findings.iter().any(|f| f.rule_id == "lock.column_type_rewrite"));

    let down = generate_down_migration(sql);
    assert!(down.contains("DROP COLUMN IF EXISTS risk_tier"));
    assert!(down.contains("DROP INDEX CONCURRENTLY IF EXISTS idx_orders_user"));

    // AST immunity check: comments/string literals mentioning CREATE INDEX must NOT false-positive
    let safe_comment_sql = "/* CREATE INDEX idx_fake ON orders(id); */ SELECT 'ALTER TABLE orders SET NOT NULL';";
    assert!(lint_migration_locks(safe_comment_sql).is_empty());
}

#[test]
fn schema_diff_breaking_guard_er_graph_and_shadow_pii_scanner() {
    let base = vec![
        TableSchema {
            name: "users".into(),
            columns: vec![
                ColumnDef { name: "id".into(), data_type: "uuid".into(), nullable: false },
                ColumnDef { name: "email".into(), data_type: "text".into(), nullable: true },
            ],
            foreign_keys: vec![],
            dependent_views: vec!["v_active_users".into()],
        },
        TableSchema {
            name: "orders".into(),
            columns: vec![ColumnDef { name: "user_id".into(), data_type: "uuid".into(), nullable: false }],
            foreign_keys: vec!["users(id)".into()],
            dependent_views: vec![],
        },
    ];
    let target = vec![TableSchema {
        name: "users".into(),
        columns: vec![
            ColumnDef { name: "id".into(), data_type: "bigint".into(), nullable: false },
            ColumnDef { name: "card_pan".into(), data_type: "text".into(), nullable: true },
        ],
        foreign_keys: vec![],
        dependent_views: vec!["v_active_users".into()],
    }];

    let report = diff_schemas(&base, &target);
    assert!(report.dropped_tables.contains(&"orders".to_string()));
    assert!(report.dropped_columns.contains(&"users.email".to_string()));
    assert!(!report.breaking_changes.is_empty());
    assert!(report.shadow_pii_alerts.iter().any(|p| p.column == "card_pan" && p.category == "PCI_CARD"));
    assert!(!scan_table_shadow_pii(&base[0]).is_empty());

    let blast = compute_er_blast_radius(&base, "users");
    assert!(blast.contains(&"view:v_active_users".to_string()));
    assert!(blast.contains(&"fk_child_table:orders".to_string()));
}

#[test]
fn perf_n_plus_one_lock_tree_seeder_ledger_verifier_replay_and_backfill() {
    // 8.4 Fingerprinter + N+1 + Lock tree deadlock detection
    assert_eq!(
        fingerprint_sql("SELECT * FROM users WHERE id = 42 AND org = 'acme'"),
        "select * from users where id = ? and org = ?"
    );
    let n1 = detect_n_plus_one(
        &[
            "SELECT * FROM orders WHERE user_id = 1",
            "SELECT * FROM orders WHERE user_id = 2",
            "SELECT * FROM orders WHERE user_id = 3",
            "SELECT * FROM orders WHERE user_id = 4",
        ],
        3,
    );
    assert_eq!(n1.len(), 1);
    assert_eq!(n1[0].executions, 4);

    let (roots, deadlock) = analyze_blocking_tree(&[
        LockEdge { blocked_pid: 20, blocking_pid: 10, agent_id: "a".into() },
        LockEdge { blocked_pid: 30, blocking_pid: 20, agent_id: "b".into() },
    ]);
    assert_eq!(roots, vec![10]);
    assert!(!deadlock);

    // 8.5 Deterministic fintech seeder
    let s1 = generate_fintech_seed_rows("ci-seed", 5);
    let s2 = generate_fintech_seed_rows("ci-seed", 5);
    assert_eq!(s1[0].tx_id, s2[0].tx_id);
    assert_eq!(s1[0].debit_cents, s1[0].credit_cents);

    // 8.7 Ledger invariants + order-independent checksum
    let bad_ledger = verify_ledger_invariants(&[
        LedgerEntry {
            idempotency_key: "k1".into(),
            account_id: "acct-1".into(),
            debit_cents: 500,
            credit_cents: 400,
            resulting_balance_cents: -10,
        },
        LedgerEntry {
            idempotency_key: "k1".into(),
            account_id: "acct-2".into(),
            debit_cents: 0,
            credit_cents: 0,
            resulting_balance_cents: 100,
        },
    ]);
    assert!(!bad_ledger.passed);
    assert_eq!(bad_ledger.violations.len(), 3);
    assert_eq!(
        checksum_rows(&["b".into(), "a".into()]),
        checksum_rows(&["a".into(), "b".into()])
    );

    // 8.8 Replay latency regression + 8.9 Batched backfill
    let cmp = compare_replay_latencies(vec![10.0, 12.0, 15.0], vec![25.0, 30.0, 40.0]);
    assert!(cmp.regressed);
    let batches = plan_batched_backfill("orders", "id", "status = 'migrated'", 1, 2500, 1000);
    assert_eq!(batches.len(), 3);
    assert!(batches[2].contains("BETWEEN 2001 AND 2500"));
}
