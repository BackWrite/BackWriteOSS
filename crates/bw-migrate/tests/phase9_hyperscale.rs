// SPDX-License-Identifier: Apache-2.0
//! Phase 9 Hyperscale & Trillion-Row / Petabyte-Scale Architecture Integration Tests.

use bw_migrate::hyperscale::{
    discover_relevant_tables, fold_sharded_tables, graph_scoped_context, guard_high_volume_ddl,
    guard_hyperscale_sql, plan_bulk_export_offload, plan_partition_lifecycle,
    render_stats_injected_branch_sql, route_hot_cold_tier, verify_explain_partition_pruning,
    AdaptiveBackfillController, HyperscaleTablePolicy, HyperscaleVerdict, StorageTier,
};
use bw_migrate::schema_ops::{ColumnDef, TableSchema};

#[test]
fn massive_schema_folding_discovery_and_fk_graph_retrieval() {
    let raw_names: Vec<String> = (1..=12)
        .map(|m| format!("events_2026_{m:02}"))
        .chain((1..=50).map(|t| format!("tenant_{t:04}_orders")))
        .collect();
    let folded = fold_sharded_tables(&raw_names);
    assert_eq!(folded.get("events_<N>_<N>"), Some(&12));
    assert_eq!(folded.get("tenant_<N>_orders"), Some(&50));

    let tables = vec![
        TableSchema {
            name: "payments".into(),
            columns: vec![ColumnDef { name: "ledger_id".into(), data_type: "uuid".into(), nullable: false }],
            foreign_keys: vec!["ledgers(id)".into()],
            dependent_views: vec![],
        },
        TableSchema {
            name: "ledgers".into(),
            columns: vec![ColumnDef { name: "id".into(), data_type: "uuid".into(), nullable: false }],
            foreign_keys: vec!["accounts(id)".into()],
            dependent_views: vec![],
        },
        TableSchema {
            name: "accounts".into(),
            columns: vec![ColumnDef { name: "currency".into(), data_type: "text".into(), nullable: false }],
            foreign_keys: vec![],
            dependent_views: vec![],
        },
        TableSchema {
            name: "unrelated_logs".into(),
            columns: vec![],
            foreign_keys: vec![],
            dependent_views: vec![],
        },
    ];

    let found = discover_relevant_tables(&tables, "payments currency", 2);
    assert!(found.contains(&"payments".to_string()));
    assert!(!found.contains(&"unrelated_logs".to_string()));

    let one_hop = graph_scoped_context(&tables, "payments", 1);
    assert!(one_hop.contains(&"payments".to_string()));
    assert!(one_hop.contains(&"ledgers".to_string()));
    assert!(!one_hop.contains(&"unrelated_logs".to_string()));
}

#[test]
fn trillion_row_guards_partition_pruning_hot_cold_routing_and_offload() {
    let pol = HyperscaleTablePolicy {
        table_name: "events".into(),
        partition_key: Some("event_date".into()),
        shard_key: Some("tenant_id".into()),
        max_offset: 10_000,
        approx_count_only: true,
    };

    // Valid partitioned + sharded query passes
    assert_eq!(
        guard_hyperscale_sql(
            "SELECT id FROM events WHERE event_date >= '2026-12-01' AND tenant_id = 't1' LIMIT 100",
            &pol
        ),
        HyperscaleVerdict::Allow
    );

    // Deep OFFSET denied with keyset hint
    assert!(matches!(
        guard_hyperscale_sql(
            "SELECT id FROM events WHERE event_date >= '2026-12-01' AND tenant_id = 't1' OFFSET 500000",
            &pol
        ),
        HyperscaleVerdict::Deny { .. }
    ));

    // Unscoped COUNT(*) intercepted with reltuples approximate SQL
    assert!(matches!(
        guard_hyperscale_sql("SELECT COUNT(*) FROM events", &pol),
        HyperscaleVerdict::InterceptApprox { .. }
    ));

    // Missing shard key denied
    assert!(matches!(
        guard_hyperscale_sql("SELECT id FROM events WHERE event_date = '2026-12-27'", &pol),
        HyperscaleVerdict::Deny { .. }
    ));

    // Partition pruning check
    assert!(verify_explain_partition_pruning("Seq Scan on events_2026_12", 12).is_ok());
    assert!(verify_explain_partition_pruning(
        "Seq Scan on events_1\nSeq Scan on events_2\nSeq Scan on events_3",
        3
    )
    .is_err());

    // Hot/cold tier routing
    assert_eq!(
        route_hot_cold_tier("SELECT id FROM orders WHERE id = 42"),
        StorageTier::HotOltpReplica
    );
    assert_eq!(
        route_hot_cold_tier("SELECT day, sum(amount) FROM orders WHERE created_at > NOW() - INTERVAL '365 days' GROUP BY day"),
        StorageTier::ColdLakehouse
    );

    // Adversarial AST bypass check: string literal spoofing `WHERE event_date = 1 AND tenant_id = 1`
    // MUST STILL BE DENIED because the real AST WHERE clause is empty!
    assert!(matches!(
        guard_hyperscale_sql(
            "SELECT 'WHERE event_date = 1 AND tenant_id = 1' AS spoof FROM events",
            &pol
        ),
        HyperscaleVerdict::Deny { .. }
    ));

    // Stats injection (PG 18 pg_restore_relation_stats + ident validation) + partition lifecycle
    let stats_sql = render_stats_injected_branch_sql("public.events", 1e12, 500_000).unwrap();
    assert!(stats_sql.contains("pg_restore_relation_stats"));
    assert!(render_stats_injected_branch_sql("events; DROP TABLE users;--", 1e6, 100).is_err());

    let lifecycle = plan_partition_lifecycle(
        "events",
        "events_2027_01",
        "2027-01-01",
        "2027-02-01",
        "events_2025_01",
        "s3://archive/events_2025_01.parquet",
    )
    .expect("partition lifecycle");
    assert_eq!(lifecycle.len(), 3);
    assert!(lifecycle[1].contains("DETACH PARTITION events_2025_01 CONCURRENTLY"));

    assert!(guard_high_volume_ddl(
        "ALTER TABLE events ALTER COLUMN amount TYPE NUMERIC",
        50_000_000_000,
        50_000_000,
        10_000_000_000,
        10_000_000
    )
    .is_err());

    let export = plan_bulk_export_offload(
        "SELECT * FROM events WHERE event_date = '2026-12-27'",
        500_000,
        10_000,
        "s3://bw-exports/tenant-a",
        "exp-901",
    );
    assert!(export.offload);
    assert!(export.export_sql.unwrap().contains("FORMAT PARQUET"));
}

#[test]
fn adaptive_backfill_controller_pauses_on_lag_and_persists_checkpoints() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db = tmp.path().join("backfill.sqlite");
    {
        let mut ctrl = AdaptiveBackfillController::open(&db, 500).expect("open");
        assert!(ctrl.observe_replica_lag(1_200), "lag > 500ms must pause");
        assert_eq!(ctrl.current_batch_size, 1_000);
        ctrl.save_checkpoint("job-backfill-1", 42_000, 42_000)
            .expect("save");
    }
    // Reopen to prove crash-resumable persistence
    let ctrl2 = AdaptiveBackfillController::open(&db, 500).expect("reopen");
    assert_eq!(
        ctrl2.load_checkpoint("job-backfill-1").expect("load"),
        Some((42_000, 42_000))
    );
}
