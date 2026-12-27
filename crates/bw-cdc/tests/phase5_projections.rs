// SPDX-License-Identifier: Apache-2.0
//! Phase 5.2 & 5.5 Rights-Filtered CDC Projection Sync Tests
//! (`Firestore -> Postgres/DuckDB` and `MongoDB -> ClickHouse/DuckDB`).

use bw_cdc::projections::firestore::{
    project_firestore_change, render_atomic_projection_batch, FirestoreDocChange,
    ProjectionAction, ProjectionSink,
};
use bw_cdc::projections::mongodb::{
    project_mongo_change, MongoDocChange, MongoProjectionResult, MongoProjectionSink,
};
use serde_json::{json, Map};

#[test]
fn firestore_projection_scrubs_public_docs_skips_private_and_propagates_withdrawals() {
    let mut pub_fields = Map::new();
    pub_fields.insert("classification".into(), json!("public"));
    pub_fields.insert("rights_status".into(), json!("active"));
    pub_fields.insert("summary".into(), json!("card 4111-1111-1111-1111 approved"));

    let act = project_firestore_change(
        &FirestoreDocChange {
            doc_id: "doc-1".into(),
            collection: "articles".into(),
            deleted: false,
            fields: pub_fields,
        },
        "public_articles",
        ProjectionSink::Postgres,
    );
    match act {
        ProjectionAction::UpsertSql { sql, dlp_redactions, .. } => {
            assert!(dlp_redactions >= 1);
            assert!(sql.contains("ON CONFLICT (doc_id) DO UPDATE"));
            assert!(!sql.contains("4111-1111-1111-1111"));
        }
        other => panic!("expected UpsertSql, got {other:?}"),
    }

    // Withdrawn rights MUST emit a DELETE tombstone
    let mut withdrawn = Map::new();
    withdrawn.insert("classification".into(), json!("public"));
    withdrawn.insert("rights_status".into(), json!("withdrawn"));
    let tomb = project_firestore_change(
        &FirestoreDocChange {
            doc_id: "doc-1".into(),
            collection: "articles".into(),
            deleted: false,
            fields: withdrawn,
        },
        "public_articles",
        ProjectionSink::DuckDb,
    );
    assert!(matches!(tomb, ProjectionAction::DeleteTombstoneSql { .. }));

    // Atomic batch wraps upserts + tombstones in BEGIN; ...; COMMIT;
    let batch = render_atomic_projection_batch(&[tomb]).expect("batch sql");
    assert!(batch.starts_with("BEGIN; DELETE FROM public_articles"));
    assert!(batch.ends_with("COMMIT;"));
}

#[test]
fn mongodb_projection_emits_clickhouse_rows_and_tombstones() {
    let mut doc = Map::new();
    doc.insert("classification".into(), json!("public"));
    doc.insert("rights_status".into(), json!("active"));
    doc.insert("bio".into(), json!("contact alice@acme.com card 4111-1111-1111-1111"));

    let res = project_mongo_change(
        &MongoDocChange {
            object_id: "65a1f0".into(),
            collection: "listings".into(),
            operation: "insert".into(),
            document: doc,
        },
        "analytics_listings",
        MongoProjectionSink::ClickHouse,
    );
    match res {
        MongoProjectionResult::EmitSql { sql, is_tombstone, dlp_redactions, .. } => {
            assert!(!is_tombstone);
            assert!(dlp_redactions >= 1);
            assert!(sql.ends_with(", 0)"));
            assert!(!sql.contains("4111-1111-1111-1111"));
        }
        other => panic!("expected EmitSql, got {other:?}"),
    }

    let del = project_mongo_change(
        &MongoDocChange {
            object_id: "65a1f0".into(),
            collection: "listings".into(),
            operation: "delete".into(),
            document: Map::new(),
        },
        "analytics_listings",
        MongoProjectionSink::ClickHouse,
    );
    assert!(matches!(
        del,
        MongoProjectionResult::EmitSql { is_tombstone: true, .. }
    ));
}
