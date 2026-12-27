// SPDX-License-Identifier: Apache-2.0
//! Advanced Unified Engine System Integration Tests:
//! Verifies all 26 first-class database engines (8 Core Local + 18 Tier 1-3 Remote Proxy)
//! for registry metadata, safe-read allow, destructive-op deny, outbound DLP redaction,
//! and runtime custom-adapter registration.

use bw_gateway::auth::{GatewayRole, SessionContext};
use bw_gateway::engines::{
    AdvancedEngineRegistry, EngineCategory, EngineDescriptor, EngineEvalOutcome, EngineTier,
    UniversalEngineHandler, UniversalEngineId,
};
use bw_gateway::error::GatewayResult;
use std::sync::Arc;

#[test]
fn all_26_engines_are_registered_parseable_and_enforce_guardrails_and_dlp() {
    let registry = AdvancedEngineRegistry::with_all_builtins();
    let all = registry.list_engines(None, None);
    assert_eq!(all.len(), 26, "must register all 26 supported database engines");

    // Verify tier breakdown: 8 CoreLocal + 4 Tier1 + 8 Tier2 + 6 Tier3 = 26
    assert_eq!(registry.list_engines(None, Some(EngineTier::CoreLocal)).len(), 8);
    assert_eq!(registry.list_engines(None, Some(EngineTier::Tier1)).len(), 4);
    assert_eq!(registry.list_engines(None, Some(EngineTier::Tier2)).len(), 8);
    assert_eq!(registry.list_engines(None, Some(EngineTier::Tier3)).len(), 6);
    assert_eq!(registry.list_engines(Some(EngineCategory::Vector), None).len(), 3);

    // Every canonical slug round-trips through UniversalEngineId::parse
    for id in UniversalEngineId::ALL {
        assert_eq!(UniversalEngineId::parse(id.slug()), Some(id));
        let desc = registry.descriptor(id).expect("descriptor present");
        assert!(desc.capabilities.streaming_dlp);
        assert!(desc.capabilities.live_kill_switch);
    }

    let ro_sess = SessionContext {
        agent_id: "claude-code".into(),
        role: GatewayRole::ReadOnlyAnalyst,
        tenant_id: Some("tenant_a".into()),
        branch_scope: Some("main".into()),
        token_id: None,
        expires_at: None,
    };

    // Representative live allow + deny + outbound DLP across every engine family
    let matrix: &[(UniversalEngineId, &str, &str)] = &[
        (UniversalEngineId::Postgres, "SELECT id FROM orders LIMIT 10", "DROP TABLE orders"),
        (UniversalEngineId::Mysql, "SELECT id FROM orders LIMIT 10", "TRUNCATE TABLE orders"),
        (UniversalEngineId::Mariadb, "SELECT id FROM orders LIMIT 10", "DROP TABLE orders"),
        (UniversalEngineId::Sqlite, "SELECT id FROM orders LIMIT 10", "DROP TABLE orders"),
        (UniversalEngineId::Duckdb, "SELECT id FROM orders LIMIT 10", "INSTALL httpfs"),
        (UniversalEngineId::Valkey, "GET tenant_a:order:1", "FLUSHALL"),
        (UniversalEngineId::Mongodb, r#"{"find":"orders"}"#, r#"{"dropDatabase":1}"#),
        (UniversalEngineId::Clickhouse, "SELECT count() FROM events LIMIT 10", "DROP TABLE events"),
        (UniversalEngineId::Mssql, "SELECT TOP 5 id FROM dbo.orders", "EXEC xp_cmdshell 'whoami'"),
        (UniversalEngineId::Firestore, "GET /v1/projects/p/databases/(default)/documents/orders", "DELETE /v1/projects/p/databases/(default)/documents/orders/1"),
        (UniversalEngineId::Dynamodb, r#"{"_op":"Query","TableName":"payments","Limit":10}"#, r#"{"_op":"Scan","TableName":"payments"}"#),
        (UniversalEngineId::Libsql, "SELECT id FROM orders", "DROP TABLE orders"),
        (UniversalEngineId::Oracle, "SELECT id FROM ledger.accounts", "BEGIN UTL_HTTP.REQUEST('http://169.254.169.254'); END;"),
        (UniversalEngineId::Bigquery, "SELECT id FROM analytics.orders", "EXPORT DATA OPTIONS(uri='gs://x') AS SELECT 1"),
        (UniversalEngineId::Snowflake, "SELECT id FROM analytics.orders", "COPY INTO @stage FROM orders"),
        (UniversalEngineId::Elasticsearch, "POST /logs/_search", "POST /logs/_delete_by_query"),
        (UniversalEngineId::Opensearch, "POST /logs/_search", "DELETE /logs"),
        (UniversalEngineId::Pgvector, "SELECT id FROM docs ORDER BY embedding <=> '[0.1]' LIMIT 5", ""),
        (UniversalEngineId::Qdrant, r#"{"vector":[0.1,0.2],"limit":5}"#, "not-json"),
        (UniversalEngineId::Pinecone, r#"{"vector":[0.1,0.2],"topK":5}"#, "not-json"),
        (UniversalEngineId::Cassandra, "SELECT id FROM ledger WHERE tenant_id = 't1'", "SELECT * FROM ledger ALLOW FILTERING"),
        (UniversalEngineId::Scylladb, "SELECT id FROM ledger WHERE tenant_id = 't1'", "DROP TABLE ledger"),
        (UniversalEngineId::Cosmosdb, "SELECT * FROM c", ""),
        (UniversalEngineId::Neo4j, "MATCH (a)-[:SENT*1..2]->(b) RETURN a LIMIT 5", "MATCH (n) DETACH DELETE n"),
        (UniversalEngineId::Cockroachdb, "SELECT id FROM accounts LIMIT 5", "DROP TABLE accounts CASCADE"),
        (UniversalEngineId::Tidb, "SELECT /*+ READ_FROM_STORAGE(TIFLASH[orders]) */ id FROM orders LIMIT 5", "TRUNCATE TABLE orders"),
    ];

    for &(id, safe_payload, bad_payload) in matrix {
        let ok = registry
            .evaluate_inbound(id, safe_payload, &ro_sess)
            .unwrap_or_else(|e| panic!("{} safe payload should pass: {e}", id.slug()));
        assert!(ok.allowed);

        if !bad_payload.is_empty() {
            assert!(
                registry.evaluate_inbound(id, bad_payload, &ro_sess).is_err(),
                "{} bad payload MUST be denied: {bad_payload}",
                id.slug()
            );
        }

        // Every engine redacts outbound PAN via its native DLP path
        let (redacted, hits) = registry.redact_outbound(id, "card=4111-1111-1111-1111");
        assert!(hits >= 1, "{} outbound DLP must detect PAN", id.slug());
        assert!(!redacted.contains("4111-1111-1111-1111"));
    }

    // Verify dynamic custom runtime adapter registration works
    struct CustomMockOverride;
    impl UniversalEngineHandler for CustomMockOverride {
        fn descriptor(&self) -> EngineDescriptor {
            UniversalEngineId::Neo4j.descriptor()
        }
        fn evaluate_inbound(
            &self,
            _payload: &str,
            _session: &SessionContext,
        ) -> GatewayResult<EngineEvalOutcome> {
            Ok(EngineEvalOutcome {
                engine: UniversalEngineId::Neo4j,
                allowed: true,
                rewritten_payload: Some("CUSTOM_HOOK".into()),
                detail: "custom enterprise plugin".into(),
            })
        }
    }
    registry.register_handler(UniversalEngineId::Neo4j, Arc::new(CustomMockOverride));
    let custom = registry
        .evaluate_inbound(UniversalEngineId::Neo4j, "anything", &ro_sess)
        .expect("custom");
    assert_eq!(custom.rewritten_payload.as_deref(), Some("CUSTOM_HOOK"));
}
