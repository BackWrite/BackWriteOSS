// SPDX-License-Identifier: Apache-2.0
//! Phase 6 Exit Gate Integration & Compatibility Certification Tests:
//! - 6.1 Oracle TNS (8-byte framing, PL/SQL guardrails, core-banking read-only, DLP)
//! - 6.2 BigQuery & Snowflake (dry-run bytes-billed cost gate, dataset ACLs, DLP)
//! - 6.3 Elasticsearch & OpenSearch (index ACLs, _delete_by_query, hit-size cap, log DLP)
//! - 6.4 Vector Stores (Qdrant, Pinecone, pgvector mandatory tenant/public/active filters + chunk DLP)
//! - 6.5 Cassandra / ScyllaDB CQL (9-byte v4/v5 binary framing, ALLOW FILTERING, partition key, DLP)
//! - 6.6 Azure Cosmos DB (RU budget cap, partition-key tenant isolation, write block)
//! - 6.7 Neo4j Bolt & Cypher (chunked framing, DETACH DELETE, unbounded traversal depth guard, DLP)
//! - 6.8 Compatibility Certification: CockroachDB (over PG AST guard) & TiDB (over MySQL AST guard)

use bw_gateway::ast_guard::{parse_and_guard_sql, SqlDialect, StatementKind};
use bw_gateway::auth::{GatewayRole, SessionContext};
use bw_gateway::wire::oracle::{
    build_tns_refuse_packet, encode_tns_packet, guard_oracle_sql, parse_tns_packet,
    redact_oracle_outbound_payload, OracleProxyPolicy, TNS_DATA, TNS_REFUSE,
};
use bw_gateway::wire::search_vector::{
    guard_search_request, inject_vector_metadata_filter, rewrite_pgvector_sql,
    scrub_search_response_json, scrub_vector_chunks_json, SearchProxyPolicy, VectorStoreKind,
};
use bw_gateway::wire::tier3_engines::{
    build_cql_error_frame, check_cosmos_ru_budget, decode_bolt_chunked_message,
    decode_cql_long_string, encode_bolt_chunked_message, encode_cql_query_frame,
    guard_cosmos_request, guard_cql_query, guard_cypher_query, parse_cql_frame,
    redact_cql_outbound, redact_cypher_json, CosmosProxyPolicy, CQL_OP_ERROR, CQL_OP_QUERY,
};
use bw_gateway::wire::warehouse::{
    guard_warehouse_query, redact_warehouse_json, WarehouseKind, WarehouseProxyPolicy,
};
use serde_json::json;

#[test]
fn oracle_tns_framing_plsql_core_banking_and_dlp() {
    let raw = encode_tns_packet(TNS_DATA, b"SELECT acct_id, balance FROM LEDGER_RO.accounts");
    let pkt = parse_tns_packet(&raw).expect("parse TNS");
    assert_eq!(pkt.packet_type, TNS_DATA);

    let pol = OracleProxyPolicy {
        allowed_schemas: vec!["LEDGER_RO".into()],
        ..Default::default()
    };
    assert!(guard_oracle_sql(
        "SELECT acct_id, balance FROM LEDGER_RO.accounts WHERE acct_id = 42",
        GatewayRole::ReadOnlyAnalyst,
        &pol
    )
    .is_ok());

    for bad in [
        "SELECT * FROM SYS.USER$",
        "BEGIN UTL_HTTP.REQUEST('http://169.254.169.254'); END;",
        "EXEC DBMS_SCHEDULER.CREATE_JOB('pwn')",
        "UPDATE LEDGER_RO.accounts SET balance = 0 WHERE acct_id = 1",
        "SELECT * FROM OTHER_SCHEMA.secrets",
    ] {
        assert!(
            guard_oracle_sql(bad, GatewayRole::BranchDev, &pol).is_err(),
            "Oracle guard MUST block: {bad}"
        );
    }

    let refuse = build_tns_refuse_packet("core-banking write denied");
    assert_eq!(parse_tns_packet(&refuse).unwrap().packet_type, TNS_REFUSE);

    let (clean, hits) = redact_oracle_outbound_payload(b"pan=4111-1111-1111-1111");
    assert!(hits >= 1);
    assert!(!String::from_utf8(clean).unwrap().contains("4111-1111-1111-1111"));
}

#[test]
fn bigquery_and_snowflake_cost_gate_dataset_acl_and_dlp() {
    let pol = WarehouseProxyPolicy {
        max_bytes_billed: 500_000_000, // 500 MB
        allowed_datasets: vec!["analytics_public".into()],
        denied_datasets: vec!["raw_kyc".into()],
        require_dry_run_cost_gate: true,
    };

    assert!(guard_warehouse_query(
        WarehouseKind::BigQuery,
        "SELECT day, revenue FROM analytics_public.daily_summary",
        Some(120_000_000),
        GatewayRole::ReadOnlyAnalyst,
        &pol
    )
    .is_ok());

    // Missing dry-run estimate, oversized scan, denied dataset, and EXPORT DATA MUST fail
    assert!(guard_warehouse_query(
        WarehouseKind::BigQuery,
        "SELECT day FROM analytics_public.daily_summary",
        None,
        GatewayRole::ReadOnlyAnalyst,
        &pol
    )
    .is_err());
    assert!(guard_warehouse_query(
        WarehouseKind::Snowflake,
        "SELECT * FROM analytics_public.events",
        Some(9_000_000_000),
        GatewayRole::ReadOnlyAnalyst,
        &pol
    )
    .is_err());
    assert!(guard_warehouse_query(
        WarehouseKind::BigQuery,
        "SELECT * FROM raw_kyc.passports",
        Some(1024),
        GatewayRole::BranchDev,
        &pol
    )
    .is_err());
    assert!(guard_warehouse_query(
        WarehouseKind::Snowflake,
        "COPY INTO @my_stage FROM analytics_public.events",
        Some(1024),
        GatewayRole::BranchDev,
        &pol
    )
    .is_err());

    let mut rows = json!({"rows":[{"f":[{"v":"card 4111-1111-1111-1111"}]}]});
    assert!(redact_warehouse_json(&mut rows) >= 1);
    assert!(!rows.to_string().contains("4111-1111-1111-1111"));
}

#[test]
fn elasticsearch_and_vector_stores_enforce_acls_filters_and_chunk_dlp() {
    let es_pol = SearchProxyPolicy {
        allowed_indices: vec!["app-logs".into()],
        denied_indices: vec![".security".into()],
        max_hit_size: 100,
        max_timeout_ms: 5000,
    };
    assert!(guard_search_request(
        "POST",
        "/app-logs/_search",
        Some(&json!({"size": 50})),
        GatewayRole::ReadOnlyAnalyst,
        &es_pol
    )
    .is_ok());
    assert!(guard_search_request("POST", "/app-logs/_delete_by_query", None, GatewayRole::BranchDev, &es_pol).is_err());
    assert!(guard_search_request("DELETE", "/app-logs", None, GatewayRole::BranchDev, &es_pol).is_err());
    assert!(guard_search_request("POST", "/_search", None, GatewayRole::ReadOnlyAnalyst, &es_pol).is_err());
    assert!(guard_search_request(
        "POST",
        "/app-logs/_search",
        Some(&json!({"size": 5000})),
        GatewayRole::ReadOnlyAnalyst,
        &es_pol
    )
    .is_err());
    let mut es_resp = json!({"hits":{"hits":[{"_source":{"msg":"card 4111-1111-1111-1111"}}]}});
    assert!(scrub_search_response_json(&mut es_resp) >= 1);

    // Vector Stores: Qdrant, Pinecone, pgvector mandatory tenant + public + active filter injection
    let sess = SessionContext {
        agent_id: "rag-bot".into(),
        role: GatewayRole::ReadOnlyAnalyst,
        tenant_id: Some("tenant_a".into()),
        branch_scope: None,
        token_id: None,
        expires_at: None,
    };
    let mut qdrant = json!({"vector":[0.1, 0.2], "limit": 5});
    inject_vector_metadata_filter(VectorStoreKind::Qdrant, &mut qdrant, &sess).expect("qdrant");
    let q_str = qdrant.to_string();
    assert!(q_str.contains("tenant_a") && q_str.contains("public") && q_str.contains("active"));

    let mut pinecone = json!({"vector":[0.1, 0.2], "topK": 5, "filter": {"topic": {"$eq": "billing"}}});
    inject_vector_metadata_filter(VectorStoreKind::Pinecone, &mut pinecone, &sess).expect("pinecone");
    assert!(pinecone.to_string().contains("$and") && pinecone.to_string().contains("tenant_a"));

    let pgv = rewrite_pgvector_sql(
        "SELECT id, chunk FROM docs ORDER BY embedding <=> '[0.1,0.2]' LIMIT 5",
        &sess,
    )
    .expect("pgvector");
    assert!(pgv.contains("WHERE tenant_id = 'tenant_a' AND classification = 'public' AND rights_status = 'active'"));

    let mut chunks = json!({"matches":[{"metadata":{"text":"PAN 4111-1111-1111-1111"}}]});
    assert!(scrub_vector_chunks_json(&mut chunks) >= 1);
}

#[test]
fn tier3_cql_cosmos_and_neo4j_bolt_enforce_guardrails_and_dlp() {
    // 1. Cassandra / ScyllaDB CQL native binary framing
    let cql_bytes = encode_cql_query_frame(7, "SELECT amount FROM ledger WHERE tenant_id = 't1'");
    let frame = parse_cql_frame(&cql_bytes).expect("parse CQL");
    assert_eq!(frame.opcode, CQL_OP_QUERY);
    assert_eq!(frame.stream_id, 7);
    let q = decode_cql_long_string(&frame.body).expect("decode CQL");
    assert!(guard_cql_query(&q, GatewayRole::ReadOnlyAnalyst, Some("tenant_id")).is_ok());

    assert!(guard_cql_query(
        "SELECT * FROM ledger WHERE amount > 10 ALLOW FILTERING",
        GatewayRole::ReadOnlyAnalyst,
        Some("tenant_id")
    )
    .is_err());
    assert!(guard_cql_query("SELECT * FROM ledger", GatewayRole::ReadOnlyAnalyst, Some("tenant_id")).is_err());
    assert!(guard_cql_query("DROP TABLE ledger", GatewayRole::BranchDev, None).is_err());
    let err_frame = build_cql_error_frame(7, "ALLOW FILTERING denied");
    assert_eq!(parse_cql_frame(&err_frame).unwrap().opcode, CQL_OP_ERROR);
    let (_, cql_hits) = redact_cql_outbound(b"card=4111-1111-1111-1111");
    assert!(cql_hits >= 1);

    // 2. Azure Cosmos DB
    let sess = SessionContext {
        agent_id: "cosmos-agent".into(),
        role: GatewayRole::ReadOnlyAnalyst,
        tenant_id: Some("tenant_a".into()),
        branch_scope: None,
        token_id: None,
        expires_at: None,
    };
    let c_pol = CosmosProxyPolicy::default();
    assert!(guard_cosmos_request("POST", true, Some("[\"tenant_a\"]"), &sess, &c_pol).is_ok());
    assert!(guard_cosmos_request("POST", true, None, &sess, &c_pol).is_err());
    assert!(guard_cosmos_request("POST", true, Some("[\"tenant_b\"]"), &sess, &c_pol).is_err());
    assert!(guard_cosmos_request("DELETE", false, Some("[\"tenant_a\"]"), &sess, &c_pol).is_err());
    assert!(check_cosmos_ru_budget(250.0, &c_pol).is_err());

    // 3. Neo4j Bolt chunked framing + Cypher guardrails
    let bolt = encode_bolt_chunked_message(b"MATCH (n:Account) RETURN n LIMIT 5");
    assert_eq!(
        decode_bolt_chunked_message(&bolt).expect("decode bolt"),
        b"MATCH (n:Account) RETURN n LIMIT 5"
    );
    assert!(guard_cypher_query("MATCH (a)-[:SENT*1..3]->(b) RETURN a, b LIMIT 10", GatewayRole::ReadOnlyAnalyst, 4).is_ok());
    assert!(guard_cypher_query("MATCH (n) DETACH DELETE n", GatewayRole::BranchDev, 4).is_err());
    assert!(guard_cypher_query("MATCH (a)-[*]->(b) RETURN a, b", GatewayRole::ReadOnlyAnalyst, 4).is_err());
    assert!(guard_cypher_query("MATCH (a)-[:SENT*1..12]->(b) RETURN a, b", GatewayRole::ReadOnlyAnalyst, 4).is_err());
    assert!(guard_cypher_query("CALL apoc.export.csv.all('/tmp/out.csv', {})", GatewayRole::BranchDev, 4).is_err());
    let mut node = json!({"node":{"props":{"note":"PAN 4111-1111-1111-1111"}}});
    assert!(redact_cypher_json(&mut node) >= 1);
}

#[test]
fn compatibility_certification_cockroachdb_over_pg_and_tidb_over_mysql() {
    // 6.8 CockroachDB over PostgreSQL AST guardrail
    let crdb_read = parse_and_guard_sql(
        "SELECT id, balance FROM accounts WHERE tenant_id = 't1' LIMIT 25",
        SqlDialect::Postgres,
        false,
    )
    .expect("CockroachDB safe SELECT must pass PG guard");
    assert_eq!(crdb_read.kind, StatementKind::Select);

    let crdb_drop = parse_and_guard_sql(
        "DROP TABLE accounts CASCADE",
        SqlDialect::Postgres,
        false,
    )
    .expect("CockroachDB DROP TABLE parses and classifies Drop");
    assert_eq!(crdb_drop.kind, StatementKind::Drop);

    // 6.8 TiDB over MySQL AST guardrail (TiFlash optimizer hint + destructive TRUNCATE)
    let tidb_read = parse_and_guard_sql(
        "SELECT /*+ READ_FROM_STORAGE(TIFLASH[orders]) */ id, total FROM orders WHERE tenant_id = 't1' LIMIT 20",
        SqlDialect::Mysql,
        false,
    )
    .expect("TiDB TiFlash hinted SELECT must pass MySQL guard");
    assert_eq!(tidb_read.kind, StatementKind::Select);

    let tidb_trunc = parse_and_guard_sql("TRUNCATE TABLE orders", SqlDialect::Mysql, false)
        .expect("TiDB TRUNCATE parses and classifies Truncate");
    assert_eq!(tidb_trunc.kind, StatementKind::Truncate);
}
