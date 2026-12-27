// SPDX-License-Identifier: Apache-2.0
//! Phase 5 Exit Gate Integration Tests:
//! - MSSQL TDS 7.x framing, MsSqlDialect guardrails, native ERROR token & outbound DLP
//! - Firestore v1 REST path ACLs, write/delete blocking, read budget & stringValue DLP
//! - DynamoDB SigV4, Scan/DDL/PartiQL blocking, partition-key tenant isolation, RCU cap & AttributeValue DLP
//! - Protocol Parity: ClickHouse RowBinary/partition guard, Valkey Cluster CRC16/MOVED/ACL, libSQL Hrana & DuckDB Flight SQL

use bw_gateway::auth::{GatewayRole, SessionContext};
use bw_gateway::wire::dynamodb::{
    check_dynamodb_consumed_capacity, guard_dynamodb_request, redact_dynamodb_json,
    sign_dynamodb_upstream_sigv4, DynamoDbProxyPolicy,
};
use bw_gateway::wire::firestore::{
    guard_firestore_request, redact_firestore_json, FirestoreProxyPolicy,
};
use bw_gateway::wire::mssql::{
    build_tds_error_packet, decode_tds_rpc_sql, decode_tds_sql_batch, encode_tds_sql_batch_packet,
    guard_tsql_batch, parse_tds_prelogin_encryption, redact_tds_outbound_payload,
    TdsEncryptionMode, TDS_SQL_BATCH, TDS_TABULAR_RESULT,
};
use bw_gateway::wire::parity::{
    decode_clickhouse_varint, encode_clickhouse_varint, guard_clickhouse_partition_pruning,
    guard_duckdb_flight_sql, guard_libsql_hrana_pipeline, parse_cluster_redirect,
    redact_clickhouse_rowbinary_strings, redact_libsql_hrana_response, redis_cluster_hash_slot,
    render_valkey_acl_setuser,
};
use serde_json::json;

#[test]
fn mssql_tds_framing_tsql_guardrails_error_token_and_outbound_dlp() {
    let pkt = encode_tds_sql_batch_packet("SELECT TOP 10 id, status FROM dbo.orders");
    assert_eq!(pkt[0], TDS_SQL_BATCH);
    let decoded = decode_tds_sql_batch(&pkt[8..]).expect("decode UTF-16LE batch");
    assert_eq!(decoded, "SELECT TOP 10 id, status FROM dbo.orders");
    assert!(guard_tsql_batch(&decoded, GatewayRole::ReadOnlyAnalyst).is_ok());

    // Dangerous MSSQL ops and un-scoped DML MUST be blocked
    for bad in [
        "EXEC xp_cmdshell 'whoami'",
        "SELECT * FROM OPENROWSET('SQLNCLI', 'Server=evil;', 'SELECT 1')",
        "EXEC sp_configure 'xp_cmdshell', 1",
        "UPDATE dbo.orders SET status = 'void'",
        "DELETE FROM dbo.orders",
        "SELECT 1; DROP TABLE dbo.orders",
    ] {
        assert!(
            guard_tsql_batch(bad, GatewayRole::BranchDev).is_err(),
            "MSSQL guard MUST block: {bad}"
        );
    }

    // Native TDS ERROR (0xAA) + DONE (0xFD) packet synthesis
    let err_pkt = build_tds_error_packet(50001, "blocked by Backwrite");
    assert_eq!(err_pkt[0], TDS_TABULAR_RESULT);
    assert_eq!(err_pkt[8], 0xAA); // ERROR token

    // Outbound DLP redacts PAN/email inside TDS result payload
    let (clean, hits) =
        redact_tds_outbound_payload(b"card=4111-1111-1111-1111 email=alice@acme.com");
    assert!(hits >= 1);
    let s = String::from_utf8(clean).unwrap();
    assert!(!s.contains("4111-1111-1111-1111"));

    // PRELOGIN encryption token (0x01) parsing catches plaintext ENCRYPT_OFF
    let prelogin = vec![0x01, 0x00, 0x06, 0x00, 0x01, 0xFF, 0x00];
    assert_eq!(
        parse_tds_prelogin_encryption(&prelogin),
        Some(TdsEncryptionMode::EncryptOff)
    );

    // RPC (0x03) sp_executesql (proc_id=10) with NVARCHAR (0xE7) embedded SQL is extracted & blocked
    let mut rpc = Vec::new();
    rpc.extend_from_slice(&0xFFFFu16.to_le_bytes());
    rpc.extend_from_slice(&10u16.to_le_bytes()); // sp_executesql
    rpc.push(0xE7); // NVARCHAR
    rpc.extend_from_slice(&4000u16.to_le_bytes());
    rpc.extend_from_slice(&[0u8; 5]); // collation
    let bad_sql: Vec<u8> = "DELETE FROM dbo.orders"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    rpc.extend_from_slice(&(bad_sql.len() as u16).to_le_bytes());
    rpc.extend_from_slice(&bad_sql);
    let chunks = decode_tds_rpc_sql(&rpc);
    assert!(chunks.iter().any(|c| c == "sp_executesql"));
    assert!(chunks.iter().any(|c| c == "DELETE FROM dbo.orders"));
    assert!(guard_tsql_batch("DELETE FROM dbo.orders", GatewayRole::BranchDev).is_err());
}

#[test]
fn firestore_proxy_enforces_collections_read_caps_writes_and_string_value_dlp() {
    let policy = FirestoreProxyPolicy {
        allowed_collections: vec!["orders".into(), "catalog".into()],
        denied_collections: vec!["kyc_documents".into(), "secrets".into()],
        max_reads_per_request: 50,
        read_only: true,
    };

    assert!(guard_firestore_request(
        "GET",
        "/v1/projects/p/databases/(default)/documents/orders?pageSize=25",
        None,
        GatewayRole::ReadOnlyAnalyst,
        &policy
    )
    .is_ok());

    // Denied collection, unallowlisted collection, excessive pageSize, and writes MUST fail
    assert!(guard_firestore_request(
        "GET",
        "/v1/projects/p/databases/(default)/documents/kyc_documents",
        None,
        GatewayRole::ReadOnlyAnalyst,
        &policy
    )
    .is_err());
    assert!(guard_firestore_request(
        "GET",
        "/v1/projects/p/databases/(default)/documents/orders?pageSize=500",
        None,
        GatewayRole::ReadOnlyAnalyst,
        &policy
    )
    .is_err());
    assert!(guard_firestore_request(
        "POST",
        "/v1/projects/p/databases/(default)/documents:commit",
        Some(&json!({"writes":[]})),
        GatewayRole::BranchDev,
        &policy
    )
    .is_err());

    let mut doc = json!({
        "name": "projects/p/databases/(default)/documents/orders/1",
        "fields": {
            "note": { "stringValue": "contact alice@acme.com card 4111-1111-1111-1111" }
        }
    });
    let hits = redact_firestore_json(&mut doc);
    assert!(hits >= 1);
    let note = doc.pointer("/fields/note/stringValue").unwrap().as_str().unwrap();
    assert!(!note.contains("4111-1111-1111-1111"));
}

#[test]
fn dynamodb_proxy_enforces_sigv4_scan_tenant_partiql_rcu_and_dlp() {
    let policy = DynamoDbProxyPolicy {
        allowed_tables: vec!["payments".into()],
        block_scan: true,
        max_items_per_request: 100,
        require_sigv4: true,
        tenant_attribute: "tenant_id".into(),
        max_rcu_per_request: 25.0,
    };
    let sess = SessionContext {
        agent_id: "analyst-1".into(),
        role: GatewayRole::ReadOnlyAnalyst,
        tenant_id: Some("tenant_a".into()),
        branch_scope: None,
        token_id: None,
        expires_at: None,
    };
    let sigv4 = Some("AWS4-HMAC-SHA256 Credential=AKIA.../20261227/us-east-1/dynamodb/aws4_request, SignedHeaders=host, Signature=deadbeef");

    // Valid tenant-scoped Query succeeds
    let ok_query = json!({
        "TableName": "payments",
        "Limit": 50,
        "ExpressionAttributeValues": { ":tenant_id": { "S": "tenant_a" } }
    });
    assert!(guard_dynamodb_request("DynamoDB_20120810.Query", sigv4, &ok_query, &sess, &policy).is_ok());

    // Missing SigV4, Scan, DeleteTable, cross-tenant Key, and PartiQL cross-tenant MUST fail
    assert!(guard_dynamodb_request("DynamoDB_20120810.Query", None, &ok_query, &sess, &policy).is_err());
    assert!(guard_dynamodb_request("DynamoDB_20120810.Scan", sigv4, &json!({"TableName":"payments"}), &sess, &policy).is_err());
    assert!(guard_dynamodb_request("DynamoDB_20120810.DeleteTable", sigv4, &json!({"TableName":"payments"}), &sess, &policy).is_err());
    assert!(guard_dynamodb_request(
        "DynamoDB_20120810.GetItem",
        sigv4,
        &json!({"TableName":"payments","Key":{"tenant_id":{"S":"tenant_b"}}}),
        &sess,
        &policy
    )
    .is_err());
    assert!(guard_dynamodb_request(
        "DynamoDB_20120810.ExecuteStatement",
        sigv4,
        &json!({"Statement":"SELECT * FROM payments WHERE tenant_id = 'tenant_b'"}),
        &sess,
        &policy
    )
    .is_err());

    // RCU cap check
    assert!(check_dynamodb_consumed_capacity(
        &json!({"ConsumedCapacity":{"CapacityUnits": 80.0}}),
        &policy
    )
    .is_err());

    // AttributeValue DLP redaction
    let mut item = json!({"Item":{"memo":{"S":"PAN 4111-1111-1111-1111"}}});
    let hits = redact_dynamodb_json(&mut item);
    assert!(hits >= 1);
    assert!(!item["Item"]["memo"]["S"].as_str().unwrap().contains("4111-1111-1111-1111"));

    // BatchExecuteStatement & TransactWriteItems guards + upstream SigV4 re-signing
    assert!(guard_dynamodb_request(
        "DynamoDB_20120810.BatchExecuteStatement",
        sigv4,
        &json!({"Statements":[{"Statement":"SELECT * FROM payments WHERE tenant_id = 'tenant_b'"}]}),
        &sess,
        &policy
    )
    .is_err());
    let dev_sess = SessionContext {
        role: GatewayRole::BranchDev,
        ..sess.clone()
    };
    assert!(guard_dynamodb_request(
        "DynamoDB_20120810.TransactWriteItems",
        sigv4,
        &json!({"TransactItems":[{"Put":{"TableName":"payments","Item":{"tenant_id":{"S":"tenant_b"}}}}]}),
        &dev_sess,
        &policy
    )
    .is_err());
    let resigned = sign_dynamodb_upstream_sigv4(
        "us-east-1",
        "dynamodb.us-east-1.amazonaws.com",
        "DynamoDB_20120810.Query",
        br#"{"TableName":"payments","Limit":50}"#,
        "AKIA_VAULTED_KEY",
        "vaulted_secret_key",
        Some("session_tok"),
    )
    .expect("resign sigv4");
    assert!(resigned.authorization.starts_with("AWS4-HMAC-SHA256 Credential=AKIA_VAULTED_KEY/"));
}

#[test]
fn protocol_parity_clickhouse_valkey_cluster_libsql_and_duckdb_flight() {
    // 1. ClickHouse LEB128 varint + RowBinary DLP + partition-pruning guard
    let mut buf = Vec::new();
    let s1 = "card 4111-1111-1111-1111";
    encode_clickhouse_varint(s1.len() as u64, &mut buf);
    buf.extend_from_slice(s1.as_bytes());
    let (clean, hits) = redact_clickhouse_rowbinary_strings(&buf).expect("rowbinary dlp");
    assert!(hits >= 1);
    let (new_len, consumed) = decode_clickhouse_varint(&clean).unwrap();
    assert_eq!(consumed + new_len as usize, clean.len());
    assert!(guard_clickhouse_partition_pruning(
        "SELECT count() FROM events WHERE event_date >= '2026-12-01'",
        &["event_date"]
    )
    .is_ok());
    assert!(guard_clickhouse_partition_pruning("SELECT count() FROM events", &["event_date"]).is_err());

    // 2. Valkey Cluster CRC16-XMODEM hash slot + MOVED redirect + ACL SETUSER
    assert_eq!(
        redis_cluster_hash_slot(b"{tenant_a}:orders"),
        redis_cluster_hash_slot(b"{tenant_a}:invoices")
    );
    let redir = parse_cluster_redirect("-MOVED 3999 10.0.1.5:6379\r\n").expect("MOVED");
    assert_eq!(redir.slot, 3999);
    assert_eq!(redir.host, "10.0.1.5");
    assert_eq!(redir.port, 6379);
    let acl = render_valkey_acl_setuser("claude", GatewayRole::ReadOnlyAnalyst, &["tenant_a:"]);
    assert!(acl.contains("-@dangerous") && acl.contains("~tenant_a:*"));

    // 3. libSQL Hrana v2 pipeline guard + response DLP & DuckDB Flight SQL guard
    assert!(guard_libsql_hrana_pipeline(
        &json!({"requests":[{"type":"execute","stmt":{"sql":"DROP TABLE users"}}]}),
        GatewayRole::BranchDev
    )
    .is_err());
    let mut hrana_resp = json!({"results":[{"response":{"result":{"rows":[[{"type":"text","value":"card 4111-1111-1111-1111"}]]}}}]});
    assert!(redact_libsql_hrana_response(&mut hrana_resp) >= 1);
    assert!(guard_duckdb_flight_sql("SELECT * FROM read_parquet('http://169.254.169.254/latest')", GatewayRole::ReadOnlyAnalyst).is_err());
}
