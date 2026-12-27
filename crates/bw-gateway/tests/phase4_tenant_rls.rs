// SPDX-License-Identifier: Apache-2.0
//! Phase 4.3 Per-Transaction PostgreSQL RLS & Cross-Tenant SQL Isolation Tests.

use bw_gateway::auth::{
    validate_sql_tenant_isolation, validate_tenant_id_charset, wrap_postgres_transaction_rls,
    wrap_postgres_transaction_rls_with_state, GatewayRole, PostgresTxState, SessionContext,
};

#[test]
fn per_transaction_rls_wraps_set_local_and_blocks_cross_tenant_queries() {
    let sess = SessionContext {
        agent_id: "claude-code".into(),
        role: GatewayRole::BranchDev,
        tenant_id: Some("tenant_a".into()),
        branch_scope: Some("main".into()),
        token_id: Some("tok-1".into()),
        expires_at: None,
    };

    // Idle standalone query wraps in BEGIN; SELECT set_config(..., true); <sql>; COMMIT
    let wrapped = wrap_postgres_transaction_rls(&sess, "SELECT * FROM orders", 5000, 2000);
    assert!(wrapped.starts_with("BEGIN;"));
    assert!(wrapped.contains("SELECT set_config('app.tenant_id', 'tenant_a', true)"));
    assert!(wrapped.ends_with("SELECT * FROM orders; COMMIT"));

    // Active transaction (psql / Prisma / Drizzle `BEGIN ... COMMIT`) MUST NOT nest BEGIN/COMMIT
    let in_tx = wrap_postgres_transaction_rls_with_state(
        &sess,
        "SELECT * FROM orders",
        PostgresTxState::InTransaction,
        5000,
        2000,
    )
    .expect("in_tx");
    assert!(!in_tx.starts_with("BEGIN;"));
    assert!(!in_tx.ends_with("COMMIT"));
    assert!(in_tx.contains("SELECT set_config('app.tenant_id', 'tenant_a', true)"));

    // Explicit `BEGIN` in Idle state attaches set_config without duplicating BEGIN
    let begin_stmt = wrap_postgres_transaction_rls_with_state(
        &sess,
        "BEGIN",
        PostgresTxState::Idle,
        5000,
        2000,
    )
    .expect("begin");
    assert_eq!(begin_stmt.matches("BEGIN").count(), 1);
    assert!(begin_stmt.contains("SELECT set_config('app.tenant_id', 'tenant_a', true)"));

    // Charset validation rejects SQL-injection characters in tenant_id
    assert!(validate_tenant_id_charset("tenant_a").is_ok());
    assert!(validate_tenant_id_charset("tenant_a'; DROP TABLE users;--").is_err());

    // Same-tenant queries pass
    assert!(validate_sql_tenant_isolation(
        "SELECT * FROM orders WHERE tenant_id = 'tenant_a'",
        "tenant_a"
    )
    .is_ok());
    assert!(validate_sql_tenant_isolation(
        "INSERT INTO orders (id, tenant_id, amount) VALUES (1, 'tenant_a', 500)",
        "tenant_a"
    )
    .is_ok());

    // Cross-tenant WHERE, CTE, INSERT, and SET app.tenant_id tampering MUST be denied
    assert!(validate_sql_tenant_isolation(
        "SELECT * FROM orders WHERE tenant_id = 'tenant_b'",
        "tenant_a"
    )
    .is_err());
    assert!(validate_sql_tenant_isolation(
        "WITH leaked AS (SELECT * FROM orders o WHERE o.tenant_id = 'tenant_b') SELECT * FROM leaked",
        "tenant_a"
    )
    .is_err());
    assert!(validate_sql_tenant_isolation(
        "INSERT INTO orders (id, tenant_id, amount) VALUES (2, 'tenant_b', 999)",
        "tenant_a"
    )
    .is_err());
    assert!(validate_sql_tenant_isolation(
        "SET LOCAL app.tenant_id = 'tenant_b'",
        "tenant_a"
    )
    .is_err());
}
