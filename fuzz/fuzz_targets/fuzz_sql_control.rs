#![no_main]

use bw_gateway::ast_guard::{parse_and_guard_sql, SqlDialect};
use bw_gateway::control::{evaluate_scan, scan_sql_deep, CommandRegistry};
use bw_gateway::{GatewayRole, SessionContext};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let sql = String::from_utf8_lossy(data);
    let session = SessionContext {
        agent_id: "fuzz-agent".into(),
        role: GatewayRole::BranchDev,
        tenant_id: Some("tenant_fuzz".into()),
        branch_scope: Some("main".into()),
        token_id: None,
        expires_at: None,
    };
    let registry = CommandRegistry::new();

    // Must never panic or stack-overflow regardless of malformed SQL or deep nesting.
    let _ = parse_and_guard_sql(&sql, SqlDialect::Postgres, true);
    let _ = parse_and_guard_sql(&sql, SqlDialect::Mysql, true);
    let report = scan_sql_deep(&sql, "fuzz-db", &session, 1000, &registry);
    let _decision = evaluate_scan(&report, GatewayRole::BranchDev);
});
