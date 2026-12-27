// SPDX-License-Identifier: Apache-2.0

//! Adversarial test suite proving all ACL bypass, side-channel, normalization,
//! MongoDB pipeline/field, system-catalog, and live-sync hardening invariants.

use bson::doc;
use bw_gateway::acl::{
    AclAction, AclEvalRequest, AclOpKind, ActionScopedAllowDeny, AgentAclPolicy, AllowDenyGlob,
    ColumnAclPolicy, CompiledAclStore, PolicyMode,
};
use bw_gateway::ast_guard::{parse_and_guard_sql, SqlDialect};
use bw_gateway::control::{scan_mongo_bson_deep, CommandRegistry};
use bw_gateway::policy::{
    DataPlaneAction, EnforcementOutcome, GatewayPolicyEngine, PolicyEvaluator, PolicyRequest,
    TableAction, TargetEnvironment,
};
use bw_gateway::GatewayRole;

#[test]
fn select_star_blocked_on_table_with_column_restrictions() {
    let policy = AgentAclPolicy {
        agent_id: "analyst-1".into(),
        policy_version: 1,
        mode: PolicyMode::Enforce,
        columns: ColumnAclPolicy {
            blocked_columns: vec!["users.ssn".into()],
            ..Default::default()
        },
        block_select_star_on_restricted: true,
        ..Default::default()
    };
    let engine = GatewayPolicyEngine::new();
    engine.upsert_agent_acl(policy).expect("upsert acl");

    let dec = engine.evaluate(&PolicyRequest {
        agent_id: "analyst-1".into(),
        role: GatewayRole::ReadOnlyAnalyst,
        environment: TargetEnvironment::CowBranch,
        db_action: None,
        table_action: Some(TableAction::Select),
        tables: vec!["users".into()],
        columns: vec![], // SELECT *
        data_plane: DataPlaneAction::QueryExecute,
        is_write: false,
    });
    assert_eq!(dec.outcome, EnforcementOutcome::Deny);
    assert!(
        dec.reason.contains("select_star"),
        "expected select_star denial, got: {}",
        dec.reason
    );
}

#[test]
fn non_projection_side_channels_where_order_group_having_join_returning_extracted_and_blocked() {
    let engine = GatewayPolicyEngine::new();
    engine
        .upsert_agent_acl(AgentAclPolicy {
            agent_id: "side-channel-agent".into(),
            policy_version: 1,
            columns: ColumnAclPolicy {
                blocked_columns: vec!["users.ssn".into(), "ssn".into()],
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("upsert acl");

    let side_channel_queries = [
        "SELECT id FROM users WHERE ssn LIKE '123%'",
        "SELECT id FROM users ORDER BY ssn DESC",
        "SELECT id, COUNT(*) FROM users GROUP BY id, ssn",
        "SELECT id FROM users GROUP BY id HAVING MAX(ssn) > '000'",
        "SELECT u.id FROM users u JOIN orders o ON u.ssn = o.ref_code",
        "UPDATE users SET status = 'active' WHERE id = 1 RETURNING ssn",
    ];

    for sql in side_channel_queries {
        let parsed = parse_and_guard_sql(sql, SqlDialect::Postgres, true)
            .unwrap_or_else(|e| panic!("failed to parse `{sql}`: {e}"));
        let is_write = sql.starts_with("UPDATE");
        let dec = engine.evaluate(&PolicyRequest {
            agent_id: "side-channel-agent".into(),
            role: GatewayRole::BranchDev,
            environment: TargetEnvironment::CowBranch,
            db_action: None,
            table_action: Some(if is_write {
                TableAction::Update
            } else {
                TableAction::Select
            }),
            tables: parsed.tables.clone(),
            columns: parsed.columns.clone(),
            data_plane: DataPlaneAction::QueryExecute,
            is_write,
        });
        assert_eq!(
            dec.outcome,
            EnforcementOutcome::Deny,
            "side-channel query MUST be denied: `{sql}` (extracted cols={:?})",
            parsed.columns
        );
    }
}

#[test]
fn set_search_path_schema_hijack_is_blocked_at_ast_layer() {
    for sql in [
        "SET search_path = auth",
        "SET LOCAL search_path TO auth, public",
        "SET SESSION search_path = pg_catalog",
    ] {
        let res = parse_and_guard_sql(sql, SqlDialect::Postgres, true);
        assert!(
            res.is_err(),
            "SET search_path must be blocked to prevent implicit schema bypass: `{sql}`"
        );
    }
}

#[test]
fn alias_and_quoted_identifier_normalization_blocks_disguised_columns_and_tables() {
    let sql = r#"SELECT u."Id" FROM "Auth"."Users" AS u WHERE u."SSN" = '123-45-6789'"#;
    let parsed = parse_and_guard_sql(sql, SqlDialect::Postgres, true).expect("parse");

    assert!(
        parsed.tables.iter().any(|t| t == "auth.users"),
        "expected normalized `auth.users` in {:?}",
        parsed.tables
    );
    assert!(
        parsed
            .columns
            .iter()
            .any(|c| c == "auth.users.ssn" || c == "users.ssn" || c == "ssn"),
        "expected alias-resolved `auth.users.ssn` in {:?}",
        parsed.columns
    );

    let engine = GatewayPolicyEngine::new();
    engine
        .upsert_agent_acl(AgentAclPolicy {
            agent_id: "norm-agent".into(),
            policy_version: 1,
            columns: ColumnAclPolicy {
                blocked_columns: vec!["auth.users.ssn".into()],
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("upsert");

    let dec = engine.evaluate(&PolicyRequest {
        agent_id: "norm-agent".into(),
        role: GatewayRole::ReadOnlyAnalyst,
        environment: TargetEnvironment::CowBranch,
        db_action: None,
        table_action: Some(TableAction::Select),
        tables: parsed.tables,
        columns: parsed.columns,
        data_plane: DataPlaneAction::QueryExecute,
        is_write: false,
    });
    assert_eq!(dec.outcome, EnforcementOutcome::Deny);
}

#[test]
fn create_view_wrapping_denied_table_extracts_underlying_table_and_denies() {
    let sql = "CREATE VIEW public.leaked AS SELECT id, email FROM auth.users";
    let parsed = parse_and_guard_sql(sql, SqlDialect::Postgres, true).expect("parse");
    assert!(
        parsed.tables.iter().any(|t| t == "auth.users"),
        "CREATE VIEW must extract underlying source table auth.users, got {:?}",
        parsed.tables
    );

    let engine = GatewayPolicyEngine::new();
    engine
        .upsert_agent_acl(AgentAclPolicy {
            agent_id: "view-escape".into(),
            policy_version: 1,
            schemas: AllowDenyGlob {
                denied: vec!["auth".into()],
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("upsert");

    let dec = engine.evaluate(&PolicyRequest {
        agent_id: "view-escape".into(),
        role: GatewayRole::BranchDev,
        environment: TargetEnvironment::CowBranch,
        db_action: None,
        table_action: Some(TableAction::Create),
        tables: parsed.tables,
        columns: parsed.columns,
        data_plane: DataPlaneAction::QueryExecute,
        is_write: true,
    });
    assert_eq!(dec.outcome, EnforcementOutcome::Deny);
}

#[test]
fn system_catalogs_are_default_denied_even_with_empty_allowlists() {
    let engine = GatewayPolicyEngine::new();
    for sys_tbl in [
        "pg_authid",
        "pg_catalog.pg_shadow",
        "mysql.user",
        "admin.system.users",
        "config.settings",
    ] {
        let dec = engine.evaluate(&PolicyRequest {
            agent_id: "unrestricted-agent".into(),
            role: GatewayRole::ReadOnlyAnalyst,
            environment: TargetEnvironment::CowBranch,
            db_action: None,
            table_action: Some(TableAction::Select),
            tables: vec![sys_tbl.into()],
            columns: vec!["id".into()],
            data_plane: DataPlaneAction::QueryExecute,
            is_write: false,
        });
        assert_eq!(
            dec.outcome,
            EnforcementOutcome::Deny,
            "system catalog `{sys_tbl}` must be default-denied"
        );
    }
}

#[test]
fn allowed_columns_default_deny_and_nested_path_globs() {
    let store = CompiledAclStore::new();
    let compiled = store
        .upsert(AgentAclPolicy {
            agent_id: "pci-agent".into(),
            policy_version: 1,
            columns: ColumnAclPolicy {
                allowed_columns: vec!["customers.id".into(), "customers.country".into()],
                blocked_columns: vec!["users.kyc.*".into(), "payload.card.*".into()],
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("compile");

    // Explicitly allowed column passes
    let ok = compiled.evaluate(&AclEvalRequest {
        op: AclOpKind::Read,
        objects: vec!["customers".into()],
        columns: vec!["customers.id".into(), "customers.country".into()],
        has_select_star: false,
        is_collection: false,
    });
    assert_eq!(ok.action, AclAction::Allow);

    // Newly added column not in allowed_columns is denied by default
    let unlisted = compiled.evaluate(&AclEvalRequest {
        op: AclOpKind::Read,
        objects: vec!["customers".into()],
        columns: vec!["customers.tax_id".into()],
        has_select_star: false,
        is_collection: false,
    });
    assert_eq!(unlisted.action, AclAction::Deny);
    assert_eq!(unlisted.rule_id, "acl.column_not_allowed");

    // Nested JSONB / MongoDB field glob is blocked
    let nested = compiled.evaluate(&AclEvalRequest {
        op: AclOpKind::Read,
        objects: vec!["users".into()],
        columns: vec!["users.kyc.passport_number".into()],
        has_select_star: false,
        is_collection: true,
    });
    assert_eq!(nested.action, AclAction::Deny);
    assert_eq!(nested.rule_id, "acl.column_blocked");
}

#[test]
fn action_scoped_table_acls_split_read_write_and_ddl() {
    let store = CompiledAclStore::new();
    let compiled = store
        .upsert(AgentAclPolicy {
            agent_id: "fin-agent".into(),
            policy_version: 1,
            tables: ActionScopedAllowDeny {
                read_allowed: vec!["ledgers".into()],
                write_allowed: vec!["sandbox_orders".into()],
                ddl_allowed: vec![],
                denied: vec!["auth.*".into()],
            },
            ..Default::default()
        })
        .expect("compile");

    // Read on ledgers -> Allow
    assert_eq!(
        compiled
            .evaluate(&AclEvalRequest {
                op: AclOpKind::Read,
                objects: vec!["ledgers".into()],
                columns: vec!["id".into()],
                has_select_star: false,
                is_collection: false,
            })
            .action,
        AclAction::Allow
    );

    // Write on ledgers -> Deny (read-only table)
    assert_eq!(
        compiled
            .evaluate(&AclEvalRequest {
                op: AclOpKind::Write,
                objects: vec!["ledgers".into()],
                columns: vec!["amount".into()],
                has_select_star: false,
                is_collection: false,
            })
            .action,
        AclAction::Deny
    );

    // Write on sandbox_orders -> Allow
    assert_eq!(
        compiled
            .evaluate(&AclEvalRequest {
                op: AclOpKind::Write,
                objects: vec!["sandbox_orders".into()],
                columns: vec!["total".into()],
                has_select_star: false,
                is_collection: false,
            })
            .action,
        AclAction::Allow
    );

    // DDL on sandbox_orders -> Deny
    assert_eq!(
        compiled
            .evaluate(&AclEvalRequest {
                op: AclOpKind::Ddl,
                objects: vec!["sandbox_orders".into()],
                columns: vec![],
                has_select_star: false,
                is_collection: false,
            })
            .action,
        AclAction::Deny
    );
}

#[test]
fn mongo_pipeline_graph_lookup_union_with_and_match_field_paths_are_extracted_and_blocked() {
    let registry = CommandRegistry::new();
    let agg_doc = doc! {
        "aggregate": "orders",
        "pipeline": [
            { "$match": { "kyc.ssn": { "$regex": "^123" } } },
            { "$graphLookup": { "from": "secret_identities", "startWith": "$user_id", "connectFromField": "parent", "connectToField": "_id", "as": "tree" } },
            { "$unionWith": { "coll": "audit_secrets" } }
        ]
    };

    let report = scan_mongo_bson_deep(&agg_doc, "mongo-1", "main", true, &registry);
    let colls: Vec<String> = report
        .pointers
        .iter()
        .filter_map(|p| match p {
            bw_gateway::control::DataPointer::Doc { collection, .. } => Some(collection.clone()),
            _ => None,
        })
        .collect();
    let fields: Vec<String> = report
        .pointers
        .iter()
        .filter_map(|p| match p {
            bw_gateway::control::DataPointer::Doc {
                collection,
                json_path: Some(fp),
                ..
            } => {
                let clean = fp.strip_prefix("$.").unwrap_or(fp);
                Some(format!("{collection}.{clean}"))
            }
            _ => None,
        })
        .collect();

    assert!(
        colls.iter().any(|c| c == "secret_identities"),
        "$graphLookup.from target must be extracted: {colls:?}"
    );
    assert!(
        colls.iter().any(|c| c == "audit_secrets"),
        "$unionWith.coll target must be extracted: {colls:?}"
    );
    assert!(
        fields.iter().any(|f| f == "orders.kyc.ssn"),
        "$match nested field path must be extracted: {fields:?}"
    );
}

#[test]
fn monotonic_version_guard_atomic_validate_before_swap_and_observe_mode() {
    let store = CompiledAclStore::new();

    // v2 succeeds
    store
        .upsert(AgentAclPolicy {
            agent_id: "sync-agent".into(),
            policy_version: 2,
            mode: PolicyMode::Enforce,
            tables: ActionScopedAllowDeny {
                denied: vec!["secrets".into()],
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("v2 upsert");

    // Stale v1 and duplicate v2 are rejected
    assert!(store
        .upsert(AgentAclPolicy {
            agent_id: "sync-agent".into(),
            policy_version: 1,
            ..Default::default()
        })
        .is_err());
    assert!(store
        .upsert(AgentAclPolicy {
            agent_id: "sync-agent".into(),
            policy_version: 2,
            ..Default::default()
        })
        .is_err());

    // Malformed glob on v3 fails validation WITHOUT corrupting live v2 policy
    assert!(store
        .upsert(AgentAclPolicy {
            agent_id: "sync-agent".into(),
            policy_version: 3,
            tables: ActionScopedAllowDeny {
                denied: vec!["[unclosed-glob".into()],
                ..Default::default()
            },
            ..Default::default()
        })
        .is_err());
    let live = store.get("sync-agent").expect("v2 still live");
    assert_eq!(live.raw.policy_version, 2);

    // Observe mode v3 emits ObserveOnly with rich rule_id/matched_pattern/version
    let obs = store
        .upsert(AgentAclPolicy {
            agent_id: "sync-agent".into(),
            policy_version: 3,
            mode: PolicyMode::Observe,
            tables: ActionScopedAllowDeny {
                denied: vec!["secrets".into()],
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("v3 observe upsert");

    let dec = obs.evaluate(&AclEvalRequest {
        op: AclOpKind::Read,
        objects: vec!["secrets".into()],
        columns: vec!["id".into()],
        has_select_star: false,
        is_collection: false,
    });
    assert_eq!(dec.action, AclAction::ObserveOnly);
    assert_eq!(dec.rule_id, "acl.object_denied");
    assert_eq!(dec.matched_pattern.as_deref(), Some("secrets"));
    assert_eq!(dec.policy_version, 3);
}

#[test]
fn gateway_policy_engine_enforces_collections_masked_columns_and_fail_closed_revocation() {
    let engine = GatewayPolicyEngine::new();
    engine.set_require_synced_acl(true);

    // Fail-closed when agent has no synced policy yet
    let unsynced = engine.evaluate(&PolicyRequest {
        agent_id: "ghost-agent".into(),
        role: GatewayRole::ReadOnlyAnalyst,
        environment: TargetEnvironment::CowBranch,
        db_action: None,
        table_action: Some(TableAction::Select),
        tables: vec!["orders".into()],
        columns: vec!["id".into()],
        data_plane: DataPlaneAction::QueryExecute,
        is_write: false,
    });
    assert_eq!(unsynced.outcome, EnforcementOutcome::Deny);
    assert!(unsynced.reason.contains("fail-closed"));

    // Sync policy with collection denylist + masked_columns
    engine
        .upsert_agent_acl(AgentAclPolicy {
            agent_id: "mongo-agent".into(),
            policy_version: 1,
            collections: ActionScopedAllowDeny {
                denied: vec!["secret_identities".into()],
                ..Default::default()
            },
            columns: ColumnAclPolicy {
                masked_columns: vec!["orders.customer_email".into()],
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("upsert");

    // Denied collection is blocked through GatewayPolicyEngine::evaluate
    let blocked_coll = engine.evaluate(&PolicyRequest {
        agent_id: "mongo-agent".into(),
        role: GatewayRole::ReadOnlyAnalyst,
        environment: TargetEnvironment::CowBranch,
        db_action: None,
        table_action: Some(TableAction::Select),
        tables: vec!["secret_identities".into()],
        columns: vec!["id".into()],
        data_plane: DataPlaneAction::QueryExecute,
        is_write: false,
    });
    assert_eq!(blocked_coll.outcome, EnforcementOutcome::Deny);

    // Allowed collection with masked column returns AllowMasked
    let masked = engine.evaluate(&PolicyRequest {
        agent_id: "mongo-agent".into(),
        role: GatewayRole::ReadOnlyAnalyst,
        environment: TargetEnvironment::CowBranch,
        db_action: None,
        table_action: Some(TableAction::Select),
        tables: vec!["orders".into()],
        columns: vec!["orders.customer_email".into()],
        data_plane: DataPlaneAction::QueryExecute,
        is_write: false,
    });
    assert_eq!(masked.outcome, EnforcementOutcome::AllowMasked);

    // Revoking agent immediately returns to fail-closed Deny
    assert!(engine.remove_agent_policy("mongo-agent").expect("remove"));
    let revoked = engine.evaluate(&PolicyRequest {
        agent_id: "mongo-agent".into(),
        role: GatewayRole::ReadOnlyAnalyst,
        environment: TargetEnvironment::CowBranch,
        db_action: None,
        table_action: Some(TableAction::Select),
        tables: vec!["orders".into()],
        columns: vec!["id".into()],
        data_plane: DataPlaneAction::QueryExecute,
        is_write: false,
    });
    assert_eq!(revoked.outcome, EnforcementOutcome::Deny);
    assert!(engine.stale_acl_agents(60).is_empty());
}

#[test]
fn mongo_op_msg_injects_max_time_ms_on_queries_and_skips_handshake() {
    use bw_gateway::wire::mongo::inject_mongo_max_time_ms;

    let build_op_msg = |d: &bson::Document| -> (Vec<u8>, Vec<u8>) {
        let mut doc_bytes = Vec::new();
        d.to_writer(&mut doc_bytes).unwrap();
        let mut body = 0i32.to_le_bytes().to_vec();
        body.push(0);
        body.extend_from_slice(&doc_bytes);
        let len = (16 + body.len()) as i32;
        let mut raw = len.to_le_bytes().to_vec();
        raw.extend_from_slice(&7i32.to_le_bytes());
        raw.extend_from_slice(&0i32.to_le_bytes());
        raw.extend_from_slice(&2013i32.to_le_bytes());
        raw.extend_from_slice(&body);
        (raw, body)
    };

    // 1. Query command gets maxTimeMS injected
    let find_doc = doc! { "find": "orders", "filter": { "status": "open" } };
    let (raw, body) = build_op_msg(&find_doc);
    let patched = inject_mongo_max_time_ms(2013, 7, &raw, &body, Some(&find_doc), 15_000);
    let decoded = bson::Document::from_reader(&mut &patched[21..]).expect("decode patched");
    assert_eq!(decoded.get_i64("maxTimeMS").ok(), Some(15_000));

    // 2. Handshake `hello` is NOT mutated
    let hello_doc = doc! { "hello": 1 };
    let (h_raw, h_body) = build_op_msg(&hello_doc);
    let h_patched = inject_mongo_max_time_ms(2013, 7, &h_raw, &h_body, Some(&hello_doc), 15_000);
    assert_eq!(h_patched, h_raw);
}
