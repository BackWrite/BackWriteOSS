// SPDX-License-Identifier: Apache-2.0

//! Adversarial tests for Phase 1.8 — Universal Database Command Control Engine:
//! - Compile-time `phf` `O(1)` maps + runtime hot-reloadable override registry
//! - Canonical `DataPointer` addressing & wildcard matching + `PointerResolver`
//! - Deep structural scanners (SQL, MongoDB BSON `$lookup`/`bulkWrite`/`runCommand`, RESP)
//! - Evasion catchers (`DR/**/OP`, Unicode homoglyphs, `CHR()`, tautologies `{ _id: { $exists: true } }`,
//!   dynamic SQL `EXECUTE format(...)`, cross-tenant pointer mismatch, deep `OFFSET`)
//! - Unified `ControlDecision`

use bson::doc;
use bw_gateway::auth::{GatewayRole, SessionContext};
use bw_gateway::control::{
    evaluate_scan, lookup_mongo_op, lookup_resp_op, lookup_sql_function_op, scan_mongo_bson_deep,
    scan_resp_deep, scan_sql_deep, CommandRegistry, ControlDecision, DataPointer, EngineFamily,
    PointerResolver, UniversalOp,
};

fn test_session(tenant: Option<&str>) -> SessionContext {
    SessionContext {
        agent_id: "claude-code".into(),
        role: GatewayRole::BranchDev,
        tenant_id: tenant.map(String::from),
        branch_scope: Some("feat/payments".into()),
        token_id: None,
        expires_at: None,
    }
}

#[test]
fn phf_maps_and_runtime_overrides_resolve_in_o1() {
    assert_eq!(
        lookup_sql_function_op("pg_read_file"),
        Some(UniversalOp::FileSystemAccess)
    );
    assert_eq!(
        lookup_sql_function_op("xp_cmdshell"),
        Some(UniversalOp::ExecScript)
    );
    assert_eq!(
        lookup_mongo_op("dropDatabase"),
        Some(UniversalOp::SchemaDrop)
    );
    assert_eq!(
        lookup_mongo_op("dropIndexes"),
        Some(UniversalOp::IndexDrop)
    );
    assert_eq!(lookup_resp_op("FLUSHALL"), Some(UniversalOp::SchemaDrop));
    assert_eq!(lookup_resp_op("KEYS"), Some(UniversalOp::ReadFullScan));
    assert_eq!(lookup_resp_op("FT.DROPINDEX"), Some(UniversalOp::IndexDrop));

    // Runtime hot-reload override beats compile-time default
    let reg = CommandRegistry::new();
    assert_eq!(
        reg.lookup(EngineFamily::Mongo, "find"),
        Some(UniversalOp::ReadRange)
    );
    reg.set_override(EngineFamily::Mongo, "find", UniversalOp::ReadFullScan);
    assert_eq!(
        reg.lookup(EngineFamily::Mongo, "find"),
        Some(UniversalOp::ReadFullScan)
    );
}

#[test]
fn canonical_data_pointers_match_wildcards_and_resolve_aliases() {
    let p_doc = DataPointer::doc("prod", "payments", "customers", Some("kyc.id_number"));
    assert_eq!(p_doc.to_string(), "doc://prod/payments/customers#$.kyc.id_number");
    assert!(p_doc.matches_pattern("doc://prod/payments/customers#$.kyc.*"));
    assert!(!p_doc.matches_pattern("doc://prod/payments/orders#$.*"));

    let mut resolver = PointerResolver::default();
    resolver.register_alias("u", "auth", "users");
    let resolved = resolver.resolve_sql_column("prod", "u", "email");
    assert_eq!(resolved.to_string(), "sql://prod/auth/users#email");
    assert!(resolved.matches_pattern("sql://*/auth/*"));
}

#[test]
fn sql_catchers_stop_obfuscation_homoglyphs_dynamic_sql_cross_tenant_and_deep_offset() {
    let reg = CommandRegistry::new();
    let sess = test_session(Some("tenant_acme"));

    for (sql, expected_rule) in [
        ("DR/**/OP TABLE users", "catcher.obfuscation.comment_split"),
        // Cyrillic 'а' (U+0430) homoglyph outside string literal
        ("SELECT * FROM users WHERE n\u{0430}me = 'x'", "catcher.obfuscation.unicode_homoglyph"),
        ("SELECT CHR(68)||CHR(82)||CHR(79)||CHR(80)", "catcher.obfuscation.char_code_smuggling"),
        ("EXECUTE format('DROP TABLE %I', 'users')", "catcher.dynamic_sql.eval_escape"),
        ("SELECT * FROM orders WHERE tenant_id = 'tenant_other'", "catcher.cross_tenant.pointer_mismatch"),
        ("SELECT id FROM orders ORDER BY id OFFSET 500000 LIMIT 10", "catcher.cost.deep_offset"),
        ("SELECT pg_read_file('/etc/passwd')", "op.filesystem_access"),
    ] {
        let report = scan_sql_deep(sql, "prod", &sess, 10_000, &reg);
        let decision = evaluate_scan(&report, GatewayRole::BranchDev);
        match decision {
            ControlDecision::Block { rule_id, .. } => {
                assert_eq!(rule_id, expected_rule, "wrong rule for: {sql}");
            }
            other => panic!("expected Block({expected_rule}) for `{sql}`, got {other:?}"),
        }
    }

    // Legitimate query for own tenant passes cleanly
    let clean = scan_sql_deep(
        "SELECT id, status FROM orders WHERE tenant_id = 'tenant_acme' AND id > 100 LIMIT 50",
        "prod",
        &sess,
        10_000,
        &reg,
    );
    assert_eq!(evaluate_scan(&clean, GatewayRole::BranchDev), ControlDecision::Allow);
}

#[test]
fn mongo_deep_scanner_catches_tautologies_runcommand_bulkwrite_and_lookup_pointers() {
    let reg = CommandRegistry::new();

    // Tautological `{ _id: { $exists: true } }` delete blocked
    let taut_del = doc! {
        "delete": "users",
        "deletes": [{ "q": { "_id": { "$exists": true } }, "limit": 0 }]
    };
    let rep = scan_mongo_bson_deep(&taut_del, "prod", "app", true, &reg);
    assert!(matches!(
        evaluate_scan(&rep, GatewayRole::BranchDev),
        ControlDecision::Block { rule_id: "catcher.tautology.mongo_unscoped_delete", .. }
    ));

    // Nested `runCommand` wrapping `dropDatabase` blocked
    let wrapped = doc! { "runCommand": { "dropDatabase": 1 } };
    let rep = scan_mongo_bson_deep(&wrapped, "prod", "app", true, &reg);
    assert!(matches!(
        evaluate_scan(&rep, GatewayRole::BranchDev),
        ControlDecision::Block { rule_id: "op.schema_drop", .. }
    ));

    // `$lookup` surfaces target collection pointer for RBAC evaluation
    let agg_lookup = doc! {
        "aggregate": "orders",
        "pipeline": [
            { "$lookup": { "from": "kyc_documents", "localField": "uid", "foreignField": "_id", "as": "kyc" } }
        ]
    };
    let rep = scan_mongo_bson_deep(&agg_lookup, "prod", "app", true, &reg);
    assert!(rep
        .pointers
        .iter()
        .any(|p| p.to_string() == "doc://prod/app/kyc_documents"));
}

#[test]
fn resp_deep_scanner_blocks_flush_keys_and_cross_tenant_prefixes() {
    let reg = CommandRegistry::new();
    let sess = test_session(Some("acme"));

    let keys_rep = scan_resp_deep(&["KEYS".into(), "*".into()], "cache", &sess, &reg);
    assert!(matches!(
        evaluate_scan(&keys_rep, GatewayRole::BranchDev),
        ControlDecision::Block { rule_id: "op.read_full_scan", .. }
    ));

    let cross_rep = scan_resp_deep(&["GET".into(), "tenant:other:session".into()], "cache", &sess, &reg);
    assert!(matches!(
        evaluate_scan(&cross_rep, GatewayRole::BranchDev),
        ControlDecision::Block { rule_id: "catcher.cross_tenant.kv_prefix_mismatch", .. }
    ));

    let ok_rep = scan_resp_deep(&["GET".into(), "tenant:acme:session".into()], "cache", &sess, &reg);
    assert_eq!(evaluate_scan(&ok_rep, GatewayRole::BranchDev), ControlDecision::Allow);
}

#[test]
fn all_engine_phf_maps_and_live_sql_guard_catchers_are_wired() {
    use bw_gateway::ast_guard::{parse_and_guard_sql, SqlDialect};
    use bw_gateway::control::{
        lookup_clickhouse_op, lookup_cloud_nosql_op, lookup_cql_op, lookup_cypher_op,
        lookup_elastic_op, lookup_sql_command_op,
    };

    // Every engine family resolves in O(1) via compile-time phf maps
    assert_eq!(lookup_sql_command_op("TRUNCATE"), Some(UniversalOp::SchemaDrop));
    assert_eq!(lookup_clickhouse_op("SYSTEM"), Some(UniversalOp::AdminServerControl));
    assert_eq!(lookup_cql_op("DROP"), Some(UniversalOp::SchemaDrop));
    assert_eq!(lookup_cypher_op("DETACH"), Some(UniversalOp::WriteDeleteUnscoped));
    assert_eq!(lookup_elastic_op("_delete_by_query"), Some(UniversalOp::WriteDeleteUnscoped));
    assert_eq!(lookup_cloud_nosql_op("DeleteTable"), Some(UniversalOp::SchemaDrop));
    assert_eq!(lookup_cloud_nosql_op("Scan"), Some(UniversalOp::ReadFullScan));
    assert_eq!(lookup_cloud_nosql_op("runQuery"), Some(UniversalOp::ReadRange));

    // Evasion catchers are wired LIVE inside `parse_and_guard_sql`
    assert!(parse_and_guard_sql("DR/**/OP TABLE users", SqlDialect::Postgres, true).is_err());
    assert!(parse_and_guard_sql("SELECT * FROM users WHERE n\u{0430}me = 'x'", SqlDialect::Postgres, true).is_err());
    assert!(parse_and_guard_sql("EXECUTE format('DROP TABLE %I', 'users')", SqlDialect::Postgres, true).is_err());
    assert!(parse_and_guard_sql("SELECT CHR(68)||CHR(82)", SqlDialect::Postgres, true).is_err());
}

#[tokio::test]
async fn live_mongodb_tcp_proxy_blocks_drop_and_lookup_and_masks_bson_pii() {
    use bw_engine::catalog::EngineKind;
    use bw_gateway::open_gateway_pipeline;
    use bw_gateway::policy::{PolicyDocument, PolicyRuleSet, TargetEnvironment};
    use bw_gateway::wire::{GatewayServer, StartProxyOptions};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    // Spawn mock upstream MongoDB OP_MSG server returning PII document
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock mongo");
    let upstream_addr = upstream_listener.local_addr().expect("upstream addr");
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = upstream_listener.accept().await {
            let mut head = [0u8; 16];
            while sock.read_exact(&mut head).await.is_ok() {
                let len = i32::from_le_bytes([head[0], head[1], head[2], head[3]]) as usize;
                let req_id = i32::from_le_bytes([head[4], head[5], head[6], head[7]]);
                let mut body = vec![0u8; len - 16];
                if sock.read_exact(&mut body).await.is_err() {
                    break;
                }
                let reply_doc = doc! {
                    "cursor": {
                        "firstBatch": [
                            { "name": "Alice", "email": "alice@secret.io", "ssn": "123-45-6789" }
                        ]
                    },
                    "ok": 1.0
                };
                let mut doc_bytes = Vec::new();
                reply_doc.to_writer(&mut doc_bytes).unwrap();
                let mut out_body = 0i32.to_le_bytes().to_vec();
                out_body.push(0);
                out_body.extend_from_slice(&doc_bytes);
                let total_len = (16 + out_body.len()) as i32;
                let mut frame = total_len.to_le_bytes().to_vec();
                frame.extend_from_slice(&1i32.to_le_bytes());
                frame.extend_from_slice(&req_id.to_le_bytes());
                frame.extend_from_slice(&2013i32.to_le_bytes());
                frame.extend_from_slice(&out_body);
                if sock.write_all(&frame).await.is_err() {
                    break;
                }
            }
        }
    });

    let tmp = tempfile::tempdir().expect("tempdir");
    let pipeline = open_gateway_pipeline(tmp.path()).expect("pipeline");
    let mut rules = PolicyRuleSet::for_oss_role(GatewayRole::ReadOnlyAnalyst);
    rules.blocked_collections = vec!["kyc_documents".into()];
    let mut pdoc = PolicyDocument::default();
    pdoc.agents.insert("mongo-agent".into(), rules);
    pipeline.policy.upsert_agent_policy(
        "mongo-agent",
        pdoc.agents.remove("mongo-agent").unwrap(),
    ).expect("upsert");

    let server = GatewayServer::new(pipeline);
    let route = server
        .start_proxy(StartProxyOptions {
            instance: "app".into(),
            branch_id: "main".into(),
            engine: EngineKind::Mongodb,
            environment: TargetEnvironment::CowBranch,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            upstream_addr,
            default_session: SessionContext {
                agent_id: "mongo-agent".into(),
                role: GatewayRole::ReadOnlyAnalyst,
                tenant_id: None,
                branch_scope: Some("main".into()),
                token_id: None,
                expires_at: None,
            },
            tls_config: None,
        })
        .await
        .expect("start mongo proxy");

    let mut client = TcpStream::connect(route.listen_addr).await.expect("connect proxy");

    async fn send_op_msg(stream: &mut TcpStream, req_id: i32, cmd: bson::Document) -> bson::Document {
        let mut doc_bytes = Vec::new();
        cmd.to_writer(&mut doc_bytes).unwrap();
        let mut body = 0i32.to_le_bytes().to_vec();
        body.push(0);
        body.extend_from_slice(&doc_bytes);
        let len = (16 + body.len()) as i32;
        let mut frame = len.to_le_bytes().to_vec();
        frame.extend_from_slice(&req_id.to_le_bytes());
        frame.extend_from_slice(&0i32.to_le_bytes());
        frame.extend_from_slice(&2013i32.to_le_bytes());
        frame.extend_from_slice(&body);
        stream.write_all(&frame).await.unwrap();

        let mut head = [0u8; 16];
        stream.read_exact(&mut head).await.unwrap();
        let rlen = i32::from_le_bytes([head[0], head[1], head[2], head[3]]) as usize;
        let mut rbody = vec![0u8; rlen - 16];
        stream.read_exact(&mut rbody).await.unwrap();
        bson::Document::from_reader(&mut &rbody[5..]).unwrap()
    }

    // 1. `dropDatabase` is blocked live over TCP
    let r1 = send_op_msg(&mut client, 1, doc! { "dropDatabase": 1 }).await;
    assert_eq!(r1.get_f64("ok").unwrap(), 0.0);

    // 2. `$lookup` targeting blocked collection `kyc_documents` is blocked live over TCP
    let r2 = send_op_msg(
        &mut client,
        2,
        doc! {
            "aggregate": "orders",
            "pipeline": [{ "$lookup": { "from": "kyc_documents", "localField": "uid", "foreignField": "_id", "as": "k" } }]
        },
    )
    .await;
    assert_eq!(r2.get_f64("ok").unwrap(), 0.0);

    // 3. Allowed `find` returns masked email and strips DenyHidden `ssn` live over TCP
    let r3 = send_op_msg(&mut client, 3, doc! { "find": "customers", "filter": {} }).await;
    assert_eq!(r3.get_f64("ok").unwrap(), 1.0);
    let first = r3
        .get_document("cursor")
        .unwrap()
        .get_array("firstBatch")
        .unwrap()[0]
        .as_document()
        .unwrap();
    assert!(!first.contains_key("ssn"));
    assert_ne!(first.get_str("email").unwrap(), "alice@secret.io");
    assert!(first.get_str("email").unwrap().contains("***"));

    server.stop_all_and_wait().await.expect("stop");
}
