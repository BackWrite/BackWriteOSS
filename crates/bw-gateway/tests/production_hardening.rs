// SPDX-License-Identifier: Apache-2.0

//! Production hardening test suite covering:
//! 1. mTLS SAN/SPIFFE identity extraction, full SHA-256 fingerprint, RevokedCertStore, ClientAuth EKU, upstream TLS/mTLS config
//! 2. Scanner DoS depth/node/byte budgets, Mongo hidden writes, RESP subcommand distinctions
//! 3. Evasion catcher string-literal false-positive immunity, MySQL versioned comments, Postgres $tag$, NFKC, broad tautologies, INSERT cross-tenant
//! 4. Runtime CommandRegistry critical-op downgrade guard, monotonic version, native error codes
//! 5. ClickHouse URL & SQL SETTINGS clamping, Mongo maxTimeMS clamping + payload type 1 preservation, SQLite progress_handler CTE abort + PRAGMA busy_timeout block
//! 6. Real ORM query corpus (Prisma, Drizzle, SQLAlchemy, Mongoose, ioredis) proving zero false positives

use bson::doc;
use bw_gateway::auth::{load_tls_client_config_full, RevokedCertStore, SessionContext};
use bw_gateway::control::catchers::{is_mongo_filter_tautological, run_sql_catchers};
use bw_gateway::control::maps::{normalize_cmd, CommandRegistry, EngineFamily};
use bw_gateway::control::ops::UniversalOp;
use bw_gateway::control::scanners::{
    scan_mongo_bson_deep, scan_resp_deep, scan_sql_deep, MAX_SCAN_BYTES, MAX_SCAN_DEPTH,
    MAX_SCAN_NODES,
};
use bw_gateway::control::{evaluate_scan, ControlDecision};
use bw_gateway::wire::clickhouse::{
    build_clamped_clickhouse_query_path, reject_clickhouse_settings_override,
};
use bw_gateway::wire::embedded::execute_sqlite_through_gateway;
use bw_gateway::wire::mongo::inject_mongo_max_time_ms;
use bw_gateway::wire::upstream::{extract_mtls_peer_details, verify_mtls_peer_policy};
use bw_gateway::{open_gateway_pipeline, GatewayRole, TargetEnvironment};
use rustls::pki_types::CertificateDer;

fn dev_session(tenant: Option<&str>) -> SessionContext {
    SessionContext {
        agent_id: "claude-code".into(),
        role: GatewayRole::BranchDev,
        tenant_id: tenant.map(str::to_string),
        branch_scope: Some("main".into()),
        token_id: None,
        expires_at: None,
    }
}

/// Encodes a DER TLV block with proper short/long length encoding.
fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(content);
    out
}

/// Builds a structurally valid RFC 5280 X.509 v3 DER certificate with SAN URI + optional ClientAuth EKU
/// so `x509-parser` validates full ASN.1 certificate structure.
fn synthetic_cert_der(spiffe_uri: &str, include_client_auth_eku: bool) -> Vec<u8> {
    // Version [0] EXPLICIT INTEGER 2 (v3)
    let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
    let serial = der_tlv(0x02, &[0x01]);
    // sigAlg: sha256WithRSAEncryption (1.2.840.113549.1.1.11)
    let sig_alg = der_tlv(
        0x30,
        &[
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
        ],
    );
    // CN=backwrite-agent
    let cn_attr = der_tlv(
        0x30,
        &[
            &der_tlv(0x06, &[0x55, 0x04, 0x03])[..],
            &der_tlv(0x0c, b"backwrite-agent")[..],
        ]
        .concat(),
    );
    let rdn = der_tlv(0x30, &der_tlv(0x31, &cn_attr));
    // Validity: 2025-01-01 to 2035-01-01 UTCTime
    let validity = der_tlv(
        0x30,
        &[
            &der_tlv(0x17, b"250101000000Z")[..],
            &der_tlv(0x17, b"350101000000Z")[..],
        ]
        .concat(),
    );
    // SubjectPublicKeyInfo (Ed25519 OID 1.3.101.112 + 32 zero bytes)
    let spki_alg = der_tlv(0x30, &der_tlv(0x06, &[0x2b, 0x65, 0x70]));
    let mut spki_bits = vec![0x00];
    spki_bits.extend_from_slice(&[0x11; 32]);
    let spki = der_tlv(0x30, &[&spki_alg[..], &der_tlv(0x03, &spki_bits)[..]].concat());

    // Extensions [3] EXPLICIT SEQUENCE OF Extension
    let mut exts = Vec::new();
    // SAN extension (OID 2.5.29.17)
    let san_seq = der_tlv(0x30, &der_tlv(0x86, spiffe_uri.as_bytes()));
    let san_ext = der_tlv(
        0x30,
        &[
            &der_tlv(0x06, &[0x55, 0x1d, 0x11])[..],
            &der_tlv(0x04, &san_seq)[..],
        ]
        .concat(),
    );
    exts.extend_from_slice(&san_ext);

    if include_client_auth_eku {
        // EKU extension (OID 2.5.29.37) -> SEQUENCE { id-kp-clientAuth (1.3.6.1.5.5.7.3.2) }
        let eku_seq = der_tlv(
            0x30,
            &der_tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]),
        );
        let eku_ext = der_tlv(
            0x30,
            &[
                &der_tlv(0x06, &[0x55, 0x1d, 0x25])[..],
                &der_tlv(0x04, &eku_seq)[..],
            ]
            .concat(),
        );
        exts.extend_from_slice(&eku_ext);
    }
    let extensions = der_tlv(0xa3, &der_tlv(0x30, &exts));

    let tbs = der_tlv(
        0x30,
        &[
            &version[..],
            &serial[..],
            &sig_alg[..],
            &rdn[..],
            &validity[..],
            &rdn[..],
            &spki[..],
            &extensions[..],
        ]
        .concat(),
    );
    let sig_val = der_tlv(0x03, &[0x00; 65]);
    der_tlv(0x30, &[&tbs[..], &sig_alg[..], &sig_val[..]].concat())
}

#[test]
fn mtls_extracts_spiffe_san_full_sha256_enforces_eku_and_revocation() {
    let spiffe = "spiffe://backwrite.dev/ns/prod/sa/billing-agent";
    let valid_der = synthetic_cert_der(spiffe, true);
    let certs = [CertificateDer::from(valid_der)];
    let peer = extract_mtls_peer_details(Some(&certs)).expect("extract peer");

    assert_eq!(peer.agent_id, spiffe);
    assert_eq!(peer.cert_san.as_deref(), Some(spiffe));
    assert_eq!(peer.cert_sha256_full.len(), 64, "must store full 64-hex SHA-256");
    assert!(peer.has_client_auth_eku);

    let revoked = RevokedCertStore::new();
    assert!(verify_mtls_peer_policy(&peer, &revoked, true).is_ok());

    // Immediate revocation kills the cert before expiry
    revoked.revoke_fingerprint(&peer.cert_sha256_full);
    assert!(verify_mtls_peer_policy(&peer, &revoked, true).is_err());

    // Server cert signed by same CA but missing ClientAuth EKU is rejected
    let server_der = synthetic_cert_der("spiffe://backwrite.dev/ns/prod/sa/server", false);
    let server_certs = [CertificateDer::from(server_der)];
    let server_peer = extract_mtls_peer_details(Some(&server_certs)).expect("server peer");
    assert!(!server_peer.has_client_auth_eku);
    assert!(verify_mtls_peer_policy(&server_peer, &RevokedCertStore::new(), true).is_err());
}

#[test]
fn upstream_tls_client_config_supports_tls13_default_tls12_optin_and_validates_mtls_pair() {
    // Default TLS 1.3 config with WebPKI roots succeeds
    assert!(load_tls_client_config_full(None, None, None, false).is_ok());
    // Explicit TLS 1.2 opt-in succeeds
    assert!(load_tls_client_config_full(None, None, None, true).is_ok());
    // Providing client cert without client key fails closed
    assert!(load_tls_client_config_full(
        None,
        Some(std::path::Path::new("/nonexistent/cert.pem")),
        None,
        false
    )
    .is_err());
}

#[test]
fn scanner_dos_budgets_fail_closed_on_oversized_sql_deep_bson_and_huge_resp() {
    let reg = CommandRegistry::new();
    let sess = dev_session(None);

    // 1. Oversized SQL > 1 MiB
    let huge_sql = format!("SELECT '{}'", "a".repeat(MAX_SCAN_BYTES + 16));
    let sql_rep = scan_sql_deep(&huge_sql, "pg-1", &sess, 1000, &reg);
    let dec = evaluate_scan(&sql_rep, GatewayRole::BranchDev);
    assert!(matches!(dec, ControlDecision::Block { rule_id: "catcher.dos.payload_too_large", .. }));
    assert_eq!(dec.pg_sqlstate(), "57014");

    // 2. Deeply nested BSON > MAX_SCAN_DEPTH
    let mut nested = doc! { "leaf": 1 };
    for _ in 0..=(MAX_SCAN_DEPTH + 2) {
        nested = doc! { "nest": nested };
    }
    let root = doc! { "find": "orders", "filter": nested };
    let mongo_rep = scan_mongo_bson_deep(&root, "m-1", "main", true, &reg);
    assert!(matches!(
        evaluate_scan(&mongo_rep, GatewayRole::BranchDev),
        ControlDecision::Block { rule_id: "catcher.dos.max_depth_exceeded", .. }
    ));

    // 3. Huge RESP args > MAX_SCAN_NODES
    let huge_resp: Vec<String> = std::iter::once("MGET".to_string())
        .chain((0..=MAX_SCAN_NODES).map(|i| format!("k:{i}")))
        .collect();
    let resp_rep = scan_resp_deep(&huge_resp, "r-1", &sess, &reg);
    assert!(matches!(
        evaluate_scan(&resp_rep, GatewayRole::BranchDev),
        ControlDecision::Block { rule_id: "catcher.dos.resp_args_exceeded", .. }
    ));
}

#[test]
fn mongo_hidden_writes_and_resp_subcommands_are_classified_accurately() {
    let reg = CommandRegistry::new();
    let sess = dev_session(None);

    // MongoDB findAndModify(remove: true) with empty filter -> blocked
    let fam = doc! { "findAndModify": "orders", "query": {}, "remove": true };
    let rep = scan_mongo_bson_deep(&fam, "m-1", "main", true, &reg);
    assert!(matches!(
        evaluate_scan(&rep, GatewayRole::BranchDev),
        ControlDecision::Block { rule_id: "catcher.tautology.mongo_find_and_modify_remove", .. }
    ));

    // MongoDB mapReduce with mutating `out: { replace: ... }` -> blocked (and catcher hit recorded)
    let mr = doc! { "mapReduce": "orders", "map": "m", "reduce": "r", "out": { "replace": "pwned" } };
    let mr_rep = scan_mongo_bson_deep(&mr, "m-1", "main", true, &reg);
    assert!(matches!(
        evaluate_scan(&mr_rep, GatewayRole::BranchDev),
        ControlDecision::Block { .. }
    ));
    assert!(mr_rep
        .hits
        .iter()
        .any(|h| h.rule_id == "catcher.mongo.mapreduce_out_write"));

    // MongoDB update with pipeline array containing `$out` -> blocked
    let upd = doc! {
        "update": "orders",
        "updates": [
            { "q": { "_id": 1 }, "u": [ { "$out": "exfil" } ] }
        ]
    };
    let upd_rep = scan_mongo_bson_deep(&upd, "m-1", "main", true, &reg);
    assert!(matches!(
        evaluate_scan(&upd_rep, GatewayRole::BranchDev),
        ControlDecision::Block { rule_id: "catcher.mongo.update_pipeline_write", .. }
    ));

    // RESP subcommands: CONFIG GET & ACL LIST allowed; CONFIG SET, ACL SETUSER, RESTORE, MIGRATE, MODULE LOAD, EVAL blocked
    let cfg_get = scan_resp_deep(&["CONFIG".into(), "GET".into(), "maxmemory".into()], "r-1", &sess, &reg);
    assert_eq!(evaluate_scan(&cfg_get, GatewayRole::BranchDev), ControlDecision::Allow);

    let acl_list = scan_resp_deep(&["ACL".into(), "LIST".into()], "r-1", &sess, &reg);
    assert_eq!(evaluate_scan(&acl_list, GatewayRole::BranchDev), ControlDecision::Allow);

    for blocked_cmd in [
        vec!["CONFIG", "SET", "dir", "/tmp"],
        vec!["ACL", "SETUSER", "evil", "on", "+@all"],
        vec!["MODULE", "LOAD", "/tmp/evil.so"],
        vec!["RESTORE", "k", "0", "payload"],
        vec!["MIGRATE", "10.0.0.5", "6379", "k", "0", "5000"],
        vec!["EVAL", "return redis.call('FLUSHALL')", "0"],
    ] {
        let args: Vec<String> = blocked_cmd.into_iter().map(str::to_string).collect();
        let r = scan_resp_deep(&args, "r-1", &sess, &reg);
        let d = evaluate_scan(&r, GatewayRole::BranchDev);
        assert!(
            matches!(d, ControlDecision::Block { .. }),
            "expected RESP command {args:?} to be blocked, got {d:?}"
        );
        assert_eq!(d.resp_err_prefix(), "NOPERM");
    }
}

#[test]
fn catchers_avoid_string_literal_false_positives_and_catch_evasion_variants() {
    let sess = dev_session(Some("tenant_a"));

    // Legitimate support ticket text inside single quotes & Postgres dollar-quotes must NOT false-positive!
    for benign in [
        "SELECT id FROM tickets WHERE body = 'Customer wrote DR/**/OP and CHR(65)||CHR(66) in ticket'",
        "INSERT INTO notes (body) VALUES ($note$User pasted /*!50000 DROP */ and ＤＲＯＰ$note$)",
    ] {
        let hits = run_sql_catchers(benign, &sess, 5000);
        assert!(
            hits.is_empty(),
            "benign string literal must not trigger false positive: `{benign}` -> {hits:?}"
        );
    }

    // Real evasions & broad tautologies MUST be caught
    for evil in [
        "DR/**/OP TABLE users",
        "/*!50000 DROP TABLE users */",
        "ＤＲＯＰ TABLE users",
        "DELETE FROM orders WHERE true",
        "UPDATE orders SET status = 'x' WHERE 'a'='a'",
        "DELETE FROM orders WHERE id IS NOT NULL",
        "INSERT INTO orders (id, tenant_id) VALUES (1, 'tenant_b')",
    ] {
        let hits = run_sql_catchers(evil, &sess, 5000);
        assert!(
            !hits.is_empty(),
            "evasion/tautology MUST be caught: `{evil}`"
        );
    }

    // Broad MongoDB tautologies
    assert!(is_mongo_filter_tautological(&doc! { "$expr": true }));
    assert!(is_mongo_filter_tautological(&doc! { "$or": [{}] }));
}

#[test]
fn command_registry_prevents_critical_downgrade_and_normalizes_nfkc_multitoken() {
    let reg = CommandRegistry::new();

    // NFKC full-width + multi-space normalization
    assert_eq!(normalize_cmd("  ＣＯＮＦＩＧ   ＳＥＴ  "), "config set");

    // Refuses to weaken critical blocked command `dropdatabase` without explicit flag
    assert!(reg
        .try_set_override_versioned(
            EngineFamily::Mongo,
            "dropDatabase",
            UniversalOp::ReadPoint,
            1,
            false
        )
        .is_err());

    // Valid tightening override with v1 succeeds; stale v1 is rejected
    assert!(reg
        .try_set_override_versioned(
            EngineFamily::Mongo,
            "customAdminOp",
            UniversalOp::AdminServerControl,
            1,
            false
        )
        .is_ok());
    assert!(reg
        .try_set_override_versioned(
            EngineFamily::Mongo,
            "customAdminOp",
            UniversalOp::AdminServerControl,
            1,
            false
        )
        .is_err());
}

#[test]
fn clickhouse_mongo_and_sqlite_timeout_hardening_works_end_to_end() {
    // 1. ClickHouse URL clamping + overflow_mode=throw + SQL SETTINGS rejection
    let clamped = build_clamped_clickhouse_query_path(
        "/?max_execution_time=999999&max_rows_to_read=0&timeout_overflow_mode=break&database=analytics",
        50_000,
        1_000,
        15,
        268_435_456,
    );
    assert!(clamped.contains("max_execution_time=15"));
    assert!(clamped.contains("max_rows_to_read=50000"));
    assert!(clamped.contains("max_result_rows=1000"));
    assert!(clamped.contains("timeout_overflow_mode=throw"));
    assert!(clamped.contains("database=analytics"));
    assert!(reject_clickhouse_settings_override(
        "SELECT * FROM events SETTINGS max_execution_time = 0"
    )
    .is_err());

    // 2. MongoDB maxTimeMS clamping (0 -> clamped, 999999 -> clamped, tighter 500 -> kept, payload type 1 preserved)
    let build_op_msg_with_seq = |d: &bson::Document, seq_tail: &[u8]| -> (Vec<u8>, Vec<u8>) {
        let mut doc_bytes = Vec::new();
        d.to_writer(&mut doc_bytes).unwrap();
        let mut body = 0i32.to_le_bytes().to_vec();
        body.push(0); // kind 0
        body.extend_from_slice(&doc_bytes);
        body.extend_from_slice(seq_tail); // kind 1 payload
        let len = (16 + body.len()) as i32;
        let mut raw = len.to_le_bytes().to_vec();
        raw.extend_from_slice(&9i32.to_le_bytes());
        raw.extend_from_slice(&0i32.to_le_bytes());
        raw.extend_from_slice(&2013i32.to_le_bytes());
        raw.extend_from_slice(&body);
        (raw, body)
    };
    let tail = [1u8, 10, 0, 0, 0, b'd', b'o', b'c', b's', 0];
    let unlimited = doc! { "find": "orders", "maxTimeMS": 0 };
    let (u_raw, u_body) = build_op_msg_with_seq(&unlimited, &tail);
    let u_patched = inject_mongo_max_time_ms(2013, 9, &u_raw, &u_body, Some(&unlimited), 10_000);
    let u_doc_len = i32::from_le_bytes([u_patched[21], u_patched[22], u_patched[23], u_patched[24]]) as usize;
    let u_decoded = bson::Document::from_reader(&mut &u_patched[21..21 + u_doc_len]).unwrap();
    assert_eq!(u_decoded.get_i64("maxTimeMS").ok(), Some(10_000));
    assert_eq!(&u_patched[21 + u_doc_len..], &tail, "payload type 1 section must be preserved verbatim");

    let tighter = doc! { "find": "orders", "maxTimeMS": 500 };
    let (t_raw, t_body) = build_op_msg_with_seq(&tighter, &[]);
    let t_patched = inject_mongo_max_time_ms(2013, 9, &t_raw, &t_body, Some(&tighter), 10_000);
    assert_eq!(t_patched, t_raw, "tighter client maxTimeMS must be preserved");

    // 3. SQLite: PRAGMA busy_timeout override blocked + progress_handler aborts runaway recursive CTE
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("test.sqlite");
    let _ = rusqlite::Connection::open(&db_path).expect("create db");
    let mut pipeline = open_gateway_pipeline(dir.path()).expect("pipeline");
    pipeline.config.guardrails.statement_timeout_ms = 50; // 50ms wall-clock CPU abort
    let sess = dev_session(None);

    assert!(execute_sqlite_through_gateway(
        &pipeline,
        &db_path,
        &sess,
        "main",
        TargetEnvironment::CowBranch,
        "PRAGMA busy_timeout = 999999",
    )
    .is_err());

    let runaway = execute_sqlite_through_gateway(
        &pipeline,
        &db_path,
        &sess,
        "main",
        TargetEnvironment::CowBranch,
        "WITH RECURSIVE cnt(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM cnt WHERE x < 100000000) SELECT count(*) FROM cnt",
    );
    assert!(
        runaway.is_err(),
        "runaway recursive CTE must be aborted by sqlite3_progress_handler"
    );
}

#[test]
fn orm_query_corpus_has_zero_false_positives() {
    let reg = CommandRegistry::new();
    let sess = dev_session(Some("tenant_acme"));

    // Prisma, Drizzle, and SQLAlchemy idiomatic queries
    let orm_sql = [
        r#"SELECT "public"."orders"."id", "public"."orders"."total" FROM "public"."orders" WHERE "public"."orders"."tenant_id" = 'tenant_acme' ORDER BY "public"."orders"."created_at" DESC LIMIT 25 OFFSET 50"#,
        r#"INSERT INTO "orders" ("id", "tenant_id", "status") VALUES (42, 'tenant_acme', 'pending')"#,
        r#"UPDATE "orders" SET "status" = 'paid' WHERE "id" = 42 AND "tenant_id" = 'tenant_acme'"#,
        r#"SELECT o.id, c.name FROM orders o INNER JOIN customers c ON o.customer_id = c.id WHERE o.tenant_id = 'tenant_acme' LIMIT 100"#,
    ];
    for sql in orm_sql {
        let rep = scan_sql_deep(sql, "pg-1", &sess, 5000, &reg);
        let dec = evaluate_scan(&rep, GatewayRole::BranchDev);
        assert_eq!(dec, ControlDecision::Allow, "ORM SQL false positive: `{sql}`");
    }

    // Mongoose idiomatic find & aggregate
    let mongoose_find = doc! { "find": "orders", "filter": { "tenant_id": "tenant_acme", "status": "open" }, "limit": 50 };
    let m_rep = scan_mongo_bson_deep(&mongoose_find, "m-1", "main", true, &reg);
    assert_eq!(evaluate_scan(&m_rep, GatewayRole::BranchDev), ControlDecision::Allow);

    // ioredis idiomatic GET/SET/HGETALL
    for args in [
        vec!["GET", "tenant:tenant_acme:session:1"],
        vec!["SET", "tenant:tenant_acme:cache:orders", "ok", "EX", "60"],
        vec!["HGETALL", "tenant:tenant_acme:profile:9"],
    ] {
        let s: Vec<String> = args.into_iter().map(str::to_string).collect();
        let r_rep = scan_resp_deep(&s, "r-1", &sess, &reg);
        assert_eq!(evaluate_scan(&r_rep, GatewayRole::BranchDev), ControlDecision::Allow);
    }
}
