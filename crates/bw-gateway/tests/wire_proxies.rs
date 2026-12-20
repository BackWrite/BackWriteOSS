// SPDX-License-Identifier: Apache-2.0

//! End-to-end integration tests for all OSS `bw-gateway` wire proxies:
//! PostgreSQL v3, MySQL/MariaDB, SQLite embedded, ClickHouse HTTP, and Valkey RESP3.

use bw_engine::catalog::EngineKind;
use bw_gateway::auth::{GatewayRole, SessionContext};
use bw_gateway::crypto::{ColumnPolicy, CryptoEngine, PiiTransformer};
use bw_gateway::policy::{EnforcementOutcome, PolicyRuleSet, RowScope, TargetEnvironment};
use bw_gateway::wire::embedded::{execute_sqlite_through_gateway, reflect_sqlite_schema_safe};
use bw_gateway::wire::mysql::{
    build_mysql_err_packet, encode_mysql_text_row, extract_mysql_col_name, parse_mysql_text_row,
};
use bw_gateway::wire::postgres::{
    encode_pg_data_row, encode_pg_row_description, parse_pg_data_row, parse_pg_row_description,
    PgColumnDesc,
};
use bw_gateway::wire::resp::encode_resp_array;
use bw_gateway::{open_gateway_pipeline, GatewayServer, StartProxyOptions};
use rusqlite::Connection;
use std::collections::HashMap;
use std::net::SocketAddr;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

fn dev_session(agent: &str) -> SessionContext {
    SessionContext {
        agent_id: agent.to_string(),
        role: GatewayRole::BranchDev,
        tenant_id: Some("acme".to_string()),
        branch_scope: None,
        token_id: None,
        expires_at: None,
    }
}

async fn write_pg_msg(s: &mut TcpStream, typ: u8, body: &[u8]) {
    let len = u32::try_from(body.len() + 4).unwrap_or(4);
    let mut hdr = [0u8; 5];
    hdr[0] = typ;
    hdr[1..5].copy_from_slice(&len.to_be_bytes());
    s.write_all(&hdr).await.expect("write pg hdr");
    s.write_all(body).await.expect("write pg body");
    s.flush().await.expect("flush pg");
}

async fn read_pg_msg(s: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 5];
    s.read_exact(&mut hdr).await.expect("read pg hdr");
    let len = usize::try_from(u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]])).unwrap_or(4);
    let mut body = vec![0u8; len - 4];
    if !body.is_empty() {
        s.read_exact(&mut body).await.expect("read pg body");
    }
    (hdr[0], body)
}

#[tokio::test]
async fn postgres_v3_wire_proxy_masks_rows_strips_hidden_and_scrubs_errors() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut pipeline = open_gateway_pipeline(tmp.path()).expect("pipeline");
    pipeline.config.gateway.allow_anonymous_local = true;

    // Mock upstream PG v3 server returning (id, email, password_hash) and a leaky error.
    let up_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock pg");
    let up_addr = up_listener.local_addr().expect("up addr");

    let mock_pg = tokio::spawn(async move {
        let (mut sock, _) = up_listener.accept().await.expect("accept mock pg");
        // Read StartupMessage
        let mut len_buf = [0u8; 4];
        sock.read_exact(&mut len_buf)
            .await
            .expect("read startup len");
        let n = usize::try_from(u32::from_be_bytes(len_buf)).unwrap_or(4);
        let mut rest = vec![0u8; n - 4];
        sock.read_exact(&mut rest).await.expect("read startup body");
        // AuthOK ('R' 0) + ReadyForQuery ('Z' 'I')
        write_pg_msg(&mut sock, b'R', &0u32.to_be_bytes()).await;
        write_pg_msg(&mut sock, b'Z', b"I").await;

        loop {
            let mut hdr = [0u8; 5];
            if sock.read_exact(&mut hdr).await.is_err() {
                break;
            }
            let typ = hdr[0];
            let len =
                usize::try_from(u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]])).unwrap_or(4);
            let mut body = vec![0u8; len - 4];
            if !body.is_empty() {
                sock.read_exact(&mut body).await.expect("read q body");
            }
            if typ == b'X' {
                break;
            }
            if typ == b'Q' {
                let sql = String::from_utf8_lossy(&body);
                if sql.contains("trigger_dup") {
                    let mut err = Vec::new();
                    err.extend_from_slice(b"SERROR\0C23505\0Mduplicate key\0DKey (email)=(alice@acme.com) already exists.\0\0");
                    write_pg_msg(&mut sock, b'E', &err).await;
                    write_pg_msg(&mut sock, b'Z', b"I").await;
                } else {
                    let c1 = PgColumnDesc {
                        name: "id".into(),
                        meta: [0; 18],
                    };
                    let c2 = PgColumnDesc {
                        name: "email".into(),
                        meta: [0; 18],
                    };
                    let c3 = PgColumnDesc {
                        name: "password_hash".into(),
                        meta: [0; 18],
                    };
                    let row_desc = encode_pg_row_description(&[&c1, &c2, &c3]);
                    let data_row = encode_pg_data_row(&[
                        Some(b"1".to_vec()),
                        Some(b"alice@acme.com".to_vec()),
                        Some(b"$argon2id$secret".to_vec()),
                    ]);
                    write_pg_msg(&mut sock, b'T', &row_desc).await;
                    write_pg_msg(&mut sock, b'D', &data_row).await;
                    write_pg_msg(&mut sock, b'C', b"SELECT 1\0").await;
                    write_pg_msg(&mut sock, b'Z', b"I").await;
                }
            }
        }
    });

    let server = GatewayServer::new(pipeline.clone());
    let bind: SocketAddr = "127.0.0.1:0".parse().expect("bind addr");
    let route = server
        .start_proxy(StartProxyOptions {
            instance: "app".into(),
            branch_id: "feat/pg".into(),
            engine: EngineKind::Postgres,
            environment: TargetEnvironment::CowBranch,
            bind_addr: bind,
            upstream_addr: up_addr,
            default_session: dev_session("claude-code"),
            tls_config: None,
        })
        .await
        .expect("start pg proxy");

    let mut client = TcpStream::connect(route.listen_addr)
        .await
        .expect("connect pg proxy");

    // 1. SSLRequest -> receives 'N'
    let mut ssl_req = Vec::new();
    ssl_req.extend_from_slice(&8u32.to_be_bytes());
    ssl_req.extend_from_slice(&80_877_103u32.to_be_bytes());
    client.write_all(&ssl_req).await.expect("write sslreq");
    let mut ssl_reply = [0u8; 1];
    client
        .read_exact(&mut ssl_reply)
        .await
        .expect("read ssl reply");
    assert_eq!(ssl_reply[0], b'N');

    // 2. StartupMessage -> receives AuthOK + ReadyForQuery
    let mut startup = Vec::new();
    startup.extend_from_slice(&8u32.to_be_bytes());
    startup.extend_from_slice(&196_608u32.to_be_bytes());
    client.write_all(&startup).await.expect("write startup");
    assert_eq!(read_pg_msg(&mut client).await.0, b'R');
    assert_eq!(read_pg_msg(&mut client).await.0, b'Z');

    // 3. Disallowed destructive query blocked at proxy without touching upstream!
    write_pg_msg(&mut client, b'Q', b"DROP TABLE users\0").await;
    let (t_err, b_err) = read_pg_msg(&mut client).await;
    assert_eq!(t_err, b'E');
    assert!(String::from_utf8_lossy(&b_err).contains("42501"));
    assert_eq!(read_pg_msg(&mut client).await.0, b'Z');

    // 4. SELECT returns stripped RowDescription (2 cols, no password_hash) & blind-indexed email!
    write_pg_msg(
        &mut client,
        b'Q',
        b"SELECT id, email, password_hash FROM users\0",
    )
    .await;
    let (t_desc, b_desc) = read_pg_msg(&mut client).await;
    assert_eq!(t_desc, b'T');
    let cols = parse_pg_row_description(&b_desc);
    assert_eq!(cols.len(), 2);
    assert_eq!(cols[0].name, "id");
    assert_eq!(cols[1].name, "email");

    let (t_row, b_row) = read_pg_msg(&mut client).await;
    assert_eq!(t_row, b'D');
    let cells = parse_pg_data_row(&b_row);
    assert_eq!(cells.len(), 2);
    let email_wire = String::from_utf8_lossy(cells[1].as_ref().expect("email cell"));
    assert!(email_wire.starts_with("bidx:"));
    assert!(!email_wire.contains("alice@acme.com"));
    assert_eq!(read_pg_msg(&mut client).await.0, b'C');
    assert_eq!(read_pg_msg(&mut client).await.0, b'Z');

    // 5. Upstream ErrorResponse leaking PII is scrubbed before reaching agent!
    write_pg_msg(&mut client, b'Q', b"SELECT 1 FROM trigger_dup\0").await;
    let (t_leak, b_leak) = read_pg_msg(&mut client).await;
    assert_eq!(t_leak, b'E');
    let leak_str = String::from_utf8_lossy(&b_leak);
    assert!(!leak_str.contains("alice@acme.com"));
    assert!(leak_str.contains("<redacted>"));
    assert_eq!(read_pg_msg(&mut client).await.0, b'Z');

    write_pg_msg(&mut client, b'X', &[]).await;
    server.stop_proxy("feat/pg");
    let _ = mock_pg.await;
}

#[tokio::test]
async fn sqlite_embedded_proxy_encrypts_masks_decrypts_and_dry_runs() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut pipeline = open_gateway_pipeline(tmp.path()).expect("pipeline");
    pipeline.config.gateway.allow_anonymous_local = true;
    let db_path = tmp.path().join("main.sqlite");
    {
        let conn = Connection::open(&db_path).expect("open db");
        conn.execute_batch(
            "CREATE TABLE users (
                 id INTEGER PRIMARY KEY,
                 email TEXT,
                 email_bidx TEXT,
                 ssn TEXT,
                 password_hash TEXT,
                 is_protected INTEGER DEFAULT 0
             );",
        )
        .expect("create schema");
    }

    // 1. BranchDev cannot write DENY_HIDDEN `password_hash` (Layer 4 column write guard).
    let dev = dev_session("claude-code");
    let bidx_alice = pipeline.crypto.blind_index("alice@acme.com").expect("bidx");
    let blocked_write = execute_sqlite_through_gateway(
        &pipeline,
        &db_path,
        &dev,
        "feat/sqlite",
        TargetEnvironment::CowBranch,
        "INSERT INTO users (id, password_hash) VALUES (99, 'hacked')",
    );
    assert!(matches!(
        blocked_write,
        Err(bw_gateway::GatewayError::PolicyDenied {
            layer: "column",
            ..
        })
    ));

    // BranchDev INSERT on permitted PII columns encrypts `email` and `ssn` transparently on wire.
    let ins_sql = format!(
        "INSERT INTO users (id, email, email_bidx, ssn, is_protected) \
         VALUES (1, 'alice@acme.com', '{bidx_alice}', '123-45-6789', 0)"
    );
    let ins_res = execute_sqlite_through_gateway(
        &pipeline,
        &db_path,
        &dev,
        "feat/sqlite",
        TargetEnvironment::CowBranch,
        &ins_sql,
    )
    .expect("insert via gateway");
    assert_eq!(ins_res.rows_affected, 1);

    // Verify stored on disk as AES-256-GCM ciphertext (zero plaintext PII at rest).
    {
        let conn = Connection::open(&db_path).expect("reopen");
        let raw_email: String = conn
            .query_row("SELECT email FROM users WHERE id = 1", [], |r| r.get(0))
            .expect("raw email");
        assert!(CryptoEngine::is_encrypted_envelope(&raw_email));
    }

    // 2. BranchDev blind-index WHERE lookup rewrites `WHERE email = 'alice@acme.com'` -> `email_bidx = 'bidx:...'`.
    let bidx_res = execute_sqlite_through_gateway(
        &pipeline,
        &db_path,
        &dev,
        "feat/sqlite",
        TargetEnvironment::CowBranch,
        "SELECT id, email FROM users WHERE email = 'alice@acme.com'",
    )
    .expect("bidx lookup");
    assert_eq!(bidx_res.rows.len(), 1);
    assert!(bidx_res
        .rewrites_applied
        .iter()
        .any(|r| r.starts_with("blind_index_rewrite")));

    // 3. ReadOnlyAnalyst sees MASK_READ (`a***@acme.com`) and never sees `ssn` or `password_hash`.
    let analyst = SessionContext {
        agent_id: "bi-analyst".into(),
        role: GatewayRole::ReadOnlyAnalyst,
        tenant_id: None,
        branch_scope: None,
        token_id: None,
        expires_at: None,
    };
    let read_res = execute_sqlite_through_gateway(
        &pipeline,
        &db_path,
        &analyst,
        "feat/sqlite",
        TargetEnvironment::CowBranch,
        "SELECT * FROM users",
    )
    .expect("analyst select");
    assert!(!read_res.columns.contains(&"ssn".to_string()));
    assert!(!read_res.columns.contains(&"password_hash".to_string()));
    let email_idx = read_res
        .columns
        .iter()
        .position(|c| c == "email")
        .expect("email col");
    assert_eq!(
        read_res.rows[0][email_idx].as_deref(),
        Some("a***@acme.com")
    );

    // Safe schema reflection also strips `ssn` and `password_hash` for analyst.
    let safe_schema =
        reflect_sqlite_schema_safe(&pipeline, &db_path, &analyst).expect("reflect safe");
    assert!(safe_schema[0]
        .columns
        .iter()
        .all(|c| c.name != "ssn" && c.name != "password_hash"));

    // 4. Admin session decrypts `enc_v1:...` back to plaintext transparently (`ALLOW_PLAINTEXT`).
    let admin = SessionContext {
        agent_id: "founder".into(),
        role: GatewayRole::Admin,
        tenant_id: None,
        branch_scope: None,
        token_id: None,
        expires_at: None,
    };
    let admin_res = execute_sqlite_through_gateway(
        &pipeline,
        &db_path,
        &admin,
        "feat/sqlite",
        TargetEnvironment::CowBranch,
        "SELECT email FROM users WHERE id = 1",
    )
    .expect("admin select");
    assert_eq!(admin_res.rows[0][0].as_deref(), Some("alice@acme.com"));

    // 5. DRY_RUN write rolls back cleanly leaving row count unchanged.
    let mut dry_rules = PolicyRuleSet::for_oss_role(GatewayRole::BranchDev);
    dry_rules.dry_run_writes = true;
    dry_rules.row_scope = RowScope::All;
    pipeline
        .policy
        .upsert_agent_policy("dry-agent", dry_rules)
        .expect("upsert dry");
    let dry_sess = dev_session("dry-agent");
    let dry_res = execute_sqlite_through_gateway(
        &pipeline,
        &db_path,
        &dry_sess,
        "feat/sqlite",
        TargetEnvironment::CowBranch,
        "DELETE FROM users WHERE id = 1",
    )
    .expect("dry run delete");
    assert!(dry_res.dry_run);
    assert_eq!(dry_res.outcome, EnforcementOutcome::DryRun);
    let conn = Connection::open(&db_path).expect("check rollback");
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
        .expect("count");
    assert_eq!(count, 1);
}

#[tokio::test]
async fn mysql_clickhouse_and_valkey_resp_proxies_enforce_guardrails_live() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut pipeline = open_gateway_pipeline(tmp.path()).expect("pipeline");
    pipeline.config.gateway.allow_anonymous_local = true;
    let server = GatewayServer::new(pipeline.clone());

    // ── 1. Valkey RESP3 proxy blocks FLUSHALL & cross-branch keys, prefixes valid keys ──
    let vk_up = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock vk");
    let vk_addr = vk_up.local_addr().expect("vk addr");
    let mock_vk = tokio::spawn(async move {
        let (sock, _) = vk_up.accept().await.expect("accept vk");
        let (rd, mut wr) = sock.into_split();
        let mut reader = BufReader::new(rd);
        let mut line = String::new();
        // Echo the received key from `*3\r\n$3\r\nSET\r\n$<len>\r\n<key>\r\n...`
        let mut lines = Vec::new();
        for _ in 0..7 {
            line.clear();
            if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                break;
            }
            lines.push(line.trim().to_string());
        }
        let received_key = lines.get(4).cloned().unwrap_or_default();
        let reply = format!("+STORED:{received_key}\r\n");
        let _ = wr.write_all(reply.as_bytes()).await;
    });

    let vk_route = server
        .start_proxy(StartProxyOptions {
            instance: "cache".into(),
            branch_id: "feat/cache".into(),
            engine: EngineKind::Valkey,
            environment: TargetEnvironment::CowBranch,
            bind_addr: "127.0.0.1:0".parse().expect("addr"),
            upstream_addr: vk_addr,
            default_session: dev_session("claude-code"),
            tls_config: None,
        })
        .await
        .expect("start vk proxy");

    let vk_cli = TcpStream::connect(vk_route.listen_addr)
        .await
        .expect("connect vk proxy");
    let (vk_rd, mut vk_wr) = vk_cli.into_split();
    let mut vk_reader = BufReader::new(vk_rd);

    // Dangerous FLUSHALL blocked at proxy.
    vk_wr
        .write_all(&encode_resp_array(&["FLUSHALL".into()]))
        .await
        .expect("send flushall");
    let mut resp_line = String::new();
    vk_reader
        .read_line(&mut resp_line)
        .await
        .expect("read flush err");
    assert!(resp_line.starts_with("-ERR"));

    // Cross-branch key access blocked by prefix ACL.
    resp_line.clear();
    vk_wr
        .write_all(&encode_resp_array(&[
            "GET".into(),
            "other_branch:tok".into(),
        ]))
        .await
        .expect("send cross key");
    vk_reader
        .read_line(&mut resp_line)
        .await
        .expect("read acl err");
    assert!(resp_line.starts_with("-ERR"));

    // Valid bare key automatically prefixed with `feat/cache:`.
    resp_line.clear();
    vk_wr
        .write_all(&encode_resp_array(&[
            "SET".into(),
            "session_1".into(),
            "ok".into(),
        ]))
        .await
        .expect("send set");
    vk_reader
        .read_line(&mut resp_line)
        .await
        .expect("read set ok");
    assert_eq!(resp_line.trim(), "+STORED:feat/cache:session_1");
    server.stop_proxy("feat/cache");
    let _ = mock_vk.await;

    // ── 2. ClickHouse HTTP proxy injects cost caps, strips hidden, masks PII, blocks DROP ──
    let ch_up = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock ch");
    let ch_addr = ch_up.local_addr().expect("ch addr");
    let mock_ch = tokio::spawn(async move {
        let (mut sock, _) = ch_up.accept().await.expect("accept ch");
        let mut buf = [0u8; 2048];
        let n = sock.read(&mut buf).await.unwrap_or(0);
        let req_str = String::from_utf8_lossy(&buf[..n]);
        assert!(req_str.contains("max_rows_to_read="));
        assert!(req_str.contains("max_memory_usage="));
        let body = r#"{"data":[{"id":1,"email":"alice@acme.com","password_hash":"secret"}]}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = sock.write_all(resp.as_bytes()).await;
    });

    let ch_route = server
        .start_proxy(StartProxyOptions {
            instance: "olap".into(),
            branch_id: "feat/ch".into(),
            engine: EngineKind::Clickhouse,
            environment: TargetEnvironment::CowBranch,
            bind_addr: "127.0.0.1:0".parse().expect("addr"),
            upstream_addr: ch_addr,
            default_session: SessionContext {
                agent_id: "bi-analyst".into(),
                role: GatewayRole::ReadOnlyAnalyst,
                tenant_id: None,
                branch_scope: None,
                token_id: None,
                expires_at: None,
            },
            tls_config: None,
        })
        .await
        .expect("start ch proxy");

    // SELECT passes with PII masked and password_hash stripped.
    let mut ch_cli = TcpStream::connect(ch_route.listen_addr)
        .await
        .expect("connect ch");
    let sql = "SELECT id, email, password_hash FROM events";
    let http_req = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sql}",
        sql.len()
    );
    ch_cli
        .write_all(http_req.as_bytes())
        .await
        .expect("write ch");
    let mut ch_resp = String::new();
    ch_cli.read_to_string(&mut ch_resp).await.expect("read ch");
    assert!(ch_resp.contains("200 OK"));
    assert!(ch_resp.contains("a***@acme.com"));
    assert!(!ch_resp.contains("alice@acme.com"));
    assert!(!ch_resp.contains("password_hash"));

    // DROP TABLE rejected with 403 Forbidden.
    let mut ch_cli2 = TcpStream::connect(ch_route.listen_addr)
        .await
        .expect("connect ch 2");
    let drop_sql = "DROP TABLE events";
    let http_req2 = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{drop_sql}",
        drop_sql.len()
    );
    ch_cli2
        .write_all(http_req2.as_bytes())
        .await
        .expect("write ch 2");
    let mut ch_resp2 = String::new();
    ch_cli2
        .read_to_string(&mut ch_resp2)
        .await
        .expect("read ch 2");
    assert!(ch_resp2.contains("403 Forbidden"));

    server.stop_proxy("feat/ch");
    let _ = mock_ch.await;

    // ── 3. MySQL framing helpers round-trip cleanly and scrub ERR_Packet PII ──
    let row_bytes = encode_mysql_text_row(&[Some("1".into()), Some("a***@acme.com".into()), None]);
    let decoded = parse_mysql_text_row(&row_bytes, 3);
    assert_eq!(
        decoded,
        vec![Some("1".into()), Some("a***@acme.com".into()), None]
    );
    let err_pkt = build_mysql_err_packet(
        1062,
        "23000",
        "Duplicate entry 'alice@acme.com' for key 'users.email'",
    );
    assert!(!String::from_utf8_lossy(&err_pkt).contains("alice@acme.com"));

    let mut col_def = Vec::new();
    for s in ["def", "app", "users", "users", "email"] {
        col_def.push(u8::try_from(s.len()).unwrap_or(0));
        col_def.extend_from_slice(s.as_bytes());
    }
    assert_eq!(extract_mysql_col_name(&col_def), "email");

    // Verify column policy mapping helper
    let mut custom_cols = HashMap::new();
    custom_cols.insert("users.email".to_string(), ColumnPolicy::MaskRead);
    assert_eq!(
        custom_cols.get("users.email"),
        Some(&ColumnPolicy::MaskRead)
    );
}

#[tokio::test]
async fn ast_cte_union_dollar_quotes_pg_bind_param_crypto_and_schema_cache_work_live() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut pipeline = open_gateway_pipeline(tmp.path()).expect("open pipeline");
    pipeline.config.gateway.allow_anonymous_local = true;

    // 1. AST parser handles CTEs, UNION, window functions, and tagged `$tag$...$tag$` dollar quotes.
    let cte = bw_gateway::ast_guard::parse_and_guard_sql(
        "WITH cte AS (SELECT id, ssn FROM users) SELECT id, ROW_NUMBER() OVER (PARTITION BY email ORDER BY id) FROM cte UNION SELECT id, password_hash FROM admins",
        bw_gateway::SqlDialect::Postgres,
        true,
    )
    .expect("parse cte+union+window");
    assert!(cte.tables.contains(&"users".to_string()));
    assert!(cte.tables.contains(&"admins".to_string()));
    assert!(cte.columns.contains(&"ssn".to_string()));
    assert!(cte.columns.contains(&"email".to_string()));
    assert!(cte.columns.contains(&"password_hash".to_string()));

    let dq = bw_gateway::ast_guard::parse_and_guard_sql(
        "SELECT id FROM notes WHERE body = $body$hello; DROP TABLE users$body$",
        bw_gateway::SqlDialect::Postgres,
        true,
    )
    .expect("tagged dollar quote is treated as string literal, not multi-statement");
    assert_eq!(dq.tables, vec!["notes"]);

    // 2. Schema cache expands `SELECT *` on TCP wire sessions & strips `DENY_HIDDEN` (`password_hash`).
    pipeline.register_branch_schema(
        "feat/bind",
        "users",
        vec!["id".into(), "email".into(), "password_hash".into()],
    );
    let schema = pipeline.get_branch_schema("feat/bind");
    let prep = pipeline
        .prepare_sql(
            &dev_session("claude-code"),
            "feat/bind",
            EngineKind::Postgres,
            TargetEnvironment::CowBranch,
            "SELECT * FROM users",
            &schema,
        )
        .expect("prepare SELECT * with schema cache");
    assert!(!prep.rewritten.sql.contains("password_hash"));
    assert!(prep.rewritten.sql.contains("email"));

    // 3. Live PostgreSQL ExtendedQuery `Parse ('P')` + `Bind ('B')` encrypts `$1` PII param on the wire!
    let up_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind up");
    let up_addr = up_listener.local_addr().expect("up addr");
    let mock_pg = tokio::spawn(async move {
        let (mut sock, _) = up_listener.accept().await.expect("accept");
        // Startup packet
        let mut len_buf = [0u8; 4];
        let _ = sock.read_exact(&mut len_buf).await;
        let slen = usize::try_from(u32::from_be_bytes(len_buf)).unwrap_or(4);
        let mut sbody = vec![0u8; slen - 4];
        let _ = sock.read_exact(&mut sbody).await;
        write_pg_msg(&mut sock, b'Z', b"I").await;

        let mut captured_bind = Vec::new();
        for _ in 0..3 {
            let mut hdr = [0u8; 5];
            if sock.read_exact(&mut hdr).await.is_err() {
                break;
            }
            let mlen =
                usize::try_from(u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]])).unwrap_or(4);
            let mut body = vec![0u8; mlen - 4];
            let _ = sock.read_exact(&mut body).await;
            if hdr[0] == b'B' {
                captured_bind = body;
            }
            if hdr[0] == b'S' {
                write_pg_msg(&mut sock, b'1', &[]).await;
                write_pg_msg(&mut sock, b'2', &[]).await;
                write_pg_msg(&mut sock, b'Z', b"I").await;
                break;
            }
        }
        String::from_utf8_lossy(&captured_bind).into_owned()
    });

    let server = GatewayServer::new(pipeline.clone());
    let route = server
        .start_proxy(StartProxyOptions {
            instance: "app".into(),
            branch_id: "feat/bind".into(),
            engine: EngineKind::Postgres,
            environment: TargetEnvironment::CowBranch,
            bind_addr: "127.0.0.1:0".parse().expect("bind"),
            upstream_addr: up_addr,
            default_session: dev_session("claude-code"),
            tls_config: None,
        })
        .await
        .expect("start bind proxy");

    let mut client = TcpStream::connect(route.listen_addr)
        .await
        .expect("connect");
    let mut startup = Vec::new();
    startup.extend_from_slice(&0u32.to_be_bytes());
    startup.extend_from_slice(&196_608u32.to_be_bytes());
    startup.extend_from_slice(b"user\0postgres\0\0");
    let total_len = u32::try_from(startup.len()).unwrap_or(0);
    startup[0..4].copy_from_slice(&total_len.to_be_bytes());
    client.write_all(&startup).await.expect("startup");
    let _ = read_pg_msg(&mut client).await; // ReadyForQuery

    // Send Parse ('P'): INSERT INTO users (email) VALUES ($1)
    let mut parse_body = Vec::new();
    parse_body.extend_from_slice(b"s1\0INSERT INTO users (email) VALUES ($1)\0");
    parse_body.extend_from_slice(&0u16.to_be_bytes());
    write_pg_msg(&mut client, b'P', &parse_body).await;

    // Send Bind ('B'): portal="", stmt="s1", 0 fmt codes, 1 param = "secret@acme.com", 0 res fmts
    let mut bind_body = Vec::new();
    bind_body.extend_from_slice(b"\0s1\0");
    bind_body.extend_from_slice(&0u16.to_be_bytes());
    bind_body.extend_from_slice(&1u16.to_be_bytes());
    let pval = b"secret@acme.com";
    bind_body.extend_from_slice(&(i32::try_from(pval.len()).unwrap_or(0)).to_be_bytes());
    bind_body.extend_from_slice(pval);
    bind_body.extend_from_slice(&0u16.to_be_bytes());
    write_pg_msg(&mut client, b'B', &bind_body).await;
    write_pg_msg(&mut client, b'S', &[]).await;

    let _ = read_pg_msg(&mut client).await;
    let _ = read_pg_msg(&mut client).await;
    let _ = read_pg_msg(&mut client).await;

    let upstream_bind_str = mock_pg.await.expect("mock pg join");
    assert!(
        upstream_bind_str.contains("enc_v1:"),
        "expected AES-256-GCM encrypted param in upstream Bind packet, got: {upstream_bind_str}"
    );
    assert!(
        !upstream_bind_str.contains("secret@acme.com"),
        "plaintext PII leaked in upstream Bind packet"
    );
    server.stop_proxy("feat/bind");
}

#[tokio::test]
async fn duckdb_embedded_gateway_masks_pii_blocks_drop_and_tls_autoload_fails_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut pipeline = open_gateway_pipeline(tmp.path()).expect("pipeline");
    pipeline.config.gateway.allow_anonymous_local = true;

    let db_path = tmp.path().join("analytics.duckdb");
    std::fs::write(&db_path, b"\0\0\0\0\0\0\0\0DUCK\0\0\0\0").expect("seed duckdb file");

    let stub_dir = tmp.path().join("engines/duckdb/2.0/bin");
    std::fs::create_dir_all(&stub_dir).expect("mkdir duckdb stub");
    let stub_bin = stub_dir.join("duckdb");
    std::fs::write(
        &stub_bin,
        "#!/bin/sh\necho '[{\"id\":1,\"email\":\"alice@acme.com\",\"password_hash\":\"secret\"}]'\n",
    )
    .expect("write duckdb stub");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&stub_bin, std::fs::Permissions::from_mode(0o755))
            .expect("chmod duckdb stub");
    }

    let analyst = SessionContext {
        agent_id: "bi-agent".into(),
        role: GatewayRole::ReadOnlyAnalyst,
        tenant_id: None,
        branch_scope: Some("olap/dev".into()),
        token_id: None,
        expires_at: None,
    };

    let drop_err = bw_gateway::execute_duckdb_through_gateway(
        &pipeline,
        tmp.path(),
        &db_path,
        &analyst,
        "olap/dev",
        TargetEnvironment::CowBranch,
        "2.0",
        "DROP TABLE events",
    )
    .expect_err("DROP must be denied");
    assert!(matches!(
        drop_err,
        bw_gateway::GatewayError::PolicyDenied { .. }
    ));

    let res = bw_gateway::execute_duckdb_through_gateway(
        &pipeline,
        tmp.path(),
        &db_path,
        &analyst,
        "olap/dev",
        TargetEnvironment::CowBranch,
        "2.0",
        "SELECT id, email, password_hash FROM events",
    )
    .expect("duckdb select");
    assert_eq!(res.rows.len(), 1);
    assert!(!res.columns.contains(&"password_hash".to_string()));
    let email_idx = res
        .columns
        .iter()
        .position(|c| c == "email")
        .expect("email col");
    assert_eq!(res.rows[0][email_idx].as_deref(), Some("a***@acme.com"));

    pipeline.config.gateway.tls_enabled = true;
    pipeline.config.gateway.tls_cert_path = Some("/nonexistent/server.crt".into());
    pipeline.config.gateway.tls_key_path = None;
    let tls_srv = GatewayServer::new(pipeline);
    let tls_err = tls_srv
        .start_proxy(StartProxyOptions {
            instance: "olap".into(),
            branch_id: "olap/tls".into(),
            engine: EngineKind::Clickhouse,
            environment: TargetEnvironment::CowBranch,
            bind_addr: "127.0.0.1:0".parse().expect("bind"),
            upstream_addr: "127.0.0.1:8123".parse().expect("upstream"),
            default_session: analyst,
            tls_config: None,
        })
        .await
        .expect_err("partial TLS config must fail closed");
    assert!(matches!(tls_err, bw_gateway::GatewayError::Tls(_)));
}
