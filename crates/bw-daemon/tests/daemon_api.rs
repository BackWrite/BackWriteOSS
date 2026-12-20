// SPDX-License-Identifier: Apache-2.0

//! End-to-end HTTP and SSE integration tests for `bw-daemon`, proving all
//! `bw-engine` and `bw-cow` routes work over localhost TCP.

use bw_daemon::{build_router, DaemonState};
use bw_engine::catalog::EngineKind;
use bw_engine::drivers::{InstanceConfig, InstancePaths};
use bw_engine::supervisor::save_instance_config;
use rusqlite::Connection;
use std::fs;
use std::path::Path;
use tokio::net::TcpListener;

fn seed_sqlite_instance(bw_home: &Path, name: &str) {
    let paths = InstancePaths::for_instance(bw_home, name);
    fs::create_dir_all(&paths.main_data_dir).expect("create main_data_dir");
    fs::create_dir_all(&paths.config_dir).expect("create config_dir");
    fs::create_dir_all(&paths.run_dir).expect("create run_dir");
    fs::create_dir_all(&paths.logs_dir).expect("create logs_dir");

    let runtime_dir = bw_home.join("engines/sqlite/3.55/bin");
    fs::create_dir_all(&runtime_dir).expect("create runtime dir");
    let runtime_bin = runtime_dir.join("sqlite3");
    fs::write(&runtime_bin, "#!/bin/sh\necho '3.55.0'\n").expect("write runtime stub");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&runtime_bin, fs::Permissions::from_mode(0o755))
            .expect("chmod runtime stub");
    }

    let cfg = InstanceConfig::new(
        name.to_string(),
        EngineKind::Sqlite,
        "3.55".to_string(),
        "3.55.0".to_string(),
        None,
    );
    save_instance_config(&paths, &cfg).expect("save instance config");

    let conn = Connection::open(paths.main_data_dir.join("main.sqlite")).expect("open sqlite");
    conn.execute_batch(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL, role TEXT, is_protected INTEGER NOT NULL DEFAULT 0);
         INSERT INTO users VALUES (1, 'alice@acme.io', 'admin', 0), (2, 'bob@acme.io', 'dev', 0);",
    )
    .expect("seed sqlite");
}

fn seed_duckdb_instance(bw_home: &Path, name: &str) {
    let paths = InstancePaths::for_instance(bw_home, name);
    fs::create_dir_all(&paths.main_data_dir).expect("create main_data_dir");
    fs::create_dir_all(&paths.config_dir).expect("create config_dir");
    fs::create_dir_all(&paths.run_dir).expect("create run_dir");
    fs::create_dir_all(&paths.logs_dir).expect("create logs_dir");

    let runtime_dir = bw_home.join("engines/sqlite/3.55/bin");
    fs::create_dir_all(&runtime_dir).expect("create runtime dir");
    let runtime_bin = runtime_dir.join("sqlite3");
    fs::write(&runtime_bin, "#!/bin/sh\necho '3.55.0'\n").expect("write runtime stub");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&runtime_bin, fs::Permissions::from_mode(0o755))
            .expect("chmod runtime stub");
    }

    let cfg = InstanceConfig::new(
        name.to_string(),
        EngineKind::Duckdb,
        "2.0".to_string(),
        "2.0.1".to_string(),
        None,
    );
    save_instance_config(&paths, &cfg).expect("save duckdb instance config");
}

async fn get_json(client: &reqwest::Client, url: &str) -> (u16, serde_json::Value) {
    let res = client.get(url).send().await.expect("GET request");
    let status = res.status().as_u16();
    let txt = res.text().await.expect("response text");
    let val = serde_json::from_str(&txt)
        .unwrap_or_else(|e| panic!("GET {url} returned status {status} non-JSON ({e}): {txt}"));
    (status, val)
}

async fn post_json(
    client: &reqwest::Client,
    url: &str,
    body: serde_json::Value,
) -> (u16, serde_json::Value) {
    let res = client
        .post(url)
        .header("content-type", "application/json")
        .body(serde_json::to_string(&body).expect("serialize body"))
        .send()
        .await
        .expect("POST request");
    let status = res.status().as_u16();
    let txt = res.text().await.expect("response text");
    let val = serde_json::from_str(&txt)
        .unwrap_or_else(|e| panic!("POST {url} returned status {status} non-JSON ({e}): {txt}"));
    (status, val)
}

#[tokio::test]
async fn full_daemon_http_and_sse_lifecycle() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let bw_home = tmp.path();
    seed_sqlite_instance(bw_home, "demo");

    let state = DaemonState::new(bw_home, "demo").with_auth_token("integration-secret");
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    let base = format!("http://{addr}");

    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(state)).await;
    });

    let mut auth_headers = reqwest::header::HeaderMap::new();
    auth_headers.insert(
        reqwest::header::AUTHORIZATION,
        "Bearer integration-secret".parse().expect("auth header"),
    );
    let client = reqwest::Client::builder()
        .default_headers(auth_headers)
        .no_proxy()
        .build()
        .expect("build loopback http client");

    // 1. Health & bw-engine catalog + instances
    let (st, health) = get_json(&client, &format!("{base}/v1/health")).await;
    assert_eq!(st, 200);
    assert_eq!(health["status"], "ok");
    assert_eq!(health["default_instance"], "demo");

    let (st, catalog) = get_json(&client, &format!("{base}/v1/engines/catalog")).await;
    assert_eq!(st, 200);
    assert_eq!(catalog.as_array().expect("catalog array").len(), 24);

    let (st, instances) = get_json(&client, &format!("{base}/v1/engines/instances")).await;
    assert_eq!(st, 200);
    assert_eq!(instances.as_array().expect("instances array").len(), 1);

    // 2. Create, list, inspect branch
    let (st, created) = post_json(
        &client,
        &format!("{base}/v1/branches"),
        serde_json::json!({ "name": "agent-work", "from": "main" }),
    )
    .await;
    assert_eq!(st, 201);
    assert_eq!(created["name"], "agent-work");

    let (st, list) = get_json(&client, &format!("{base}/v1/branches")).await;
    assert_eq!(st, 200);
    assert_eq!(list.as_array().expect("list array").len(), 2);

    let (st, inspect) = get_json(&client, &format!("{base}/v1/branches/agent-work")).await;
    assert_eq!(st, 200);
    assert_eq!(inspect["branch"]["name"], "agent-work");

    // Mutate agent-work SQLite and verify /diff shows real row delta
    let branch_db = Path::new(created["data_dir"].as_str().expect("data_dir")).join("main.sqlite");
    {
        let conn = Connection::open(&branch_db).expect("open branch db");
        conn.execute(
            "INSERT INTO users VALUES (3, 'carol@acme.io', 'ops', 0)",
            [],
        )
        .expect("insert row");
    }
    let (st, diff) = get_json(
        &client,
        &format!("{base}/v1/branches/agent-work/diff?against=main"),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(diff["schema_diff"]["row_count_deltas"][0]["table"], "users");
    assert_eq!(diff["schema_diff"]["row_count_deltas"][0]["delta"], 1);

    // Direct SQL exec route (`POST /v1/branches/agent-work/exec`)
    let (st, exec_res) = post_json(
        &client,
        &format!("{base}/v1/branches/agent-work/exec"),
        serde_json::json!({ "sql": "SELECT COUNT(*) AS n FROM users" }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(exec_res["rows"][0][0], "3");

    // Policy Engine HTTP enforcement using server-configured PolicyRole (`403 Forbidden`)
    {
        let ro_state = DaemonState::new(bw_home, "demo")
            .with_auth_token("integration-secret")
            .with_policy_role(bw_cow::PolicyRole::ReadOnlyAnalyst);
        let ro_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ro");
        let ro_base = format!("http://{}", ro_listener.local_addr().expect("ro addr"));
        let ro_srv = tokio::spawn(async move {
            let _ = axum::serve(ro_listener, build_router(ro_state)).await;
        });
        let denied = client
            .post(format!("{ro_base}/v1/branches"))
            .header("content-type", "application/json")
            .body(r#"{"name":"blocked-branch"}"#)
            .send()
            .await
            .expect("policy denied req");
        assert_eq!(denied.status(), 403);
        let (mst, ro_metrics) = get_json(&client, &format!("{ro_base}/v1/metrics")).await;
        assert_eq!(mst, 200);
        assert!(ro_metrics["policy_denials"].as_u64().unwrap_or(0) >= 1);
        ro_srv.abort();
    }

    // 3. Multiplayer claim -> renew -> handoff -> release
    let (st, _) = post_json(
        &client,
        &format!("{base}/v1/branches/agent-work/claim"),
        serde_json::json!({ "agent_id": "claude-code", "ttl_sec": 120 }),
    )
    .await;
    assert_eq!(st, 200);

    let (st, _) = post_json(
        &client,
        &format!("{base}/v1/branches/agent-work/renew"),
        serde_json::json!({ "agent_id": "claude-code", "ttl_sec": 300 }),
    )
    .await;
    assert_eq!(st, 200);

    let (st, handoff) = post_json(
        &client,
        &format!("{base}/v1/branches/agent-work/handoff"),
        serde_json::json!({ "to_agent": "cursor", "note": "Ready for review" }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(handoff["lock"]["agent_id"], "cursor");

    let (st, _) = post_json(
        &client,
        &format!("{base}/v1/branches/agent-work/release"),
        serde_json::json!({ "agent_id": "cursor" }),
    )
    .await;
    assert_eq!(st, 200);

    // 4. Snapshot + reset
    let (st, _) = post_json(
        &client,
        &format!("{base}/v1/branches/agent-work/snapshot"),
        serde_json::json!({ "tag": "v1-check" }),
    )
    .await;
    assert_eq!(st, 201);

    let (st, _) = post_json(
        &client,
        &format!("{base}/v1/branches/agent-work/reset"),
        serde_json::json!({ "to": "main" }),
    )
    .await;
    assert_eq!(st, 200);

    // 5. External Import + GET /v1/import/{job_id}
    let ext_db = bw_home.join("ext_source.sqlite");
    {
        let conn = Connection::open(&ext_db).expect("create ext db");
        conn.execute_batch(
            "CREATE TABLE orders (id INTEGER PRIMARY KEY, email TEXT);
             INSERT INTO orders VALUES (1, 'buyer@example.com');",
        )
        .expect("seed ext db");
    }
    let ext_uri = format!("file://{}", ext_db.display());
    let (st, imp_body) = post_json(
        &client,
        &format!("{base}/v1/import"),
        serde_json::json!({
            "source_uri": ext_uri,
            "mode": { "mode": "full_mirror", "parallel_streams": 2, "verify_checksums": true }
        }),
    )
    .await;
    assert_eq!(st, 201);
    let job_id = imp_body["import_id"].as_str().expect("import_id");

    let (st, _) = get_json(&client, &format!("{base}/v1/import/{job_id}")).await;
    assert_eq!(st, 200);

    // 6. True Async `202 Accepted` Prod Reconstruct + Live SSE event stream
    let (st, rec_body) = post_json(
        &client,
        &format!("{base}/v1/reconstruct"),
        serde_json::json!({
            "source_branch": "main",
            "target_branch": "rec-staging",
            "pii_columns": ["orders.email"],
            "require_pii_rules": true
        }),
    )
    .await;
    assert_eq!(st, 202);
    let run_id = rec_body["run_id"].as_str().expect("run_id");
    assert_eq!(rec_body["status"], "running");
    assert_eq!(
        rec_body["ws_url"].as_str(),
        Some(format!("/v1/reconstruct/{run_id}/ws").as_str())
    );
    assert_eq!(
        rec_body["retry_url"].as_str(),
        Some(format!("/v1/reconstruct/{run_id}/retry").as_str())
    );

    let sse_res = client
        .get(format!("{base}/v1/reconstruct/{run_id}/events"))
        .send()
        .await
        .expect("sse");
    assert_eq!(sse_res.status(), 200);
    let sse_body = sse_res.text().await.expect("sse body");
    assert!(sse_body.contains("snapshot_wal_fetch"));
    assert!(sse_body.contains("cow_mount_replay"));
    assert!(sse_body.contains("gateway_pii_pass"));
    assert!(sse_body.contains("ready_verified"));

    // 6b. WebSocket progress stream (`GET /v1/reconstruct/{run_id}/ws`) upgrades with 101
    // and streams replayed stage JSON frames cleanly.
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut ws_tcp = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect ws");
        let req = format!(
            "GET /v1/reconstruct/{run_id}/ws HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Authorization: Bearer integration-secret\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        ws_tcp.write_all(req.as_bytes()).await.expect("write ws");
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        for _ in 0..8 {
            match tokio::time::timeout(std::time::Duration::from_millis(250), ws_tcp.read(&mut buf))
                .await
            {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(n)) => {
                    raw.extend_from_slice(&buf[..n]);
                    if String::from_utf8_lossy(&raw).contains("ready_verified") {
                        break;
                    }
                }
                Ok(Err(_)) => break,
            }
        }
        let ws_text = String::from_utf8_lossy(&raw);
        assert!(
            ws_text.contains("101 Switching Protocols"),
            "expected 101 Switching Protocols, got: {ws_text}"
        );
        assert!(ws_text.contains("snapshot_wal_fetch"));
        assert!(ws_text.contains("ready_verified"));
    }

    // 6c. Retry endpoint re-launches a stored reconstruct job with a new target branch,
    // and cancel endpoint marks an active job cancelled.
    let (st, retry_body) = post_json(
        &client,
        &format!("{base}/v1/reconstruct/{run_id}/retry"),
        serde_json::json!({
            "target_branch": "rec-staging-retry",
            "sync": true
        }),
    )
    .await;
    assert_eq!(st, 201);
    assert_eq!(retry_body["branch"]["name"], "rec-staging-retry");

    let (st, cancel_body) = post_json(
        &client,
        &format!("{base}/v1/reconstruct/{run_id}/cancel"),
        serde_json::json!({}),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(cancel_body["cancelled"], true);

    // 7. Broadcast event, list locks, inspect observability /v1/metrics & /v1/audit
    let (st, bc) = post_json(
        &client,
        &format!("{base}/v1/branches/agent-work/broadcast"),
        serde_json::json!({
            "event_type": "migration.passed",
            "actor": "claude-code",
            "summary": "All checks green"
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(bc["event_type"], "migration.passed");

    let (st, locks) = get_json(&client, &format!("{base}/v1/locks")).await;
    assert_eq!(st, 200);
    assert!(locks.is_array());

    let (st, metrics) = get_json(&client, &format!("{base}/v1/metrics")).await;
    assert_eq!(st, 200);
    assert!(metrics["branches_created"].as_u64().unwrap_or(0) >= 1);
    assert!(metrics["available_disk_bytes"].as_u64().unwrap_or(0) > 0);

    let (st, audit) = get_json(&client, &format!("{base}/v1/audit?limit=20")).await;
    assert_eq!(st, 200);
    assert!(!audit.as_array().expect("audit array").is_empty());

    // 7b. Gateway routes: status, query, PII preview, token mint (bw_tok_ + JWT),
    // policy check, gateway audit tail, and live /v1/audit/ws WebSocket!
    let (st, gw_status) = get_json(&client, &format!("{base}/v1/gateway/status")).await;
    assert_eq!(st, 200);
    assert_eq!(gw_status["status"], "ok");

    let (st, gw_query) = post_json(
        &client,
        &format!("{base}/v1/gateway/query"),
        serde_json::json!({
            "branch": "agent-work",
            "sql": "SELECT id, email FROM users",
            "agent_id": "claude-code",
            "role": "read_only_analyst"
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(gw_query["outcome"], "ALLOW_MASKED");
    let masked_email = gw_query["rows"][0][1]
        .as_str()
        .expect("masked email under branch policy");
    assert!(
        masked_email.starts_with("bidx:"),
        "branch policy mask-wire must mask email, got {masked_email}"
    );

    let (st, pii_prev) = post_json(
        &client,
        &format!("{base}/v1/gateway/pii-preview"),
        serde_json::json!({
            "value": "alice@acme.com",
            "table": "users",
            "column": "email"
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert!(pii_prev["encrypted"]
        .as_str()
        .is_some_and(|s| s.starts_with("enc_v1:")));
    assert!(pii_prev["blind_index"]
        .as_str()
        .is_some_and(|s| s.starts_with("bidx:")));
    assert_eq!(pii_prev["mask_read"], "a***@acme.com");

    let (st, tok_res) = post_json(
        &client,
        &format!("{base}/v1/gateway/tokens"),
        serde_json::json!({
            "agent_id": "claude-code",
            "role": "branch_dev",
            "tenant_id": "acme",
            "jwt": true
        }),
    )
    .await;
    assert_eq!(st, 201);
    assert!(tok_res["jwt"].as_str().is_some_and(|s| s.contains('.')));

    let (st, pol_chk) = post_json(
        &client,
        &format!("{base}/v1/policies/check"),
        serde_json::json!({
            "agent_id": "claude-code",
            "role": "branch_dev",
            "environment": "prod",
            "sql": "SELECT id FROM users"
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(pol_chk["decision"]["outcome"], "DENY");

    let (st, gw_audit) = get_json(&client, &format!("{base}/v1/gateway/audit?limit=10")).await;
    assert_eq!(st, 200);
    assert!(!gw_audit.as_array().expect("gw audit").is_empty());

    // Live /v1/audit/ws WebSocket streams replayed gateway audit record.
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut ws_tcp = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect audit ws");
        let req = format!(
            "GET /v1/audit/ws HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Authorization: Bearer integration-secret\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        ws_tcp
            .write_all(req.as_bytes())
            .await
            .expect("write audit ws");
        let mut buf = [0u8; 4096];
        let n = tokio::time::timeout(std::time::Duration::from_millis(300), ws_tcp.read(&mut buf))
            .await
            .expect("ws read timeout")
            .expect("ws read");
        let text = String::from_utf8_lossy(&buf[..n]);
        assert!(text.contains("101 Switching Protocols"));
    }

    // 8. Delete branch
    let del = client
        .delete(format!("{base}/v1/branches/agent-work"))
        .send()
        .await
        .expect("delete");
    assert_eq!(del.status(), 200);

    server.abort();

    // 9. Bearer token authentication check (401 without token, 200 with Bearer token)
    let auth_state = DaemonState::new(bw_home, "demo").with_auth_token("bw_test_secret_123");
    let auth_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind auth");
    let auth_base = format!("http://{}", auth_listener.local_addr().expect("auth addr"));
    let auth_srv = tokio::spawn(async move {
        let _ = axum::serve(auth_listener, build_router(auth_state)).await;
    });
    let unauth = client
        .get(format!("{auth_base}/v1/branches"))
        .send()
        .await
        .expect("unauth req");
    assert_eq!(unauth.status(), 401);
    let authed = client
        .get(format!("{auth_base}/v1/branches"))
        .header("authorization", "Bearer bw_test_secret_123")
        .send()
        .await
        .expect("authed req");
    assert_eq!(authed.status(), 200);
    auth_srv.abort();

    // 8. Verify Unix Domain Socket listener binds with 0o600 permissions
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sock_path = bw_home.join("run/daemon.sock");
        let sock_state = DaemonState::new(bw_home, "demo").with_auth_token("integration-secret");
        let sock_path_bg = sock_path.clone();
        let unix_task = tokio::spawn(async move {
            let _ = bw_daemon::serve_unix(sock_state, &sock_path_bg).await;
        });
        for _ in 0..20 {
            if sock_path.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(sock_path.exists());
        let mode = fs::metadata(&sock_path)
            .expect("sock meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        unix_task.abort();
    }
}

#[tokio::test]
async fn change_changeset_release_http_lifecycle() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let bw_home = tmp.path();
    let base_db = bw_home.join("base.sqlite");
    let branch_db = bw_home.join("branch.sqlite");
    let target_db = bw_home.join("target.sqlite");

    for path in [&base_db, &target_db] {
        let conn = Connection::open(path).expect("open base/target db");
        conn.execute_batch("CREATE TABLE accounts (id INTEGER PRIMARY KEY, email TEXT NOT NULL);")
            .expect("seed base/target");
    }
    {
        let conn = Connection::open(&branch_db).expect("open branch db");
        conn.execute_batch(
            "CREATE TABLE accounts (id INTEGER PRIMARY KEY, email TEXT NOT NULL);
             CREATE TABLE invoices (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL, amount INTEGER NOT NULL);",
        )
        .expect("seed branch");
    }

    let state = DaemonState::new(bw_home, "demo").with_auth_token("rel-secret");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("addr"));
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(state)).await;
    });

    let mut auth_headers = reqwest::header::HeaderMap::new();
    auth_headers.insert(
        reqwest::header::AUTHORIZATION,
        "Bearer rel-secret".parse().expect("auth header"),
    );
    let client = reqwest::Client::builder()
        .default_headers(auth_headers)
        .no_proxy()
        .build()
        .expect("http client");

    // 1. Capture DDL diff
    let (st, cap) = post_json(
        &client,
        &format!("{base}/v1/changes/capture"),
        serde_json::json!({
            "branch": "feat/invoices",
            "ddl": true,
            "base_db": base_db.to_string_lossy(),
            "branch_db": branch_db.to_string_lossy(),
        }),
    )
    .await;
    assert_eq!(st, 201);
    assert!(cap["forward_sql"]
        .as_str()
        .expect("forward_sql")
        .contains("invoices"));

    // 2. Inspect pending changes
    let (st, pending) = get_json(
        &client,
        &format!("{base}/v1/changes/pending?branch=feat/invoices"),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(pending["captured"].as_array().expect("captured").len(), 1);

    // 3. Save immutable changeset
    let (st, cs) = post_json(
        &client,
        &format!("{base}/v1/changesets"),
        serde_json::json!({
            "branch": "feat/invoices",
            "message": "add invoices table",
            "author": "claude-code",
            "author_type": "agent",
        }),
    )
    .await;
    assert_eq!(st, 201);
    let cs_id = cs["changeset_id"]
        .as_str()
        .expect("changeset_id")
        .to_string();

    // 4. Open release
    let (st, rel) = post_json(
        &client,
        &format!("{base}/v1/releases"),
        serde_json::json!({
            "source_branch": "feat/invoices",
            "target": "main",
            "title": "Add invoices schema",
            "author": "claude-code",
            "changeset_id": cs_id,
        }),
    )
    .await;
    assert_eq!(st, 201);
    let rel_id = rel["release_id"].as_str().expect("release_id").to_string();

    // 5. Inspect release diff
    let (st, diff) = get_json(&client, &format!("{base}/v1/releases/{rel_id}/diff")).await;
    assert_eq!(st, 200);
    assert!(diff["unified_diff"]
        .as_str()
        .expect("unified_diff")
        .contains("invoices"));

    // 6. Add line comment
    let (st, cmt) = post_json(
        &client,
        &format!("{base}/v1/releases/{rel_id}/comments"),
        serde_json::json!({
            "author": "reviewer",
            "line_number": 1,
            "body": "Looks safe for zero-downtime rollout",
        }),
    )
    .await;
    assert_eq!(st, 201);
    assert_eq!(cmt["author_id"], "reviewer");

    // 7. Run all 4 automated DB CI checks
    let (st, checked) = post_json(
        &client,
        &format!("{base}/v1/releases/{rel_id}/checks"),
        serde_json::json!({
            "target_db": target_db.to_string_lossy(),
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(checked["state"], "READY");
    assert_eq!(checked["checks"].as_array().expect("checks").len(), 4);

    // 8. Promote release to target DB
    let (st, promo) = post_json(
        &client,
        &format!("{base}/v1/releases/{rel_id}/promote"),
        serde_json::json!({
            "target_db": target_db.to_string_lossy(),
            "applied_by": "claude-code",
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(promo["release_id"], rel_id);

    // Verify invoices table now exists on target_db
    {
        let conn = Connection::open(&target_db).expect("open promoted target");
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='invoices'",
                [],
                |r| r.get(0),
            )
            .expect("query sqlite_master");
        assert_eq!(count, 1);
    }

    // 9. Rollback release
    let (st, rb) = post_json(
        &client,
        &format!("{base}/v1/releases/{rel_id}/rollback"),
        serde_json::json!({
            "target_db": target_db.to_string_lossy(),
            "applied_by": "ops-lead",
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(rb["release_id"], rel_id);

    // Verify invoices table cleanly dropped by rollback
    {
        let conn = Connection::open(&target_db).expect("open rolled-back target");
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='invoices'",
                [],
                |r| r.get(0),
            )
            .expect("query sqlite_master after rollback");
        assert_eq!(count, 0);
    }

    server.abort();
}

#[tokio::test]
async fn cdc_multiplayer_harnesses_and_embedded_ui_routes() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let token = "integration-secret";
    let state = DaemonState::new(tmp.path(), "app-db").with_auth_token(token);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(state)).await;
    });
    let base = format!("http://{addr}");
    let mut default_headers = reqwest::header::HeaderMap::new();
    default_headers.insert(
        reqwest::header::AUTHORIZATION,
        reqwest::header::HeaderValue::from_str(&format!("Bearer {token}")).expect("auth header"),
    );
    let client = reqwest::Client::builder()
        .default_headers(default_headers)
        .no_proxy()
        .build()
        .expect("build client");

    // 1. Embedded Studio UI & Prometheus metrics
    let ui_html = client
        .get(format!("{base}/"))
        .send()
        .await
        .expect("get /")
        .text()
        .await
        .expect("html");
    assert!(ui_html.contains("Backwrite Studio"));
    assert!(ui_html.contains("/assets/bw_ui.js"));

    let prom = client
        .get(format!("{base}/v1/metrics/prometheus"))
        .send()
        .await
        .expect("prom")
        .text()
        .await
        .expect("prom text");
    assert!(prom.contains("backwrite_branches_created_total"));

    // 2. CDC stream registration + PII-scrubbed WAL ingest
    let (st, _) = post_json(
        &client,
        &format!("{base}/v1/cdc/streams"),
        serde_json::json!({
            "stream_id": "pg-main",
            "instance": "app-db",
            "branch": "main",
            "engine": "postgres_wal"
        }),
    )
    .await;
    assert_eq!(st, 200);

    let (st, ingested) = post_json(
        &client,
        &format!("{base}/v1/cdc/ingest"),
        serde_json::json!({
            "stream_id": "pg-main",
            "coordinate": "0/AA10",
            "raw_wal_line": "table public.users: INSERT: id[integer]:7 email[text]:'bob@acme.com'"
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(ingested["event"]["pii_scrubbed"], true);
    assert!(ingested["event"]["after"]["email"]
        .as_str()
        .is_some_and(|s| s.starts_with("enc_v")));

    // 3. Multiplayer table locks, handoff & encrypted shared memory search
    let (st, _) = post_json(
        &client,
        &format!("{base}/v1/multiplayer/locks/claim"),
        serde_json::json!({
            "branch": "feat/auth",
            "agent_id": "claude-code",
            "tables": ["users"],
            "intent": "add passkey column"
        }),
    )
    .await;
    assert_eq!(st, 200);

    let (st, handoff) = post_json(
        &client,
        &format!("{base}/v1/multiplayer/handoff"),
        serde_json::json!({
            "branch": "feat/auth",
            "from_agent": "claude-code",
            "to_agent": "cursor",
            "summary": "Passkey migration ready; checked bob@acme.com"
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(handoff["locks"][0]["agent_id"], "cursor");
    assert!(!handoff["note"]["body"]
        .as_str()
        .unwrap_or("")
        .contains("bob@acme.com"));

    let (st, hits) = get_json(
        &client,
        &format!("{base}/v1/multiplayer/notes/search?q=passkey"),
    )
    .await;
    assert_eq!(st, 200);
    assert!(!hits.as_array().expect("hits").is_empty());

    // 4. Built-in air-gapped test harnesses (SMS OTP, Seeder, JWT)
    let (st, sms) = post_json(
        &client,
        &format!("{base}/v1/harnesses/sms"),
        serde_json::json!({
            "branch": "feat/auth",
            "to_number": "+15550101",
            "body": "Backwrite code: 918273"
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(sms["extracted_otp"], "918273");

    let (st, seed) = post_json(
        &client,
        &format!("{base}/v1/harnesses/seed"),
        serde_json::json!({ "table": "customers", "count": 2, "seed": "t1" }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(seed["rows"].as_array().expect("rows").len(), 2);

    let (st, jwt) = post_json(
        &client,
        &format!("{base}/v1/harnesses/jwt/issue"),
        serde_json::json!({ "sub": "u1", "role": "authenticated", "tenant_id": "t9" }),
    )
    .await;
    assert_eq!(st, 200);
    let token = jwt["token"].as_str().expect("token");
    let (st, verified) = post_json(
        &client,
        &format!("{base}/v1/harnesses/jwt/verify"),
        serde_json::json!({ "token": token }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(verified["tenant_id"], "t9");

    server.abort();
}

#[tokio::test]
async fn creates_real_sqlite_database_through_post_engines_instances() {
    if bw_engine::catalog::PlatformTarget::current().ok()
        != Some(bw_engine::catalog::PlatformTarget::LinuxX86_64)
    {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let bw_home = tmp.path();

    let state = DaemonState::new(bw_home, "app-db").with_auth_token("integration-secret");
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let base = format!("http://{}", listener.local_addr().expect("local addr"));
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(state)).await;
    });

    let mut auth_headers = reqwest::header::HeaderMap::new();
    auth_headers.insert(
        reqwest::header::AUTHORIZATION,
        "Bearer integration-secret".parse().expect("auth header"),
    );
    let client = reqwest::Client::builder()
        .default_headers(auth_headers)
        .no_proxy()
        .build()
        .expect("build loopback http client");

    let (st, created) = post_json(
        &client,
        &format!("{base}/v1/engines/instances"),
        serde_json::json!({
            "name": "real-db",
            "engine": "sqlite",
            "version": "3.55",
            "auto_port": true,
            "memory_mb": 64
        }),
    )
    .await;
    assert_eq!(st, 201, "create response: {created}");
    assert_eq!(created["name"], "real-db");
    assert_eq!(created["engine"], "sqlite");
    let receipt_path = bw_home.join("engines/sqlite/3.55/.backwrite-installed.json");
    let receipt: serde_json::Value = serde_json::from_slice(
        &fs::read(receipt_path).expect("verified real SQLite installation receipt"),
    )
    .unwrap();
    assert_eq!(receipt["signature_verified"], true);
    assert_eq!(receipt["sbom_verified"], true);
    assert_eq!(receipt["sha256"].as_str().unwrap().len(), 64);

    assert_eq!(created["version"], "3.55");
    assert_eq!(created["running"], true);
    assert_eq!(created["branch_limit"], 50);
    assert!(created["runtime_version"]
        .as_str()
        .unwrap_or("")
        .contains("3.55.0"));

    let data_dir = Path::new(created["data_dir"].as_str().expect("data_dir"));
    let db_file = data_dir.join("main.sqlite");
    assert!(
        db_file.is_file(),
        "main.sqlite must exist at {}",
        db_file.display()
    );
    let header = fs::read(&db_file).expect("read sqlite file");
    assert!(header.starts_with(b"SQLite format 3\0"));

    // Creating with an existing instance name must return a clear conflict without touching data.
    let instance_json = bw_home.join("instances/real-db/instance.json");
    let before = fs::read(&instance_json).expect("read instance.json");
    let (st, conflict) = post_json(
        &client,
        &format!("{base}/v1/engines/instances"),
        serde_json::json!({
            "name": "real-db",
            "engine": "sqlite",
            "version": "3.54",
            "auto_port": true
        }),
    )
    .await;
    assert_eq!(st, 409, "duplicate instance create: {conflict}");
    assert!(conflict["message"]
        .as_str()
        .unwrap_or("")
        .contains("already exists"));
    assert_eq!(
        fs::read(&instance_json).expect("read instance.json"),
        before
    );

    let (st, instances) = get_json(&client, &format!("{base}/v1/engines/instances")).await;
    assert_eq!(st, 200);
    assert!(instances
        .as_array()
        .expect("instances array")
        .iter()
        .any(|item| item["name"] == "real-db" && item["running"] == true));

    let (st, branch) = post_json(
        &client,
        &format!("{base}/v1/branches"),
        serde_json::json!({ "instance": "real-db", "name": "feature", "from": "main" }),
    )
    .await;
    assert_eq!(st, 201, "branch response: {branch}");
    let branch_db =
        Path::new(branch["data_dir"].as_str().expect("branch data_dir")).join("main.sqlite");
    assert!(branch_db.is_file(), "branch main.sqlite must exist");

    let (st, branches) = get_json(&client, &format!("{base}/v1/branches?instance=real-db")).await;
    assert_eq!(st, 200);
    let names: Vec<&str> = branches
        .as_array()
        .expect("branches array")
        .iter()
        .filter_map(|item| item["name"].as_str())
        .collect();
    assert!(names.contains(&"main"));
    assert!(names.contains(&"feature"));

    server.abort();
}

#[tokio::test]
async fn rejects_filtered_duckdb_import_before_copying_full_database() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let bw_home = tmp.path().join("bw-home");
    seed_duckdb_instance(&bw_home, "duck-import");

    // A valid DUCK header plus sentinel bytes would be copied by the FullMirror path.
    let source = tmp.path().join("production.duckdb");
    let mut source_bytes = vec![0u8; 64];
    source_bytes[8..12].copy_from_slice(b"DUCK");
    source_bytes.extend_from_slice(b"FULL-DATABASE-SENTINEL");
    fs::write(&source, &source_bytes).expect("write duckdb source fixture");
    let source_before = fs::read(&source).expect("read source before import");

    let state = DaemonState::new(&bw_home, "duck-import").with_auth_token("integration-secret");
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let base = format!("http://{}", listener.local_addr().expect("local addr"));
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(state)).await;
    });
    let mut auth_headers = reqwest::header::HeaderMap::new();
    auth_headers.insert(
        reqwest::header::AUTHORIZATION,
        "Bearer integration-secret".parse().expect("auth header"),
    );
    let client = reqwest::Client::builder()
        .default_headers(auth_headers)
        .no_proxy()
        .build()
        .expect("build loopback http client");

    let source_uri = format!("file://{}", source.display());
    for (label, mode) in [
        ("schema_only", serde_json::json!({ "mode": "schema_only" })),
        (
            "bounded_subset",
            serde_json::json!({
                "mode": "bounded_subset",
                "filter_where": null,
                "since_days": null,
                "row_limit": 1,
                "mask_pii": true
            }),
        ),
    ] {
        let (st, body) = post_json(
            &client,
            &format!("{base}/v1/import"),
            serde_json::json!({
                "instance": "duck-import",
                "source_uri": source_uri,
                "mode": mode
            }),
        )
        .await;
        assert_eq!(st, 400, "{label} must be rejected: {body}");
        let message = body["message"].as_str().unwrap_or("");
        assert!(
            message.contains("full_mirror only"),
            "unexpected {label} rejection message: {body}"
        );
    }

    let paths = InstancePaths::for_instance(&bw_home, "duck-import");
    assert!(!paths.main_data_dir.join("main.duckdb").exists());
    assert_eq!(
        fs::read_dir(&paths.main_data_dir)
            .expect("read target main dir")
            .count(),
        0,
        "rejected DuckDB modes must not copy any target files"
    );
    assert_eq!(
        fs::read(&source).expect("read source after import"),
        source_before,
        "rejected DuckDB modes must not modify the source"
    );

    server.abort();
}
