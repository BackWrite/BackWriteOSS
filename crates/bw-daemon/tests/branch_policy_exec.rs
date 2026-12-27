// SPDX-License-Identifier: Apache-2.0

//! Focused route tests for branch safety policy enforcement on direct SQL exec.

mod common;

use bw_daemon::{build_router, DaemonState};
use bw_engine::catalog::EngineKind;
use bw_engine::drivers::{InstanceConfig, InstancePaths};
use bw_engine::supervisor::save_instance_config;
use rusqlite::Connection;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use tokio::net::TcpListener;

fn seed_sqlite_instance(bw_home: &Path, name: &str) {
    common::seed_sqlite_runtime(bw_home, "3.55", "3.55.0");
    let paths = InstancePaths::for_instance(bw_home, name);
    fs::create_dir_all(&paths.main_data_dir).expect("create main_data_dir");
    fs::create_dir_all(&paths.config_dir).expect("create config_dir");
    fs::create_dir_all(&paths.run_dir).expect("create run_dir");
    fs::create_dir_all(&paths.logs_dir).expect("create logs_dir");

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
        "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL, role TEXT, is_protected INTEGER NOT NULL DEFAULT 0, password_hash TEXT);
         INSERT INTO users VALUES (1, 'alice@acme.io', 'admin', 0, 'hash-a'), (2, 'bob@acme.io', 'dev', 0, 'hash-b');",
    )
    .expect("seed sqlite");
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

struct TestDaemon {
    base: String,
    client: reqwest::Client,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for TestDaemon {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn start_daemon() -> (tempfile::TempDir, TestDaemon) {
    let tmp = tempfile::tempdir().expect("tempdir");
    seed_sqlite_instance(tmp.path(), "demo");

    let state = DaemonState::new(tmp.path(), "demo").with_auth_token("integration-secret");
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
    (
        tmp,
        TestDaemon {
            base,
            client,
            server,
        },
    )
}

async fn create_policy_branch(
    daemon: &TestDaemon,
    name: &str,
    pii_mode: &str,
    ast_mode: &str,
    assigned_role: &str,
) {
    let (status, body) = post_json(
        &daemon.client,
        &format!("{}/v1/branches", daemon.base),
        json!({
            "name": name,
            "from": "main",
            "scope_mode": "full-cow",
            "pii_mode": pii_mode,
            "ast_mode": ast_mode,
            "assigned_role": assigned_role
        }),
    )
    .await;
    assert_eq!(status, 201, "create branch {name}: {body}");
}

async fn exec(daemon: &TestDaemon, branch: &str, body: Value) -> (u16, Value) {
    post_json(
        &daemon.client,
        &format!("{}/v1/branches/{branch}/exec", daemon.base),
        body,
    )
    .await
}

#[tokio::test]
async fn exec_enforces_read_only_role_and_masks_pii() {
    let (_tmp, daemon) = start_daemon().await;
    create_policy_branch(&daemon, "ro-masked", "mask-wire", "strict", "read_only").await;

    let (status, res) = exec(
        &daemon,
        "ro-masked",
        json!({
            "sql": "SELECT email FROM users WHERE id = 1",
            "agent_id": "spoofed",
            "role": "admin"
        }),
    )
    .await;
    assert_eq!(status, 200, "masked select: {res}");
    assert_eq!(res["rows"][0][0], "a***@acme.io");

    for sql in [
        "INSERT INTO users (id, email, role) VALUES (3, 'cara@acme.io', 'dev')",
        "UPDATE users SET role = 'ops' WHERE id = 1",
        "DROP TABLE users",
    ] {
        let (status, body) = exec(&daemon, "ro-masked", json!({ "sql": sql })).await;
        assert_eq!(status, 403, "read_only must deny `{sql}`: {body}");
    }

    let (status, count) = exec(
        &daemon,
        "ro-masked",
        json!({ "sql": "SELECT COUNT(*) AS n FROM users" }),
    )
    .await;
    assert_eq!(status, 200, "count after denied writes: {count}");
    assert_eq!(count["rows"][0][0], "2");
}

#[tokio::test]
async fn exec_enforces_strict_and_permissive_ast_with_unmasked_data() {
    let (_tmp, daemon) = start_daemon().await;
    create_policy_branch(
        &daemon,
        "strict-unmasked",
        "unmasked",
        "strict",
        "read_write",
    )
    .await;

    let (status, res) = exec(
        &daemon,
        "strict-unmasked",
        json!({ "sql": "SELECT email FROM users WHERE id = 1" }),
    )
    .await;
    assert_eq!(status, 200, "unmasked select: {res}");
    assert_eq!(res["rows"][0][0], "alice@acme.io");

    let (status, body) = exec(
        &daemon,
        "strict-unmasked",
        json!({ "sql": "UPDATE users SET role = 'ops'" }),
    )
    .await;
    assert_eq!(
        status, 400,
        "strict AST must reject UPDATE without WHERE: {body}"
    );

    let (status, body) = exec(
        &daemon,
        "strict-unmasked",
        json!({ "sql": "DROP TABLE users" }),
    )
    .await;
    assert_eq!(status, 403, "strict AST must deny DROP: {body}");

    create_policy_branch(
        &daemon,
        "perm-unmasked",
        "unmasked",
        "permissive",
        "read_write",
    )
    .await;
    let (status, body) = exec(
        &daemon,
        "perm-unmasked",
        json!({ "sql": "UPDATE users SET role = 'ops'" }),
    )
    .await;
    assert_eq!(
        status, 200,
        "permissive AST must allow UPDATE without WHERE: {body}"
    );
    assert_eq!(body["rows_affected"], 2);

    let (status, body) = exec(
        &daemon,
        "perm-unmasked",
        json!({ "sql": "DROP TABLE users" }),
    )
    .await;
    assert_eq!(status, 200, "permissive AST must allow DROP: {body}");
}

#[tokio::test]
async fn exec_masks_wire_pii_for_masked_agent() {
    let (_tmp, daemon) = start_daemon().await;
    create_policy_branch(
        &daemon,
        "masked-agent",
        "mask-wire",
        "permissive",
        "masked_agent",
    )
    .await;

    let (status, res) = exec(
        &daemon,
        "masked-agent",
        json!({ "sql": "SELECT email FROM users WHERE id = 1" }),
    )
    .await;
    assert_eq!(status, 200, "masked select: {res}");
    let email = res["rows"][0][0].as_str().expect("masked email");
    assert!(
        email.starts_with("bidx:"),
        "expected blind index, got {email}"
    );
    assert_ne!(email, "alice@acme.io");

    let (status, body) = exec(
        &daemon,
        "masked-agent",
        json!({ "sql": "UPDATE users SET role = 'ops'" }),
    )
    .await;
    assert_eq!(status, 200, "permissive masked agent update: {body}");
    assert_eq!(body["rows_affected"], 2);
}

#[tokio::test]
async fn exec_runs_multi_statement_scripts_with_per_statement_guards() {
    let (_tmp, daemon) = start_daemon().await;
    create_policy_branch(&daemon, "multi", "unmasked", "permissive", "read_write").await;

    let sql = "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT); INSERT INTO notes VALUES (1, 'hello; world'); SELECT body FROM notes WHERE id = 1;";
    let (status, res) = exec(&daemon, "multi", json!({ "sql": sql })).await;
    assert_eq!(status, 200, "multi-statement exec: {res}");
    assert_eq!(res["rows"][0][0], "hello; world");

    let (status, body) = exec(
        &daemon,
        "multi",
        json!({ "sql": "SELECT COUNT(*) FROM notes; UPDATE users SET role = 'ops'" }),
    )
    .await;
    assert_eq!(status, 200, "permissive multi-statement update: {body}");
    assert_eq!(body["rows_affected"], 2);

    create_policy_branch(&daemon, "multi-strict", "unmasked", "strict", "read_write").await;
    let (status, body) = exec(
        &daemon,
        "multi-strict",
        json!({ "sql": "SELECT COUNT(*) FROM users; DROP TABLE users;" }),
    )
    .await;
    assert_eq!(status, 403, "guarded statement in script must deny: {body}");
    let (status, count) = exec(
        &daemon,
        "multi-strict",
        json!({ "sql": "SELECT COUNT(*) AS n FROM users" }),
    )
    .await;
    assert_eq!(status, 200, "users must still exist: {count}");
    assert_eq!(count["rows"][0][0], "2");

    let (status, res) = post_json(
        &daemon.client,
        &format!("{}/v1/gateway/query", daemon.base),
        json!({
            "branch": "multi",
            "sql": "INSERT INTO notes VALUES (2, 'gateway; script'); SELECT body FROM notes WHERE id = 2;"
        }),
    )
    .await;
    assert_eq!(status, 200, "multi-statement gateway query: {res}");
    assert_eq!(res["rows"][0][0], "gateway; script");
}

#[tokio::test]
async fn exec_filters_hidden_columns_from_pragma_introspection() {
    let (_tmp, daemon) = start_daemon().await;
    create_policy_branch(
        &daemon,
        "pragma-masked",
        "mask-wire",
        "permissive",
        "read_write",
    )
    .await;

    let (status, res) = exec(
        &daemon,
        "pragma-masked",
        json!({ "sql": "PRAGMA table_info(users)" }),
    )
    .await;
    assert_eq!(status, 200, "pragma exec: {res}");
    let names: Vec<&str> = res["rows"]
        .as_array()
        .expect("pragma rows")
        .iter()
        .filter_map(|row| row.get(1).and_then(Value::as_str))
        .collect();
    assert!(
        names.contains(&"email"),
        "expected visible columns: {names:?}"
    );
    assert!(
        !names.contains(&"password_hash"),
        "hidden column leaked through /exec PRAGMA: {names:?}"
    );
}

#[tokio::test]
async fn exec_keeps_create_trigger_blocks_together() {
    let (_tmp, daemon) = start_daemon().await;
    create_policy_branch(&daemon, "trigger", "unmasked", "permissive", "read_write").await;

    let sql = "CREATE TABLE audit (id INTEGER); CREATE TABLE notes (id INTEGER); CREATE TRIGGER notes_audit AFTER INSERT ON notes BEGIN INSERT INTO audit VALUES (NEW.id); END; INSERT INTO notes VALUES (7); SELECT id FROM audit;";
    let (status, res) = exec(&daemon, "trigger", json!({ "sql": sql })).await;
    assert_eq!(status, 200, "trigger exec: {res}");
    assert_eq!(res["rows"][0][0], "7");
}

#[tokio::test]
async fn exec_uses_selected_sqlite_runtime_and_preserves_result_types() {
    let (_tmp, daemon) = start_daemon().await;
    create_policy_branch(
        &daemon,
        "native-version",
        "unmasked",
        "permissive",
        "read_write",
    )
    .await;
    let (status, result) = exec(&daemon, "native-version", json!({"sql":"SELECT sqlite_version() AS z_version, X'ff00' AS a_blob, NULL AS b_null, 'comma,quote''line' || char(10) || 'next' AS c_text, 'left' || char(0) || 'right' AS d_nul"})).await;
    assert_eq!(status, 200, "{result}");
    assert_eq!(
        result["columns"],
        json!(["z_version", "a_blob", "b_null", "c_text", "d_nul"])
    );
    assert_eq!(
        result["rows"][0],
        json!([
            "3.55.0",
            "0xff00",
            "NULL",
            "comma,quote'line\nnext",
            "left\0right"
        ])
    );
    let (status, empty) = exec(
        &daemon,
        "native-version",
        json!({"sql":"SELECT email, role FROM users WHERE 0"}),
    )
    .await;
    assert_eq!(status, 200, "{empty}");
    assert_eq!(empty["columns"], json!(["email", "role"]));
    assert_eq!(empty["rows"], json!([]));
    let (status, scalars) = exec(
        &daemon,
        "native-version",
        json!({"sql":"SELECT 9223372036854775807 AS wide, 1.25 AS real_value, '' AS empty_text"}),
    )
    .await;
    assert_eq!(status, 200, "{scalars}");
    assert_eq!(
        scalars["rows"][0],
        json!(["9223372036854775807", "1.25", ""])
    );
    let (status, commented) = exec(
        &daemon,
        "native-version",
        json!({"sql":"SELECT 'left' || char(0) || 'right' AS value -- trailing comment"}),
    )
    .await;
    assert_eq!(status, 200, "{commented}");
    assert_eq!(commented["rows"][0][0], "left\0right");
    let (status, precise) = exec(
        &daemon,
        "native-version",
        json!({"sql":"SELECT CAST('0.10000000000000002' AS REAL) AS precise"}),
    )
    .await;
    assert_eq!(status, 200, "{precise}");
    assert_eq!(precise["rows"][0][0], "0.10000000000000002");
    let (status, _) = exec(
        &daemon,
        "native-version",
        json!({"sql":format!("SELECT writefile('{}', 'denied')", _tmp.path().join("must-not-write").display())}),
    )
    .await;
    assert_ne!(
        status, 200,
        "native shell file functions must not expand query authority"
    );
}
