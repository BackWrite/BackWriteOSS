// SPDX-License-Identifier: Apache-2.0

//! Regression tests for branch-scoped migration state: status, dry-run reports,
//! drift, apply, and rollback must stay on the selected branch. The removed
//! `promote` flag must be rejected by every migration action endpoint.

use bw_daemon::{build_router, DaemonState};
use bw_engine::catalog::EngineKind;
use bw_engine::drivers::{InstanceConfig, InstancePaths};
use bw_engine::supervisor::save_instance_config;
use reqwest::header::{HeaderMap, HeaderValue};
use reqwest::{Client, Method};
use rusqlite::Connection;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use tokio::net::TcpListener;

const TOKEN: &str = "scope-secret";
const INSTANCE: &str = "app-db";

fn seed_sqlite_instance(bw_home: &Path, name: &str) {
    let paths = InstancePaths::for_instance(bw_home, name);
    fs::create_dir_all(&paths.main_data_dir).expect("create main_data_dir");
    fs::create_dir_all(&paths.config_dir).expect("create config_dir");
    fs::create_dir_all(&paths.run_dir).expect("create run_dir");
    fs::create_dir_all(&paths.logs_dir).expect("create logs_dir");

    // Seed the cached pinned SQLite runtime so the embedded driver passes its
    // exact-version check without downloading an engine during tests.
    let runtime_dir = bw_home.join("engines/sqlite/3.53/bin");
    fs::create_dir_all(&runtime_dir).expect("create runtime dir");
    let runtime_bin = runtime_dir.join("sqlite3");
    fs::write(&runtime_bin, "#!/bin/sh\necho '3.53.0'\n").expect("write runtime stub");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&runtime_bin, fs::Permissions::from_mode(0o755))
            .expect("chmod runtime stub");
    }

    let cfg = InstanceConfig::new(
        name.to_string(),
        EngineKind::Sqlite,
        "3.53".to_string(),
        "3.53.0".to_string(),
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

async fn spawn_daemon(home: &Path) -> (String, tokio::task::JoinHandle<()>) {
    let state = DaemonState::new(home, INSTANCE).with_auth_token(TOKEN);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(state)).await;
    });
    (format!("http://{addr}"), handle)
}

fn auth_client() -> Client {
    let mut headers = HeaderMap::new();
    headers.insert(
        reqwest::header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {TOKEN}")).expect("auth header"),
    );
    Client::builder()
        .default_headers(headers)
        .no_proxy()
        .build()
        .expect("http client")
}

async fn call(client: &Client, method: Method, url: &str, body: Option<Value>) -> (u16, Value) {
    let mut builder = client.request(method, url);
    if let Some(body) = body {
        builder = builder
            .header("content-type", "application/json")
            .body(body.to_string());
    }
    let res = builder.send().await.expect("request");
    let status = res.status().as_u16();
    let text = res.text().await.expect("response text");
    let value = serde_json::from_str(&text).unwrap_or(Value::String(text));
    (status, value)
}

async fn get(client: &Client, url: &str) -> (u16, Value) {
    call(client, Method::GET, url, None).await
}

async fn post(client: &Client, url: &str, body: Value) -> (u16, Value) {
    call(client, Method::POST, url, Some(body)).await
}

async fn create_branch(client: &Client, base: &str, name: &str) {
    let (status, body) = post(
        client,
        &format!("{base}/v1/branches"),
        json!({ "instance": INSTANCE, "name": name, "from": "main" }),
    )
    .await;
    assert_eq!(status, 201, "create branch {name}: {body}");
}

async fn create_migration(client: &Client, base: &str, up: &str, down: &str) -> String {
    let (status, body) = post(
        client,
        &format!("{base}/v1/migrations"),
        json!({
            "instance": INSTANCE,
            "name": "branch scope regression",
            "up": up,
            "down": down,
        }),
    )
    .await;
    assert_eq!(status, 201, "create migration: {body}");
    body["revision"]["id"]
        .as_str()
        .expect("revision id")
        .to_string()
}

async fn exec(client: &Client, base: &str, branch: &str, sql: &str) -> Value {
    let (status, body) = post(
        client,
        &format!("{base}/v1/branches/{branch}/exec"),
        json!({ "instance": INSTANCE, "sql": sql }),
    )
    .await;
    assert_eq!(status, 200, "exec on {branch}: {body}");
    body
}

async fn table_exists(client: &Client, base: &str, branch: &str, table: &str) -> bool {
    let body = exec(
        client,
        base,
        branch,
        &format!("SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table' AND name='{table}'"),
    )
    .await;
    body["rows"] == json!([["1"]])
}

async fn migrations_list(client: &Client, base: &str, branch: &str) -> Value {
    let (status, body) = get(
        client,
        &format!("{base}/v1/migrations?instance={INSTANCE}&branch={branch}"),
    )
    .await;
    assert_eq!(status, 200, "list migrations on {branch}: {body}");
    body
}

fn revision_in<'a>(listing: &'a Value, id: &str) -> &'a Value {
    listing["revisions"]
        .as_array()
        .expect("revisions array")
        .iter()
        .find(|rev| rev["id"] == id)
        .expect("revision in listing")
}

#[tokio::test]
async fn migration_status_dry_run_and_drift_are_branch_scoped() {
    let tmp = tempfile::tempdir().expect("tempdir");
    seed_sqlite_instance(tmp.path(), INSTANCE);
    let (base, server) = spawn_daemon(tmp.path()).await;
    let client = auth_client();

    create_branch(&client, &base, "feat-a").await;
    create_branch(&client, &base, "feat-b").await;
    let rev = create_migration(
        &client,
        &base,
        "CREATE TABLE migration_log (id INTEGER PRIMARY KEY, note TEXT);",
        "DROP TABLE migration_log;",
    )
    .await;

    // Default branch is main when it exists.
    let (status, default_list) = get(
        &client,
        &format!("{base}/v1/migrations?instance={INSTANCE}"),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(default_list["branch"], "main");
    assert_eq!(default_list["summary"]["pending"], 1);
    assert_eq!(default_list["summary"]["applied"], 0);

    // Dry-run on feat-a stores its report only on feat-a.
    let (status, dry) = post(
        &client,
        &format!("{base}/v1/migrations/pending/dry-run"),
        json!({ "instance": INSTANCE, "branch": "feat-a" }),
    )
    .await;
    assert_eq!(status, 200, "pending dry-run: {dry}");
    assert_eq!(dry["ok"], true);
    assert_eq!(dry["discarded"], true);
    assert_eq!(dry["target_branch"], "feat-a");

    let feat_a = migrations_list(&client, &base, "feat-a").await;
    assert!(revision_in(&feat_a, &rev)["dry_run"].is_object());
    let main = migrations_list(&client, &base, "main").await;
    assert!(revision_in(&main, &rev)["dry_run"].is_null());
    assert_eq!(main["summary"]["pending"], 1);

    // Apply on feat-a does not change status or schema on main or feat-b.
    let (status, applied) = post(
        &client,
        &format!("{base}/v1/migrations/{rev}/apply"),
        json!({ "instance": INSTANCE, "branch": "feat-a" }),
    )
    .await;
    assert_eq!(status, 200, "apply on feat-a: {applied}");
    assert_eq!(applied["status"], "applied");
    assert_eq!(applied["branch"], "feat-a");

    let feat_a = migrations_list(&client, &base, "feat-a").await;
    assert_eq!(feat_a["summary"]["applied"], 1);
    assert_eq!(feat_a["summary"]["pending"], 0);
    assert_eq!(revision_in(&feat_a, &rev)["status"], "applied");
    assert_eq!(revision_in(&feat_a, &rev)["applied_branch"], "feat-a");
    assert_eq!(feat_a["drift"]["drifted"], false);

    for other in ["main", "feat-b"] {
        let listing = migrations_list(&client, &base, other).await;
        assert_eq!(listing["summary"]["applied"], 0, "{other}");
        assert_eq!(listing["summary"]["pending"], 1, "{other}");
        assert_eq!(revision_in(&listing, &rev)["status"], "pending", "{other}");
        assert!(
            revision_in(&listing, &rev)["applied_branch"].is_null(),
            "{other}"
        );
        assert_eq!(listing["drift"]["drifted"], false, "{other}");
        assert_eq!(listing["drift"]["live_error"], "", "{other}");
    }
    assert!(table_exists(&client, &base, "feat-a", "migration_log").await);
    assert!(!table_exists(&client, &base, "main", "migration_log").await);
    assert!(!table_exists(&client, &base, "feat-b", "migration_log").await);

    // Out-of-band DDL on feat-a is drift on feat-a only.
    exec(
        &client,
        &base,
        "feat-a",
        "CREATE TABLE manual_drift (id INTEGER PRIMARY KEY);",
    )
    .await;
    let feat_a = migrations_list(&client, &base, "feat-a").await;
    assert_eq!(feat_a["drift"]["drifted"], true);
    assert_eq!(feat_a["summary"]["drifted"], 1);
    assert!(feat_a["drift"]["repair_diff"]
        .as_str()
        .expect("repair diff")
        .contains("manual_drift"));

    for other in ["main", "feat-b"] {
        let listing = migrations_list(&client, &base, other).await;
        assert_eq!(listing["drift"]["drifted"], false, "{other}");
        assert_eq!(listing["summary"]["drifted"], 0, "{other}");
        assert_eq!(listing["drift"]["repair_diff"], "", "{other}");
    }

    let (status, repair_a) = post(
        &client,
        &format!("{base}/v1/migrations/drift/repair"),
        json!({ "instance": INSTANCE, "branch": "feat-a" }),
    )
    .await;
    assert_eq!(status, 200, "repair on feat-a: {repair_a}");
    assert_eq!(repair_a["drifted"], true);
    let (status, repair_main) = post(
        &client,
        &format!("{base}/v1/migrations/drift/repair"),
        json!({ "instance": INSTANCE, "branch": "main" }),
    )
    .await;
    assert_eq!(status, 200, "repair on main: {repair_main}");
    assert_eq!(repair_main["drifted"], false);

    server.abort();
}

#[tokio::test]
async fn migration_apply_and_down_rollback_are_branch_isolated() {
    let tmp = tempfile::tempdir().expect("tempdir");
    seed_sqlite_instance(tmp.path(), INSTANCE);
    let (base, server) = spawn_daemon(tmp.path()).await;
    let client = auth_client();

    create_branch(&client, &base, "feat-a").await;
    create_branch(&client, &base, "feat-b").await;
    let rev = create_migration(
        &client,
        &base,
        "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);",
        "DROP TABLE notes;",
    )
    .await;

    let (status, applied_a) = post(
        &client,
        &format!("{base}/v1/migrations/{rev}/apply"),
        json!({ "instance": INSTANCE, "branch": "feat-a" }),
    )
    .await;
    assert_eq!(status, 200, "apply on feat-a: {applied_a}");
    assert!(table_exists(&client, &base, "feat-a", "notes").await);
    assert!(!table_exists(&client, &base, "main", "notes").await);
    assert!(!table_exists(&client, &base, "feat-b", "notes").await);

    // Rollback on main is refused because the revision is not applied there.
    let (status, denied) = post(
        &client,
        &format!("{base}/v1/migrations/{rev}/rollback"),
        json!({ "instance": INSTANCE, "branch": "main" }),
    )
    .await;
    assert_eq!(status, 409, "rollback on main without apply: {denied}");
    assert!(table_exists(&client, &base, "feat-a", "notes").await);
    assert_eq!(
        revision_in(&migrations_list(&client, &base, "feat-a").await, &rev)["status"],
        "applied"
    );
    assert_eq!(
        revision_in(&migrations_list(&client, &base, "main").await, &rev)["status"],
        "pending"
    );

    // Apply on feat-b too, then roll back feat-a only.
    let (status, applied_b) = post(
        &client,
        &format!("{base}/v1/migrations/{rev}/apply"),
        json!({ "instance": INSTANCE, "branch": "feat-b" }),
    )
    .await;
    assert_eq!(status, 200, "apply on feat-b: {applied_b}");
    assert!(table_exists(&client, &base, "feat-b", "notes").await);

    let (status, rolled_a) = post(
        &client,
        &format!("{base}/v1/migrations/{rev}/rollback"),
        json!({ "instance": INSTANCE, "branch": "feat-a" }),
    )
    .await;
    assert_eq!(status, 200, "rollback on feat-a: {rolled_a}");
    assert_eq!(rolled_a["status"], "rolled_back");
    assert_eq!(rolled_a["method"], "down_script");
    assert!(!table_exists(&client, &base, "feat-a", "notes").await);

    let feat_b = migrations_list(&client, &base, "feat-b").await;
    assert_eq!(revision_in(&feat_b, &rev)["status"], "applied");
    assert_eq!(feat_b["summary"]["applied"], 1);
    assert!(table_exists(&client, &base, "feat-b", "notes").await);
    assert!(!table_exists(&client, &base, "main", "notes").await);
    assert_eq!(
        exec(&client, &base, "main", "SELECT COUNT(*) AS n FROM users").await["rows"],
        json!([["2"]])
    );

    // Rolling back feat-b leaves main untouched and clears feat-b only.
    let (status, rolled_b) = post(
        &client,
        &format!("{base}/v1/migrations/{rev}/rollback"),
        json!({ "instance": INSTANCE, "branch": "feat-b" }),
    )
    .await;
    assert_eq!(status, 200, "rollback on feat-b: {rolled_b}");
    assert!(!table_exists(&client, &base, "feat-b", "notes").await);
    assert_eq!(
        revision_in(&migrations_list(&client, &base, "main").await, &rev)["status"],
        "pending"
    );

    server.abort();
}

#[tokio::test]
async fn snapshot_rollback_without_down_script_is_branch_scoped() {
    let tmp = tempfile::tempdir().expect("tempdir");
    seed_sqlite_instance(tmp.path(), INSTANCE);
    let (base, server) = spawn_daemon(tmp.path()).await;
    let client = auth_client();

    create_branch(&client, &base, "feat-a").await;
    create_branch(&client, &base, "feat-b").await;
    let rev = create_migration(
        &client,
        &base,
        "CREATE TABLE audit_trail (id INTEGER PRIMARY KEY, detail TEXT);",
        "",
    )
    .await;

    for branch in ["feat-a", "feat-b"] {
        let (status, applied) = post(
            &client,
            &format!("{base}/v1/migrations/{rev}/apply"),
            json!({ "instance": INSTANCE, "branch": branch }),
        )
        .await;
        assert_eq!(status, 200, "apply on {branch}: {applied}");
        assert!(table_exists(&client, &base, branch, "audit_trail").await);
    }

    // Snapshot rollback restores feat-a only.
    let (status, rolled) = post(
        &client,
        &format!("{base}/v1/migrations/{rev}/rollback"),
        json!({ "instance": INSTANCE, "branch": "feat-a" }),
    )
    .await;
    assert_eq!(status, 200, "snapshot rollback on feat-a: {rolled}");
    assert_eq!(rolled["status"], "rolled_back");
    assert_eq!(rolled["method"], "snapshot_restore");
    assert!(!table_exists(&client, &base, "feat-a", "audit_trail").await);
    assert!(table_exists(&client, &base, "feat-b", "audit_trail").await);
    assert_eq!(
        revision_in(&migrations_list(&client, &base, "feat-b").await, &rev)["status"],
        "applied"
    );

    // Rollback on main is refused before apply, then refused again after apply
    // because main has no down script and needs a Snapshot & PITR restore.
    let (status, not_applied) = post(
        &client,
        &format!("{base}/v1/migrations/{rev}/rollback"),
        json!({ "instance": INSTANCE, "branch": "main" }),
    )
    .await;
    assert_eq!(status, 409, "rollback on main without apply: {not_applied}");
    let (status, applied_main) = post(
        &client,
        &format!("{base}/v1/migrations/{rev}/apply"),
        json!({ "instance": INSTANCE, "branch": "main" }),
    )
    .await;
    assert_eq!(status, 200, "apply on main: {applied_main}");
    assert!(table_exists(&client, &base, "main", "audit_trail").await);
    let (status, main_rollback) = post(
        &client,
        &format!("{base}/v1/migrations/{rev}/rollback"),
        json!({ "instance": INSTANCE, "branch": "main" }),
    )
    .await;
    assert_eq!(status, 409, "main rollback without down: {main_rollback}");
    assert!(table_exists(&client, &base, "main", "audit_trail").await);
    assert!(table_exists(&client, &base, "feat-b", "audit_trail").await);
    assert_eq!(
        revision_in(&migrations_list(&client, &base, "main").await, &rev)["status"],
        "applied"
    );

    server.abort();
}

#[tokio::test]
async fn removed_promote_flag_is_rejected_by_migration_actions() {
    let tmp = tempfile::tempdir().expect("tempdir");
    seed_sqlite_instance(tmp.path(), INSTANCE);
    let (base, server) = spawn_daemon(tmp.path()).await;
    let client = auth_client();

    let rev = create_migration(
        &client,
        &base,
        "CREATE TABLE promote_guard (id INTEGER PRIMARY KEY);",
        "DROP TABLE promote_guard;",
    )
    .await;

    let endpoints = [
        format!("/v1/migrations/{rev}/preflight"),
        format!("/v1/migrations/{rev}/dry-run"),
        format!("/v1/migrations/{rev}/apply"),
        format!("/v1/migrations/{rev}/rollback"),
        "/v1/migrations/drift/repair".to_string(),
    ];
    for endpoint in &endpoints {
        let (status, body) = post(
            &client,
            &format!("{base}{endpoint}"),
            json!({ "instance": INSTANCE, "branch": "main", "promote": true }),
        )
        .await;
        assert!(
            status == 400 || status == 422,
            "{endpoint} must reject the removed promote flag, got {status}: {body}"
        );
    }

    // Rejected calls must not apply the migration or change the ledger.
    let main = migrations_list(&client, &base, "main").await;
    assert_eq!(revision_in(&main, &rev)["status"], "pending");
    assert_eq!(revision_in(&main, &rev)["applied_branch"], Value::Null);
    assert!(revision_in(&main, &rev)["dry_run"].is_null());
    assert!(!table_exists(&client, &base, "main", "promote_guard").await);

    server.abort();
}
