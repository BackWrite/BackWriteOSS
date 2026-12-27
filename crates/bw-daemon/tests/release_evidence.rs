// SPDX-License-Identifier: Apache-2.0
//! Exercise configured-policy release checks and execution against real local SQLite files.
mod common;
use bw_daemon::{build_router, DaemonState};
use bw_engine::{
    catalog::EngineKind,
    drivers::{InstanceConfig, InstancePaths},
    supervisor::save_instance_config,
};
use bw_git::{
    AuthorType, ChangeEngineConfig, ChangeStore, CreateReleaseRequest, SaveChangesetRequest,
    SqliteIntrospector,
};
use rusqlite::Connection;
use serde_json::{json, Value};
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_checks_require_live_replay_and_promotion_cannot_switch_targets() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    common::seed_sqlite_runtime(home, "3.55", "3.55.0");
    let paths = InstancePaths::for_instance(home, "demo");
    for p in [
        &paths.main_data_dir,
        &paths.config_dir,
        &paths.run_dir,
        &paths.logs_dir,
    ] {
        std::fs::create_dir_all(p).unwrap();
    }
    save_instance_config(
        &paths,
        &InstanceConfig::new(
            "demo".into(),
            EngineKind::Sqlite,
            "3.55".into(),
            "3.55.0".into(),
            None,
        ),
    )
    .unwrap();
    let target = paths.main_data_dir.join("main.sqlite");
    let other = home.join("other.sqlite");
    let branch = home.join("branch.sqlite");
    for p in [&target, &other] {
        Connection::open(p).unwrap().execute_batch("CREATE TABLE projects(id INTEGER PRIMARY KEY,name TEXT);INSERT INTO projects VALUES(1,'preserved');").unwrap();
    }
    Connection::open(&branch)
        .unwrap()
        .execute_batch(
            "CREATE TABLE projects(id INTEGER PRIMARY KEY,name TEXT,active INTEGER DEFAULT 1);",
        )
        .unwrap();
    let store = ChangeStore::open(home, ChangeEngineConfig::default()).unwrap();
    let base = SqliteIntrospector::new(&target).introspect_sync().unwrap();
    let changed = SqliteIntrospector::new(&branch).introspect_sync().unwrap();
    store
        .capture()
        .capture_ddl("feature", &base, &changed, false, None)
        .unwrap();
    let cs = store
        .changesets()
        .save_changeset(&SaveChangesetRequest {
            branch_id: "feature".into(),
            author_type: AuthorType::Human,
            author_id: "author".into(),
            message: "add active".into(),
            live_schema_hash: None,
            allow_irreversible: false,
        })
        .unwrap();
    let rel = store
        .releases()
        .create_release(&CreateReleaseRequest {
            source_branch: "feature".into(),
            target_name: "development".into(),
            changeset_id: cs.changeset_id.clone(),
            base_schema_hash: bw_git::compute_schema_hash(&base),
            title: "Native proof".into(),
            description: String::new(),
            author_id: "author".into(),
        })
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_home = home.to_path_buf();
    let handle = tokio::spawn(async move {
        axum::serve(
            listener,
            build_router(
                DaemonState::new(server_home, "demo").with_auth_token("release-test-token"),
            )
            .into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .unwrap();
    let url = format!("http://{addr}/v1/releases/{}/checks", rel.release_id);
    for bad in [
        json!({"target_db":target}),
        json!({"target_db":target,"target_uri":"postgres://localhost/unused","shadow_queries":[{"name":"q","sql":"SELECT id FROM projects"}]}),
    ] {
        assert_eq!(
            client
                .post(&url)
                .bearer_auth("release-test-token")
                .header("content-type", "application/json")
                .body(bad.to_string())
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            400
        );
    }
    let checked=client.post(&url).bearer_auth("release-test-token").header("content-type","application/json").body(json!({"target_db":target,"shadow_queries":[{"name":"project_by_id","sql":"SELECT id,name FROM projects WHERE id=1"}]}).to_string()).send().await.unwrap();
    let status = checked.status();
    let body: Value = serde_json::from_str(&checked.text().await.unwrap()).unwrap();
    assert!(status.is_success(), "{body}");
    assert_eq!(body["state"], "READY");
    let promote = format!("http://{addr}/v1/releases/{}/promote", rel.release_id);
    let wrong = client
        .post(&promote)
        .bearer_auth("release-test-token")
        .header("content-type", "application/json")
        .body(json!({"target_db":other,"applied_by":"operator"}).to_string())
        .send()
        .await
        .unwrap();
    assert!(!wrong.status().is_success());
    let db = Connection::open(&other).unwrap();
    assert_eq!(
        db.query_row(
            "SELECT COUNT(*) FROM pragma_table_info('projects') WHERE name='active'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    let applied = client
        .post(&promote)
        .bearer_auth("release-test-token")
        .header("content-type", "application/json")
        .body(json!({"target_db":target,"applied_by":"operator"}).to_string())
        .send()
        .await
        .unwrap();
    let status = applied.status();
    let text = applied.text().await.unwrap();
    assert!(status.is_success(), "{text}");
    assert_eq!(
        Connection::open(&target)
            .unwrap()
            .query_row("SELECT active FROM projects WHERE id=1", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
    handle.abort();
}
