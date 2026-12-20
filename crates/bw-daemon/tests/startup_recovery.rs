// SPDX-License-Identifier: Apache-2.0
//! Recovery controls using temporary data and local sockets, not vendor qualification.
#[tokio::test]
async fn retained_remote_quiesce_intent_blocks_mutation_readiness() {
    let home = tempfile::tempdir().unwrap();
    let (cfg, paths) = instance(home.path(), "edge", EngineKind::Sqlite);
    rusqlite::Connection::open(paths.main_data_dir.join("main.sqlite"))
        .unwrap()
        .execute_batch("CREATE TABLE data(value TEXT); INSERT INTO data VALUES('retained')")
        .unwrap();
    bw_engine::drivers::driver_for(EngineKind::Sqlite)
        .start(Path::new(""), &paths, &cfg)
        .await
        .unwrap();
    let cow = CowManager::open(home.path()).unwrap();
    cow.store()
        .upsert_branch(&branch(&cfg, &paths, "main", BranchState::Running))
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let state = DaemonState::new(home.path(), "edge");
    let server =
        tokio::spawn(async move { axum::serve(listener, build_router(state)).await.unwrap() });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let ready = {
        let client = client.clone();
        let base = base.clone();
        move || {
            let client = client.clone();
            let base = base.clone();
            async move {
                let response = client.get(format!("{base}/v1/ready")).send().await.unwrap();
                let status = response.status().as_u16();
                let text = response.text().await.unwrap();
                (
                    status,
                    serde_json::from_str::<serde_json::Value>(&text).unwrap(),
                )
            }
        }
    };
    let (status, body) = ready().await;
    assert_eq!(status, 200);
    assert_eq!(body["status"], "ready");
    assert_eq!(body["instance"], "edge");
    assert_eq!(body["mutations_allowed"], true);
    assert!(body["blockers"].as_array().unwrap().is_empty());
    // A crash left a remote-quiesce record that cannot be classified. A remote
    // engine may still be fenced, so the daemon must not accept mutations.
    let dir = home.path().join("state/quiesce-intents");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join(format!("{}.json", uuid::Uuid::new_v4())),
        b"not json",
    )
    .unwrap();
    let (status, body) = ready().await;
    assert_eq!(status, 503);
    assert_eq!(body["status"], "unready");
    assert_eq!(body["instance"], "edge");
    assert_eq!(body["mutations_allowed"], false);
    let blockers = body["blockers"].as_array().unwrap();
    assert_eq!(blockers.len(), 1);
    assert_eq!(blockers[0]["kind"], "quiesce_intent");
    assert_eq!(blockers[0]["instance"], "edge");
    assert_eq!(blockers[0]["outcome"], "unreadable");
    assert!(!blockers[0]["detail"].as_str().unwrap().is_empty());
    assert!(blockers[0]["intent_id"].is_string());
    server.abort();
}

#[tokio::test]
async fn another_instances_retained_intent_does_not_block_this_daemon() {
    use bw_cow::quiesce::journal::{IntentPhase, QuiesceIntentRecord};
    let home = tempfile::tempdir().unwrap();
    let (cfg, paths) = instance(home.path(), "edge", EngineKind::Sqlite);
    rusqlite::Connection::open(paths.main_data_dir.join("main.sqlite"))
        .unwrap()
        .execute_batch("CREATE TABLE data(value TEXT); INSERT INTO data VALUES('retained')")
        .unwrap();
    bw_engine::drivers::driver_for(EngineKind::Sqlite)
        .start(Path::new(""), &paths, &cfg)
        .await
        .unwrap();
    let cow = CowManager::open(home.path()).unwrap();
    cow.store()
        .upsert_branch(&branch(&cfg, &paths, "main", BranchState::Running))
        .unwrap();
    // Keep the other instance's data outside `instances/` so it is not a
    // malformed local instance, only an intent that belongs to another home.
    let other_data = home.path().join("other-home/branches/main");
    fs::create_dir_all(&other_data).unwrap();
    let dir = home.path().join("state/quiesce-intents");
    fs::create_dir_all(&dir).unwrap();
    let id = uuid::Uuid::new_v4().to_string();
    let path = dir.join(format!("{id}.json"));
    let now = Utc::now().to_rfc3339();
    let record = QuiesceIntentRecord {
        schema: 1,
        intent_id: id.clone(),
        operation_id: "other-op".into(),
        instance: "other".into(),
        engine: "mariadb".into(),
        method: "mariadb_backup_stage".into(),
        source_dir: other_data.display().to_string(),
        remote_coordinate: Some("127.0.0.1:1".into()),
        wal_coordinate: None,
        phase: IntentPhase::Recorded,
        owner_pid: u32::MAX,
        owner_boot: None,
        owner_start_ticks: None,
        created_at: now.clone(),
        updated_at: now,
    };
    fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let state = DaemonState::new(home.path(), "edge");
    let server =
        tokio::spawn(async move { axum::serve(listener, build_router(state)).await.unwrap() });
    let body = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .get(format!("{base}/v1/ready"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let body = serde_json::from_str::<serde_json::Value>(&body).unwrap();
    assert_eq!(body["status"], "ready");
    assert_eq!(body["mutations_allowed"], true);
    assert!(body["blockers"].as_array().unwrap().is_empty());
    // The other instance's record is not classified, cleaned, or receipted here.
    assert!(path.exists());
    assert!(!dir.join(format!("{id}.recovery.json")).exists());
    server.abort();
}

#[tokio::test]
async fn malformed_metadata_cannot_delete_unmanaged_data() {
    let home = tempfile::tempdir().unwrap();
    let external = tempfile::tempdir().unwrap();
    let (cfg, paths) = instance(home.path(), "edge", EngineKind::Sqlite);
    let cow = CowManager::open(home.path()).unwrap();
    let mut record = branch(&cfg, &paths, "unsafe", BranchState::Sleeping);
    record.data_dir = external.path().display().to_string();
    fs::write(external.path().join("keep"), b"data").unwrap();
    cow.store().upsert_branch(&record).unwrap();
    assert!(
        bw_cow::branch::delete_branch(home.path(), cow.store(), &cfg.name, "unsafe", true)
            .await
            .is_err()
    );
    assert_eq!(fs::read(external.path().join("keep")).unwrap(), b"data");
    assert!(cow
        .store()
        .get_branch(&cfg.name, "unsafe")
        .unwrap()
        .is_some());
}
#[tokio::test]
async fn failed_stop_retains_branch_data_and_metadata() {
    let home = tempfile::tempdir().unwrap();
    let (cfg, paths) = instance(home.path(), "edge", EngineKind::Sqlite);
    let cow = CowManager::open(home.path()).unwrap();
    let record = branch(&cfg, &paths, "retained", BranchState::Running);
    let runtime = bw_cow::runtime::branch_runtime_paths(home.path(), &record);
    fs::create_dir_all(runtime.run_dir.join("embedded.active")).unwrap();
    fs::write(Path::new(&record.data_dir).join("keep"), b"data").unwrap();
    cow.store().upsert_branch(&record).unwrap();
    assert!(
        bw_cow::branch::delete_branch(home.path(), cow.store(), &cfg.name, "retained", false)
            .await
            .is_err()
    );
    assert_eq!(
        fs::read(Path::new(&record.data_dir).join("keep")).unwrap(),
        b"data"
    );
    assert_eq!(
        cow.store()
            .get_branch(&cfg.name, "retained")
            .unwrap()
            .unwrap()
            .state,
        BranchState::Running
    );
}
use bw_cow::{BranchRecord, BranchState, CowManager};
use bw_daemon::{build_router, DaemonState};
use bw_engine::{
    catalog::{resolve_spec, EngineKind},
    drivers::{InstanceConfig, InstancePaths},
    supervisor,
};
use chrono::Utc;
use std::{fs, path::Path};

fn instance(home: &Path, name: &str, engine: EngineKind) -> (InstanceConfig, InstancePaths) {
    let release = resolve_spec(engine.as_str()).unwrap();
    let port = if engine == EngineKind::Sqlite {
        0
    } else {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let exact = if engine == EngineKind::Sqlite {
        rusqlite::version().to_string()
    } else {
        release.full_version.into()
    };
    let cfg = InstanceConfig::new(
        name.into(),
        engine,
        release.version.into(),
        exact,
        Some(port),
    );
    let paths = InstancePaths::for_instance(home, name);
    fs::create_dir_all(&paths.main_data_dir).unwrap();
    supervisor::save_instance_config(&paths, &cfg).unwrap();
    (cfg, paths)
}
fn branch(
    cfg: &InstanceConfig,
    paths: &InstancePaths,
    name: &str,
    state: BranchState,
) -> BranchRecord {
    let dir = if name == "main" {
        paths.main_data_dir.clone()
    } else {
        paths.branches_dir.join(name)
    };
    fs::create_dir_all(&dir).unwrap();
    BranchRecord {
        branch_id: format!("br-{}-{name}", cfg.name),
        instance: cfg.name.clone(),
        name: name.into(),
        parent_branch: (name != "main").then(|| "main".into()),
        base_snapshot_id: None,
        engine: cfg.engine,
        version: cfg.version.clone(),
        full_version: cfg.full_version.clone(),
        port: cfg.port,
        unix_socket: None,
        data_dir: dir.display().to_string(),
        config_path: None,
        state,
        idle_sleep_minutes: 0,
        ttl_minutes: 0,
        last_active_at: Utc::now(),
        created_at: Utc::now(),
        clone_stats: None,
    }
}
#[tokio::test]
async fn recovery_visits_nondefault_instances_and_preserves_incomplete_data() {
    let home = tempfile::tempdir().unwrap();
    let cow = CowManager::open(home.path()).unwrap();
    for name in ["first", "not-default"] {
        let (cfg, paths) = instance(home.path(), name, EngineKind::Valkey);
        cow.store()
            .upsert_branch(&branch(&cfg, &paths, "work", BranchState::Running))
            .unwrap();
        let incomplete = branch(&cfg, &paths, "partial", BranchState::Creating);
        fs::write(
            Path::new(&incomplete.data_dir).join("retain-me"),
            b"user data",
        )
        .unwrap();
        cow.store().upsert_branch(&incomplete).unwrap();
    }
    let reports = cow.reconcile_all_on_startup().await.unwrap();
    assert_eq!(reports.len(), 2);
    for name in ["first", "not-default"] {
        assert_eq!(reports[name].transitioned_to_sleeping, ["work"]);
        assert_eq!(reports[name].retained_incomplete, ["partial"]);
        assert!(reports[name].cleaned_incomplete.is_empty());
        let record = cow.store().get_branch(name, "partial").unwrap().unwrap();
        assert_eq!(record.state, BranchState::Creating);
        assert_eq!(
            fs::read(Path::new(&record.data_dir).join("retain-me")).unwrap(),
            b"user data"
        );
    }
}
#[tokio::test]
async fn live_pid_without_wire_readiness_cannot_start_another_process() {
    let home = tempfile::tempdir().unwrap();
    let (cfg, paths) = instance(home.path(), "unready", EngineKind::Valkey);
    supervisor::write_pid(&paths, std::process::id()).unwrap();
    let status = supervisor::inspect_instance(home.path(), &cfg)
        .await
        .unwrap();
    assert!(!status.running);
    assert_eq!(status.pid, Some(std::process::id()));
    let manager = bw_engine::EngineManager::with_config(
        home.path(),
        bw_engine::catalog::MirrorConfig::default(),
        false,
    );
    assert!(manager.rm(&cfg.name, false).await.is_err());
    assert!(paths.root.exists());
    assert!(
        supervisor::start_and_wait(home.path(), Path::new("missing-bin"), &cfg, 10)
            .await
            .is_err()
    );
    assert_eq!(supervisor::read_live_pid(&paths), Some(std::process::id()));
    let cow = CowManager::open(home.path()).unwrap();
    let record = branch(&cfg, &paths, "work", BranchState::Running);
    let runtime = bw_cow::runtime::branch_runtime_paths(home.path(), &record);
    supervisor::write_pid(&runtime, std::process::id()).unwrap();
    cow.store().upsert_branch(&record).unwrap();
    assert!(
        bw_cow::runtime::start_branch(home.path(), cow.store(), &cfg.name, "work", 10)
            .await
            .is_err()
    );
    let report = cow.reconcile_all_on_startup().await.unwrap();
    assert_eq!(report["unready"].unready, ["work"]);
    assert_eq!(
        cow.store()
            .get_branch("unready", "work")
            .unwrap()
            .unwrap()
            .state,
        BranchState::Running
    );
}
#[tokio::test]
async fn readiness_is_separate_from_liveness_and_checks_real_sqlite() {
    let home = tempfile::tempdir().unwrap();
    let (cfg, paths) = instance(home.path(), "edge", EngineKind::Sqlite);
    rusqlite::Connection::open(paths.main_data_dir.join("main.sqlite"))
        .unwrap()
        .execute_batch("CREATE TABLE data(value TEXT); INSERT INTO data VALUES('retained')")
        .unwrap();
    bw_engine::drivers::driver_for(EngineKind::Sqlite)
        .start(Path::new(""), &paths, &cfg)
        .await
        .unwrap();
    let cow = CowManager::open(home.path()).unwrap();
    cow.store()
        .upsert_branch(&branch(&cfg, &paths, "main", BranchState::Running))
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let state = DaemonState::new(home.path(), "edge");
    let server =
        tokio::spawn(async move { axum::serve(listener, build_router(state)).await.unwrap() });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    assert_eq!(
        client
            .get(format!("{base}/v1/ready"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    let mut cfg = cfg;
    let script = home.path().join("initialize.sql");
    fs::write(&script, "CREATE TABLE initialized(id INTEGER);").unwrap();
    cfg.init_scripts.push(script);
    supervisor::save_instance_config(&paths, &cfg).unwrap();
    assert_eq!(
        client
            .get(format!("{base}/v1/ready"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        503
    );
    let manager = bw_engine::EngineManager::with_config(
        home.path(),
        bw_engine::catalog::MirrorConfig::default(),
        false,
    );
    manager
        .apply_extensions_and_init_scripts(&paths, home.path(), &cfg)
        .await
        .unwrap();
    assert_eq!(
        client
            .get(format!("{base}/v1/ready"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    fs::write(paths.main_data_dir.join("main.sqlite"), b"corrupt").unwrap();
    assert_eq!(
        client
            .get(format!("{base}/v1/ready"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        503
    );
    assert_eq!(
        client
            .get(format!("{base}/v1/health"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    server.abort();
}
#[tokio::test]
async fn corrupt_metadata_prevents_serving() {
    let home = tempfile::tempdir().unwrap();
    fs::create_dir_all(home.path().join("state")).unwrap();
    fs::write(home.path().join("state/cow.sqlite"), b"not sqlite").unwrap();
    let result = bw_daemon::serve(
        DaemonState::new(home.path(), "main"),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await;
    assert!(result.is_err());
}
#[cfg(unix)]
#[tokio::test]
async fn unix_startup_does_not_unlink_regular_files_or_active_sockets() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("daemon.sock");
    fs::write(&path, b"keep").unwrap();
    let result = bw_daemon::serve_unix(DaemonState::new(home.path(), "main"), &path).await;
    assert_eq!(
        result.unwrap_err().kind(),
        std::io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(&path).unwrap(), b"keep");
    fs::remove_file(&path).unwrap();
    let _listener = tokio::net::UnixListener::bind(&path).unwrap();
    let result = bw_daemon::serve_unix(DaemonState::new(home.path(), "main"), &path).await;
    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::AddrInUse);
    assert!(path.exists());
}

#[tokio::test]
async fn missing_pid_proof_cannot_authorize_removal_of_a_live_endpoint() {
    let home = tempfile::tempdir().unwrap();
    let (cfg, paths) = instance(home.path(), "unowned", EngineKind::Valkey);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", cfg.port))
        .await
        .unwrap();
    let manager = bw_engine::EngineManager::with_config(
        home.path(),
        bw_engine::catalog::MirrorConfig::default(),
        false,
    );
    fs::write(paths.main_data_dir.join("keep"), b"data").unwrap();
    assert!(manager.rm(&cfg.name, false).await.is_err());
    assert!(manager.rm(&cfg.name, true).await.is_err());
    let cow = CowManager::open(home.path()).unwrap();
    let record = branch(&cfg, &paths, "work", BranchState::Running);
    fs::write(Path::new(&record.data_dir).join("keep"), b"branch-data").unwrap();
    cow.store().upsert_branch(&record).unwrap();
    assert!(cow.delete_branch(&cfg.name, "work", true).await.is_err());
    assert_eq!(fs::read(paths.main_data_dir.join("keep")).unwrap(), b"data");
    assert_eq!(
        fs::read(Path::new(&record.data_dir).join("keep")).unwrap(),
        b"branch-data"
    );
    drop(listener);
}

#[tokio::test]
async fn maintenance_blocks_native_and_cow_mutations_for_all_eight_engines() {
    use bw_engine::{maintenance::MaintenanceGuard, UpOptions};
    for engine in [
        EngineKind::Postgres,
        EngineKind::Mysql,
        EngineKind::Mariadb,
        EngineKind::Sqlite,
        EngineKind::Duckdb,
        EngineKind::Mongodb,
        EngineKind::Clickhouse,
        EngineKind::Valkey,
    ] {
        let home = tempfile::tempdir().unwrap();
        let (cfg, paths) = instance(home.path(), "guarded", engine);
        let marker = paths.main_data_dir.join("retain");
        fs::write(&marker, b"original data").unwrap();
        let before = fs::read(&paths.config_json).unwrap();
        let cow = CowManager::open(home.path()).unwrap();
        let manager = bw_engine::EngineManager::with_config(
            home.path(),
            bw_engine::catalog::MirrorConfig::default(),
            false,
        );
        let owner = MaintenanceGuard::claim(home.path(), &cfg.name, "upgrade-test").unwrap();
        assert!(cow.ensure_main_registered(&cfg.name).is_err(), "{engine}");
        let opts = UpOptions {
            name: cfg.name.clone(),
            engine_spec: engine.as_str().into(),
            ..Default::default()
        };
        assert!(
            matches!(manager.up(opts).await,Err(bw_engine::error::EngineError::PolicyDenied{ref action,..}) if action=="instance_maintenance"),
            "{engine}"
        );
        assert!(manager.down(&cfg.name).await.is_err(), "{engine}");
        assert!(manager.rm(&cfg.name, true).await.is_err(), "{engine}");
        assert!(
            supervisor::start_and_wait(home.path(), Path::new("absent"), &cfg, 1)
                .await
                .is_err(),
            "{engine}"
        );
        assert!(
            supervisor::stop_instance(home.path(), None, &cfg)
                .await
                .is_err(),
            "{engine}"
        );
        assert!(
            manager
                .apply_extensions_and_init_scripts(&paths, Path::new("absent"), &cfg)
                .await
                .is_err(),
            "{engine}"
        );
        assert!(
            cow.create_branch(&bw_cow::CreateBranchOptions::from_main(&cfg.name, "work"))
                .await
                .is_err(),
            "{engine}"
        );
        assert!(
            cow.exec_branch_sql(&cfg.name, "main", "DELETE FROM data")
                .await
                .is_err(),
            "{engine}"
        );
        assert!(
            cow.create_snapshot(&cfg.name, "main", None, None)
                .await
                .is_err(),
            "{engine}"
        );
        assert!(
            cow.start_branch(&cfg.name, "main", 1).await.is_err(),
            "{engine}"
        );
        assert_eq!(fs::read(&marker).unwrap(), b"original data", "{engine}");
        assert_eq!(fs::read(&paths.config_json).unwrap(), before, "{engine}");
        assert!(
            cow.store().get_branch(&cfg.name, "main").unwrap().is_none(),
            "{engine}"
        );
        drop(owner);
        assert!(manager.rm(&cfg.name, true).await.is_err(), "{engine}");
        MaintenanceGuard::claim(home.path(), &cfg.name, "upgrade-test")
            .unwrap()
            .release()
            .unwrap();
        assert_eq!(fs::read(&marker).unwrap(), b"original data", "{engine}");
    }
}

#[tokio::test]
async fn up_cannot_relabel_existing_data_for_any_engine() {
    for engine in [
        EngineKind::Postgres,
        EngineKind::Mysql,
        EngineKind::Mariadb,
        EngineKind::Sqlite,
        EngineKind::Duckdb,
        EngineKind::Mongodb,
        EngineKind::Clickhouse,
        EngineKind::Valkey,
    ] {
        let home = tempfile::tempdir().unwrap();
        let (cfg, paths) = instance(home.path(), "original", engine);
        fs::write(paths.main_data_dir.join("keep"), b"original").unwrap();
        let before = fs::read(&paths.config_json).unwrap();
        let target = bw_engine::catalog::list_catalog()
            .iter()
            .find(|r| r.engine == engine && r.full_version != cfg.full_version)
            .unwrap();
        let manager = bw_engine::EngineManager::with_config(
            home.path(),
            bw_engine::catalog::MirrorConfig::default(),
            false,
        );
        let result = manager
            .up(bw_engine::UpOptions {
                name: cfg.name.clone(),
                engine_spec: target.spec(),
                ..Default::default()
            })
            .await;
        assert!(
            matches!(result,Err(bw_engine::error::EngineError::PolicyDenied{ref action,..}) if action=="instance_version_change"),
            "{engine}"
        );
        assert_eq!(fs::read(&paths.config_json).unwrap(), before, "{engine}");
        assert_eq!(
            fs::read(paths.main_data_dir.join("keep")).unwrap(),
            b"original",
            "{engine}"
        );
    }
}
