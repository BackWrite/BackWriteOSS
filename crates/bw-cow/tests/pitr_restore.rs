// SPDX-License-Identifier: Apache-2.0

//! `restore_point_in_time` on real files and on a server-engine record.

mod common;

use bw_cow::{BranchRecord, BranchState, CowManager, CreateBranchOptions, PitrTarget};
use bw_engine::catalog::EngineKind;
use bw_engine::drivers::{InstanceConfig, InstancePaths};
use bw_engine::supervisor::save_instance_config;
use chrono::{Duration, Utc};
use rusqlite::Connection;
use std::fs;
use std::path::Path;

fn seed_sqlite(home: &Path, name: &str) {
    common::seed_sqlite_runtime(home, "3.55", "3.55.0");
    let paths = InstancePaths::for_instance(home, name);
    let cfg = InstanceConfig::new(
        name.to_string(),
        EngineKind::Sqlite,
        "3.55".into(),
        "3.55.0".into(),
        None,
    );
    save_instance_config(&paths, &cfg).expect("save config");
    fs::create_dir_all(&paths.main_data_dir).expect("data dir");
    let conn = Connection::open(paths.main_data_dir.join("main.sqlite")).expect("open");
    conn.execute_batch(
        "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT);
         INSERT INTO items VALUES (1, 'first');",
    )
    .expect("seed");
}

#[tokio::test]
async fn restore_point_in_time_builds_a_real_sqlite_branch() {
    let tmp = tempfile::tempdir().expect("tempdir");
    seed_sqlite(tmp.path(), "db");
    let cow = CowManager::open(tmp.path()).expect("cow");
    cow.create_branch(&CreateBranchOptions::from_main("db", "feat"))
        .await
        .expect("branch");
    let snap = cow
        .create_snapshot("db", "feat", Some("v1".into()), None)
        .await
        .expect("snapshot");

    // Change the branch after the snapshot so the restore has something to drop.
    cow.exec_branch_sql("db", "feat", "INSERT INTO items VALUES (2, 'second');")
        .await
        .expect("insert");

    let spec = PitrTarget::new(
        EngineKind::Sqlite,
        Some(Utc::now() + Duration::seconds(5)),
        None,
        None,
        None,
    )
    .expect("target");
    let outcome = cow
        .restore_point_in_time("db", "v1", "restore/one", &spec)
        .await
        .expect("restore");
    assert!(
        outcome.copied.iter().any(|f| f == "main.sqlite"),
        "{outcome:?}"
    );
    let branch = outcome
        .branch
        .clone()
        .expect("file engine creates a branch");
    assert_eq!(branch.name, "restore/one");
    assert_eq!(
        branch.base_snapshot_id.as_deref(),
        Some(snap.snapshot_id.as_str())
    );

    let restored = Connection::open(Path::new(&branch.data_dir).join("main.sqlite")).expect("open");
    let rows: i64 = restored
        .query_row("SELECT COUNT(*) FROM items", [], |r| r.get(0))
        .expect("count");
    assert_eq!(rows, 1, "the post-snapshot insert must not be present");
    assert!(cow
        .list_branches("db")
        .expect("list")
        .iter()
        .any(|b| b.name == "restore/one"));

    // A second restore to the same name is rejected.
    assert!(cow
        .restore_point_in_time("db", "v1", "restore/one", &spec)
        .await
        .is_err());
}

#[tokio::test]
async fn restore_point_in_time_refuses_a_server_engine_without_a_runtime() {
    let tmp = tempfile::tempdir().expect("tempdir");
    seed_sqlite(tmp.path(), "db");
    let cow = CowManager::open(tmp.path()).expect("cow");
    let source_dir = tmp.path().join("pg-source");
    fs::create_dir_all(&source_dir).expect("pg dir");
    let now = Utc::now();
    cow.store()
        .upsert_branch(&BranchRecord {
            branch_id: "br-pg".into(),
            instance: "db".into(),
            name: "pg/one".into(),
            parent_branch: Some("main".into()),
            base_snapshot_id: None,
            engine: EngineKind::Postgres,
            version: "17".into(),
            full_version: "17.2".into(),
            port: 5599,
            unix_socket: None,
            data_dir: source_dir.display().to_string(),
            config_path: None,
            state: BranchState::Sleeping,
            idle_sleep_minutes: 0,
            ttl_minutes: 0,
            last_active_at: now,
            created_at: now,
            clone_stats: None,
        })
        .expect("upsert pg branch");

    let spec = PitrTarget::new(
        EngineKind::Postgres,
        None,
        Some("0/16B3748".into()),
        None,
        None,
    )
    .expect("lsn target");
    let error = cow
        .restore_point_in_time("db", "pg/one", "restore/pg", &spec)
        .await
        .expect_err("a server restore must not claim success without a runtime");
    assert!(error.to_string().contains("recovery runtime"), "{error}");
    assert!(!tmp
        .path()
        .join("instances/db/branches/restore__pg")
        .exists());
}
