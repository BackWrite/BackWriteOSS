// SPDX-License-Identifier: Apache-2.0

//! Live point-in-time execution through `CowManager::restore_point_in_time`.
//!
//! `scripts/verify_snapshot_pitr_live.py` prepares a real source data
//! directory, WAL/binlog archive or oplog dump, and sets the `BW_PITR_*`
//! variables below. Each case asserts the recovered engine reports the
//! pre-mutation state.

use bw_cow::{BranchRecord, BranchState, CowManager, PitrRuntime, PitrTarget};
use bw_engine::catalog::EngineKind;
use bw_engine::drivers::{InstanceConfig, InstancePaths};
use bw_engine::supervisor::save_instance_config;
use chrono::{DateTime, Utc};
use std::env;
use std::path::PathBuf;

fn var(name: &str) -> Option<String> {
    env::var(name).ok().filter(|v| !v.trim().is_empty())
}

async fn run_case(prefix: &str, engine: EngineKind, version: &str) {
    let Some(bin_dir) = var(&format!("{prefix}_BIN")) else {
        eprintln!("{prefix}: no binaries, skipped by the harness");
        return;
    };
    let snapshot = PathBuf::from(var(&format!("{prefix}_SNAPSHOT")).expect("snapshot dir"));
    let archive = var(&format!("{prefix}_ARCHIVE")).map(PathBuf::from);
    let dump = var(&format!("{prefix}_DUMP")).map(PathBuf::from);
    let verify = var(&format!("{prefix}_VERIFY")).expect("verify query");
    let expected = var(&format!("{prefix}_EXPECT")).expect("expected value");
    let time: DateTime<Utc> = var(&format!("{prefix}_TIME"))
        .expect("target time")
        .parse()
        .expect("RFC 3339 target time");

    let home = tempfile::tempdir().expect("tempdir");
    let paths = InstancePaths::for_instance(home.path(), "app");
    let cfg = InstanceConfig::new(
        "app".into(),
        engine,
        version.into(),
        version.into(),
        Some(5600),
    );
    save_instance_config(&paths, &cfg).expect("instance config");
    let cow = CowManager::open(home.path()).expect("cow");
    let now = Utc::now();
    cow.store()
        .upsert_branch(&BranchRecord {
            branch_id: "br-src".into(),
            instance: "app".into(),
            name: "src".into(),
            parent_branch: Some("main".into()),
            base_snapshot_id: None,
            engine,
            version: version.into(),
            full_version: version.into(),
            port: 5600,
            unix_socket: None,
            data_dir: snapshot.display().to_string(),
            config_path: None,
            state: BranchState::Sleeping,
            idle_sleep_minutes: 0,
            ttl_minutes: 0,
            last_active_at: now,
            created_at: now,
            clone_stats: None,
        })
        .expect("source branch");

    let mut target = PitrTarget::new(engine, Some(time), None, None, None).expect("target");
    target.runtime = Some(PitrRuntime {
        bin_dir: PathBuf::from(bin_dir),
        archive_dir: archive,
        dump_dir: dump,
        verify_sql: Some(verify),
        verify_database: var(&format!("{prefix}_DB")),
    });
    let outcome = cow
        .restore_point_in_time("app", "src", "restored", &target)
        .await
        .expect("live restore");
    let execution = outcome.execution.expect("engine execution report");
    assert!(execution.promoted, "{prefix}: engine did not promote");
    assert_eq!(
        execution.verify_value.as_deref(),
        Some(expected.as_str()),
        "{prefix}: recovered state differs. Log:\n{}",
        execution.log_tail
    );
    let branch = outcome.branch.expect("restored branch");
    assert_eq!(branch.name, "restored");
    assert!(PathBuf::from(&branch.data_dir).is_dir());
    println!(
        "{prefix}: recovered on port {} in {}ms, verified {}",
        execution.port, execution.elapsed_ms, expected
    );
}

#[tokio::test]
async fn server_engines_execute_real_point_in_time_recovery() {
    if !["PG16", "PG17", "MYSQL", "MARIA", "MONGO"]
        .iter()
        .any(|p| var(&format!("BW_PITR_{p}_BIN")).is_some())
    {
        eprintln!("server PITR suite: run scripts/verify_snapshot_pitr_live.py");
        return;
    }
    run_case("BW_PITR_PG16", EngineKind::Postgres, "16").await;
    run_case("BW_PITR_PG17", EngineKind::Postgres, "17").await;
    run_case("BW_PITR_MYSQL", EngineKind::Mysql, "8.4").await;
    run_case("BW_PITR_MARIA", EngineKind::Mariadb, "11.8").await;
    run_case("BW_PITR_MONGO", EngineKind::Mongodb, "7.0").await;
}
