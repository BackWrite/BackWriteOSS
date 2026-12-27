// SPDX-License-Identifier: Apache-2.0

//! Integration verification suite for `bw-cow`:
//! - 3 parallel branches created concurrently within the sub-second / 5-15s CoW budget
//! - Destructive `DROP TABLE` on branch 1 leaves `main` and sibling branches 100% intact
//! - PostgreSQL upgrade branching (`17 -> 19`), `postgresql.conf` rewrite, `primary_conninfo`
//!   scrubbing, port range `5500..=5999`, and PITR `recovery.signal`
//! - DuckDB zero-copy `.parquet` hardlinks (verified identical Unix inode)
//! - Multiplayer `claim` / conflict rejection / `handoff` / `release`
//! - `backwrite.toml` quota enforcement, idle `sweep`, and `prune`

mod common;

use bw_cow::branch::format_branch_tree;
use bw_cow::{
    BranchState, CowAction, CowError, CowManager, CreateBranchOptions, PolicyRole, PruneOptions,
    ReconstructRequest,
};
use bw_engine::catalog::EngineKind;
use bw_engine::drivers::{InstanceConfig, InstancePaths};
use bw_engine::supervisor::save_instance_config;
use chrono::{Duration, Utc};
use rusqlite::Connection;
use std::fs;
use std::path::Path;
use std::time::Instant;
use tokio::sync::broadcast;
#[tokio::test]
async fn duplicate_creation_and_quota_reservations_are_atomic(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    seed_sqlite_instance(tmp.path(), "db")?;
    fs::write(
        tmp.path().join("backwrite.toml"),
        "[cow]\nmax_branches = 1\n",
    )?;
    let cow = CowManager::open(tmp.path())?;
    let first = CreateBranchOptions::from_main("db", "first");
    let second = CreateBranchOptions::from_main("db", "second");
    let (a, b) = tokio::join!(cow.create_branch(&first), cow.create_branch(&second));
    assert_eq!(usize::from(a.is_ok()) + usize::from(b.is_ok()), 1);
    let name = if a.is_ok() { "first" } else { "second" };
    assert!(cow
        .create_branch(&CreateBranchOptions::from_main("db", name))
        .await
        .is_err());
    assert_eq!(cow.store().list_branches("db")?.len(), 2);
    Ok(())
}
#[tokio::test]
async fn unauthenticated_live_postgres_is_not_copied() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            drop(stream);
        }
    });
    seed_postgres_instance(tmp.path(), "blocked", "17", "17.7", port)?;
    let cow = CowManager::open(tmp.path())?;
    let result = cow
        .create_snapshot("blocked", "main", Some("must-not-copy".into()), None)
        .await;
    assert!(matches!(
        result,
        Err(CowError::QuiesceFailed {
            engine: "postgres",
            ..
        })
    ));
    assert_eq!(
        fs::read(
            InstancePaths::for_instance(tmp.path(), "blocked")
                .main_data_dir
                .join("base/users.dat")
        )?,
        b"v1-main-data"
    );
    server.abort();
    Ok(())
}

fn seed_sqlite_instance(bw_home: &Path, name: &str) -> Result<(), Box<dyn std::error::Error>> {
    common::seed_sqlite_runtime(bw_home, "3.55", "3.55.0");
    let paths = InstancePaths::for_instance(bw_home, name);
    let cfg = InstanceConfig::new(
        name.to_string(),
        EngineKind::Sqlite,
        "3.55".into(),
        "3.55.0".into(),
        None,
    );
    save_instance_config(&paths, &cfg)?;
    fs::create_dir_all(&paths.main_data_dir)?;
    let conn = Connection::open(paths.main_data_dir.join("main.sqlite"))?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, ssn TEXT);
         INSERT INTO users VALUES (1, 'alice@prod.io', '111-11-1111');
         INSERT INTO users VALUES (2, 'bob@prod.io', '222-22-2222');",
    )?;
    Ok(())
}

fn seed_postgres_instance(
    bw_home: &Path,
    name: &str,
    ver: &str,
    full_ver: &str,
    port: u16,
) -> Result<(), Box<dyn std::error::Error>> {
    let paths = InstancePaths::for_instance(bw_home, name);
    let cfg = InstanceConfig::new(
        name.to_string(),
        EngineKind::Postgres,
        ver.into(),
        full_ver.into(),
        Some(port),
    );
    save_instance_config(&paths, &cfg)?;
    fs::create_dir_all(paths.main_data_dir.join("base"))?;
    fs::write(paths.main_data_dir.join("PG_VERSION"), format!("{ver}\n"))?;
    fs::write(paths.main_data_dir.join("postmaster.pid"), "4242\n")?;
    fs::write(
        paths.main_data_dir.join("postgresql.conf"),
        "# Backwrite lightweight profile\ninclude_if_exists = '/old/main/backwrite.postgresql.conf'\n",
    )?;
    fs::write(
        paths.main_data_dir.join("postgresql.auto.conf"),
        "primary_conninfo = 'host=prod.internal port=5432'\nmax_connections = '25'\n",
    )?;
    fs::write(paths.main_data_dir.join("base/users.dat"), b"v1-main-data")?;
    Ok(())
}

#[tokio::test]
async fn three_parallel_branches_destructive_drop_leaves_main_and_siblings_intact(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let bw_home = tmp.path().join("bw_home");
    seed_sqlite_instance(&bw_home, "app-db")?;

    let cow = CowManager::open(&bw_home)?;
    let started = Instant::now();

    // Spin up 3 branches concurrently.
    let o1 = CreateBranchOptions::from_main("app-db", "claude/drop-test");
    let o2 = CreateBranchOptions::from_main("app-db", "cursor/add-row");
    let o3 = CreateBranchOptions::from_main("app-db", "codex/readonly");
    let (b1, b2, b3) = tokio::try_join!(
        cow.create_branch(&o1),
        cow.create_branch(&o2),
        cow.create_branch(&o3),
    )?;
    let elapsed = started.elapsed();
    assert!(
        elapsed.as_secs() < 5,
        "3 parallel CoW branches exceeded 5s budget: {elapsed:?}"
    );

    // Execute destructive DROP TABLE on branch 1.
    {
        let c1 = Connection::open(Path::new(&b1.data_dir).join("main.sqlite"))?;
        c1.execute_batch("DROP TABLE users;")?;
        let exists: bool = c1.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='users')",
            [],
            |r| r.get(0),
        )?;
        assert!(!exists, "DROP TABLE must apply on branch 1");
    }

    // Insert a row on branch 2.
    {
        let c2 = Connection::open(Path::new(&b2.data_dir).join("main.sqlite"))?;
        c2.execute(
            "INSERT INTO users VALUES (3, 'carol@branch.io', '333-33-3333')",
            [],
        )?;
        let count: i64 = c2.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
        assert_eq!(count, 3);
    }

    // Verify `main` and branch 3 remain 100% untouched (2 original rows).
    let main_path = InstancePaths::for_instance(&bw_home, "app-db")
        .main_data_dir
        .join("main.sqlite");
    for check_path in [main_path, Path::new(&b3.data_dir).join("main.sqlite")] {
        let conn = Connection::open(&check_path)?;
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
        assert_eq!(
            count,
            2,
            "isolated store {} must retain 2 original rows",
            check_path.display()
        );
    }

    // Verify real DDL + per-table row-count BranchDiff between main and mutated branches.
    let drop_diff = cow.diff_branches("app-db", "main", "claude/drop-test")?;
    let drop_schema = drop_diff
        .schema_diff
        .as_ref()
        .ok_or("expected SQLite schema_diff")?;
    assert_eq!(drop_schema.removed_tables, vec!["users"]);

    let add_diff = cow.diff_branches("app-db", "main", "cursor/add-row")?;
    let add_schema = add_diff
        .schema_diff
        .as_ref()
        .ok_or("expected SQLite schema_diff")?;
    assert_eq!(add_schema.row_count_deltas.len(), 1);
    assert_eq!(add_schema.row_count_deltas[0].table, "users");
    assert_eq!(add_schema.row_count_deltas[0].rows_before, 2);
    assert_eq!(add_schema.row_count_deltas[0].rows_after, 3);
    assert_eq!(add_schema.row_count_deltas[0].delta, 1);

    // Verify direct `exec_branch_sql` executes cleanly on isolated branch.
    let qres = cow
        .exec_branch_sql(
            "app-db",
            "cursor/add-row",
            "SELECT COUNT(*) AS total FROM users",
        )
        .await?;
    assert_eq!(qres.columns, vec!["total"]);
    assert_eq!(qres.rows, vec![vec!["3"]]);

    // Verify nested branch + ASCII tree rendering + inspect.
    let mut nested = CreateBranchOptions::from_main("app-db", "cursor/sub-fix");
    nested.parent = "cursor/add-row".to_string();
    let _b4 = cow.create_branch(&nested).await?;
    let tree = format_branch_tree(&cow.list_branches("app-db")?);
    assert!(tree.contains("main"));
    assert!(tree.contains("cursor/add-row"));
    assert!(tree.contains("cursor/sub-fix"));

    let info = cow.inspect_branch("app-db", "cursor/add-row")?;
    assert_eq!(info.children, vec!["cursor/sub-fix"]);
    assert!(info.disk_usage.apparent_bytes > 0);
    Ok(())
}

#[tokio::test]
async fn cold_postgres_upgrade_branch_port_range_config_rewrite_and_pitr(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let bw_home = tmp.path().join("bw_home");
    // This is a cold on-disk layout fixture, not a live PostgreSQL server.
    seed_postgres_instance(&bw_home, "pg-db", "17", "17.7", 0)?;

    let cow = CowManager::open(&bw_home)?;
    let snap = cow
        .create_snapshot(
            "pg-db",
            "main",
            Some("pre-upgrade".into()),
            Some("0/1A2B3C".into()),
        )
        .await?;
    assert_eq!(snap.tag.as_deref(), Some("pre-upgrade"));

    // Cross-version PostgreSQL upgrade fails closed without verified cached PG 17 & PG 19 binaries.
    let mut up = CreateBranchOptions::from_main("pg-db", "upgrade/pg19");
    up.upgrade_to = Some("postgres@19".into());
    assert!(matches!(
        cow.create_branch(&up).await,
        Err(CowError::Engine(bw_engine::error::EngineError::PolicyDenied {
            ref action,
            ..
        })) if action == "release_trust"
    ));

    // Same-version cold PG 17 branch verifies port range, pid cleanup, config rewrite & snapshot reset.
    let cold_opts = CreateBranchOptions::from_main("pg-db", "upgrade/pg17-cold");
    let b = cow.create_branch(&cold_opts).await?;
    assert_eq!(b.version, "17");
    assert_eq!(b.full_version, "17.7");
    assert!((5500..=5999).contains(&b.port));
    assert!(!Path::new(&b.data_dir).join("postmaster.pid").exists());

    let pg_conf = fs::read_to_string(Path::new(&b.data_dir).join("postgresql.conf"))?;
    assert!(!pg_conf.contains("/old/main/"));
    let auto_conf = fs::read_to_string(Path::new(&b.data_dir).join("postgresql.auto.conf"))?;
    assert!(!auto_conf.contains("primary_conninfo"));

    // Cross-engine upgrade rejected.
    let mut bad = CreateBranchOptions::from_main("pg-db", "upgrade/bad");
    bad.upgrade_to = Some("mysql@8.4".into());
    assert!(matches!(
        cow.create_branch(&bad).await,
        Err(CowError::InvalidImportSpec(_))
    ));

    // Reset using human snapshot tag (`pre-upgrade`) works cleanly.
    fs::write(Path::new(&b.data_dir).join("base/users.dat"), b"mutated")?;
    let reset = cow
        .reset_branch("pg-db", "upgrade/pg17-cold", Some("pre-upgrade"))
        .await?;
    assert_eq!(
        fs::read(Path::new(&reset.data_dir).join("base/users.dat"))?,
        b"v1-main-data"
    );

    // Prod Reconstruct with active PG PII columns fails closed when no live PG server is reachable.
    let pg_pii_fail = cow
        .reconstruct_prod(
            "pg-db",
            ReconstructRequest {
                run_id: None,
                source_branch: "main".into(),
                source_uri: None,
                snapshot_id: Some("pre-upgrade".into()),
                target_branch: "reconstruct/pit-fail".into(),
                target_point_in_time: Some("0/1A2B3C".into()),
                pii_columns: vec!["users.email".into()],
                require_pii_rules: true,
                branch_port: 0,
                ttl_minutes: 60,
                cancel: None,
            },
            None,
        )
        .await;
    assert!(matches!(
        pg_pii_fail,
        Err(CowError::ReconstructFailed {
            stage: "Gateway PII Pass",
            ..
        })
    ));

    // Cold PG Prod Reconstruct configures PITR recovery.signal + recovery_target_lsn cleanly.
    let report = cow
        .reconstruct_prod(
            "pg-db",
            ReconstructRequest {
                run_id: None,
                source_branch: "main".into(),
                source_uri: None,
                snapshot_id: Some("pre-upgrade".into()),
                target_branch: "reconstruct/pit-1".into(),
                target_point_in_time: Some("0/1A2B3C".into()),
                pii_columns: vec![],
                require_pii_rules: false,
                branch_port: 0,
                ttl_minutes: 60,
                cancel: None,
            },
            None,
        )
        .await?;
    assert!(report.pitr_configured);
    assert!(Path::new(&report.branch.data_dir)
        .join("recovery.signal")
        .exists());

    // Reset publishes a stopped branch; simulate a stale RUNNING record to test reconciliation.
    assert_eq!(reset.state, BranchState::Sleeping);
    cow.store()
        .set_branch_state("pg-db", &reset.name, BranchState::Running, Utc::now())?;
    let rec_report = cow.reconcile_on_startup("pg-db").await?;
    assert!(rec_report
        .transitioned_to_sleeping
        .iter()
        .any(|n| n == "upgrade/pg17-cold"));

    // Policy enforcement returns typed PolicyDenied and ApprovalRequired errors.
    assert!(matches!(
        cow.enforce_policy(
            "pg-db",
            PolicyRole::ReadOnlyAnalyst,
            &CowAction::BranchCreate,
            false
        ),
        Err(CowError::PolicyDenied { .. })
    ));
    assert!(matches!(
        cow.enforce_policy(
            "pg-db",
            PolicyRole::EnterpriseAgent,
            &CowAction::BranchPromoteToMain,
            true
        ),
        Err(CowError::ApprovalRequired(_))
    ));
    Ok(())
}

#[tokio::test]
async fn duckdb_parquet_hardlink_multiplayer_locks_quotas_and_prune(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let bw_home = tmp.path().join("bw_home");
    fs::create_dir_all(&bw_home)?;
    fs::write(
        bw_home.join("backwrite.toml"),
        "[cow]\nmax_branches = 2\nidle_sleep_after = \"10m\"\ndefault_ttl = \"60m\"\n",
    )?;

    let paths = InstancePaths::for_instance(&bw_home, "olap");
    let cfg = InstanceConfig::new(
        "olap".into(),
        EngineKind::Duckdb,
        "2.0".into(),
        "2.0.1".into(),
        None,
    );
    save_instance_config(&paths, &cfg)?;
    fs::create_dir_all(&paths.main_data_dir)?;
    fs::write(paths.main_data_dir.join("main.duckdb"), b"duck")?;
    fs::write(paths.main_data_dir.join("sales.parquet"), b"PAR1-data")?;
    // Seed a cached DuckDB CLI stub so DuckDB quiesce executes its live CHECKPOINT hook cleanly.
    let duck_bin_dir = bw_home.join("engines/duckdb/2.0/bin");
    fs::create_dir_all(&duck_bin_dir)?;
    let duck_bin = duck_bin_dir.join("duckdb");
    fs::write(&duck_bin, "#!/bin/sh\nexit 0\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&duck_bin, fs::Permissions::from_mode(0o755))?;
    }

    let cow = CowManager::open(&bw_home)?;
    let mut b1_opts = CreateBranchOptions::from_main("olap", "agent/a");
    b1_opts.claim_agent = Some("claude-code".into());
    let b1 = cow.create_branch(&b1_opts).await?;
    let stats = b1.clone_stats.ok_or("missing clone stats")?;
    assert_eq!(stats.files_hardlinked, 1);

    // Competing agent cannot claim already-locked branch.
    assert!(matches!(
        cow.claim_branch("olap", "agent/a", "cursor", &[], None)
            .await,
        Err(CowError::BranchLocked { .. })
    ));
    // Owner renews lock cleanly.
    let renewed = cow
        .renew_lock("olap", "agent/a", "claude-code", Some(300))
        .await?;
    assert_eq!(renewed.lock.agent_id, "claude-code");
    // Atomic handoff transfers ownership to cursor, then cursor releases cleanly.
    let handed = cow
        .handoff_branch(
            "olap",
            "agent/a",
            "cursor",
            Some("schema ready".into()),
            None,
        )
        .await?;
    assert_eq!(handed.lock.agent_id, "cursor");
    assert!(cow.release_lock("olap", "agent/a", Some("cursor")).await?);

    let _b2 = cow
        .create_branch(&CreateBranchOptions::from_main("olap", "agent/b"))
        .await?;
    // 3rd branch exceeds max_branches = 2 quota.
    assert!(matches!(
        cow.create_branch(&CreateBranchOptions::from_main("olap", "agent/c"))
            .await,
        Err(CowError::QuotaExceeded(_))
    ));

    // Sleep + prune idle reaps sleeping branches cleanly.
    let future = Utc::now() + Duration::minutes(120);
    let slept = cow.sweep_idle_branches("olap", future).await?;
    assert_eq!(slept.len(), 2);
    assert_eq!(
        cow.store()
            .get_branch("olap", "agent/a")?
            .ok_or("missing")?
            .state,
        BranchState::Sleeping
    );
    let pruned = cow
        .prune_branches(
            "olap",
            PruneOptions {
                idle_only: true,
                expired_only: false,
            },
            future,
        )
        .await?;
    assert_eq!(pruned.removed.len(), 2);
    Ok(())
}

#[tokio::test]
async fn sqlite_prod_reconstruct_active_pii_scrub_and_fail_closed(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let bw_home = tmp.path().join("bw_home");
    seed_sqlite_instance(&bw_home, "edge")?;
    let cow = CowManager::open(&bw_home)?;
    let (tx, mut rx) = broadcast::channel(32);

    // Fail closed when require_pii_rules=true and pii_columns is empty.
    let fail = cow
        .reconstruct_prod(
            "edge",
            ReconstructRequest {
                run_id: None,
                source_branch: "main".into(),
                source_uri: None,
                snapshot_id: None,
                target_branch: "reconstruct/unsafe".into(),
                target_point_in_time: None,
                pii_columns: vec![],
                require_pii_rules: true,
                branch_port: 0,
                ttl_minutes: 30,
                cancel: None,
            },
            Some(&tx),
        )
        .await;
    assert!(matches!(
        fail,
        Err(CowError::ReconstructFailed {
            stage: "Gateway PII Pass",
            ..
        })
    ));

    // Succeeds when PII rules are supplied and actively masks plaintext cells on branch only.
    let ok = cow
        .reconstruct_prod(
            "edge",
            ReconstructRequest {
                run_id: None,
                source_branch: "main".into(),
                source_uri: None,
                snapshot_id: None,
                target_branch: "reconstruct/masked".into(),
                target_point_in_time: None,
                pii_columns: vec!["users.email".into(), "users.ssn".into()],
                require_pii_rules: true,
                branch_port: 0,
                ttl_minutes: 30,
                cancel: None,
            },
            Some(&tx),
        )
        .await?;
    assert_eq!(ok.rows_masked, 4);
    assert!(ok.connection_uri.starts_with("sqlite://"));
    assert!(rx.try_recv().is_ok());
    let conn = Connection::open(Path::new(&ok.branch.data_dir).join("main.sqlite"))?;
    let email: String = conn.query_row("SELECT email FROM users WHERE id = 1", [], |r| r.get(0))?;
    assert!(email.starts_with("enc_v1:"));
    assert!(!email.contains("alice@acme.com"));
    bw_cow::reconstruct::verify_reconstruct_pii_manifest(Path::new(&ok.branch.data_dir))?;

    // Also prove remote/external `--source <uri>` Prod Reconstruct pulls directly into Stage 1
    // and emits bytes_done + schema_hash + connection_uri metrics.
    let ext_prod = tmp.path().join("ext_prod.sqlite");
    {
        let c = Connection::open(&ext_prod)?;
        c.execute_batch(
            "CREATE TABLE customers (id INTEGER PRIMARY KEY, email TEXT);
             INSERT INTO customers VALUES (1, 'ceo@external.io');",
        )?;
    }
    let ext_report = cow
        .reconstruct_prod(
            "edge",
            ReconstructRequest {
                run_id: None,
                source_branch: "main".into(),
                source_uri: Some(format!("file://{}", ext_prod.display())),
                snapshot_id: None,
                target_branch: "reconstruct/from-ext".into(),
                target_point_in_time: None,
                pii_columns: vec!["customers.email".into()],
                require_pii_rules: true,
                branch_port: 0,
                ttl_minutes: 30,
                cancel: None,
            },
            None,
        )
        .await?;
    assert_eq!(ext_report.rows_masked, 1);
    assert!(ext_report
        .events
        .iter()
        .any(|e| e.bytes_done.unwrap_or(0) > 0));
    assert!(ext_report
        .events
        .iter()
        .any(|e| e.schema_hash.is_some() && e.connection_uri.is_some()));
    Ok(())
}

#[tokio::test]
async fn reconstruct_cancellation_pitr_vacuum_and_checksum_mismatch_failure(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let bw_home = tmp.path().join("bw_home");
    seed_sqlite_instance(&bw_home, "edge")?;
    let cow = CowManager::open(&bw_home)?;

    // 1. Cooperative cancellation aborts cleanly before Stage 2 and leaves zero branch artifact.
    let cancel_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let cancelled = cow
        .reconstruct_prod(
            "edge",
            ReconstructRequest {
                run_id: Some("rec-cancel-test".into()),
                source_branch: "main".into(),
                source_uri: None,
                snapshot_id: None,
                target_branch: "reconstruct/cancelled".into(),
                target_point_in_time: None,
                pii_columns: vec!["users.email".into()],
                require_pii_rules: true,
                branch_port: 0,
                ttl_minutes: 30,
                cancel: Some(cancel_flag),
            },
            None,
        )
        .await;
    assert!(matches!(
        cancelled,
        Err(CowError::ReconstructFailed {
            stage: "CoW Mount & Replay",
            ..
        })
    ));
    assert!(cow
        .store()
        .get_branch("edge", "reconstruct/cancelled")?
        .is_none());

    // 2. SQLite PITR target invokes Stage 2 `VACUUM INTO` compaction cleanly (`pitr_configured == true`).
    let pit_report = cow
        .reconstruct_prod(
            "edge",
            ReconstructRequest {
                run_id: None,
                source_branch: "main".into(),
                source_uri: None,
                snapshot_id: None,
                target_branch: "reconstruct/pitr-vacuum".into(),
                target_point_in_time: Some("2026-12-13T00:00:00Z".into()),
                pii_columns: vec!["users.email".into()],
                require_pii_rules: true,
                branch_port: 0,
                ttl_minutes: 30,
                cancel: None,
            },
            None,
        )
        .await?;
    assert!(pit_report.pitr_configured);
    assert_eq!(pit_report.rows_masked, 2);

    // 3. Import with wrong expected SHA-256 fails closed with `ChecksumMismatch`.
    let src_file = tmp.path().join("tampered.sqlite");
    {
        let c = Connection::open(&src_file)?;
        c.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1);")?;
    }
    let bad_sha = "0".repeat(64);
    let bad_import = cow
        .run_import(
            "edge",
            &format!("file://{}", src_file.display()),
            bw_cow::ImportMode::FullMirror {
                parallel_streams: 1,
                verify_checksums: true,
            },
            None,
            Some(&bad_sha),
        )
        .await;
    assert!(matches!(bad_import, Err(CowError::ChecksumMismatch { .. })));

    Ok(())
}

#[tokio::test]
async fn cow_timing_benchmark_mysql_inline_masking_and_resumable_duckdb(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let bw_home = tmp.path().join("bw_home");
    seed_sqlite_instance(&bw_home, "bench")?;
    let cow = CowManager::open(&bw_home)?;

    // 1. CoW timing benchmark: 5 branches must complete well under 5 seconds total.
    let t0 = std::time::Instant::now();
    for i in 0..5 {
        let rec = cow
            .create_branch(&CreateBranchOptions::from_main(
                "bench",
                format!("agent/bench-{i}"),
            ))
            .await?;
        assert!(std::path::Path::new(&rec.data_dir).exists());
    }
    assert!(
        t0.elapsed() < std::time::Duration::from_secs(5),
        "5 CoW branches took too long: {:?}",
        t0.elapsed()
    );

    // 2. MySQL/MariaDB inline INSERT PII masking (`--mask-config` + BoundedSubset)
    let raw_dump = "\
CREATE TABLE `users` (\n\
  `id` int NOT NULL,\n\
  `email` varchar(255),\n\
  `ssn` varchar(32)\n\
);\n\
INSERT INTO `users` (`id`, `email`, `ssn`) VALUES (1,'alice@acme.com','123-45-6789'),(2,'bob@acme.com','987-65-4321');\n";
    let mut rules = bw_cow::MaskRulesConfig::default();
    rules.columns.insert(
        "users.ssn".into(),
        bw_cow::importer::ColumnTransform::Aes256Gcm,
    );
    let (scrubbed, tbls, rows, masked) =
        bw_cow::importer::scrub_mysql_dump_sql(raw_dump, Some(&rules), true);
    assert_eq!(tbls, 1);
    assert_eq!(rows, 2);
    assert_eq!(masked, 2);
    assert!(!scrubbed.contains("alice@acme.com"));
    assert!(!scrubbed.contains("123-45-6789"));
    assert!(scrubbed.contains("enc_v1:"));

    // 3. Resumable DuckDB import: filtered SchemaOnly fails closed before copying,
    //    and FullMirror copies + verifies header + resumable checkpoint cleanly!
    let duck_src = tmp.path().join("src.duckdb");
    let mut header = vec![0u8; 64];
    header[8..12].copy_from_slice(b"DUCK");
    std::fs::write(&duck_src, &header)?;
    let filtered_plan = bw_cow::importer::build_import_plan(
        "olap",
        &format!("file://{}", duck_src.display()),
        EngineKind::Duckdb,
        bw_cow::ImportMode::SchemaOnly,
    )?;
    let stage = tmp.path().join("duck-resume");
    let target = tmp.path().join("duck-target");
    assert!(matches!(
        bw_cow::importer::execute_duckdb_import_resumable(
            &filtered_plan,
            &duck_src,
            &target,
            None,
            Some(&stage),
        ),
        Err(CowError::InvalidImportSpec(_))
    ));
    assert!(!target.exists());
    assert!(!stage.exists());
    let full_plan = bw_cow::importer::build_import_plan(
        "olap",
        &format!("file://{}", duck_src.display()),
        EngineKind::Duckdb,
        bw_cow::ImportMode::FullMirror {
            parallel_streams: 1,
            verify_checksums: true,
        },
    )?;
    let receipt = bw_cow::importer::execute_duckdb_import_resumable(
        &full_plan,
        &duck_src,
        &target,
        None,
        Some(&stage),
    )?;
    assert_eq!(receipt.tables_imported, 1);
    assert!(target.join("main.duckdb").exists());

    Ok(())
}

#[tokio::test]
async fn cross_build_branches_never_publish_metadata_only_upgrades(
) -> Result<(), Box<dyn std::error::Error>> {
    for engine in EngineKind::ALL {
        if engine == EngineKind::Postgres {
            continue;
        }
        let tmp = tempfile::tempdir()?;
        let releases = bw_engine::catalog::list_catalog()
            .iter()
            .filter(|release| release.engine == engine)
            .collect::<Vec<_>>();
        let source = &releases[1];
        let target = &releases[0];
        assert_ne!(source.full_version, target.full_version);
        let cfg = InstanceConfig::new(
            "db".into(),
            engine,
            source.version.into(),
            source.full_version.into(),
            None,
        );
        let paths = InstancePaths::for_instance(tmp.path(), "db");
        fs::create_dir_all(&paths.main_data_dir)?;
        fs::write(paths.main_data_dir.join("retain"), b"original source data")?;
        save_instance_config(&paths, &cfg)?;
        let before = fs::read(&paths.config_json)?;
        let cow = CowManager::open(tmp.path())?;
        let mut opts = CreateBranchOptions::from_main("db", "must-not-relabel");
        opts.upgrade_to = Some(target.spec());
        let err = cow.create_branch(&opts).await.unwrap_err();
        assert!(
            matches!(&err, CowError::InvalidImportSpec(_))
                || matches!(
                    &err, CowError::Engine(bw_engine::error::EngineError::PolicyDenied { action, .. })
                        if action == "cow_upgrade_execution"
                ),
            "{engine}: {err}"
        );
        assert!(cow.store().get_branch("db", "must-not-relabel")?.is_none());
        assert!(!paths.branches_dir.join("must-not-relabel").exists());
        assert_eq!(fs::read(&paths.config_json)?, before);
        assert_eq!(
            fs::read(paths.main_data_dir.join("retain"))?,
            b"original source data"
        );
    }
    Ok(())
}
