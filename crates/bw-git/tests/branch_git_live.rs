// SPDX-License-Identifier: Apache-2.0

//! Live server-engine suite for branch git operations.
//!
//! The Python harness `scripts/verify_branch_git_live.py` starts real
//! PostgreSQL, MySQL and MariaDB containers, creates the source and target
//! databases, and runs this test. Each engine records the merged forward SQL in
//! an artifact JSON file. The harness then applies that SQL to the real target
//! database and asserts the resulting schema and rows.

use bw_engine::catalog::EngineKind;
use bw_git::capture::SqlFileCaptureOpts;
use bw_git::changeset::{AuthorType, HistoryFilter, SaveChangesetRequest};
use bw_git::config::ChangeEngineConfig;
use bw_git::{
    cherry_pick, compute_schema_hash, gc, list_stashes, merge, rebase, stash, stash_pop,
    ChangeStore, PostgresIntrospector, SchemaIntrospector,
};
use chrono::Duration;
use serde_json::json;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use tokio_postgres::NoTls;

fn required(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("missing required env var {name}"))
}

fn write_artifact(dir: &Path, engine: &str, engine_kind: EngineKind, sql: &str) -> PathBuf {
    let path = dir.join(format!("{engine}.json"));
    let body = json!({
        "engine": engine,
        "engine_kind": format!("{engine_kind:?}"),
        "forward_sql": sql,
        "expected_column": "price",
    });
    fs::write(
        &path,
        serde_json::to_vec_pretty(&body).expect("encode artifact"),
    )
    .expect("write artifact");
    path
}

fn seed_head(store: &ChangeStore, dir: &Path, branch: &str, engine: EngineKind, hash: &str) {
    let sql = dir.join(format!("{}.seed.sql", branch.replace('/', "_")));
    fs::write(&sql, "SELECT 1;\n").expect("write seed sql");
    store
        .capture()
        .capture_sql_file(&SqlFileCaptureOpts {
            branch_id: branch,
            engine,
            forward_file: &sql,
            rollback_file: None,
            base_schema_hash: "",
            live_schema_hash: hash,
            allow_irreversible: true,
        })
        .expect("capture seed");
    store
        .changesets()
        .save_changeset(&SaveChangesetRequest {
            branch_id: branch.to_string(),
            author_type: AuthorType::Human,
            author_id: "alice".into(),
            message: "baseline".into(),
            live_schema_hash: Some(hash.to_string()),
            allow_irreversible: true,
        })
        .expect("save baseline");
}

async fn pg_exec(dsn: &str, sql: &str) {
    let (client, connection) = tokio_postgres::connect(dsn, NoTls)
        .await
        .expect("connect postgres");
    let handle = tokio::spawn(async move {
        let _ = connection.await;
    });
    client.batch_execute(sql).await.expect("run postgres sql");
    drop(client);
    handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_branch_git_matrix() {
    // This suite needs real containers. `scripts/verify_branch_git_live.py`
    // sets the environment and always runs it; a bare `cargo test` has no
    // servers to reach.
    if env::var("BW_LIVE_OUT").is_err() {
        eprintln!("live branch git suite: run scripts/verify_branch_git_live.py");
        return;
    }
    let out = PathBuf::from(required("BW_LIVE_OUT"));
    fs::create_dir_all(&out).expect("create out dir");
    let store = ChangeStore::open(&out.join("store"), ChangeEngineConfig::default())
        .expect("open change store");

    // ---------- PostgreSQL: real introspection, capture and merge ----------
    let pg_src = required("BW_TEST_PG_SRC");
    let pg_tgt = required("BW_TEST_PG_TGT");
    let pg_sql = "SELECT 1";
    pg_exec(
        &pg_src,
        "DROP TABLE IF EXISTS plans CASCADE;
         CREATE TABLE plans (id INTEGER PRIMARY KEY, slug TEXT NOT NULL);
         INSERT INTO plans (id, slug) VALUES (1, 'oss');",
    )
    .await;
    let _ = pg_tgt;
    let base_ast = PostgresIntrospector::new(pg_src.clone(), "public")
        .introspect()
        .await
        .expect("introspect pg base");
    pg_exec(
        &pg_src,
        "ALTER TABLE plans ADD COLUMN price INTEGER NOT NULL DEFAULT 0;",
    )
    .await;
    let feat_ast = PostgresIntrospector::new(pg_src.clone(), "public")
        .introspect()
        .await
        .expect("introspect pg branch");
    let base_hash = compute_schema_hash(&base_ast);
    let feat_hash = compute_schema_hash(&feat_ast);
    assert_ne!(base_hash, feat_hash, "adding a column must change the hash");

    store
        .capture()
        .capture_ddl("feat/live", &base_ast, &feat_ast, false, None)
        .expect("capture postgres ddl");
    let commit = store
        .changesets()
        .save_changeset(&SaveChangesetRequest {
            branch_id: "feat/live".into(),
            author_type: AuthorType::Agent,
            author_id: "agent".into(),
            message: "add price".into(),
            live_schema_hash: Some(feat_hash.clone()),
            allow_irreversible: false,
        })
        .expect("save postgres changeset");
    seed_head(&store, &out, "main", EngineKind::Postgres, &base_hash);

    let merged = merge(&store, "feat/live", "main", AuthorType::Human, "alice")
        .expect("merge postgres branch");
    assert_eq!(merged.applied.len(), 1);
    assert_eq!(
        merged.applied[0].merge_parent_id.as_deref(),
        Some(commit.changeset_id.as_str())
    );
    assert!(
        merge(&store, "feat/live", "main", AuthorType::Human, "alice")
            .expect("merge again")
            .up_to_date
    );

    // Cherry-pick onto an independent staging head, then rebase that head.
    seed_head(&store, &out, "staging", EngineKind::Postgres, &base_hash);
    cherry_pick(
        &store,
        &commit.changeset_id,
        "staging",
        AuthorType::Human,
        "alice",
    )
    .expect("cherry-pick postgres");
    let rebased = rebase(&store, "staging", "main", AuthorType::Human, "alice");
    assert!(rebased.is_ok() || matches!(rebased, Err(bw_git::GitError::StateConflict { .. })));
    let _ = pg_sql;

    let pg_sql_to_apply = merged.applied[0].forward_sql.clone();
    assert!(
        !pg_sql_to_apply.is_empty(),
        "postgres forward SQL must not be empty"
    );
    write_artifact(&out, "postgres", EngineKind::Postgres, &pg_sql_to_apply);

    // ---------- MySQL and MariaDB: declared-DDL replay ----------
    for (name, engine, dsn_var) in [
        ("mysql", EngineKind::Mysql, "BW_TEST_MYSQL_DSN"),
        ("mariadb", EngineKind::Mariadb, "BW_TEST_MARIADB_DSN"),
    ] {
        let dsn = required(dsn_var);
        let base = format!("{name}-base");
        let live = format!("{name}-live");
        let branch = format!("feat/{name}");
        let forward = out.join(format!("{name}.forward.sql"));
        fs::write(
            &forward,
            "ALTER TABLE plans ADD COLUMN price INTEGER NOT NULL DEFAULT 0;\n",
        )
        .expect("write forward sql");
        store
            .capture()
            .capture_sql_file(&SqlFileCaptureOpts {
                branch_id: &branch,
                engine,
                forward_file: &forward,
                rollback_file: None,
                base_schema_hash: &base,
                live_schema_hash: &live,
                allow_irreversible: true,
            })
            .expect("capture server ddl");
        let commit = store
            .changesets()
            .save_changeset(&SaveChangesetRequest {
                branch_id: branch.clone(),
                author_type: AuthorType::Agent,
                author_id: "agent".into(),
                message: format!("add price on {name}"),
                live_schema_hash: Some(live.clone()),
                allow_irreversible: true,
            })
            .expect("save server changeset");
        let target = format!("{name}-target");
        seed_head(&store, &out, &target, engine, &base);
        let outcome = merge(&store, &branch, &target, AuthorType::Human, "alice")
            .expect("merge server branch");
        assert_eq!(outcome.applied.len(), 1, "{name} must replay one changeset");
        assert_eq!(
            outcome.applied[0].merge_parent_id.as_deref(),
            Some(commit.changeset_id.as_str())
        );

        // Stash and pop a pending change on the branch.
        let pending_forward = out.join(format!("{name}.pending.sql"));
        fs::write(
            &pending_forward,
            "ALTER TABLE plans ADD COLUMN note TEXT NULL;\n",
        )
        .expect("write pending sql");
        store
            .capture()
            .capture_sql_file(&SqlFileCaptureOpts {
                branch_id: &branch,
                engine,
                forward_file: &pending_forward,
                rollback_file: None,
                base_schema_hash: &live,
                live_schema_hash: &format!("{live}-2"),
                allow_irreversible: true,
            })
            .expect("capture pending");
        let saved = stash(&store, &branch, "wip").expect("stash");
        assert!(store.capture().list_pending(&branch).unwrap().is_empty());
        assert_eq!(list_stashes(&store, Some(&branch)).unwrap().len(), 1);
        stash_pop(&store, &saved.stash_id).expect("stash pop");
        assert_eq!(store.capture().list_pending(&branch).unwrap().len(), 1);
        assert!(
            stash_pop(&store, &saved.stash_id).is_err(),
            "a stash must not restore twice"
        );

        write_artifact(&out, name, engine, &outcome.applied[0].forward_sql);
        let _ = dsn;
    }

    // ---------- gc and history ----------
    let report = gc(&store, Duration::zero(), true).expect("gc dry run");
    assert_eq!(report.changesets_removed, 0);
    assert!(!report.orphaned.contains(&commit.changeset_id));
    let history = store
        .changesets()
        .history(&HistoryFilter {
            branch_id: Some("main".into()),
            author_id: None,
            author_type: None,
            limit: 50,
        })
        .expect("history");
    assert_eq!(history.len(), 2, "baseline plus one merged changeset");
}
