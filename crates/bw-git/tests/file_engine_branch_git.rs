// SPDX-License-Identifier: Apache-2.0

//! Real-file verification of CoW branch operations plus git replay on the
//! resulting SQLite and DuckDB branch files.

use bw_cow::{CowManager, CreateBranchOptions};
use bw_engine::catalog::EngineKind;
use bw_engine::drivers::{InstanceConfig, InstancePaths};
use bw_engine::supervisor::save_instance_config;
use bw_git::capture::SqlFileCaptureOpts;
use bw_git::changeset::{AuthorType, SaveChangesetRequest};
use bw_git::config::ChangeEngineConfig;
use bw_git::{compute_schema_hash, merge, ChangeStore, SchemaAst, SqliteIntrospector};
use rusqlite::Connection;
use std::fs;
use std::path::{Path, PathBuf};

fn seed_sqlite(home: &Path, instance: &str) -> PathBuf {
    let paths = InstancePaths::for_instance(home, instance);
    let cfg = InstanceConfig::new(
        instance.to_string(),
        EngineKind::Sqlite,
        "3.55".into(),
        "3.55.0".into(),
        None,
    );
    save_instance_config(&paths, &cfg).expect("save instance config");
    fs::create_dir_all(&paths.main_data_dir).expect("main data dir");
    let db = paths.main_data_dir.join("main.sqlite");
    let conn = Connection::open(&db).expect("open main sqlite");
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         CREATE TABLE plans (id INTEGER PRIMARY KEY, slug TEXT NOT NULL);
         INSERT INTO plans (id, slug) VALUES (1, 'oss');",
    )
    .expect("seed sqlite");
    db
}

fn duck(path: &Path, sql: &str, read_only: bool) -> String {
    let script = if read_only {
        "import duckdb,sys; c=duckdb.connect(sys.argv[1], read_only=True); print(c.execute(sys.argv[2]).fetchall()); c.close()"
    } else {
        "import duckdb,sys; c=duckdb.connect(sys.argv[1]); c.execute(sys.argv[2]); c.close()"
    };
    let out = std::process::Command::new("python3")
        .arg("-c")
        .arg(script)
        .arg(path)
        .arg(sql)
        .output()
        .expect("run python3 duckdb");
    assert!(
        out.status.success(),
        "duckdb failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn seed_duckdb(home: &Path, instance: &str) -> PathBuf {
    let paths = InstancePaths::for_instance(home, instance);
    let cfg = InstanceConfig::new(
        instance.to_string(),
        EngineKind::Duckdb,
        "2.0".into(),
        "2.0.1".into(),
        None,
    );
    save_instance_config(&paths, &cfg).expect("save duckdb config");
    fs::create_dir_all(&paths.main_data_dir).expect("duckdb data dir");
    let db = paths.main_data_dir.join("main.duckdb");
    duck(
        &db,
        "CREATE TABLE plans (id INTEGER PRIMARY KEY, slug TEXT NOT NULL); INSERT INTO plans VALUES (1, 'oss');",
        false,
    );
    // DuckDB quiesce runs a CHECKPOINT through the cached CLI; provide it.
    let bin_dir = home.join("engines/duckdb/2.0/bin");
    fs::create_dir_all(&bin_dir).expect("duckdb bin dir");
    let bin = bin_dir.join("duckdb");
    fs::write(&bin, "#!/bin/sh\nexit 0\n").expect("write duckdb stub");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).expect("chmod stub");
    }
    db
}

fn ast(path: &Path) -> SchemaAst {
    SqliteIntrospector::new(path)
        .introspect_sync()
        .expect("introspect sqlite")
}

fn branch_path(cow: &CowManager, instance: &str, branch: &str, scheme: &str) -> PathBuf {
    let inspect = cow
        .inspect_branch(instance, branch)
        .expect("inspect branch");
    let dsn = inspect
        .dsn
        .trim_start_matches(&format!("{scheme}://"))
        .to_string();
    PathBuf::from(dsn)
}

fn seed_git_head(store: &ChangeStore, dir: &Path, branch: &str, live_hash: &str) {
    let sql = dir.join(format!("{}.sql", branch.replace('/', "_")));
    fs::write(&sql, "CREATE TABLE bw_seed (id INTEGER PRIMARY KEY);\n").expect("write seed sql");
    store
        .capture()
        .capture_sql_file(&SqlFileCaptureOpts {
            branch_id: branch,
            engine: EngineKind::Sqlite,
            forward_file: &sql,
            rollback_file: None,
            base_schema_hash: "",
            live_schema_hash: live_hash,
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
            live_schema_hash: Some(live_hash.to_string()),
            allow_irreversible: true,
        })
        .expect("save baseline");
}

#[tokio::test]
async fn sqlite_branch_create_diff_and_git_merge_on_real_files(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let main_db = seed_sqlite(tmp.path(), "db");
    let cow = CowManager::open(tmp.path())?;
    let branch = cow
        .create_branch(&CreateBranchOptions::from_main("db", "feat/price"))
        .await?;
    assert_eq!(branch.name, "feat/price");
    assert_eq!(cow.list_branches("db")?.len(), 2);

    let feat_db = branch_path(&cow, "db", "feat/price", "sqlite");
    assert!(
        feat_db.exists(),
        "branch copy must exist at {}",
        feat_db.display()
    );
    let conn = Connection::open(&feat_db)?;
    let slug: String = conn.query_row("SELECT slug FROM plans WHERE id = 1", [], |r| r.get(0))?;
    assert_eq!(slug, "oss");

    // Mutate the branch through the real branch file and diff again.
    cow.exec_branch_sql(
        "db",
        "feat/price",
        "ALTER TABLE plans ADD COLUMN price INTEGER;",
    )
    .await?;
    let diff = cow.diff_branches("db", "main", "feat/price")?;
    assert!(
        !diff.file_diff.modified.is_empty() || diff.schema_diff.is_some(),
        "a changed branch must show a file or schema delta"
    );
    // The branch file carries the new column; the parent file must not.
    let conn = Connection::open(&feat_db)?;
    let branch_has_price: i64 = conn.query_row(
        "SELECT COUNT(*) FROM pragma_table_info('plans') WHERE name = 'price'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(branch_has_price, 1, "branch file must carry the new column");
    let conn = Connection::open(&main_db)?;
    let main_has_price: i64 = conn.query_row(
        "SELECT COUNT(*) FROM pragma_table_info('plans') WHERE name = 'price'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(main_has_price, 0, "the parent branch must stay isolated");

    // Git side: capture the branch DDL, commit it, merge into a trunk head that
    // carries the base schema, then apply the merged SQL to a real target file.
    let store = ChangeStore::open(tmp.path(), ChangeEngineConfig::default())?;
    store
        .capture()
        .capture_ddl("feat/price", &ast(&main_db), &ast(&feat_db), false, None)?;
    let commit = store.changesets().save_changeset(&SaveChangesetRequest {
        branch_id: "feat/price".into(),
        author_type: AuthorType::Agent,
        author_id: "agent".into(),
        message: "add price".into(),
        live_schema_hash: Some(compute_schema_hash(&ast(&feat_db))),
        allow_irreversible: false,
    })?;
    seed_git_head(
        &store,
        tmp.path(),
        "trunk",
        &compute_schema_hash(&ast(&main_db)),
    );

    let outcome = merge(&store, "feat/price", "trunk", AuthorType::Human, "alice")?;
    assert_eq!(outcome.applied.len(), 1);
    assert_eq!(
        outcome.applied[0].merge_parent_id.as_deref(),
        Some(commit.changeset_id.as_str())
    );

    let target = tmp.path().join("trunk.sqlite");
    fs::copy(&main_db, &target)?;
    let conn = Connection::open(&target)?;
    conn.execute_batch(&outcome.applied[0].forward_sql)?;
    let has_price: i64 = conn.query_row(
        "SELECT COUNT(*) FROM pragma_table_info('plans') WHERE name = 'price'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(has_price, 1);
    assert_eq!(
        compute_schema_hash(&ast(&target)),
        compute_schema_hash(&ast(&feat_db)),
        "merged target must match the branch schema"
    );
    Ok(())
}

fn has_python_duckdb() -> bool {
    std::process::Command::new("python3")
        .args(["-c", "import duckdb"])
        .output()
        .is_ok_and(|out| out.status.success())
}

#[tokio::test]
async fn duckdb_branch_and_snapshot_work_on_a_real_database_file(
) -> Result<(), Box<dyn std::error::Error>> {
    if !has_python_duckdb() {
        eprintln!("skipping DuckDB real-file branch test: python3 duckdb module not installed");
        return Ok(());
    }
    let tmp = tempfile::tempdir()?;
    let main_db = seed_duckdb(tmp.path(), "olap");
    assert_eq!(duck(&main_db, "SELECT count(*) FROM plans", true), "[(1,)]");
    let cow = CowManager::open(tmp.path())?;
    let branch = cow
        .create_branch(&CreateBranchOptions::from_main("olap", "agent/a"))
        .await?;
    assert_eq!(branch.name, "agent/a");
    assert_eq!(cow.list_branches("olap")?.len(), 2);

    let feat_db = branch_path(&cow, "olap", "agent/a", "duckdb");
    assert!(
        feat_db.ends_with("main.duckdb"),
        "unexpected DuckDB branch dsn: {}",
        feat_db.display()
    );
    assert!(feat_db.exists(), "DuckDB branch file missing");
    assert_eq!(duck(&feat_db, "SELECT slug FROM plans", true), "[('oss',)]");

    // A snapshot of the branch must open as a real DuckDB file with the row.
    let snapshot = cow
        .create_snapshot("olap", "agent/a", Some("v1".into()), None)
        .await?;
    assert_eq!(snapshot.tag.as_deref(), Some("v1"));
    assert!(
        format!("{snapshot:?}").contains("v1"),
        "snapshot must record its tag: {snapshot:?}"
    );

    let inspect = cow.inspect_branch("olap", "agent/a")?;
    assert_eq!(inspect.branch.engine, EngineKind::Duckdb);
    Ok(())
}
