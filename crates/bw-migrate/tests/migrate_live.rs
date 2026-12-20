// SPDX-License-Identifier: Apache-2.0

//! Live migration suite: SQLite, DuckDB, PostgreSQL 17, MySQL 8.4, MariaDB 11.8.
//!
//! `scripts/verify_migrate_live.py` sets the `BW_TEST_*` variables and runs the
//! test. Each case applies real SQL, checks the table with a separate client,
//! rolls back, checks the table is gone, and applies again so the end state is
//! visible to the harness.

use bw_migrate::{apply, dry_run, plan, rollback, verify, Ledger, MigrationSet, PlanState, Target};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn migrations(dir: &Path) {
    fs::create_dir_all(dir).expect("migrations dir");
    fs::write(
        dir.join("0001_create.up.sql"),
        "CREATE TABLE items (id INTEGER PRIMARY KEY, name VARCHAR(32));",
    )
    .expect("up 1");
    fs::write(dir.join("0001_create.down.sql"), "DROP TABLE items;").expect("down 1");
    fs::write(
        dir.join("0002_insert.up.sql"),
        "INSERT INTO items (id, name) VALUES (1, 'first');",
    )
    .expect("up 2");
    fs::write(
        dir.join("0002_insert.down.sql"),
        "DELETE FROM items WHERE id = 1;",
    )
    .expect("down 2");
}

fn sqlite_scalar(path: &Path, sql: &str) -> i64 {
    let conn = rusqlite::Connection::open(path).expect("open sqlite");
    conn.query_row(sql, [], |r| r.get(0)).expect("sqlite query")
}

fn duck(path: &Path, sql: &str) -> String {
    let out = Command::new("python3")
        .arg("-c")
        .arg("import duckdb,sys; c=duckdb.connect(sys.argv[1]); print(c.execute(sys.argv[2]).fetchall()); c.close()")
        .arg(path)
        .arg(sql)
        .output()
        .expect("run duckdb");
    assert!(
        out.status.success(),
        "duckdb failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn mysql_scalar(client: &str, host: &str, port: &str, database: &str, sql: &str) -> String {
    let out = Command::new(client)
        .args([
            "-h", host, "-P", port, "-uroot", "-N", "-B", database, "-e", sql,
        ])
        .env("MYSQL_PWD", "")
        .stderr(Stdio::piped())
        .output()
        .expect("run mysql client");
    assert!(
        out.status.success(),
        "{client} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn pg_scalar(dsn: &str, sql: &str) -> i64 {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let dsn = dsn.to_string();
    let sql = sql.to_string();
    runtime.block_on(async move {
        let (client, connection) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
            .await
            .expect("connect pg");
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let row = client.query_one(&sql, &[]).await.expect("pg query");
        row.get::<_, i64>(0)
    })
}

fn case(
    name: &str,
    target: Target,
    dry_target: Option<Target>,
    exists_sql: &str,
    check: impl Fn(&str) -> i64,
    work: &Path,
) {
    let dir = work.join(format!("{name}-migrations"));
    migrations(&dir);
    let set = MigrationSet::load(&dir).expect("load");
    let ledger_path = work.join(format!("{name}-ledger.sqlite"));
    let ledger = Ledger::open(&ledger_path).expect("ledger");
    let scratch = work.join(format!("{name}-scratch"));
    fs::create_dir_all(&scratch).expect("scratch");

    let states = plan(&set, &ledger).expect("plan");
    assert!(
        states.iter().all(|s| s.state == PlanState::Pending),
        "{name}"
    );

    // Dry run first: the target is untouched, so the copy can take the SQL.
    let fresh = Ledger::open(&work.join(format!("{name}-fresh.sqlite"))).expect("fresh ledger");
    let shadow = dry_target.unwrap_or_else(|| target.clone());
    let dry = dry_run(&shadow, &set, &fresh, &scratch).expect("dry run");
    assert_eq!(dry.would_apply, vec!["0001", "0002"], "{name} dry run");
    assert!(dry.executed_cleanly, "{name} dry run");
    assert_eq!(
        check(exists_sql),
        0,
        "{name}: a dry run must not change the real target"
    );

    let report = apply(&target, &set, &ledger).expect("apply");
    assert_eq!(report.applied.len(), 2, "{name}: {report:?}");
    assert_eq!(check("SELECT COUNT(*) FROM items"), 1, "{name} after apply");
    assert!(
        verify(&set, &ledger).expect("verify").clean,
        "{name} verify"
    );

    // A second apply is a no-op.
    let again = apply(&target, &set, &ledger).expect("apply twice");
    assert!(again.applied.is_empty(), "{name}: {again:?}");
    let rolled = rollback(&target, &set, &ledger, 2).expect("rollback");
    assert_eq!(rolled.len(), 2, "{name}: {rolled:?}");
    assert_eq!(check(exists_sql), 0, "{name} after rollback");

    // Leave the migrated state for the harness to check from outside.
    apply(&target, &set, &ledger).expect("apply again");
    assert_eq!(check("SELECT COUNT(*) FROM items"), 1, "{name} final");
    println!("{name}: apply, verify, dry-run, rollback, re-apply ok");
}

#[test]
fn migrate_matrix() {
    let Some(out) = env::var_os("BW_LIVE_OUT") else {
        eprintln!("migrate live suite: run scripts/verify_migrate_live.py");
        return;
    };
    let work = PathBuf::from(out);
    fs::create_dir_all(&work).expect("work dir");

    // SQLite and DuckDB on real files.
    let sqlite = work.join("app.sqlite");
    rusqlite::Connection::open(&sqlite).expect("create sqlite");
    case(
        "sqlite",
        Target::Sqlite(sqlite.clone()),
        None,
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'items'",
        |sql| sqlite_scalar(&sqlite, sql),
        &work,
    );
    let ddb = work.join("app.duckdb");
    duck(&ddb, "SELECT 1");
    case(
        "duckdb",
        Target::DuckDb(ddb.clone()),
        None,
        "SELECT COUNT(*) FROM information_schema.tables WHERE table_name = 'items'",
        |sql| match sql {
            s if s.contains("information_schema") => {
                let raw = duck(&ddb, sql);
                raw.trim_matches(|c| c == '[' || c == ']' || c == '(' || c == ')' || c == ',')
                    .parse::<i64>()
                    .unwrap_or(0)
            }
            s => {
                let raw = duck(&ddb, s);
                raw.trim_matches(|c| c == '[' || c == ']' || c == '(' || c == ')' || c == ',')
                    .parse::<i64>()
                    .unwrap_or(0)
            }
        },
        &work,
    );

    // PostgreSQL 17.
    if let Ok(dsn) = env::var("BW_TEST_PG_DSN") {
        case(
            "postgres",
            Target::Postgres(dsn.clone()),
            env::var("BW_TEST_PG_DRY_DSN").ok().map(Target::Postgres),
            "SELECT COUNT(*) FROM information_schema.tables WHERE table_name = 'items'",
            |sql| pg_scalar(&dsn, sql),
            &work,
        );
    }

    // MySQL 8.4 and MariaDB 11.8 through the host clients.
    for (name, prefix, client, host_var, port_var, db_var) in [
        (
            "mysql",
            "BW_TEST_MYSQL",
            "mysql",
            "BW_TEST_MYSQL_HOST",
            "BW_TEST_MYSQL_PORT",
            "BW_TEST_MYSQL_DB",
        ),
        (
            "mariadb",
            "BW_TEST_MARIA",
            "mariadb",
            "BW_TEST_MARIA_HOST",
            "BW_TEST_MARIA_PORT",
            "BW_TEST_MARIA_DB",
        ),
    ] {
        let (Ok(host), Ok(port), Ok(db)) =
            (env::var(host_var), env::var(port_var), env::var(db_var))
        else {
            continue;
        };
        let target = Target::Server {
            client: client.to_string(),
            host: host.clone(),
            port: port.parse().expect("port"),
            user: "root".into(),
            password: String::new(),
            database: db.clone(),
        };
        case(
            name,
            target,
            env::var(format!("{prefix}_DRY_DB")).ok().map(|dry_db| Target::Server {
                client: client.to_string(),
                host: host.clone(),
                port: port.parse().expect("port"),
                user: "root".into(),
                password: String::new(),
                database: dry_db,
            }),
            "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = 'items'",
            |sql| mysql_scalar(client, &host, &port, &db, sql).parse().unwrap_or(0),
            &work,
        );
    }
}
