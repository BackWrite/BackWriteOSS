// SPDX-License-Identifier: Apache-2.0

//! `backwrite migrate` against a real SQLite file.

use rusqlite::Connection;
use std::fs;
use std::path::Path;
use std::process::Command;

fn run(home: &Path, args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_bw"))
        .args(args)
        .env("HOME", home)
        .env("BW_HOME", home.join("bw-home"))
        .output()
        .expect("run cli");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

#[test]
fn migrate_cli_plan_apply_verify_rollback_on_sqlite() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("migrations");
    fs::create_dir_all(&dir).expect("migrations");
    fs::write(
        dir.join("0001_create.up.sql"),
        "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT);",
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

    let db = tmp.path().join("app.sqlite");
    Connection::open(&db).expect("create db");
    let ledger = tmp.path().join("ledger.sqlite");
    let target = format!("sqlite:{}", db.display());
    let dir_arg = dir.to_string_lossy().to_string();
    let ledger_arg = ledger.to_string_lossy().to_string();
    let base = [
        "--dir",
        &dir_arg,
        "--target",
        &target,
        "--ledger",
        &ledger_arg,
    ];

    let mut args = vec!["migrate", "plan"];
    args.extend(base);
    let (ok, out) = run(tmp.path(), &args);
    assert!(ok, "{out}");
    assert!(out.contains("0001") && out.contains("pending"), "{out}");

    let mut args = vec!["migrate", "apply"];
    args.extend(base);
    let (ok, out) = run(tmp.path(), &args);
    assert!(ok, "{out}");
    assert!(out.contains("applied 2"), "{out}");
    let conn = Connection::open(&db).expect("open");
    let rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM items", [], |r| r.get(0))
        .expect("count");
    assert_eq!(rows, 1);
    drop(conn);

    let (ok, out) = run(
        tmp.path(),
        &[
            "migrate",
            "verify",
            "--dir",
            &dir_arg,
            "--ledger",
            &ledger_arg,
        ],
    );
    assert!(ok, "{out}");
    assert!(out.contains("no drift"), "{out}");

    let mut args = vec!["migrate", "rollback", "--count", "1"];
    args.extend(base);
    let (ok, out) = run(tmp.path(), &args);
    assert!(ok, "{out}");
    assert!(out.contains("rolled back 1"), "{out}");
    let conn = Connection::open(&db).expect("open");
    let rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM items", [], |r| r.get(0))
        .expect("count");
    assert_eq!(rows, 0);
    drop(conn);

    // Removing a file makes verify fail.
    fs::remove_file(dir.join("0001_create.up.sql")).expect("remove");
    let (ok, out) = run(
        tmp.path(),
        &[
            "migrate",
            "verify",
            "--dir",
            &dir_arg,
            "--ledger",
            &ledger_arg,
        ],
    );
    assert!(!ok, "{out}");
    assert!(
        out.contains("drift") || out.contains("missing file"),
        "{out}"
    );
}
