// SPDX-License-Identifier: Apache-2.0
//! Test the shipped CLI against real SQLite files, not generated migration plans.
use rusqlite::Connection;
use serde_json::Value;
use std::{
    path::Path,
    process::{Command, Output},
};
fn cli(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bw"))
        .env("BACKWRITE_HOME", home)
        .arg("--json")
        .args(args)
        .output()
        .unwrap()
}
fn ok(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
#[test]
fn real_cli_requires_complete_target_bound_verification_and_replays_queries() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let target = home.join("target.sqlite");
    let branch = home.join("branch.sqlite");
    let other = home.join("other.sqlite");
    for path in [&target, &other] {
        Connection::open(path).unwrap().execute_batch("CREATE TABLE projects(id INTEGER PRIMARY KEY,name TEXT);INSERT INTO projects VALUES(1,'preserved');").unwrap();
    }
    Connection::open(&branch)
        .unwrap()
        .execute_batch(
            "CREATE TABLE projects(id INTEGER PRIMARY KEY,name TEXT,active INTEGER DEFAULT 1);",
        )
        .unwrap();
    let t = target.to_str().unwrap();
    let b = branch.to_str().unwrap();
    let o = other.to_str().unwrap();
    ok(cli(
        home,
        &[
            "change",
            "capture",
            "--branch",
            "feature",
            "--ddl",
            "--base-db",
            t,
            "--branch-db",
            b,
        ],
    ));
    ok(cli(
        home,
        &[
            "change",
            "save",
            "--branch",
            "feature",
            "-m",
            "add active",
            "--author",
            "human-review-author",
        ],
    ));
    let release = ok(cli(
        home,
        &[
            "release",
            "create",
            "--from",
            "feature",
            "--to",
            "development",
            "--title",
            "Bound change",
            "--base-db",
            t,
        ],
    ));
    let id = release["release_id"].as_str().unwrap();
    assert!(
        !cli(home, &["release", "check", id, "--target-db", t])
            .status
            .success(),
        "a skipped replay must not pass CI"
    );
    assert!(
        !cli(
            home,
            &[
                "release",
                "check",
                id,
                "--target-db",
                t,
                "--shadow-query",
                "SELECT absent_column FROM projects"
            ]
        )
        .status
        .success(),
        "failed checks must return a nonzero exit status"
    );
    let verified = ok(cli(
        home,
        &[
            "release",
            "check",
            id,
            "--target-db",
            t,
            "--shadow-query",
            "SELECT id,name FROM projects WHERE id=1",
        ],
    ));
    assert_eq!(verified["state"], "READY");
    assert!(
        !cli(home, &["release", "promote", id, "--target-db", o])
            .status
            .success(),
        "identical schemas are not identical authorized targets"
    );
    assert_eq!(
        Connection::open(&other)
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('projects') WHERE name='active'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    assert_eq!(
        ok(cli(home, &["release", "promote", id, "--target-db", t]))["state"],
        "PROMOTED"
    );
    assert_eq!(
        Connection::open(&target)
            .unwrap()
            .query_row("SELECT active FROM projects WHERE id=1", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert!(!cli(home, &["release", "promote", id, "--target-db", t])
        .status
        .success());
    assert_eq!(
        ok(cli(home, &["release", "rollback", id, "--target-db", t]))["state"],
        "ROLLED_BACK"
    );
    let db = Connection::open(&target).unwrap();
    assert_eq!(
        db.query_row("SELECT name FROM projects WHERE id=1", [], |r| r
            .get::<_, String>(0))
            .unwrap(),
        "preserved"
    );
    assert_eq!(
        db.query_row(
            "SELECT COUNT(*) FROM pragma_table_info('projects') WHERE name='active'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
}
