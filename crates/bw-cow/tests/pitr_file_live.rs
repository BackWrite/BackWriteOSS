// SPDX-License-Identifier: Apache-2.0

//! File-engine point-in-time recovery on real SQLite and DuckDB files.
//!
//! `scripts/verify_snapshot_pitr_live.py` sets `BW_LIVE_OUT` and runs this test.

use bw_cow::PitrTarget;
use bw_engine::catalog::EngineKind;
use chrono::{Duration, Utc};
use rusqlite::Connection;
use std::env;
use std::fs;
use std::path::Path;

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

#[test]
fn file_pitr_keeps_sqlite_and_duckdb_state_from_the_target_time() {
    if env::var("BW_LIVE_OUT").is_err() {
        eprintln!("file PITR suite: run scripts/verify_snapshot_pitr_live.py");
        return;
    }
    let work = tempfile::tempdir().expect("tempdir");

    // ---- SQLite ----
    let sqlite_src = work.path().join("sqlite-src");
    fs::create_dir_all(&sqlite_src).expect("sqlite src");
    let db = sqlite_src.join("main.sqlite");
    let conn = Connection::open(&db).expect("open sqlite");
    conn.execute_batch(
        "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT);
         INSERT INTO items VALUES (1, 'first');",
    )
    .expect("seed sqlite");
    drop(conn);
    let target = Utc::now();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let later = sqlite_src.join("later.sqlite");
    fs::write(&later, b"written after the target").expect("later file");

    let pitr =
        PitrTarget::new(EngineKind::Sqlite, Some(target), None, None, None).expect("sqlite target");
    let sqlite_dst = work.path().join("sqlite-restored");
    let copies = pitr
        .copy_files_at(&sqlite_src, &sqlite_dst)
        .expect("sqlite copy");
    assert_eq!(copies.copied, vec!["main.sqlite".to_string()], "{copies:?}");
    assert_eq!(
        copies.skipped,
        vec!["later.sqlite".to_string()],
        "{copies:?}"
    );
    let restored = Connection::open(sqlite_dst.join("main.sqlite")).expect("open restored");
    let name: String = restored
        .query_row("SELECT name FROM items WHERE id = 1", [], |r| r.get(0))
        .expect("query restored");
    assert_eq!(name, "first");
    let rows: i64 = restored
        .query_row("SELECT COUNT(*) FROM items", [], |r| r.get(0))
        .expect("count restored");
    assert_eq!(rows, 1);

    // ---- DuckDB ----
    let duck_src = work.path().join("duck-src");
    fs::create_dir_all(&duck_src).expect("duck src");
    let ddb = duck_src.join("main.duckdb");
    duck(
        &ddb,
        "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT); INSERT INTO items VALUES (1, 'first');",
        false,
    );
    let duck_target = Utc::now() + Duration::milliseconds(50);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let duck_later = duck_src.join("later.duckdb");
    duck(&duck_later, "CREATE TABLE x (id INTEGER);", false);

    let duck_pitr = PitrTarget::new(EngineKind::Duckdb, Some(duck_target), None, None, None)
        .expect("duckdb target");
    let duck_dst = work.path().join("duck-restored");
    let duck_copies = duck_pitr
        .copy_files_at(&duck_src, &duck_dst)
        .expect("duckdb copy");
    assert!(
        duck_copies.copied.contains(&"main.duckdb".to_string()),
        "{duck_copies:?}"
    );
    assert_eq!(
        duck(
            &duck_dst.join("main.duckdb"),
            "SELECT name FROM items",
            true
        ),
        "[('first',)]"
    );
}
