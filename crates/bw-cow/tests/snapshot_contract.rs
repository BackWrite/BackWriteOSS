// SPDX-License-Identifier: Apache-2.0
//! A real SQLite transaction must remain a consistent snapshot while the source accepts later writes.
#[tokio::test]
async fn online_backup_excludes_writes_committed_after_snapshot_acquisition() {
    use bw_cow::quiesce::{acquire_quiesce, release_quiesce};
    use bw_engine::catalog::EngineKind;
    let temporary = tempfile::tempdir().expect("temporary directory");
    let source = temporary.path().join("source");
    let cloned = temporary.path().join("cloned");
    std::fs::create_dir(&source).expect("source directory");
    std::fs::create_dir(&cloned).expect("clone directory");
    let writer = rusqlite::Connection::open(source.join("main.sqlite")).expect("source database");
    writer.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE values_at_snapshot(value INTEGER); INSERT INTO values_at_snapshot VALUES(1);").expect("seed source");
    let snapshot = acquire_quiesce(EngineKind::Sqlite, &source, 0, 5000)
        .await
        .expect("acquire consistent snapshot");
    writer
        .execute("INSERT INTO values_at_snapshot VALUES(2)", [])
        .expect("concurrent source write");
    let receipt = release_quiesce(snapshot, &cloned, 5000)
        .await
        .expect("finish consistent backup");
    assert!(receipt.executed_live);
    let clone = rusqlite::Connection::open(cloned.join("main.sqlite")).expect("cloned database");
    let count: i64 = clone
        .query_row("SELECT count(*) FROM values_at_snapshot", [], |row| {
            row.get(0)
        })
        .expect("clone count");
    assert_eq!(count, 1);
    let original: i64 = writer
        .query_row("SELECT count(*) FROM values_at_snapshot", [], |row| {
            row.get(0)
        })
        .expect("source count");
    assert_eq!(original, 2);
}
