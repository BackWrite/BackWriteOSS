// SPDX-License-Identifier: Apache-2.0
//! Real MariaDB fence verification after an owner crash.
//!
//! Launched only by `scripts/verify_mysql_fence_recovery.py`, which starts a
//! temporary loopback server and never touches an existing database.
use bw_cow::quiesce::{
    acquire_quiesce_journaled,
    journal::{IntentPhase, QuiesceJournal, RecoveryOutcome},
    release_quiesce,
};
use bw_engine::catalog::EngineKind;
use std::{fs, path::PathBuf, time::Duration};
use tokio::process::Command;

fn fixture_home() -> PathBuf {
    PathBuf::from(std::env::var("BW_FENCE_FIXTURE_HOME").expect("fixture home"))
}

fn fixture_port() -> u16 {
    std::env::var("BW_FENCE_FIXTURE_PORT")
        .expect("fixture port")
        .parse()
        .expect("numeric fixture port")
}

fn fixture_data() -> PathBuf {
    PathBuf::from(std::env::var("BW_FENCE_FIXTURE_DATA").expect("fixture data"))
}

fn fixture_available() -> bool {
    [
        "BW_FENCE_FIXTURE_CLIENT",
        "BW_FENCE_FIXTURE_PORT",
        "BW_FENCE_FIXTURE_HOME",
        "BW_FENCE_FIXTURE_DATA",
    ]
    .iter()
    .all(|name| std::env::var_os(name).is_some())
}

/// Holds a real `BACKUP STAGE BLOCK_COMMIT` session until released.
async fn hold_backup_stage() -> tokio::process::Child {
    use tokio::io::AsyncWriteExt;
    let mut child = client()
        .arg("--unbuffered")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("holder client");
    let mut stdin = child.stdin.take().expect("holder stdin");
    stdin
        .write_all(b"BACKUP STAGE START; BACKUP STAGE FLUSH; BACKUP STAGE BLOCK_COMMIT;\n")
        .await
        .expect("stage write");
    stdin.flush().await.expect("stage flush");
    child.stdin = Some(stdin);
    wait_for_fence(false).await;
    child
}

async fn release_backup_stage(holder: &mut tokio::process::Child) {
    use tokio::io::AsyncWriteExt;
    let mut stdin = holder.stdin.take().expect("holder stdin");
    stdin
        .write_all(b"BACKUP STAGE END;\n")
        .await
        .expect("stage end write");
    stdin.flush().await.expect("stage end flush");
    drop(stdin);
    tokio::time::timeout(Duration::from_secs(10), holder.wait())
        .await
        .expect("holder exit")
        .expect("holder status");
    wait_for_fence(true).await;
}

fn client() -> Command {
    let mut command =
        Command::new(std::env::var("BW_FENCE_FIXTURE_CLIENT").expect("fixture client"));
    command
        .args([
            "--no-defaults",
            "--protocol=TCP",
            "--host=127.0.0.1",
            "--user=root",
            "--batch",
            "--skip-column-names",
        ])
        .arg(format!("--port={}", fixture_port()))
        .kill_on_drop(true);
    command
}

async fn try_query(sql: &str) -> Result<String, String> {
    let output = client()
        .arg("--execute")
        .arg(sql)
        .output()
        .await
        .map_err(|error| error.to_string())?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).into_owned())
    }
}

/// Independent check that the engine currently refuses a new backup stage.
async fn backup_fence_observable() -> bool {
    let sql = "SET STATEMENT lock_wait_timeout=0 FOR BACKUP STAGE START; BACKUP STAGE END;";
    match try_query(sql).await {
        Ok(_) => false,
        Err(stderr) => stderr.contains("Lock wait timeout"),
    }
}

async fn wait_for_fence(absent: bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while backup_fence_observable().await == absent {
        assert!(
            std::time::Instant::now() < deadline,
            "backup fence did not become {}",
            if absent { "absent" } else { "observable" }
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Child process that publishes a real fence and exits without releasing it.
#[tokio::test]
async fn crash_helper_holds_real_fence_and_exits() {
    if std::env::var("BW_FENCE_CRASH_HELPER").is_err() {
        return;
    }
    let home = fixture_home();
    let data = fixture_data();
    fs::create_dir_all(&data).expect("data dir");
    let session = acquire_quiesce_journaled(
        &home,
        "crash-op",
        "live",
        EngineKind::Mariadb,
        &data,
        fixture_port(),
        8_000,
    )
    .await
    .expect("real fence acquisition");
    let listed = QuiesceJournal::open(&home)
        .expect("journal")
        .list()
        .expect("intents");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].phase, IntentPhase::Acquired);
    // Exit without destructors: `forget` skips the release path, so the
    // interactive client survives as an orphan and keeps its backup lock.
    std::mem::forget(session);
    std::process::exit(0);
}

#[tokio::test]
async fn real_owner_crash_is_detected_held_then_verified_absent() {
    if !fixture_available() {
        return;
    }
    let home = fixture_home();
    let data = fixture_data();
    fs::create_dir_all(&data).expect("data dir");
    let journal = QuiesceJournal::open(&home).expect("journal");
    assert!(journal.list().unwrap().is_empty());

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "crash_helper_holds_real_fence_and_exits",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("BW_FENCE_CRASH_HELPER", "1")
        .output()
        .expect("spawn crash helper");
    assert!(
        output.status.success(),
        "crash helper failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let records = journal.list().expect("intents");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].engine, "mariadb");
    assert_eq!(records[0].phase, IntentPhase::Acquired);
    assert!(!records[0].operation_id.is_empty());

    // The engine closed the dead owner's session, so no fence survives it.
    assert!(!backup_fence_observable().await);

    // A second real session holds the same fence. Recovery must trust the
    // engine and keep the record blocking while the fence is observable.
    let mut holder = hold_backup_stage().await;
    let findings = journal
        .recover_for_instance("live")
        .expect("scoped recovery");
    assert_eq!(findings.len(), 1);
    assert_eq!(
        findings[0].outcome,
        RecoveryOutcome::OrphanedHeld,
        "{}",
        findings[0].detail
    );
    assert!(
        findings[0].detail.contains("still held"),
        "{}",
        findings[0].detail
    );
    assert_eq!(
        journal
            .attention_required_for_instance("live")
            .unwrap()
            .len(),
        1
    );
    // Another instance never inherits this fence.
    assert!(journal
        .attention_required_for_instance("other")
        .unwrap()
        .is_empty());

    // An operator releases the fence through the engine, not through Backwrite.
    release_backup_stage(&mut holder).await;

    let findings = journal
        .recover_for_instance("live")
        .expect("scoped recovery");
    assert_eq!(findings[0].outcome, RecoveryOutcome::FenceVerifiedAbsent);
    assert!(journal.list().unwrap().is_empty());
    assert!(journal
        .attention_required_for_instance("live")
        .unwrap()
        .is_empty());
    assert!(journal
        .root()
        .join(format!("{}.recovery.json", findings[0].intent_id))
        .exists());

    // A normal acquisition and release still leaves no intent behind.
    let session = acquire_quiesce_journaled(
        &home,
        "normal-op",
        "live",
        EngineKind::Mariadb,
        &data,
        fixture_port(),
        8_000,
    )
    .await
    .expect("normal fence acquisition");
    let cloned = home.join("clone");
    fs::create_dir_all(&cloned).unwrap();
    release_quiesce(session, &cloned, 8_000)
        .await
        .expect("normal release");
    assert!(journal.list().unwrap().is_empty());
    assert!(!backup_fence_observable().await);
}
