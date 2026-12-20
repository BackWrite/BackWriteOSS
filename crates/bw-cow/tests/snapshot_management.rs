// SPDX-License-Identifier: Apache-2.0
//! Real SQLite snapshot data and metadata protection, not a mocked storage driver.
use bw_cow::{CowManager, CreateBranchOptions};
use bw_engine::{
    catalog::EngineKind,
    drivers::{InstanceConfig, InstancePaths},
    supervisor::save_instance_config,
};
use rusqlite::Connection;
use serde_json::json;
#[tokio::test]
async fn snapshot_management_preserves_data_integrity_and_child_pin_protection(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let instance = "snapshots_test";
    let paths = InstancePaths::for_instance(temp.path(), instance);
    save_instance_config(
        &paths,
        &InstanceConfig::new(
            instance.into(),
            EngineKind::Sqlite,
            "3.55".into(),
            "3.55.0".into(),
            None,
        ),
    )?;
    std::fs::create_dir_all(&paths.main_data_dir)?;
    Connection::open(paths.main_data_dir.join("main.sqlite"))?.execute_batch("CREATE TABLE entries(id INTEGER PRIMARY KEY,value TEXT);INSERT INTO entries VALUES(1,'before')")?;
    let cow = CowManager::open(temp.path())?;
    cow.create_branch(&CreateBranchOptions::from_main(instance, "work"))
        .await?;
    let snapshot = cow
        .create_snapshot(instance, "work", Some("checkpoint".into()), None)
        .await?;
    cow.store().set_snapshot_annotations(
        instance,
        &snapshot.snapshot_id,
        &json!({"trigger":"pre-agent","author":"codex"}),
    )?;
    assert_eq!(
        cow.snapshot_catalog(instance)?[0]["provenance"]["trigger"],
        "pre-agent"
    );
    assert!(cow.snapshot_catalog("other_test")?.is_empty());
    let mut options = CreateBranchOptions::from_main(instance, "source-from-snapshot");
    options.from_snapshot = Some(snapshot.snapshot_id.clone());
    let from_snapshot = cow.create_branch(&options).await?;
    assert_eq!(
        from_snapshot.parent_branch.as_deref(),
        Some("work"),
        "lineage must use the snapshot source, not an unrelated default parent"
    );
    assert_eq!(
        from_snapshot.base_snapshot_id.as_deref(),
        Some(snapshot.snapshot_id.as_str())
    );
    cow.delete_branch(instance, "source-from-snapshot", false)
        .await?;

    let inspected = cow.inspect_snapshot(instance, "checkpoint")?;
    assert_eq!(inspected["snapshot_id"], snapshot.snapshot_id);
    assert_eq!(inspected["provenance"]["author"], "codex");
    assert!(
        inspected.get("verified").is_none(),
        "inspection is not fresh verification"
    );
    assert!(cow
        .inspect_snapshot("other_test", &snapshot.snapshot_id)
        .is_err());
    assert_eq!(
        cow.verify_snapshot(instance, &snapshot.snapshot_id)?["verified"],
        true
    );
    cow.pin_snapshot(instance, &snapshot.snapshot_id)?;
    assert!(cow
        .delete_snapshot(instance, &snapshot.snapshot_id)
        .is_err());
    cow.unpin_snapshot(instance, &snapshot.snapshot_id)?;
    let cloned = cow
        .clone_snapshot(instance, &snapshot.snapshot_id, "restored")
        .await?;
    assert_eq!(cloned.version, "3.55");
    assert_eq!(cloned.full_version, "3.55.0");
    let db = Connection::open(std::path::Path::new(&cloned.data_dir).join("main.sqlite"))?;
    assert_eq!(
        db.query_row("SELECT value FROM entries WHERE id=1", [], |r| r
            .get::<_, String>(0))?,
        "before"
    );
    drop(db);
    assert!(cow
        .delete_snapshot(instance, &snapshot.snapshot_id)
        .is_err());
    let comparison = cow.compare_snapshots(instance, &snapshot.snapshot_id, "restored", false)?;
    assert_eq!(comparison["schema_diff"]["tables"][0]["before"]["rows"], 1);
    assert_eq!(comparison["schema_diff"]["tables"][0]["after"]["rows"], 1);
    assert_eq!(
        cow.verify_snapshot(instance, &snapshot.snapshot_id)?["verified"],
        true
    );
    cow.delete_branch(instance, "restored", false).await?;
    let deleted = cow.delete_snapshot(instance, &snapshot.snapshot_id)?;
    assert_eq!(deleted["deleted"], true);
    assert!(!std::path::Path::new(&snapshot.data_dir).exists());
    let corrupt = cow.create_snapshot(instance, "work", None, None).await?;
    std::fs::write(
        std::path::Path::new(&corrupt.data_dir).join("corruption"),
        b"changed",
    )?;
    assert!(cow.verify_snapshot(instance, &corrupt.snapshot_id).is_err());
    assert!(cow
        .clone_snapshot(instance, &corrupt.snapshot_id, "bad")
        .await
        .is_err());
    Ok(())
}
