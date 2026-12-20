// SPDX-License-Identifier: Apache-2.0
//! Crash-recoverable branch reset. The old directory is never removed before commit.
use crate::snapshot_runtime::SnapshotRuntime;
use crate::{
    BackwriteCowConfig, BranchRecord, BranchState, CowError, CowResult, CreateBranchOptions,
    LineageStore,
};
use bw_engine::drivers::InstancePaths;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
};

const PREFIX: &str = "bw-internal/reset/";
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    schema: u32,
    id: String,
    original: BranchRecord,
    staged: BranchRecord,
    committed: bool,
    data_moved: bool,
}
fn journal(home: &Path, instance: &str, branch: &str) -> PathBuf {
    let key = hex::encode(Sha256::digest(format!("{instance}\0{branch}").as_bytes()));
    home.join("state/resets").join(format!("{key}.json"))
}
pub(crate) fn pending(home: &Path, instance: &str, branch: &str) -> bool {
    journal(home, instance, branch).exists()
}
fn error(message: &str) -> CowError {
    CowError::InvalidConfig(message.into())
}
fn reject_symlinks(path: &Path, home: &Path) -> CowResult<()> {
    let relative = path
        .strip_prefix(home)
        .map_err(|_| error("reset path escapes home"))?;
    let mut current = home.to_path_buf();
    for part in relative.components() {
        if !matches!(part, std::path::Component::Normal(_)) {
            return Err(error("invalid reset path component"));
        }
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(error("reset path contains a symlink"))
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(CowError::io("inspect reset path", e)),
        }
    }
    Ok(())
}
impl Intent {
    fn validate(&self, home: &Path) -> CowResult<()> {
        if self.schema != 1
            || uuid::Uuid::parse_str(&self.id).is_err()
            || self.staged.name != format!("{PREFIX}{}", self.id)
            || self.original.name == "main"
            || self.original.instance != self.staged.instance
            || self.original.engine != self.staged.engine
            || self.original.version != self.staged.version
            || self.original.full_version != self.staged.full_version
        {
            return Err(error("reset journal identity is invalid"));
        }
        for rec in [&self.original, &self.staged] {
            bw_engine::supervisor::validate_instance_name(&rec.instance)?;
            let paths = InstancePaths::for_instance(home, &rec.instance);
            let expected = crate::storage::branch_data_dir(&paths.branches_dir, &rec.name)?;
            if Path::new(&rec.data_dir) != expected {
                return Err(error("reset journal names unmanaged branch data"));
            }
            reject_symlinks(&expected, home)?;
            if expected.exists() {
                let root = fs::canonicalize(&paths.branches_dir)
                    .map_err(|e| CowError::io("resolve reset branch root", e))?;
                let actual = fs::canonicalize(&expected)
                    .map_err(|e| CowError::io("resolve reset branch data", e))?;
                let relative = expected
                    .strip_prefix(&paths.branches_dir)
                    .map_err(|_| error("invalid reset branch location"))?;
                if actual != root.join(relative) {
                    return Err(error("reset data path contains a symlink"));
                }
            }
        }
        reject_symlinks(&self.backup(home), home)?;
        Ok(())
    }
    fn backup(&self, home: &Path) -> PathBuf {
        InstancePaths::for_instance(home, &self.original.instance)
            .root
            .join("recovery")
            .join(format!("reset-{}", self.id))
    }
    fn path(&self, home: &Path) -> PathBuf {
        journal(home, &self.original.instance, &self.original.name)
    }
    fn save(&self, home: &Path) -> CowResult<()> {
        self.validate(home)?;
        let path = self.path(home);
        let parent = path
            .parent()
            .ok_or_else(|| error("reset journal path has no parent directory"))?;
        fs::create_dir_all(parent)
            .map_err(|e| CowError::io("create reset journal directory", e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                .map_err(|e| CowError::io("protect reset journals", e))?;
        }
        crate::operation::write_atomic(
            &path,
            &serde_json::to_vec(self).map_err(|e| CowError::json("encode reset journal", e))?,
        )?;
        Ok(())
    }
}
fn sync_dir(path: &Path) -> CowResult<()> {
    #[cfg(unix)]
    fs::File::open(path)
        .and_then(|f| f.sync_all())
        .map_err(|e| CowError::io("sync reset directory", e))?;
    Ok(())
}
fn rename(from: &Path, to: &Path) -> CowResult<()> {
    fs::rename(from, to).map_err(|e| CowError::io("publish reset directory", e))?;
    if let Some(parent) = from.parent() {
        sync_dir(parent)?;
    }
    if let Some(parent) = to.parent() {
        sync_dir(parent)?;
    }
    Ok(())
}
fn rebind(home: &Path, rec: &mut BranchRecord) -> CowResult<()> {
    let mut cfg = bw_engine::supervisor::load_instance_config(home, &rec.instance)?;
    cfg.engine = rec.engine;
    cfg.version = rec.version.clone();
    cfg.full_version = rec.full_version.clone();
    cfg.port = rec.port;
    let paths = InstancePaths::for_instance(home, &rec.instance);
    let rebound = crate::quiesce::sanitize_and_rebind_branch(
        &paths,
        &rec.name,
        Path::new(&rec.data_dir),
        &cfg,
    )?;
    rec.config_path = Some(rebound.config_path.display().to_string());
    Ok(())
}
fn check_owners(store: &LineageStore, intent: &Intent) -> CowResult<()> {
    let current = store
        .get_branch(&intent.original.instance, &intent.original.name)?
        .ok_or_else(|| error("reset target metadata disappeared; recovery data retained"))?;
    if current.branch_id != intent.original.branch_id {
        return Err(error(
            "reset target ownership changed; recovery data retained",
        ));
    }
    if let Some(current) = store.get_branch(&intent.staged.instance, &intent.staged.name)? {
        if current.branch_id != intent.staged.branch_id {
            return Err(error(
                "reset staging ownership changed; recovery data retained",
            ));
        }
    } else if Path::new(&intent.staged.data_dir).exists() {
        return Err(error(
            "reset staging metadata disappeared; recovery data retained",
        ));
    }
    Ok(())
}
fn cleanup(home: &Path, store: &LineageStore, intent: &Intent) -> CowResult<()> {
    intent.validate(home)?;
    check_owners(store, intent)?;
    if !Path::new(&intent.original.data_dir).is_dir() {
        return Err(error(
            "reset target data is missing; recovery data retained",
        ));
    }
    if let Some(rec) = store.get_branch(&intent.staged.instance, &intent.staged.name)? {
        if rec.branch_id != intent.staged.branch_id {
            return Err(error("reset staging ownership changed"));
        }
        for path in [
            PathBuf::from(&intent.staged.data_dir),
            crate::runtime::branch_runtime_paths(home, &intent.staged).config_dir,
        ] {
            if path.exists() {
                fs::remove_dir_all(path)
                    .map_err(|e| CowError::io("remove owned reset staging", e))?;
            }
        }
        store.delete_branch(&intent.staged.instance, &intent.staged.name)?;
    }
    let backup = intent.backup(home);
    if backup.exists() {
        fs::remove_dir_all(backup).map_err(|e| CowError::io("remove committed reset backup", e))?;
    }
    let journal_path = intent.path(home);
    fs::remove_file(&journal_path).map_err(|e| CowError::io("remove resolved reset journal", e))?;
    if let Some(parent) = journal_path.parent() {
        sync_dir(parent)?;
    }
    Ok(())
}
fn restore(home: &Path, store: &LineageStore, intent: &Intent) -> CowResult<()> {
    intent.validate(home)?;
    check_owners(store, intent)?;
    let live = Path::new(&intent.original.data_dir);
    let stage = Path::new(&intent.staged.data_dir);
    let backup = intent.backup(home);
    let data_restored = backup.exists();
    if data_restored {
        if live.exists() {
            if stage.exists() {
                return Err(error("ambiguous reset directories; all data retained"));
            }
            rename(live, stage)?;
        }
        rename(&backup, live)?;
    }
    if !live.is_dir() {
        return Err(error(
            "reset target data is missing; recovery data retained",
        ));
    }
    if data_restored || intent.data_moved {
        let mut original = intent.original.clone();
        original.state = BranchState::Sleeping;
        rebind(home, &mut original)?;
        store.upsert_branch(&original)?;
    }
    cleanup(home, store, intent)
}
struct RecoveryGuard<'a> {
    home: &'a Path,
    store: &'a LineageStore,
    intent: Intent,
    armed: bool,
}
impl Drop for RecoveryGuard<'_> {
    fn drop(&mut self) {
        if self.armed && restore(self.home, self.store, &self.intent).is_err() {
            tracing::error!(
                "reset rollback incomplete; durable journal and recovery data retained"
            );
        }
    }
}
pub(crate) async fn reset(
    home: &Path,
    store: &LineageStore,
    cfg: &BackwriteCowConfig,
    instance: &str,
    branch: &str,
    source: Option<&str>,
) -> CowResult<BranchRecord> {
    if branch == "main" || branch.starts_with(PREFIX) {
        return Err(CowError::ProtectedBranch(branch.into()));
    }
    let _target_operation = crate::operation::lock(home, instance, branch)?;
    if pending(home, instance, branch) {
        return Err(error(
            "recover the pending reset before starting another reset",
        ));
    }
    let target = store
        .get_branch(instance, branch)?
        .ok_or_else(|| CowError::BranchNotFound {
            instance: instance.into(),
            branch: branch.into(),
        })?;
    if target.state == BranchState::Frozen
        || matches!(target.state, BranchState::Creating | BranchState::Deleting)
    {
        return Err(CowError::ProtectedBranch(branch.into()));
    }
    let paths = InstancePaths::for_instance(home, instance);
    if Path::new(&target.data_dir) != crate::storage::branch_data_dir(&paths.branches_dir, branch)?
    {
        return Err(error("reset target path is unmanaged"));
    }
    let source = source.unwrap_or(target.parent_branch.as_deref().unwrap_or("main"));
    let snapshot = store.get_snapshot(instance, source)?;
    let (parent, runtime, snapshot_id) = if let Some(snap) = snapshot {
        let runtime = SnapshotRuntime::read(&snap)?;
        (snap.source_branch, runtime, Some(snap.snapshot_id))
    } else {
        if source == branch {
            return Err(error("a branch cannot reset from itself"));
        }
        let rec = store
            .get_branch(instance, source)?
            .ok_or_else(|| CowError::BranchNotFound {
                instance: instance.into(),
                branch: source.into(),
            })?;
        (rec.name.clone(), SnapshotRuntime::from_branch(&rec), None)
    };
    if runtime.engine != target.engine {
        return Err(error("reset source engine differs from target"));
    }
    let id = uuid::Uuid::new_v4().simple().to_string();
    let mut options = CreateBranchOptions::from_main(instance, format!("{PREFIX}{id}"));
    options.parent = parent;
    options.from_snapshot = snapshot_id;
    if runtime.version != target.version || runtime.full_version != target.full_version {
        options.upgrade_to = Some(format!("{}@{}", target.engine.as_str(), target.version));
    }
    let mut staging_cfg = cfg.clone();
    staging_cfg.cow.max_branches = staging_cfg.cow.max_branches.saturating_add(1);
    let staged = crate::branch::create_internal_branch(home, store, &staging_cfg, &options).await?;
    let _stage_operation = crate::operation::lock(home, instance, &staged.name)?;
    let intent = Intent {
        schema: 1,
        id,
        original: target,
        staged,
        committed: false,
        data_moved: false,
    };
    intent.validate(home)?;
    intent.save(home)?;
    let mut guard = RecoveryGuard {
        home,
        store,
        intent,
        armed: true,
    };
    crate::runtime::stop_branch_locked(home, store, instance, branch).await?;
    let backup = guard.intent.backup(home);
    let backup_parent = backup
        .parent()
        .ok_or_else(|| error("reset backup path has no parent directory"))?;
    fs::create_dir_all(backup_parent)
        .map_err(|e| CowError::io("create reset recovery directory", e))?;
    rename(Path::new(&guard.intent.original.data_dir), &backup)?;
    rename(
        Path::new(&guard.intent.staged.data_dir),
        Path::new(&guard.intent.original.data_dir),
    )?;
    guard.intent.data_moved = true;
    guard.intent.save(home)?;
    let mut result = guard.intent.original.clone();
    result.base_snapshot_id = guard.intent.staged.base_snapshot_id.clone();
    result.clone_stats = guard.intent.staged.clone_stats.clone();
    result.state = BranchState::Sleeping;
    rebind(home, &mut result)?;
    store.upsert_branch(&result)?;
    guard.intent.committed = true;
    guard.intent.save(home)?;
    guard.armed = false;
    if cleanup(home, store, &guard.intent).is_err() {
        tracing::error!("committed reset cleanup deferred to startup recovery");
    }
    Ok(result)
}

pub(crate) fn recover_all(home: &Path, store: &LineageStore) -> CowResult<usize> {
    let root = home.join("state/resets");
    if !root.exists() {
        return Ok(0);
    }
    let mut recovered = 0;
    for entry in fs::read_dir(&root).map_err(|e| CowError::io("read reset journals", e))? {
        let path = entry
            .map_err(|e| CowError::io("read reset journal entry", e))?
            .path();
        if path.extension().and_then(|x| x.to_str()) != Some("json") {
            continue;
        }
        use std::io::Read;
        let mut bytes = Vec::new();
        fs::File::open(&path)
            .and_then(|f| f.take(65537).read_to_end(&mut bytes))
            .map_err(|e| CowError::io("read reset journal", e))?;
        if bytes.len() > 65536 {
            return Err(error("reset journal is oversized"));
        }
        let intent: Intent = serde_json::from_slice(&bytes)
            .map_err(|e| CowError::json("decode reset journal", e))?;
        intent.validate(home)?;
        if path != intent.path(home) {
            return Err(error("reset journal filename does not match its owner"));
        }
        let _target =
            match crate::operation::lock(home, &intent.original.instance, &intent.original.name) {
                Ok(lock) => lock,
                Err(CowError::BranchLocked { .. }) => continue,
                Err(error) => return Err(error),
            };
        let _stage = crate::operation::lock(home, &intent.staged.instance, &intent.staged.name)?;
        if intent.committed {
            cleanup(home, store, &intent)?;
        } else {
            restore(home, store, &intent)?;
        }
        recovered += 1;
    }
    Ok(recovered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bw_engine::{catalog::EngineKind, drivers::InstanceConfig};

    fn fixture() -> (tempfile::TempDir, LineageStore, Intent) {
        let home = tempfile::tempdir().unwrap();
        let paths = InstancePaths::for_instance(home.path(), "db");
        let cfg = InstanceConfig::new(
            "db".into(),
            EngineKind::Sqlite,
            "3.55".into(),
            "3.55.0".into(),
            None,
        );
        bw_engine::supervisor::save_instance_config(&paths, &cfg).unwrap();
        let store = LineageStore::open(home.path()).unwrap();
        let id = uuid::Uuid::new_v4().simple().to_string();
        let record = |name: &str, value: &str| {
            let data = crate::storage::branch_data_dir(&paths.branches_dir, name).unwrap();
            fs::create_dir_all(&data).unwrap();
            let conn = rusqlite::Connection::open(data.join("main.sqlite")).unwrap();
            conn.execute_batch("CREATE TABLE proof(value TEXT NOT NULL)")
                .unwrap();
            conn.execute("INSERT INTO proof VALUES (?)", [value])
                .unwrap();
            BranchRecord {
                branch_id: uuid::Uuid::new_v4().to_string(),
                instance: "db".into(),
                name: name.into(),
                parent_branch: Some("main".into()),
                base_snapshot_id: None,
                engine: EngineKind::Sqlite,
                version: "3.55".into(),
                full_version: "3.55.0".into(),
                port: 0,
                unix_socket: None,
                data_dir: data.display().to_string(),
                config_path: None,
                state: BranchState::Sleeping,
                idle_sleep_minutes: 0,
                ttl_minutes: 0,
                last_active_at: chrono::Utc::now(),
                created_at: chrono::Utc::now(),
                clone_stats: None,
            }
        };
        let original = record("work", "old");
        let staged = record(&format!("{PREFIX}{id}"), "new");
        store.upsert_branch(&original).unwrap();
        store.upsert_branch(&staged).unwrap();
        let intent = Intent {
            schema: 1,
            id,
            original,
            staged,
            committed: false,
            data_moved: false,
        };
        intent.save(home.path()).unwrap();
        (home, store, intent)
    }
    fn value(rec: &BranchRecord) -> String {
        rusqlite::Connection::open(Path::new(&rec.data_dir).join("main.sqlite"))
            .unwrap()
            .query_row("SELECT value FROM proof", [], |r| r.get(0))
            .unwrap()
    }
    fn move_old(home: &Path, intent: &Intent) {
        fs::create_dir_all(intent.backup(home).parent().unwrap()).unwrap();
        rename(Path::new(&intent.original.data_dir), &intent.backup(home)).unwrap();
    }
    fn move_new(intent: &Intent) {
        rename(
            Path::new(&intent.staged.data_dir),
            Path::new(&intent.original.data_dir),
        )
        .unwrap();
    }
    #[test]
    fn recovery_before_stop_preserves_live_files_and_metadata() {
        let (home, store, intent) = fixture();
        let marker = Path::new(&intent.original.data_dir).join("postmaster.pid");
        fs::write(&marker, "do not sanitize before confirmed stop").unwrap();
        assert_eq!(recover_all(home.path(), &store).unwrap(), 1);
        assert_eq!(value(&intent.original), "old");
        assert!(marker.exists());
        assert!(!Path::new(&intent.staged.data_dir).exists());
        assert!(!pending(home.path(), "db", "work"));
        assert_eq!(recover_all(home.path(), &store).unwrap(), 0);
    }
    #[test]
    fn recovery_rejects_replacement_owner_and_ambiguous_directories() {
        let (home, store, intent) = fixture();
        move_old(home.path(), &intent);
        move_new(&intent);
        let mut replacement = intent.staged.clone();
        replacement.branch_id = "replacement".into();
        store
            .delete_branch(&replacement.instance, &replacement.name)
            .unwrap();
        store.upsert_branch(&replacement).unwrap();
        assert!(recover_all(home.path(), &store).is_err());
        assert_eq!(value(&intent.original), "new");
        assert!(intent.backup(home.path()).exists());
        store
            .delete_branch(&intent.staged.instance, &intent.staged.name)
            .unwrap();
        store.upsert_branch(&intent.staged).unwrap();
        fs::create_dir_all(&intent.staged.data_dir).unwrap();
        assert!(recover_all(home.path(), &store).is_err());
        assert!(intent.backup(home.path()).exists());
        assert!(pending(home.path(), "db", "work"));
    }
    #[test]
    fn active_operation_defers_recovery() {
        let (home, store, _intent) = fixture();
        let guard = crate::operation::lock(home.path(), "db", "work").unwrap();
        assert_eq!(recover_all(home.path(), &store).unwrap(), 0);
        drop(guard);
        assert_eq!(recover_all(home.path(), &store).unwrap(), 1);
    }
    #[cfg(unix)]
    #[test]
    fn symlinked_backup_is_never_removed() {
        let (home, store, intent) = fixture();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("precious"), "keep").unwrap();
        fs::create_dir_all(intent.backup(home.path()).parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(outside.path(), intent.backup(home.path())).unwrap();
        assert!(recover_all(home.path(), &store).is_err());
        assert!(outside.path().join("precious").exists());
        assert_eq!(value(&intent.original), "old");
    }
    // Invoked in a separate process: process::exit intentionally bypasses all destructors.
    #[test]
    fn crash_worker() {
        let (Some(home), Ok(phase)) = (
            std::env::var_os("BW_RESET_CRASH_HOME"),
            std::env::var("BW_RESET_CRASH_PHASE"),
        ) else {
            // Standalone runs have no worker environment.
            return;
        };
        let home = PathBuf::from(home);
        let mut intent: Intent =
            serde_json::from_slice(&fs::read(journal(&home, "db", "work")).unwrap()).unwrap();
        let store = LineageStore::open(&home).unwrap();
        let _target = crate::operation::lock(&home, "db", "work").unwrap();
        move_old(&home, &intent);
        if phase != "old_moved" {
            move_new(&intent);
            if phase == "committed" {
                intent.data_moved = true;
                intent.committed = true;
                let mut published = intent.original.clone();
                rebind(&home, &mut published).unwrap();
                store.upsert_branch(&published).unwrap();
                intent.save(&home).unwrap();
            }
        }
        std::process::exit(73);
    }
    #[test]
    fn process_death_recovers_each_directory_publication_boundary() {
        for phase in ["old_moved", "new_moved_before_journal", "committed"] {
            let (home, store, intent) = fixture();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "reset::tests::crash_worker", "--nocapture"])
                .env("BW_RESET_CRASH_HOME", home.path())
                .env("BW_RESET_CRASH_PHASE", phase)
                .status()
                .unwrap();
            assert_eq!(status.code(), Some(73), "crash worker did not run: {phase}");
            assert_eq!(recover_all(home.path(), &store).unwrap(), 1, "{phase}");
            assert_eq!(
                value(&intent.original),
                if phase == "committed" { "new" } else { "old" },
                "{phase}"
            );
            assert!(!intent.backup(home.path()).exists());
            assert!(!pending(home.path(), "db", "work"));
            assert!(store
                .get_branch("db", &intent.staged.name)
                .unwrap()
                .is_none());
            assert_eq!(recover_all(home.path(), &store).unwrap(), 0);
        }
    }

    #[tokio::test]
    async fn reset_and_snapshot_preserve_source_runtime_and_reject_tampering() {
        let (home, store, intent) = fixture();
        restore(home.path(), &store, &intent).unwrap();
        let mut source = intent.original.clone();
        source.name = "source".into();
        source.branch_id = uuid::Uuid::new_v4().to_string();
        source.full_version = "3.55.1".into();
        let paths = InstancePaths::for_instance(home.path(), "db");
        source.data_dir = crate::storage::branch_data_dir(&paths.branches_dir, "source")
            .unwrap()
            .display()
            .to_string();
        fs::create_dir_all(&source.data_dir).unwrap();
        fs::copy(
            Path::new(&intent.original.data_dir).join("main.sqlite"),
            Path::new(&source.data_dir).join("main.sqlite"),
        )
        .unwrap();
        rusqlite::Connection::open(Path::new(&source.data_dir).join("main.sqlite"))
            .unwrap()
            .execute("UPDATE proof SET value='source'", [])
            .unwrap();
        store.upsert_branch(&source).unwrap();
        let cfg = BackwriteCowConfig::default();
        let snap = crate::branch::create_snapshot(
            home.path(),
            &store,
            &cfg,
            "db",
            "source",
            Some("sealed".into()),
            None,
        )
        .await
        .unwrap();
        let cloned = crate::branch::create_branch(
            home.path(),
            &store,
            &cfg,
            &CreateBranchOptions {
                from_snapshot: Some(snap.snapshot_id.clone()),
                ..CreateBranchOptions::from_main("db", "snapshot-child")
            },
        )
        .await
        .unwrap();
        assert_eq!(cloned.full_version, "3.55.1");
        assert_eq!(value(&cloned), "source");
        let paths = InstancePaths::for_instance(home.path(), "db");
        let root_cfg = bw_engine::supervisor::load_instance_config(home.path(), "db").unwrap();
        let mut request = crate::ReconstructRequest {
            run_id: None,
            source_branch: "source".into(),
            source_uri: None,
            snapshot_id: Some(snap.snapshot_id.clone()),
            target_branch: "reconstructed".into(),
            target_point_in_time: None,
            pii_columns: vec![],
            require_pii_rules: false,
            branch_port: 0,
            ttl_minutes: 60,
            cancel: None,
        };
        let report = crate::reconstruct::run_prod_reconstruct(
            &store, &cfg, &paths, &root_cfg, &request, None,
        )
        .await
        .unwrap();
        assert_eq!(report.branch.full_version, "3.55.1");
        assert_eq!(value(&report.branch), "source");

        // A missing source must not stop, rewrite, or delete the existing target.
        assert!(
            reset(home.path(), &store, &cfg, "db", "work", Some("missing"))
                .await
                .is_err()
        );
        assert_eq!(value(&intent.original), "old");
        assert!(!pending(home.path(), "db", "work"));
        let mut same_runtime = source.clone();
        same_runtime.full_version = intent.original.full_version.clone();
        store.upsert_branch(&same_runtime).unwrap();
        let result = reset(home.path(), &store, &cfg, "db", "work", Some("source"))
            .await
            .unwrap();
        assert_eq!(result.branch_id, intent.original.branch_id);
        assert_eq!(value(&result), "source");
        assert!(!pending(home.path(), "db", "work"));
        fs::write(Path::new(&snap.data_dir).join("tampered"), "corruption").unwrap();
        assert!(crate::snapshot_runtime::SnapshotRuntime::read(&snap).is_err());
        request.target_branch = "tampered-reconstruction".into();
        assert!(crate::reconstruct::run_prod_reconstruct(
            &store, &cfg, &paths, &root_cfg, &request, None
        )
        .await
        .is_err());
        assert!(
            !crate::storage::branch_data_dir(&paths.branches_dir, &request.target_branch)
                .unwrap()
                .exists()
        );

        assert!(
            reset(home.path(), &store, &cfg, "db", "work", Some("sealed"))
                .await
                .is_err()
        );
        assert_eq!(value(&result), "source");
    }
    #[tokio::test]
    async fn active_clone_reader_blocks_delete_and_prune() {
        let (home, store, intent) = fixture();
        restore(home.path(), &store, &intent).unwrap();
        let guard = crate::operation::read_lock(home.path(), "db", "work").unwrap();
        assert!(matches!(
            crate::branch::delete_branch(home.path(), &store, "db", "work", true).await,
            Err(CowError::BranchLocked { .. })
        ));
        let report = crate::ttl::prune_branches(
            home.path(),
            &store,
            "db",
            crate::PruneOptions::default(),
            chrono::Utc::now(),
        )
        .await
        .unwrap();
        assert!(report.removed.is_empty());
        assert!(report.skipped_active.contains(&"work".to_string()));
        assert_eq!(value(&intent.original), "old");
        drop(guard);
        crate::branch::delete_branch(home.path(), &store, "db", "work", false)
            .await
            .unwrap();
        assert!(!Path::new(&intent.original.data_dir).exists());
        assert!(store.get_branch("db", "work").unwrap().is_none());
    }
    #[tokio::test]
    async fn failed_stop_never_sleeps_or_prunes_a_branch() {
        let (home, store, intent) = fixture();
        restore(home.path(), &store, &intent).unwrap();
        let mut branch = intent.original.clone();
        branch.engine = EngineKind::Postgres;
        branch.version = "17".into();
        branch.full_version = "17.7".into();
        branch.state = BranchState::Running;
        branch.idle_sleep_minutes = 1;
        store.delete_branch("db", "work").unwrap();
        store.upsert_branch(&branch).unwrap();
        let marker = Path::new(&branch.data_dir).join("postmaster.pid");
        fs::write(&marker, "unverified process ownership").unwrap();
        let now = chrono::Utc::now() + chrono::Duration::minutes(2);
        assert!(
            crate::ttl::sweep_idle_branches(home.path(), &store, "db", now)
                .await
                .is_err()
        );
        assert!(crate::ttl::prune_branches(
            home.path(),
            &store,
            "db",
            crate::PruneOptions::default(),
            now
        )
        .await
        .is_err());
        assert_eq!(
            store.get_branch("db", "work").unwrap().unwrap().state,
            BranchState::Running
        );
        assert!(marker.exists());
        assert_eq!(value(&branch), "old");
    }
    #[tokio::test]
    async fn branch_path_aliases_cannot_claim_or_overwrite_existing_data() {
        let (home, store, intent) = fixture();
        restore(home.path(), &store, &intent).unwrap();
        let cfg = BackwriteCowConfig::default();
        let mut opts = CreateBranchOptions::from_main("db", "feature/auth");
        opts.parent = "work".into();
        let branch = crate::branch::create_branch(home.path(), &store, &cfg, &opts)
            .await
            .unwrap();
        opts.name = "feature__auth".into();
        assert!(
            crate::branch::create_branch(home.path(), &store, &cfg, &opts)
                .await
                .is_err()
        );
        assert_eq!(value(&branch), "old");
        assert!(store.get_branch("db", "feature__auth").unwrap().is_none());
        let mut alias = branch.clone();
        alias.name = opts.name.clone();
        alias.branch_id = "replacement".into();
        assert!(matches!(
            store.reserve_branch(&alias, 100),
            Err(CowError::BranchAlreadyExists { .. })
        ));
        assert_eq!(value(&branch), "old");
        let guard = crate::operation::read_lock(home.path(), "db", "feature/auth").unwrap();
        assert!(crate::operation::lock(home.path(), "db", "feature__auth").is_err());
        drop(guard);
    }
    #[test]
    fn postgres_scrub_rejects_an_unrelated_server_directory() {
        let clone = tempfile::tempdir().unwrap();
        let unrelated = tempfile::tempdir().unwrap();
        assert!(
            crate::reconstruct::verify_postgres_scrub_target(clone.path(), unrelated.path())
                .is_err()
        );
        assert!(crate::reconstruct::verify_postgres_scrub_target(
            clone.path(),
            Path::new("relative")
        )
        .is_err());
        assert!(
            crate::reconstruct::verify_postgres_scrub_target(clone.path(), clone.path()).is_ok()
        );
    }

    #[tokio::test]
    async fn sleep_takes_one_operation_lock_and_rejects_contention() {
        let (home, store, intent) = fixture();
        restore(home.path(), &store, &intent).unwrap();
        store
            .set_branch_state("db", "work", BranchState::Running, chrono::Utc::now())
            .unwrap();
        let held = crate::operation::read_lock(home.path(), "db", "work").unwrap();
        assert!(
            crate::branch::sleep_branch(home.path(), &store, "db", "work")
                .await
                .is_err()
        );
        assert_eq!(
            store.get_branch("db", "work").unwrap().unwrap().state,
            BranchState::Running
        );
        drop(held);
        crate::branch::sleep_branch(home.path(), &store, "db", "work")
            .await
            .unwrap();
        assert_eq!(
            store.get_branch("db", "work").unwrap().unwrap().state,
            BranchState::Sleeping
        );
        assert_eq!(value(&intent.original), "old");
    }
    #[tokio::test]
    async fn managed_physical_pii_refuses_main_and_unready_branches() {
        let (home, store, intent) = fixture();
        restore(home.path(), &store, &intent).unwrap();
        let cow = crate::CowManager::open(home.path()).unwrap();
        assert!(matches!(
            cow.scrub_mysql_branch("db", "main", "backwrite_pii_test", &["people.email".into()])
                .await,
            Err(CowError::ProtectedBranch(_))
        ));
        assert!(cow
            .scrub_mysql_branch("db", "work", "backwrite_pii_test", &["people.email".into()])
            .await
            .is_err());
        assert_eq!(value(&intent.original), "old");
    }
}
