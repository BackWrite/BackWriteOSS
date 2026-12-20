// SPDX-License-Identifier: Apache-2.0
//! Non-destructive legacy snapshot resealing from an authorized capture-owner attestation.
use crate::{BackwriteCowConfig, CowError, CowResult, LineageStore, SnapshotRecord};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};

/// Signed assertion of the runtime actually recorded at original capture time.
/// This is operator/capture-owner provenance, not a fabricated vendor qualification.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyRuntimeAttestation {
    pub purpose: String,
    pub instance: String,
    pub snapshot_id: String,
    pub original_tree_sha256: String,
    pub engine: bw_engine::catalog::EngineKind,
    pub version: String,
    pub full_version: String,
    pub capture_reference: String,
    pub issued_at: chrono::DateTime<chrono::Utc>,
    pub expires_at: chrono::DateTime<chrono::Utc>,
}
const PURPOSE: &str = "backwrite.legacy-snapshot-runtime.v1";
fn invalid(message: &str) -> CowError {
    CowError::InvalidConfig(message.into())
}
fn bounded(path: &Path, limit: u64) -> CowResult<(Vec<u8>, fs::Metadata)> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Open the reparse point itself so metadata validation cannot follow a symlink.
        options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = options
        .open(path)
        .map_err(|e| CowError::io("open snapshot attestation input", e))?;
    let metadata = file
        .metadata()
        .map_err(|e| CowError::io("inspect snapshot attestation input", e))?;
    if !metadata.is_file() {
        return Err(invalid(
            "snapshot attestation input must be a regular nonsymlink file",
        ));
    }
    // Check the opened file, not a second path lookup that could race replacement.
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| CowError::io("read snapshot attestation input", e))?;
    if bytes.len() as u64 > limit {
        return Err(invalid("snapshot attestation input is oversized"));
    }
    Ok((bytes, metadata))
}
// Reject special files and symlinks rather than silently excluding historical data.
fn validate_tree(path: &Path) -> CowResult<()> {
    for entry in walkdir::WalkDir::new(path).follow_links(false) {
        let entry = entry.map_err(|e| CowError::io("inspect legacy snapshot tree", e.into()))?;
        if !entry.file_type().is_dir() && !entry.file_type().is_file() {
            return Err(invalid(
                "legacy snapshot contains a symlink or special file",
            ));
        }
    }
    Ok(())
}
fn sync_tree(path: &Path) -> CowResult<()> {
    for entry in walkdir::WalkDir::new(path).contents_first(true) {
        let entry = entry.map_err(|e| CowError::io("walk resealed snapshot", e.into()))?;
        // Directory sync is supported on Unix; Windows needs a platform-specific handle.
        if entry.file_type().is_file() || cfg!(unix) {
            fs::File::open(entry.path())
                .and_then(|f| f.sync_all())
                .map_err(|e| CowError::io("sync resealed snapshot", e))?;
        }
    }
    #[cfg(unix)]
    fs::File::open(
        path.parent()
            .ok_or_else(|| invalid("snapshot has no parent"))?,
    )
    .and_then(|f| f.sync_all())
    .map_err(|e| CowError::io("sync snapshot parent", e))?;
    Ok(())
}
fn runtime_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
}
struct NewSnapshot {
    path: PathBuf,
    committed: bool,
}
impl Drop for NewSnapshot {
    fn drop(&mut self) {
        if !self.committed {
            if let Err(error) = fs::remove_dir_all(&self.path) {
                tracing::error!(%error,"incomplete owned reseal directory retained");
            }
        }
    }
}

/// Verifies a signed attestation against the separately provisioned public
/// authorities in `<home>/state/legacy-snapshot-authorities.json`. No keys are
/// invented or adopted from the attestation. The old snapshot remains immutable.
/// A new snapshot ID/hash includes the runtime descriptor and signed provenance.
#[allow(clippy::too_many_arguments)]
pub fn reseal(
    home: &Path,
    store: &LineageStore,
    cfg: &BackwriteCowConfig,
    instance: &str,
    id_or_tag: &str,
    payload_path: &Path,
    signature_path: &Path,
    tag: Option<String>,
) -> CowResult<SnapshotRecord> {
    let _maintenance = bw_engine::maintenance::read_access(home, instance)?;
    let old =
        store
            .get_snapshot(instance, id_or_tag)?
            .ok_or_else(|| CowError::SnapshotNotFound {
                instance: instance.into(),
                snapshot_id: id_or_tag.into(),
            })?;
    if old.snapshot_id.is_empty()
        || old.snapshot_id.len() > 128
        || !old
            .snapshot_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    {
        return Err(invalid("legacy snapshot ID is unsafe"));
    }
    let root = bw_engine::drivers::InstancePaths::for_instance(home, instance)
        .root
        .join("snapshots");
    let expected = root.join(&old.snapshot_id);
    if Path::new(&old.data_dir) != expected {
        return Err(invalid("legacy snapshot is outside its managed directory"));
    }
    let canonical_root =
        fs::canonicalize(&root).map_err(|e| CowError::io("resolve snapshot root", e))?;
    let managed_root = fs::canonicalize(home)
        .map_err(|e| CowError::io("resolve Backwrite home", e))?
        .join("instances")
        .join(instance)
        .join("snapshots");
    if canonical_root != managed_root {
        return Err(invalid("snapshot root contains a symlink or escaping path"));
    }
    if fs::canonicalize(&expected).map_err(|e| CowError::io("resolve legacy snapshot", e))?
        != canonical_root.join(&old.snapshot_id)
    {
        return Err(invalid(
            "legacy snapshot contains a symlink or escaping path",
        ));
    }
    match fs::symlink_metadata(expected.join(".backwrite-snapshot-runtime.json")) {
        Ok(_) => {
            return Err(invalid(
                "snapshot already has runtime metadata; existing seals must not be overwritten",
            ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(CowError::io("inspect legacy runtime descriptor", e)),
    }
    let authorities = home.join("state/legacy-snapshot-authorities.json");
    let (keys_raw, _authority_metadata) = bounded(&authorities, 65536)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = &_authority_metadata;
        // SAFETY: getuid has no preconditions and only reads the process identity.
        let uid = unsafe { libc::getuid() };
        if metadata.mode() & 0o022 != 0 || (metadata.uid() != uid && metadata.uid() != 0) {
            return Err(invalid(
                "snapshot authority registry has an untrusted owner or writable permissions",
            ));
        }
    }
    let keys: bw_trust::KeySet = serde_json::from_slice(&keys_raw)
        .map_err(|e| CowError::json("decode snapshot authorities", e))?;
    let (payload, _) = bounded(payload_path, 16384)?;
    let (signature_raw, _) = bounded(signature_path, 4096)?;
    let signature: bw_trust::DetachedSignature = serde_json::from_slice(&signature_raw)
        .map_err(|e| CowError::json("decode runtime attestation signature", e))?;
    keys.verify(&payload, &signature)
        .map_err(|_| invalid("legacy runtime attestation signature is not authorized"))?;
    let proof: LegacyRuntimeAttestation = serde_json::from_slice(&payload)
        .map_err(|e| CowError::json("decode signed runtime attestation", e))?;
    let now = chrono::Utc::now();
    if proof.purpose != PURPOSE
        || proof.instance != instance
        || proof.snapshot_id != old.snapshot_id
        || proof.original_tree_sha256 != old.tree_sha256
        || proof.engine != old.engine
        || !runtime_token(&proof.version)
        || !runtime_token(&proof.full_version)
        || proof.capture_reference.trim().is_empty()
        || proof.capture_reference.len() > 1024
        || proof.capture_reference.chars().any(char::is_control)
        || proof.issued_at > now + chrono::Duration::minutes(5)
        || proof.expires_at <= now
        || proof.expires_at <= proof.issued_at
    {
        return Err(invalid(
            "runtime attestation does not match the exact legacy capture or its validity window",
        ));
    }
    if proof.capture_reference.contains("://") {
        if let Ok(url) = url::Url::parse(&proof.capture_reference) {
            if !url.username().is_empty() || url.password().is_some() {
                return Err(invalid("capture references must not contain credentials"));
            }
        }
    }
    validate_tree(&expected)?;
    let profile = crate::quiesce::cow_profile_for(old.engine)?;
    if crate::storage::compute_tree_sha256(&expected, profile.volatile_excluded_files)?
        != old.tree_sha256
    {
        return Err(invalid(
            "legacy snapshot bytes do not match the recorded capture hash",
        ));
    }
    let id = format!("snap-{}", uuid::Uuid::new_v4().simple());
    let destination = root.join(&id);
    fs::create_dir(&destination).map_err(|e| CowError::io("reserve new resealed snapshot", e))?;
    let mut owned = NewSnapshot {
        path: destination.clone(),
        committed: false,
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&destination, fs::Permissions::from_mode(0o700))
            .map_err(|e| CowError::io("protect resealed snapshot", e))?;
    }
    // Never hardlink mutable descriptors or provenance back into the original capture.
    crate::storage::clone_directory_cow_with_options(
        cfg.cow.backend,
        &expected,
        &destination,
        profile.volatile_excluded_files,
        &[],
    )?;
    if crate::storage::compute_tree_sha256(&destination, profile.volatile_excluded_files)?
        != old.tree_sha256
        || crate::storage::compute_tree_sha256(&expected, profile.volatile_excluded_files)?
            != old.tree_sha256
    {
        return Err(invalid(
            "legacy capture changed during resealing; original retained",
        ));
    }
    crate::snapshot_runtime::SnapshotRuntime::attested(
        proof.engine,
        proof.version,
        proof.full_version,
    )
    .write(&destination)?;
    crate::operation::write_atomic(
        &destination.join(".backwrite-legacy-runtime-attestation.json"),
        &payload,
    )?;
    crate::operation::write_atomic(
        &destination.join(".backwrite-legacy-runtime-attestation.sig.json"),
        &signature_raw,
    )?;
    let record = SnapshotRecord {
        snapshot_id: id,
        tag,
        instance: instance.into(),
        source_branch: old.source_branch,
        engine: old.engine,
        tree_sha256: crate::storage::compute_tree_sha256(
            &destination,
            profile.volatile_excluded_files,
        )?,
        wal_coordinate: old.wal_coordinate,
        data_dir: destination.display().to_string(),
        created_at: now,
        pinned: true,
        pinned_at: Some(now),
    };
    sync_tree(&destination)?;
    // An SQLite commit error can have an uncertain outcome. Keep the sealed bytes
    // once publication is attempted, rather than deleting a possibly published row's data.
    owned.committed = true;
    store.insert_snapshot(&record)?;
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bw_engine::catalog::EngineKind;
    use ed25519_dalek::{Signer, SigningKey};

    struct Fixture {
        home: tempfile::TempDir,
        store: LineageStore,
        old: SnapshotRecord,
        payload: PathBuf,
        signature: PathBuf,
        key: SigningKey,
    }
    impl Fixture {
        fn new(engine: EngineKind) -> Self {
            let home = tempfile::tempdir().unwrap();
            let store = LineageStore::open(home.path()).unwrap();
            let dir = bw_engine::drivers::InstancePaths::for_instance(home.path(), "app-db")
                .root
                .join("snapshots/snap-legacy");
            fs::create_dir_all(&dir).unwrap();
            let db = rusqlite::Connection::open(dir.join("capture.db")).unwrap();
            db.execute_batch("CREATE TABLE evidence(value TEXT); INSERT INTO evidence VALUES('original capture');").unwrap();
            drop(db);
            let profile = crate::quiesce::cow_profile_for(engine).unwrap();
            let old = SnapshotRecord {
                snapshot_id: "snap-legacy".into(),
                tag: None,
                instance: "app-db".into(),
                source_branch: "main".into(),
                engine,
                tree_sha256: crate::storage::compute_tree_sha256(
                    &dir,
                    profile.volatile_excluded_files,
                )
                .unwrap(),
                wal_coordinate: Some("capture-coordinate".into()),
                data_dir: dir.display().to_string(),
                created_at: chrono::Utc::now() - chrono::Duration::days(10),
                pinned: false,
                pinned_at: None,
            };
            store.insert_snapshot(&old).unwrap();
            // Fixed signing material exists only in this test module.
            let key = SigningKey::from_bytes(&[19; 32]);
            fs::write(home.path().join("state/legacy-snapshot-authorities.json"),
                serde_json::to_vec(&serde_json::json!({"keys":[{
                    "key_id":"capture-test", "ed25519_hex":hex::encode(key.verifying_key().as_bytes())
                }]})).unwrap()).unwrap();
            let mut fixture = Self {
                payload: home.path().join("attestation.json"),
                signature: home.path().join("attestation.sig.json"),
                home,
                store,
                old,
                key,
            };
            fixture.sign(|_| {});
            fixture
        }
        fn sign(&mut self, edit: impl FnOnce(&mut LegacyRuntimeAttestation)) {
            let mut proof = LegacyRuntimeAttestation {
                purpose: PURPOSE.into(),
                instance: self.old.instance.clone(),
                snapshot_id: self.old.snapshot_id.clone(),
                original_tree_sha256: self.old.tree_sha256.clone(),
                engine: self.old.engine,
                version: "3.45".into(),
                full_version: "3.45.1".into(),
                capture_reference: "capture-ledger:original-2026-12-04".into(),
                issued_at: chrono::Utc::now() - chrono::Duration::minutes(1),
                expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            };
            edit(&mut proof);
            let payload = serde_json::to_vec(&proof).unwrap();
            let signature = self.key.sign(&payload);
            fs::write(&self.payload, payload).unwrap();
            fs::write(
                &self.signature,
                serde_json::to_vec(&serde_json::json!({
                    "key_id":"capture-test", "signature_hex":hex::encode(signature.to_bytes())
                }))
                .unwrap(),
            )
            .unwrap();
        }
        fn reseal(&self) -> CowResult<SnapshotRecord> {
            reseal(
                self.home.path(),
                &self.store,
                &BackwriteCowConfig::default(),
                "app-db",
                &self.old.snapshot_id,
                &self.payload,
                &self.signature,
                Some("verified-legacy".into()),
            )
        }
        fn assert_original(&self) {
            assert!(!Path::new(&self.old.data_dir)
                .join(".backwrite-snapshot-runtime.json")
                .exists());
            assert_eq!(
                self.store
                    .get_snapshot("app-db", &self.old.snapshot_id)
                    .unwrap()
                    .unwrap()
                    .tree_sha256,
                self.old.tree_sha256
            );
        }
    }
    #[cfg(unix)]
    #[test]
    fn reseal_rejects_redirected_snapshot_roots() {
        use std::os::unix::fs::symlink;
        for component in ["snapshots", "app-db", "instances"] {
            let f = Fixture::new(EngineKind::Sqlite);
            let path = match component {
                "snapshots" => f.home.path().join("instances/app-db/snapshots"),
                "app-db" => f.home.path().join("instances/app-db"),
                _ => f.home.path().join("instances"),
            };
            let outside = tempfile::tempdir().unwrap();
            let moved = outside.path().join("redirected");
            fs::rename(&path, &moved).unwrap();
            symlink(&moved, &path).unwrap();
            assert!(f
                .reseal()
                .unwrap_err()
                .to_string()
                .contains("snapshot root"));
            assert_eq!(f.store.list_snapshots("app-db").unwrap().len(), 1);
            f.assert_original();
        }
    }
    #[tokio::test]
    async fn resealed_snapshot_is_reusable_without_relabeling_from_current_instance() {
        let f = Fixture::new(EngineKind::Sqlite);
        let paths = bw_engine::drivers::InstancePaths::for_instance(f.home.path(), "app-db");
        let cfg = bw_engine::drivers::InstanceConfig::new(
            "app-db".into(),
            EngineKind::Sqlite,
            "3.55".into(),
            "3.55.0".into(),
            None,
        );
        fs::create_dir_all(&paths.main_data_dir).unwrap();
        bw_engine::supervisor::save_instance_config(&paths, &cfg).unwrap();
        let config_before = fs::read(&paths.config_json).unwrap();
        let new = f.reseal().unwrap();
        let cow = crate::CowManager::open(f.home.path()).unwrap();
        let mut options = crate::CreateBranchOptions::from_main("app-db", "from-legacy");
        options.from_snapshot = Some(new.snapshot_id.clone());
        let branch = cow.create_branch(&options).await.unwrap();
        assert_eq!(branch.version, "3.45");
        assert_eq!(branch.full_version, "3.45.1");
        assert_eq!(branch.base_snapshot_id, Some(new.snapshot_id));
        let db =
            rusqlite::Connection::open(Path::new(&branch.data_dir).join("capture.db")).unwrap();
        assert_eq!(
            db.query_row("SELECT value FROM evidence", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "original capture"
        );
        assert_eq!(fs::read(&paths.config_json).unwrap(), config_before);
        f.assert_original();
    }
    #[test]
    fn signed_reseal_preserves_original_and_real_sqlite_rows() {
        let f = Fixture::new(EngineKind::Sqlite);
        let new = f.reseal().unwrap();
        assert_ne!(new.snapshot_id, f.old.snapshot_id);
        assert_ne!(new.tree_sha256, f.old.tree_sha256);
        let runtime = crate::snapshot_runtime::SnapshotRuntime::read(&new).unwrap();
        assert_eq!(runtime.version, "3.45");
        assert_eq!(runtime.full_version, "3.45.1");
        assert_eq!(new.wal_coordinate, f.old.wal_coordinate);
        let db = rusqlite::Connection::open(Path::new(&new.data_dir).join("capture.db")).unwrap();
        assert_eq!(
            db.query_row("SELECT value FROM evidence", [], |row| row
                .get::<_, String>(0))
                .unwrap(),
            "original capture"
        );
        f.assert_original();
        let profile = crate::quiesce::cow_profile_for(f.old.engine).unwrap();
        assert_eq!(
            crate::storage::compute_tree_sha256(
                Path::new(&f.old.data_dir),
                profile.volatile_excluded_files
            )
            .unwrap(),
            f.old.tree_sha256
        );
        assert!(reseal(
            f.home.path(),
            &f.store,
            &BackwriteCowConfig::default(),
            "app-db",
            &new.snapshot_id,
            &f.payload,
            &f.signature,
            None
        )
        .unwrap_err()
        .to_string()
        .contains("already has runtime"));
        fs::write(
            Path::new(&new.data_dir).join(".backwrite-legacy-runtime-attestation.json"),
            "tampered",
        )
        .unwrap();
        assert!(crate::snapshot_runtime::SnapshotRuntime::read(&new).is_err());
    }
    #[test]
    fn resealing_is_engine_neutral_not_a_vendor_migration() {
        for engine in [
            EngineKind::Postgres,
            EngineKind::Mysql,
            EngineKind::Mariadb,
            EngineKind::Sqlite,
            EngineKind::Duckdb,
            EngineKind::Mongodb,
            EngineKind::Clickhouse,
            EngineKind::Valkey,
        ] {
            let f = Fixture::new(engine);
            let new = f.reseal().unwrap();
            assert_eq!(
                crate::snapshot_runtime::SnapshotRuntime::read(&new)
                    .unwrap()
                    .engine,
                engine
            );
            f.assert_original();
        }
    }
    #[test]
    fn invalid_signed_claims_never_publish() {
        for case in 0..10 {
            let mut f = Fixture::new(EngineKind::Sqlite);
            f.sign(|p| match case {
                0 => p.purpose = "wrong-purpose".into(),
                1 => p.instance = "another-instance".into(),
                2 => p.snapshot_id = "another-snapshot".into(),
                3 => p.original_tree_sha256 = "0".repeat(64),
                4 => p.engine = EngineKind::Postgres,
                5 => p.expires_at = chrono::Utc::now() - chrono::Duration::seconds(1),
                6 => p.issued_at = chrono::Utc::now() + chrono::Duration::hours(1),
                7 => p.full_version = "../untrusted".into(),
                8 => p.capture_reference = "https://user:secret@example.test/capture".into(),
                _ => p.capture_reference.clear(),
            });
            assert!(f.reseal().is_err(), "accepted invalid claim {case}");
            assert_eq!(f.store.list_snapshots("app-db").unwrap().len(), 1);
            f.assert_original();
        }
    }
    #[test]
    fn missing_authority_bad_signature_and_tampering_fail_closed() {
        for case in 0..5 {
            let f = Fixture::new(EngineKind::Sqlite);
            match case {
                0 => fs::remove_file(f.home.path().join("state/legacy-snapshot-authorities.json"))
                    .unwrap(),
                1 => {
                    let mut bytes = fs::read(&f.payload).unwrap();
                    bytes.push(b' ');
                    fs::write(&f.payload, bytes).unwrap();
                }
                2 => fs::write(
                    &f.signature,
                    serde_json::to_vec(
                        &serde_json::json!({"key_id":"unknown", "signature_hex":"00".repeat(64)}),
                    )
                    .unwrap(),
                )
                .unwrap(),
                3 => fs::write(Path::new(&f.old.data_dir).join("capture.db"), "changed").unwrap(),
                _ => fs::write(&f.payload, vec![b'x'; 16385]).unwrap(),
            }
            assert!(f.reseal().is_err(), "accepted untrusted capture {case}");
            assert_eq!(f.store.list_snapshots("app-db").unwrap().len(), 1);
            f.assert_original();
        }
    }
    #[cfg(unix)]
    #[test]
    fn symlinks_and_writable_authorities_are_rejected() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        for case in 0..4 {
            let f = Fixture::new(EngineKind::Sqlite);
            match case {
                0 => fs::set_permissions(
                    f.home.path().join("state/legacy-snapshot-authorities.json"),
                    fs::Permissions::from_mode(0o666),
                )
                .unwrap(),
                1 => {
                    let actual = f.payload.with_extension("actual");
                    fs::rename(&f.payload, &actual).unwrap();
                    symlink(actual, &f.payload).unwrap();
                }
                2 => symlink("capture.db", Path::new(&f.old.data_dir).join("linked.db")).unwrap(),
                _ => {
                    let actual = PathBuf::from(&f.old.data_dir).with_extension("actual");
                    fs::rename(&f.old.data_dir, &actual).unwrap();
                    symlink(actual, &f.old.data_dir).unwrap();
                }
            }
            assert!(f.reseal().is_err());
            assert_eq!(f.store.list_snapshots("app-db").unwrap().len(), 1);
            f.assert_original();
        }
    }
}
