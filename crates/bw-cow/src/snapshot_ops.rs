// SPDX-License-Identifier: Apache-2.0
//! Authenticated callers share snapshot integrity, dependency and path protections.
use crate::{CowError, CowManager, CowResult, SnapshotRecord};
use serde_json::{json, Value};
use std::path::{Component, Path};

fn checked_snapshot(cow: &CowManager, instance: &str, id: &str) -> CowResult<SnapshotRecord> {
    let snapshot =
        cow.store()
            .get_snapshot(instance, id)?
            .ok_or_else(|| CowError::SnapshotNotFound {
                instance: instance.into(),
                snapshot_id: id.into(),
            })?;
    let mut components = Path::new(&snapshot.snapshot_id).components();
    if !matches!(components.next(), Some(Component::Normal(_))) || components.next().is_some() {
        return Err(CowError::InvalidConfig(
            "invalid snapshot storage identity".into(),
        ));
    }
    let root = cow
        .bw_home()
        .join("instances")
        .join(instance)
        .join("snapshots");
    let expected = root.join(&snapshot.snapshot_id);
    if Path::new(&snapshot.data_dir) != expected
        || std::fs::symlink_metadata(&expected)
            .map_err(|e| CowError::io("inspect snapshot directory", e))?
            .file_type()
            .is_symlink()
    {
        return Err(CowError::InvalidConfig(
            "snapshot path is outside its managed storage".into(),
        ));
    }
    let canonical_root =
        std::fs::canonicalize(&root).map_err(|e| CowError::io("resolve snapshots root", e))?;
    let canonical =
        std::fs::canonicalize(expected).map_err(|e| CowError::io("resolve snapshot", e))?;
    if !canonical.starts_with(&canonical_root) || canonical == canonical_root {
        return Err(CowError::InvalidConfig(
            "snapshot escapes its storage root".into(),
        ));
    }
    Ok(snapshot)
}
impl CowManager {
    /// Verify sealed content and runtime identity before permitting restore/clone.
    pub fn verify_snapshot(&self, instance: &str, id: &str) -> CowResult<Value> {
        let _guard = crate::operation::read_lock(self.bw_home(), instance, "snapshot-catalog")?;
        let snap = checked_snapshot(self, instance, id)?;
        let runtime = crate::snapshot_runtime::SnapshotRuntime::read(&snap)?;
        Ok(
            json!({"snapshot_id":snap.snapshot_id,"verified":true,"tree_sha256":snap.tree_sha256,"engine":runtime.engine,"version":runtime.version,"full_version":runtime.full_version,"manifest_present":Path::new(&snap.data_dir).join(".backwrite-snapshot-manifest.json").is_file()}),
        )
    }
    /// A catalog entry reports allocated bytes separately from unknown exclusive CoW delta.
    pub fn snapshot_catalog(&self, instance: &str) -> CowResult<Vec<Value>> {
        let mut result = Vec::new();
        for snapshot in self.list_snapshots(instance)? {
            let mut value = serde_json::to_value(&snapshot)
                .map_err(|e| CowError::json("encode snapshot", e))?;
            value["provenance"] = self
                .store()
                .snapshot_annotations(instance, &snapshot.snapshot_id)?;
            match crate::storage::disk_usage_bytes(Path::new(&snapshot.data_dir)) {
                Ok(usage) => value["disk_usage"] = json!(usage),
                Err(error) => value["storage_error"] = json!(error.to_string()),
            }
            value["dependent_branches"] = json!(self
                .store()
                .list_branches(instance)?
                .into_iter()
                .filter(|b| b.base_snapshot_id.as_deref() == Some(&snapshot.snapshot_id))
                .map(|b| b.name)
                .collect::<Vec<_>>());
            result.push(value);
        }
        Ok(result)
    }
    /// Inspect persisted metadata and measured storage without claiming fresh verification.
    pub fn inspect_snapshot(&self, instance: &str, id: &str) -> CowResult<Value> {
        let _guard = crate::operation::read_lock(self.bw_home(), instance, "snapshot-catalog")?;
        let record =
            self.store()
                .get_snapshot(instance, id)?
                .ok_or_else(|| CowError::SnapshotNotFound {
                    instance: instance.into(),
                    snapshot_id: id.into(),
                })?;
        self.snapshot_catalog(instance)?
            .into_iter()
            .find(|snapshot| {
                snapshot.get("snapshot_id").and_then(Value::as_str)
                    == Some(record.snapshot_id.as_str())
            })
            .ok_or_else(|| CowError::SnapshotNotFound {
                instance: instance.into(),
                snapshot_id: id.into(),
            })
    }

    /// Delete only an unpinned snapshot with no mounted child, serializing against clone/pin.
    pub fn delete_snapshot(&self, instance: &str, id: &str) -> CowResult<Value> {
        let _guard = crate::operation::lock(self.bw_home(), instance, "snapshot-catalog")?;
        let snapshot = checked_snapshot(self, instance, id)?;
        if snapshot.pinned {
            return Err(CowError::InvalidConfig(
                "unpin the snapshot explicitly before deletion".into(),
            ));
        }
        if self
            .store()
            .list_branches(instance)?
            .iter()
            .any(|b| b.base_snapshot_id.as_deref() == Some(&snapshot.snapshot_id))
        {
            return Err(CowError::InvalidConfig(
                "snapshot is referenced by a child branch".into(),
            ));
        }
        let usage = crate::storage::disk_usage_bytes(Path::new(&snapshot.data_dir))?;
        let path = Path::new(&snapshot.data_dir);
        let tomb = path.with_file_name(format!(".deleting-{}", snapshot.snapshot_id));
        if tomb.exists() {
            return Err(CowError::InvalidConfig(
                "snapshot deletion requires recovery of an earlier tombstone".into(),
            ));
        }
        std::fs::rename(path, &tomb).map_err(|e| CowError::io("stage snapshot deletion", e))?;
        let deletion = self
            .store()
            .delete_snapshot(&snapshot.snapshot_id)
            .and_then(|()| {
                if self
                    .store()
                    .get_snapshot(instance, &snapshot.snapshot_id)?
                    .is_some()
                {
                    Err(CowError::InvalidConfig(
                        "snapshot became protected during deletion".into(),
                    ))
                } else {
                    Ok(())
                }
            });
        if let Err(error) = deletion {
            std::fs::rename(&tomb, path)
                .map_err(|e| CowError::io("recover snapshot deletion", e))?;
            return Err(error);
        }
        std::fs::remove_dir_all(&tomb).map_err(|e| {
            CowError::io("remove snapshot data; staged deletion requires cleanup", e)
        })?;
        Ok(
            json!({"deleted":true,"snapshot_id":snapshot.snapshot_id,"logical_bytes_removed":usage.apparent_bytes,"allocated_bytes_removed":usage.allocated_bytes,"exclusive_bytes_reclaimed":Value::Null}),
        )
    }
    /// Hash-backed filesystem comparison between two immutable snapshots or a live branch.
    pub fn compare_snapshots(
        &self,
        instance: &str,
        id: &str,
        against: &str,
        against_snapshot: bool,
    ) -> CowResult<Value> {
        let _guard = crate::operation::read_lock(self.bw_home(), instance, "snapshot-catalog")?;
        let left = checked_snapshot(self, instance, id)?;
        crate::snapshot_runtime::SnapshotRuntime::read(&left)?;
        let right = if against_snapshot {
            let s = checked_snapshot(self, instance, against)?;
            crate::snapshot_runtime::SnapshotRuntime::read(&s)?;
            if s.engine != left.engine {
                return Err(CowError::InvalidConfig(
                    "snapshot engines do not match".into(),
                ));
            }
            s.data_dir
        } else {
            let b = self.store().get_branch(instance, against)?.ok_or_else(|| {
                CowError::BranchNotFound {
                    instance: instance.into(),
                    branch: against.into(),
                }
            })?;
            if b.engine != left.engine {
                return Err(CowError::InvalidConfig(
                    "snapshot and branch engines do not match".into(),
                ));
            }
            b.data_dir
        };
        let mut diff =
            crate::storage::diff_directories(Path::new(&left.data_dir), Path::new(&right), &[])?;
        for paths in [&mut diff.added, &mut diff.removed, &mut diff.modified] {
            paths.retain(|p| p != ".backwrite-snapshot-manifest.json");
        }
        let schema = if left.engine == bw_engine::catalog::EngineKind::Sqlite {
            let a = sqlite_schema(Path::new(&left.data_dir), true)?;
            let b = sqlite_schema(Path::new(&right), against_snapshot)?;
            let names = a
                .keys()
                .chain(b.keys())
                .cloned()
                .collect::<std::collections::BTreeSet<_>>();
            let tables=names.into_iter().map(|name|{
                let before=a.get(&name);let after=b.get(&name);
                json!({"table":name,"change":match(before,after){(None,Some(_))=>"added",(Some(_),None)=>"removed",(Some(a),Some(b)) if a["ddl"]!=b["ddl"]=>"modified",_=>"unchanged"},"before":before,"after":after})
            }).collect::<Vec<_>>();
            json!({"tables":tables,"source":"read-only SQLite schema and row counts"})
        } else {
            Value::Null
        };
        Ok(
            json!({"source":left.snapshot_id,"against":against,"file_diff":diff,"schema_diff":schema,"lock_risk":"not measured"}),
        )
    }
}

fn sqlite_schema(
    directory: &Path,
    immutable: bool,
) -> CowResult<std::collections::BTreeMap<String, Value>> {
    let path = directory.join("main.sqlite");
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI;
    let name = if immutable {
        let mut url = url::Url::from_file_path(&path)
            .map_err(|_| CowError::InvalidConfig("invalid SQLite snapshot path".into()))?;
        url.query_pairs_mut().append_pair("immutable", "1");
        url.to_string()
    } else {
        path.to_string_lossy().into_owned()
    };
    let connection = rusqlite::Connection::open_with_flags(name, flags)
        .map_err(|e| CowError::metadata("open snapshot schema read-only", e))?;
    connection
        .execute_batch("BEGIN")
        .map_err(|e| CowError::metadata("begin schema inspection", e))?;
    let mut statement=connection.prepare("SELECT name,sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").map_err(|e|CowError::metadata("inspect snapshot tables",e))?;
    let tables = statement
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .map_err(|e| CowError::metadata("read snapshot tables", e))?;
    let mut out = std::collections::BTreeMap::new();
    for row in tables {
        let (name, ddl) = row.map_err(|e| CowError::metadata("decode snapshot table", e))?;
        let identifier = format!("\"{}\"", name.replace('"', "\"\""));
        let count: i64 = connection
            .query_row(&format!("SELECT COUNT(*) FROM {identifier}"), [], |r| {
                r.get(0)
            })
            .map_err(|e| CowError::metadata("count snapshot rows", e))?;
        out.insert(name, json!({"ddl":ddl,"rows":count}));
    }
    Ok(out)
}

pub(crate) fn write_manifest(
    directory: &Path,
    engine: bw_engine::catalog::EngineKind,
    coordinate: Option<&str>,
) -> CowResult<()> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let excluded = crate::quiesce::cow_profile_for(engine)?.volatile_excluded_files;
    let mut files = Vec::new();
    for entry in walkdir::WalkDir::new(directory).follow_links(false) {
        let entry = entry.map_err(|e| {
            CowError::InvalidConfig(format!("inspect snapshot manifest files: {e}"))
        })?;
        if !entry.file_type().is_file() {
            continue;
        }
        let relative = entry
            .path()
            .strip_prefix(directory)
            .map_err(|e| CowError::InvalidConfig(e.to_string()))?;
        let name = relative.to_string_lossy().replace('\\', "/");
        if name == ".backwrite-snapshot-manifest.json"
            || excluded
                .iter()
                .any(|p| entry.file_name().to_string_lossy() == *p)
        {
            continue;
        }
        let mut file = std::fs::File::open(entry.path())
            .map_err(|e| CowError::io("open snapshot manifest file", e))?;
        let mut hasher = Sha256::new();
        let mut buffer = [0u8; 65536];
        let mut size = 0u64;
        loop {
            let n = file
                .read(&mut buffer)
                .map_err(|e| CowError::io("hash snapshot manifest file", e))?;
            if n == 0 {
                break;
            }
            hasher.update(&buffer[..n]);
            size += n as u64;
        }
        files.push(json!({"path":name,"size":size,"sha256":hex::encode(hasher.finalize())}));
    }
    files.sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));
    let manifest =
        json!({"format_version":1,"engine":engine,"wal_coordinate":coordinate,"files":files});
    crate::operation::write_atomic(
        &directory.join(".backwrite-snapshot-manifest.json"),
        &serde_json::to_vec_pretty(&manifest)
            .map_err(|e| CowError::json("encode snapshot manifest", e))?,
    )
}
