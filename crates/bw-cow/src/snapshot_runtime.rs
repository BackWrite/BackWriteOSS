// SPDX-License-Identifier: Apache-2.0
//! Runtime identity sealed into a snapshot's content hash.
use crate::lineage::{BranchRecord, SnapshotRecord};
use crate::{CowError, CowResult};
use bw_engine::catalog::EngineKind;
use serde::{Deserialize, Serialize};
use std::path::Path;

const FILE: &str = ".backwrite-snapshot-runtime.json";
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SnapshotRuntime {
    format_version: u32,
    pub engine: EngineKind,
    pub version: String,
    pub full_version: String,
}
impl SnapshotRuntime {
    pub(crate) fn attested(engine: EngineKind, version: String, full_version: String) -> Self {
        Self {
            format_version: 1,
            engine,
            version,
            full_version,
        }
    }

    pub fn from_branch(branch: &BranchRecord) -> Self {
        Self {
            format_version: 1,
            engine: branch.engine,
            version: branch.version.clone(),
            full_version: branch.full_version.clone(),
        }
    }
    pub fn write(&self, dir: &Path) -> CowResult<()> {
        let bytes =
            serde_json::to_vec(self).map_err(|e| CowError::json("encode snapshot runtime", e))?;
        crate::operation::write_atomic(&dir.join(FILE), &bytes)?;
        Ok(())
    }
    pub fn read(snapshot: &SnapshotRecord) -> CowResult<Self> {
        let dir = Path::new(&snapshot.data_dir);
        let profile = crate::quiesce::cow_profile_for(snapshot.engine)?;
        let hash = crate::storage::compute_tree_sha256(dir, profile.volatile_excluded_files)?;
        if hash != snapshot.tree_sha256 {
            return Err(CowError::InvalidConfig(
                "snapshot content hash does not match its sealed record".into(),
            ));
        }
        let file=std::fs::File::open(dir.join(FILE))
            .map_err(|e|CowError::io("snapshot requires captured runtime metadata; verify and reseal legacy snapshots before reuse",e))?;
        use std::io::Read;
        let mut bytes = Vec::new();
        file.take(16385)
            .read_to_end(&mut bytes)
            .map_err(|e| CowError::io("read snapshot runtime", e))?;
        if bytes.len() > 16384 {
            return Err(CowError::InvalidConfig(
                "snapshot runtime descriptor is oversized".into(),
            ));
        }
        let runtime: Self = serde_json::from_slice(&bytes)
            .map_err(|e| CowError::json("decode snapshot runtime", e))?;
        if runtime.format_version != 1
            || runtime.engine != snapshot.engine
            || runtime.version.is_empty()
            || runtime.full_version.is_empty()
        {
            return Err(CowError::InvalidConfig(
                "snapshot runtime identity is invalid".into(),
            ));
        }
        Ok(runtime)
    }
}
