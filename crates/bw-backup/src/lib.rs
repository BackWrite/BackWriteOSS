// SPDX-License-Identifier: Apache-2.0

//! Full and incremental backups.
//!
//! A backup is one zstd-compressed tar with a `manifest.json` entry followed by
//! data files. Every file carries its SHA-256 and size in the manifest, so
//! [`verify`] checks the archive without trusting the file system. Incremental
//! backups store changed and new files, plus the deleted paths of the base.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Manifest entry name inside the archive.
pub const MANIFEST: &str = "backup-manifest.json";
static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Backup kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupKind {
    /// Every file of the source tree.
    Full,
    /// Files changed since a base backup.
    Incremental,
}

/// One archived file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    /// Path relative to the source root.
    pub path: String,
    /// Size in bytes.
    pub size: u64,
    /// Lowercase hex SHA-256.
    pub sha256: String,
    /// Original Unix permission bits, absent in legacy archives.
    #[serde(default)]
    pub mode: Option<u32>,
}

/// Backup manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    /// Backup identifier (`bk-<timestamp>`).
    pub id: String,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// Full or incremental.
    pub kind: BackupKind,
    /// Base backup id for an incremental backup.
    pub base: Option<String>,
    /// Archived files.
    pub files: Vec<FileEntry>,
    /// Paths deleted since the base backup.
    #[serde(default)]
    pub deleted: Vec<String>,
    /// Original source-root permissions, absent in legacy archives.
    #[serde(default)]
    pub root_mode: Option<u32>,
    /// All source directories, including empty engine-required directories.
    #[serde(default)]
    pub directories: BTreeMap<String, u32>,
    /// Relative symbolic links whose resolved targets stay inside the backup root.
    #[serde(default)]
    pub symlinks: BTreeMap<String, String>,
    /// Complete resulting file state for incremental-to-incremental comparisons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_files: Option<Vec<FileEntry>>,
}

/// Backup error.
#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    /// I/O failure.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// Archive or manifest failure.
    #[error("archive: {0}")]
    Archive(String),
    /// Manifest or entry mismatch.
    #[error("verify: {0}")]
    Verify(String),
    /// JSON failure.
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

/// Creates a full backup of `source` at `destination`.
///
/// # Errors
/// Returns [`BackupError`] when a file cannot be read or the archive cannot be
/// written.
pub fn create_full(source: &Path, destination: &Path) -> Result<Manifest, BackupError> {
    create(source, destination, None)
}

/// Creates an incremental backup against `base_manifest`.
///
/// # Errors
/// Returns [`BackupError`] for the same reasons as [`create_full`].
pub fn create_incremental(
    source: &Path,
    destination: &Path,
    base_manifest: &Manifest,
) -> Result<Manifest, BackupError> {
    create(source, destination, Some(base_manifest))
}

fn create(
    source: &Path,
    destination: &Path,
    base: Option<&Manifest>,
) -> Result<Manifest, BackupError> {
    let id = format!(
        "bk-{}-{}-{}",
        Utc::now().format("%Y%m%dT%H%M%S%.9fZ"),
        std::process::id(),
        SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    if base.is_some_and(|manifest| {
        manifest.kind == BackupKind::Incremental && manifest.state_files.is_none()
    }) {
        return Err(BackupError::Verify(
            "legacy incremental lacks complete source state; use its full base or rebaseline"
                .into(),
        ));
    }
    let base_files = base
        .map(|manifest| manifest.state_files.as_deref().unwrap_or(&manifest.files))
        .unwrap_or(&[]);
    let base_paths: BTreeMap<String, &FileEntry> =
        base_files.iter().map(|f| (f.path.clone(), f)).collect();
    let mut state_files = Vec::new();
    let mut files = Vec::new();
    let mut directories = BTreeMap::new();
    let mut symlinks = BTreeMap::new();
    let source_root = fs::canonicalize(source)?;
    for entry in WalkDir::new(source).follow_links(false) {
        let entry = entry.map_err(|e| BackupError::Archive(e.to_string()))?;
        if entry.file_type().is_symlink() {
            let target = fs::canonicalize(entry.path())?;
            let target = target.strip_prefix(&source_root).map_err(|_| BackupError::Archive("linked database data escapes the backup root; explicit external-volume backup is required".into()))?;
            let relative = entry
                .path()
                .strip_prefix(source)
                .map_err(|e| BackupError::Archive(e.to_string()))?;
            let depth = relative.parent().map_or(0, |p| p.components().count());
            let rebound = format!(
                "{}{}",
                "../".repeat(depth),
                target.to_string_lossy().replace('\\', "/")
            );
            let rebound = if rebound.is_empty() {
                ".".to_string()
            } else {
                rebound
            };
            symlinks.insert(relative.to_string_lossy().replace('\\', "/"), rebound);
            continue;
        }
        if entry.file_type().is_dir() {
            let relative = entry
                .path()
                .strip_prefix(source)
                .map_err(|e| BackupError::Archive(e.to_string()))?;
            if !relative.as_os_str().is_empty() {
                directories.insert(
                    relative.to_string_lossy().replace('\\', "/"),
                    file_mode(
                        &entry
                            .metadata()
                            .map_err(|e| BackupError::Archive(e.to_string()))?,
                    ),
                );
            }
            continue;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let relative = entry
            .path()
            .strip_prefix(source)
            .map_err(|e| BackupError::Archive(e.to_string()))?
            .to_string_lossy()
            .replace('\\', "/");
        if relative == MANIFEST {
            continue;
        }
        let metadata = entry
            .metadata()
            .map_err(|e| BackupError::Archive(e.to_string()))?;
        let current = FileEntry {
            path: relative.clone(),
            size: metadata.len(),
            sha256: hash_file(entry.path())?,
            mode: Some(file_mode(&metadata)),
        };
        state_files.push(current.clone());
        if base_paths.get(&relative).is_some_and(|existing| {
            existing.size == current.size
                && existing.sha256 == current.sha256
                && existing.mode.is_none_or(|mode| Some(mode) == current.mode)
        }) {
            continue;
        }
        files.push(current);
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    let mut deleted = Vec::new();
    if base.is_some() {
        let current: std::collections::BTreeSet<&str> =
            files.iter().map(|f| f.path.as_str()).collect();
        for existing in base_files {
            if !current.contains(existing.path.as_str()) && !source.join(&existing.path).exists() {
                deleted.push(existing.path.clone());
            }
        }
    }
    let manifest = Manifest {
        id,
        created_at: Utc::now(),
        kind: if base.is_some() {
            BackupKind::Incremental
        } else {
            BackupKind::Full
        },
        base: base.map(|b| b.id.clone()),
        files,
        deleted,
        root_mode: Some(file_mode(&fs::metadata(source)?)),
        directories,
        symlinks,
        state_files: base.map(|_| state_files),
    };
    write_archive(source, destination, &manifest)?;
    Ok(manifest)
}

fn write_archive(
    source: &Path,
    destination: &Path,
    manifest: &Manifest,
) -> Result<(), BackupError> {
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }
    let temporary = destination.with_file_name(format!(
        ".bw-backup-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(&temporary)?;
    let _pending = PendingArchive(temporary.clone());
    let encoder = zstd::Encoder::new(file, 10)?;
    let mut builder = tar::Builder::new(encoder);
    let json = serde_json::to_vec_pretty(manifest)?;
    let mut header = tar::Header::new_gnu();
    header.set_size(json.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    builder.append_data(&mut header, MANIFEST, json.as_slice())?;
    for entry in &manifest.files {
        let path = source.join(&entry.path);
        let data = fs::read(&path)?;
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(entry.mode.unwrap_or(0o600) & 0o777);
        header.set_mtime(
            fs::metadata(&path)?
                .modified()
                .ok()
                .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0),
        );
        header.set_cksum();
        builder.append_data(&mut header, &entry.path, data.as_slice())?;
    }
    let encoder = builder.into_inner()?;
    let file = encoder.finish()?;
    file.sync_all()?;
    drop(file);
    // Both paths share a parent/filesystem. Link publication is atomic and
    // refuses to overwrite an existing verified backup under the same name.
    fs::hard_link(&temporary, destination)?;
    #[cfg(unix)]
    if let Some(parent) = destination.parent() {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

/// Reads the manifest from an archive.
///
/// # Errors
/// Returns [`BackupError`] when the archive is unreadable.
pub fn read_manifest(archive: &Path) -> Result<Manifest, BackupError> {
    let file = File::open(archive)?;
    let decoder = zstd::Decoder::new(file)?;
    let mut tar = tar::Archive::new(decoder);
    for entry in tar.entries()? {
        let mut entry = entry?;
        if entry.path()?.to_string_lossy() == MANIFEST {
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes)?;
            return Ok(serde_json::from_slice(&bytes)?);
        }
    }
    Err(BackupError::Archive("missing manifest".into()))
}

/// Verifies every archived file against the manifest.
///
/// # Errors
/// Returns [`BackupError::Verify`] with the first mismatch.
pub fn verify(archive: &Path) -> Result<Manifest, BackupError> {
    let manifest = read_manifest(archive)?;
    for path in manifest
        .files
        .iter()
        .map(|f| &f.path)
        .chain(manifest.deleted.iter())
        .chain(manifest.directories.keys())
        .chain(manifest.state_files.iter().flatten().map(|f| &f.path))
    {
        safe_relative(path)?;
    }
    for (path, target) in &manifest.symlinks {
        validate_link(path, target)?;
        if manifest.files.iter().any(|f| f.path == *path) || manifest.directories.contains_key(path)
        {
            return Err(BackupError::Verify(
                "symbolic link duplicates another archive path".into(),
            ));
        }
    }
    let mut paths = std::collections::BTreeSet::new();
    if manifest.files.iter().any(|f| !paths.insert(&f.path)) {
        return Err(BackupError::Verify("duplicate manifest file".into()));
    }
    let mut seen_paths = std::collections::BTreeSet::new();
    let file = File::open(archive)?;
    let decoder = zstd::Decoder::new(file)?;
    let mut tar = tar::Archive::new(decoder);
    let mut seen = 0usize;
    for entry in tar.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.to_string_lossy().replace('\\', "/");
        if path == MANIFEST {
            continue;
        }
        safe_relative(&path)?;
        if !entry.header().entry_type().is_file() || !seen_paths.insert(path.clone()) {
            return Err(BackupError::Verify(
                "non-file or duplicate archive entry".into(),
            ));
        }
        let expected = manifest
            .files
            .iter()
            .find(|f| f.path == path)
            .ok_or_else(|| BackupError::Verify(format!("unexpected entry {path}")))?;
        if let Some(mode) = expected.mode {
            if entry.header().mode()? & 0o777 != mode & 0o777 {
                return Err(BackupError::Verify(format!(
                    "{path}: permission metadata mismatch"
                )));
            }
        }
        let mut digest = Sha256::new();
        let mut buffer = [0u8; 64 * 1024];
        let mut size = 0u64;
        loop {
            let read = entry.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            digest.update(&buffer[..read]);
            size += read as u64;
        }
        if size != expected.size {
            return Err(BackupError::Verify(format!(
                "{path}: size {size} != {}",
                expected.size
            )));
        }
        let actual = hex(&digest.finalize());
        if actual != expected.sha256 {
            return Err(BackupError::Verify(format!("{path}: sha256 mismatch")));
        }
        seen += 1;
    }
    if seen != manifest.files.len() {
        return Err(BackupError::Verify(format!(
            "archive holds {seen} files, manifest lists {}",
            manifest.files.len()
        )));
    }
    Ok(manifest)
}

/// Restores an archive into `destination` after verification.
///
/// # Errors
/// Returns [`BackupError`] when verification or extraction fails.
pub fn restore(archive: &Path, destination: &Path) -> Result<Manifest, BackupError> {
    let manifest = verify(archive)?;
    private_directory(destination)?;
    for directory in manifest.directories.keys() {
        safe_restore_path(destination, directory)?;
        private_directory(&destination.join(directory))?;
    }
    let file = File::open(archive)?;
    let decoder = zstd::Decoder::new(file)?;
    let mut tar = tar::Archive::new(decoder);
    for entry in tar.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.to_string_lossy().replace('\\', "/");
        if path == MANIFEST {
            continue;
        }
        safe_relative(&path)?;
        safe_restore_path(destination, &path)?;
        let target = destination.join(&path);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        // Replace the destination inode atomically; never truncate a pre-existing
        // hard link that could also name a file outside the restore directory.
        let temporary = target
            .parent()
            .ok_or_else(|| BackupError::Verify("missing restore parent".into()))?
            .join(format!(
                ".bw-restore-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
        let mut out = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        let result = (|| -> Result<(), BackupError> {
            std::io::copy(&mut entry, &mut out)?;
            out.flush()?;
            out.sync_all()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = entry.header().mode().unwrap_or(0o600) & 0o777;
                fs::set_permissions(&temporary, fs::Permissions::from_mode(mode))?;
            }
            Ok(())
        })();
        drop(out);
        if let Err(error) = result {
            let _ = fs::remove_file(&temporary);
            return Err(error);
        }
        if let Err(error) = fs::rename(&temporary, &target) {
            let _ = fs::remove_file(&temporary);
            return Err(error.into());
        }
    }
    for path in &manifest.deleted {
        safe_restore_path(destination, path)?;
        let target = destination.join(path);
        if target.exists() {
            fs::remove_file(target)?;
        }
    }
    for (path, target) in &manifest.symlinks {
        validate_link(path, target)?;
        if let Some(parent) = Path::new(path)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
        {
            safe_restore_path(destination, &parent.to_string_lossy())?;
        }
        let link = destination.join(path);
        match fs::symlink_metadata(&link) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
                fs::remove_dir(&link)?
            }
            Ok(_) => fs::remove_file(&link)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, &link)?;
        #[cfg(not(unix))]
        return Err(BackupError::Verify(
            "symbolic-link restoration requires a supported Unix filesystem".into(),
        ));
    }
    let restored_root = fs::canonicalize(destination)?;
    for path in manifest.symlinks.keys() {
        if !fs::canonicalize(destination.join(path))?.starts_with(&restored_root) {
            fs::remove_file(destination.join(path))?;
            return Err(BackupError::Verify(
                "restored symbolic link escapes destination".into(),
            ));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for (directory, mode) in manifest.directories.iter().rev() {
            fs::set_permissions(
                destination.join(directory),
                fs::Permissions::from_mode(mode & 0o777),
            )?;
        }
        fs::set_permissions(
            destination,
            fs::Permissions::from_mode(manifest.root_mode.unwrap_or(0o700) & 0o777),
        )?;
    }
    Ok(manifest)
}

/// Restores a base archive followed by incremental archives, in order.
///
/// # Errors
/// Returns [`BackupError`] when an archive fails verification or extraction.
pub fn restore_chain(archives: &[PathBuf], destination: &Path) -> Result<Manifest, BackupError> {
    if archives.is_empty() {
        return Err(BackupError::Verify("no archives given".into()));
    }
    fs::create_dir_all(destination)?;
    let mut last: Option<Manifest> = None;
    // Validate the complete chain before writing any restored files.
    for archive in archives {
        let next = verify(archive)?;
        match last.as_ref() {
            None if next.kind != BackupKind::Full || next.base.is_some() => {
                return Err(BackupError::Verify(
                    "restore chain must start with a full backup".into(),
                ))
            }
            Some(previous)
                if next.kind != BackupKind::Incremental
                    || next.base.as_deref() != Some(previous.id.as_str()) =>
            {
                return Err(BackupError::Verify(
                    "incremental backup base does not match preceding archive".into(),
                ))
            }
            _ => (),
        }
        last = Some(next);
    }
    for archive in archives {
        last = Some(restore(archive, destination)?);
    }
    last.ok_or_else(|| BackupError::Verify("restore chain cannot be empty".into()))
}

struct PendingArchive(PathBuf);
impl Drop for PendingArchive {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn file_mode(metadata: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o777
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        0o700
    }
}

fn safe_relative(path: &str) -> Result<(), BackupError> {
    if path.is_empty()
        || path.contains('\\')
        || path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        || !Path::new(path)
            .components()
            .all(|p| matches!(p, std::path::Component::Normal(_)))
    {
        return Err(BackupError::Verify(format!("unsafe archive path {path}")));
    }
    Ok(())
}

fn validate_link(path: &str, target: &str) -> Result<(), BackupError> {
    safe_relative(path)?;
    let mut resolved = Path::new(path)
        .parent()
        .unwrap_or(Path::new(""))
        .to_path_buf();
    for part in Path::new(target).components() {
        match part {
            std::path::Component::Normal(value) => resolved.push(value),
            std::path::Component::CurDir => (),
            std::path::Component::ParentDir if resolved.pop() => (),
            _ => {
                return Err(BackupError::Verify(
                    "symbolic link escapes the archive root".into(),
                ))
            }
        }
    }
    Ok(())
}

fn safe_restore_path(root: &Path, relative: &str) -> Result<(), BackupError> {
    safe_relative(relative)?;
    let mut target = root.to_path_buf();
    for component in Path::new(relative).components() {
        target.push(component);
        match fs::symlink_metadata(&target) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(BackupError::Verify(
                    "restore path contains a symlink".into(),
                ))
            }
            Ok(_) => (),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn private_directory(path: &Path) -> Result<(), BackupError> {
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(BackupError::Verify(
                "restore destination is not a plain directory".into(),
            ));
        }
    }
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn hash_file(path: &Path) -> Result<String, BackupError> {
    let mut file = File::open(path)?;
    let mut digest = Sha256::new();
    std::io::copy(&mut file, &mut digest)?;
    Ok(hex(&digest.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Path helper for a backup file in `directory`.
#[must_use]
pub fn archive_path(directory: &Path, id: &str) -> PathBuf {
    directory.join(format!("{id}.tar.zst"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_backup_round_trips_and_detects_tampering() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let source = tmp.path().join("src");
        fs::create_dir_all(source.join("nested")).expect("dir");
        fs::write(source.join("a.txt"), b"alpha").expect("a");
        fs::write(source.join("nested/b.txt"), b"beta").expect("b");
        fs::create_dir_all(source.join("empty-engine-directory")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&source, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let archive = tmp.path().join("full.tar.zst");
        let manifest = create_full(&source, &archive).expect("backup");
        assert_eq!(manifest.files.len(), 2);
        verify(&archive).expect("verify");
        let restored = tmp.path().join("restored");
        restore(&archive, &restored).expect("restore");
        assert!(restored.join("empty-engine-directory").is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&restored).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        assert_eq!(fs::read(restored.join("a.txt")).expect("read"), b"alpha");
        let data = fs::read(&archive).expect("archive");
        fs::write(tmp.path().join("broken.tar.zst"), &data[..data.len() / 2]).expect("broken");
        assert!(verify(&tmp.path().join("broken.tar.zst")).is_err());
    }

    #[test]
    fn incremental_skips_unchanged_files() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let source = tmp.path().join("src");
        fs::create_dir_all(&source).expect("dir");
        fs::write(source.join("a.txt"), b"alpha").expect("a");
        fs::write(source.join("b.txt"), b"beta").expect("b");
        let full = tmp.path().join("full.tar.zst");
        let base = create_full(&source, &full).expect("full");
        fs::write(source.join("b.txt"), b"beta-2").expect("b2");
        fs::write(source.join("c.txt"), b"gamma").expect("c");
        let inc = tmp.path().join("inc.tar.zst");
        let manifest = create_incremental(&source, &inc, &base).expect("incremental");
        assert_eq!(manifest.base.as_deref(), Some(base.id.as_str()));
        assert_eq!(manifest.files.len(), 2);
        assert!(verify(&inc).is_ok());
    }
}

#[cfg(test)]
mod restore_boundary_tests {
    use super::*;
    #[test]
    fn archive_paths_and_existing_symlink_destinations_fail_closed() {
        for path in [
            "/outside",
            "../outside",
            "a/../outside",
            "a//b",
            "a/./b",
            "",
            "a\\b",
        ] {
            assert!(safe_relative(path).is_err(), "{path}");
        }
        assert!(safe_relative("data/table.1").is_ok());
        assert!(validate_link("data/default/items", "../../store/abc/table").is_ok());
        assert!(validate_link("data/items", "../../outside").is_err());
        #[cfg(unix)]
        {
            let work = tempfile::tempdir().unwrap();
            let outside = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(outside.path(), work.path().join("linked")).unwrap();
            assert!(safe_restore_path(work.path(), "linked/data").is_err());
            assert!(private_directory(&work.path().join("linked")).is_err());
            fs::create_dir_all(work.path().join("source/store/table")).unwrap();
            fs::create_dir_all(work.path().join("source/data/default")).unwrap();
            fs::write(
                work.path().join("source/store/table/part"),
                b"real-table-part",
            )
            .unwrap();
            std::os::unix::fs::symlink(
                "../../store/table",
                work.path().join("source/data/default/items"),
            )
            .unwrap();
            let archive = work.path().join("links.tar.zst");
            create_full(&work.path().join("source"), &archive).unwrap();
            restore(&archive, &work.path().join("restored")).unwrap();
            assert_eq!(
                fs::read(work.path().join("restored/data/default/items/part")).unwrap(),
                b"real-table-part"
            );
        }
    }
}
