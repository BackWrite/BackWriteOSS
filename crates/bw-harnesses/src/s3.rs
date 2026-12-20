// SPDX-License-Identifier: Apache-2.0

//! Lightweight local S3-compatible object storage stub for branch tests (zero MinIO daemon required).

use crate::error::{HarnessError, HarnessResult};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Metadata for a stored S3 stub object.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct S3ObjectMeta {
    /// Bucket name.
    pub bucket: String,
    /// Object key.
    pub key: String,
    /// Size in bytes.
    pub size_bytes: u64,
    /// Hex SHA-256 ETag.
    pub etag_sha256: String,
    /// UTC modification time.
    pub updated_at: DateTime<Utc>,
}

/// Filesystem-backed local S3 test stub rooted at `<bw_home>/harnesses/s3/`.
#[derive(Debug, Clone)]
pub struct LocalS3Stub {
    root: PathBuf,
}

impl LocalS3Stub {
    /// Opens or creates `<bw_home>/harnesses/s3/` with `0o700` permissions.
    ///
    /// # Errors
    /// Returns [`HarnessError::Io`] on filesystem failure.
    pub fn open(bw_home: &Path) -> HarnessResult<Self> {
        let root = bw_home.join("harnesses").join("s3");
        std::fs::create_dir_all(&root)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self { root })
    }

    /// Writes an object into `(bucket, key)` and returns its SHA-256 ETag metadata.
    ///
    /// # Errors
    /// Returns [`HarnessError::InvalidInput`] on unsafe bucket/key traversal, or [`HarnessError::Io`].
    pub fn put_object(&self, bucket: &str, key: &str, data: &[u8]) -> HarnessResult<S3ObjectMeta> {
        let path = self.resolve_object_path(bucket, key)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, data)?;
        let digest = hex::encode(Sha256::digest(data));
        Ok(S3ObjectMeta {
            bucket: bucket.to_string(),
            key: key.to_string(),
            size_bytes: u64::try_from(data.len()).unwrap_or(0),
            etag_sha256: digest,
            updated_at: Utc::now(),
        })
    }

    /// Reads an object from `(bucket, key)`.
    ///
    /// # Errors
    /// Returns [`HarnessError::NotFound`] if the object does not exist.
    pub fn get_object(&self, bucket: &str, key: &str) -> HarnessResult<Vec<u8>> {
        let path = self.resolve_object_path(bucket, key)?;
        if !path.is_file() {
            return Err(HarnessError::NotFound(format!("s3://{bucket}/{key}")));
        }
        Ok(std::fs::read(&path)?)
    }

    /// Deletes an object from `(bucket, key)`.
    ///
    /// # Errors
    /// Returns [`HarnessError::NotFound`] if missing.
    pub fn delete_object(&self, bucket: &str, key: &str) -> HarnessResult<()> {
        let path = self.resolve_object_path(bucket, key)?;
        if !path.is_file() {
            return Err(HarnessError::NotFound(format!("s3://{bucket}/{key}")));
        }
        std::fs::remove_file(&path)?;
        Ok(())
    }

    /// Lists all objects in `bucket` (optionally matching `prefix`).
    ///
    /// # Errors
    /// Returns [`HarnessError::InvalidInput`] on unsafe bucket name.
    pub fn list_objects(
        &self,
        bucket: &str,
        prefix: Option<&str>,
    ) -> HarnessResult<Vec<S3ObjectMeta>> {
        validate_segment(bucket, "bucket")?;
        let bucket_dir = self.root.join(bucket);
        if !bucket_dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        collect_objects(&bucket_dir, &bucket_dir, bucket, prefix, &mut out)?;
        out.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(out)
    }

    fn resolve_object_path(&self, bucket: &str, key: &str) -> HarnessResult<PathBuf> {
        validate_segment(bucket, "bucket")?;
        if key.is_empty() || key.starts_with('/') || key.contains('\\') || key.contains("..") {
            return Err(HarnessError::InvalidInput(format!(
                "unsafe S3 object key '{key}'"
            )));
        }
        let mut p = self.root.join(bucket);
        for part in key.split('/') {
            if part.is_empty() || part == "." || part == ".." {
                return Err(HarnessError::InvalidInput(format!(
                    "unsafe path segment in S3 key '{key}'"
                )));
            }
            p.push(part);
        }
        Ok(p)
    }
}

fn collect_objects(
    base: &Path,
    dir: &Path,
    bucket: &str,
    prefix: Option<&str>,
    out: &mut Vec<S3ObjectMeta>,
) -> HarnessResult<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_objects(base, &path, bucket, prefix, out)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(base)
                .map_err(|e| HarnessError::Storage(e.to_string()))?;
            let key = rel.to_string_lossy().replace('\\', "/");
            if let Some(pref) = prefix {
                if !key.starts_with(pref) {
                    continue;
                }
            }
            let data = std::fs::read(&path)?;
            let etag_sha256 = hex::encode(Sha256::digest(&data));
            out.push(S3ObjectMeta {
                bucket: bucket.to_string(),
                key,
                size_bytes: u64::try_from(data.len()).unwrap_or(0),
                etag_sha256,
                updated_at: Utc::now(),
            });
        }
    }
    Ok(())
}

fn validate_segment(raw: &str, label: &str) -> HarnessResult<()> {
    if raw.is_empty()
        || raw.len() > 63
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        || raw.contains("..")
    {
        return Err(HarnessError::InvalidInput(format!(
            "unsafe S3 {label} name '{raw}'"
        )));
    }
    Ok(())
}
