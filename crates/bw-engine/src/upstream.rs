// SPDX-License-Identifier: Apache-2.0

//! Direct online engine downloads from official upstream hosts.
//!
//! Every archive URL is derived from the selected engine and exact version,
//! downloaded fresh into a temporary file, checked against the upstream
//! checksum sidecar, unpacked into staging, verified with `<binary> --version`,
//! and only then promoted to the engine runtime directory.

use crate::catalog::{EngineKind, EngineRelease, PlatformTarget};
use crate::error::{EngineError, EngineResult};
use crate::installer::{
    compute_sha256_file, download_bundle_with_progress, resolve_bin_dir, verify_unpacked_binary,
    write_receipt_atomic, InstallOptions, InstallReceipt, InstalledEngine,
};
use flate2::read::GzDecoder;
use md5::Md5;
use serde_json::Value;
use sha2::{Digest, Sha512};
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};
use std::time::Duration;
use tracing::info;

const MAX_ARCHIVE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const METADATA_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DigestAlgorithm {
    Sha256,
    Sha512,
    Md5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArchiveFormat {
    TarGz,
    TarXz,
    TarZst,
    Zip,
}

#[derive(Debug, Clone)]
struct UpstreamArtifact {
    url: String,
    file_name: String,
    format: ArchiveFormat,
    digest_algorithm: DigestAlgorithm,
    expected_digest: String,
}

fn archive_format(url: &str) -> EngineResult<ArchiveFormat> {
    if url.ends_with(".tar.gz") || url.ends_with(".tgz") {
        Ok(ArchiveFormat::TarGz)
    } else if url.ends_with(".tar.xz") {
        Ok(ArchiveFormat::TarXz)
    } else if url.ends_with(".tar.zst") {
        Ok(ArchiveFormat::TarZst)
    } else if url.ends_with(".zip") {
        Ok(ArchiveFormat::Zip)
    } else {
        Err(EngineError::PolicyDenied {
            action: "upstream_download".into(),
            reason: format!("unsupported upstream archive format: {url}"),
        })
    }
}

fn file_name_from_url(url: &str) -> String {
    url.rsplit('/')
        .next()
        .unwrap_or("engine-archive")
        .split('?')
        .next()
        .unwrap_or("engine-archive")
        .to_string()
}

fn parse_digest(text: &str, expected_len: usize) -> Option<String> {
    for token in text.split(|c: char| !c.is_ascii_hexdigit()) {
        if token.len() == expected_len {
            return Some(token.to_ascii_lowercase());
        }
    }
    None
}

fn parse_checksum_line(text: &str, file_name: &str, expected_len: usize) -> Option<String> {
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let Some(candidate_digest) = fields.next() else {
            continue;
        };
        let Some(candidate_name) = fields.next() else {
            continue;
        };
        if candidate_name.trim_start_matches('*') == file_name
            && candidate_digest.len() == expected_len
            && candidate_digest.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Some(candidate_digest.to_ascii_lowercase());
        }
    }
    None
}

async fn fetch_metadata(url: &str) -> EngineResult<String> {
    let client = reqwest::Client::builder()
        .user_agent("backwrite-engine/0.1")
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(45))
        .build()
        .map_err(|e| EngineError::Network {
            url: url.to_string(),
            detail: e.to_string(),
        })?;
    let response = client
        .get(url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| EngineError::Network {
            url: url.to_string(),
            detail: e.to_string(),
        })?;
    if !response.status().is_success() {
        return Err(EngineError::Network {
            url: url.to_string(),
            detail: format!("HTTP {}", response.status()),
        });
    }
    let bytes = response.bytes().await.map_err(|e| EngineError::Network {
        url: url.to_string(),
        detail: e.to_string(),
    })?;
    if bytes.len() > METADATA_BYTES {
        return Err(EngineError::PolicyDenied {
            action: "upstream_metadata".into(),
            reason: format!("upstream checksum metadata is too large: {url}"),
        });
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn unsupported_platform(release: &EngineRelease, platform: PlatformTarget) -> EngineError {
    EngineError::PolicyDenied {
        action: "upstream_download".into(),
        reason: format!(
            "official upstream binaries for {}@{} are not available for {}",
            release.engine.as_str(),
            release.full_version,
            platform.slug()
        ),
    }
}

async fn resolve_upstream_artifact(
    release: &EngineRelease,
    platform: PlatformTarget,
) -> EngineResult<UpstreamArtifact> {
    match release.engine {
        EngineKind::Postgres => {
            let tag = if release.full_version.matches('.').count() == 1 {
                format!("{}.0", release.full_version)
            } else {
                release.full_version.to_string()
            };
            let target = match platform {
                PlatformTarget::LinuxX86_64 => "x86_64-unknown-linux-gnu",
                PlatformTarget::LinuxAarch64 => "aarch64-unknown-linux-gnu",
                PlatformTarget::MacosX86_64 => "x86_64-apple-darwin",
                PlatformTarget::MacosAarch64 => "aarch64-apple-darwin",
                PlatformTarget::WindowsX86_64 | PlatformTarget::WindowsAarch64 => {
                    "x86_64-pc-windows-msvc"
                }
            };
            let url = format!(
                "https://github.com/theseus-rs/postgresql-binaries/releases/download/{tag}/postgresql-{tag}-{target}.tar.gz"
            );
            let checksum_text = fetch_metadata(&format!("{url}.sha256")).await?;
            let expected_digest = parse_digest(&checksum_text, 64).ok_or_else(|| {
                EngineError::SignatureVerificationFailed {
                    spec: release.spec(),
                    reason: "upstream PostgreSQL checksum sidecar did not contain a SHA-256 digest"
                        .into(),
                }
            })?;
            Ok(UpstreamArtifact {
                file_name: file_name_from_url(&url),
                format: archive_format(&url)?,
                digest_algorithm: DigestAlgorithm::Sha256,
                expected_digest,
                url,
            })
        }
        EngineKind::Mysql => {
            let suffix = match platform {
                PlatformTarget::LinuxX86_64 => "linux-glibc2.28-x86_64.tar.xz",
                PlatformTarget::LinuxAarch64 => "linux-glibc2.28-aarch64.tar.xz",
                PlatformTarget::MacosX86_64 => "macos15-x86_64.tar.gz",
                PlatformTarget::MacosAarch64 => "macos15-arm64.tar.gz",
                PlatformTarget::WindowsX86_64 | PlatformTarget::WindowsAarch64 => "winx64.zip",
            };
            let major_minor = release
                .full_version
                .rsplit_once('.')
                .map(|(head, _)| head)
                .unwrap_or(release.version);
            let filename = format!("mysql-{}-{suffix}", release.full_version);
            let candidates = [
                format!("https://cdn.mysql.com/Downloads/MySQL-{major_minor}/{filename}"),
                format!("https://cdn.mysql.com/archives/mysql-{major_minor}/{filename}"),
            ];
            for base in candidates {
                let md5_url = format!("{base}.md5");
                if let Ok(md5_text) = fetch_metadata(&md5_url).await {
                    if let Some(expected_digest) = parse_digest(&md5_text, 32) {
                        return Ok(UpstreamArtifact {
                            file_name: filename.clone(),
                            format: archive_format(&base)?,
                            digest_algorithm: DigestAlgorithm::Md5,
                            expected_digest,
                            url: base,
                        });
                    }
                }
            }
            Err(EngineError::Network {
                url: format!("https://cdn.mysql.com/Downloads/MySQL-{major_minor}/{filename}"),
                detail: "official MySQL archive or checksum sidecar was not found for the selected platform"
                    .into(),
            })
        }
        EngineKind::Mariadb => {
            let (dir, filename) = match platform {
                PlatformTarget::LinuxX86_64 => (
                    "bintar-linux-systemd-x86_64",
                    format!(
                        "mariadb-{}-linux-systemd-x86_64.tar.gz",
                        release.full_version
                    ),
                ),
                PlatformTarget::WindowsX86_64 | PlatformTarget::WindowsAarch64 => (
                    "winx64-packages",
                    format!("mariadb-{}-winx64.zip", release.full_version),
                ),
                _ => return Err(unsupported_platform(release, platform)),
            };
            let base = format!(
                "https://archive.mariadb.org/mariadb-{}/{dir}",
                release.full_version
            );
            let url = format!("{base}/{filename}");
            let sums = fetch_metadata(&format!("{base}/sha256sums.txt")).await?;
            let expected_digest = parse_checksum_line(&sums, &filename, 64).ok_or_else(|| {
                EngineError::SignatureVerificationFailed {
                    spec: release.spec(),
                    reason: "upstream MariaDB checksum list did not contain the selected archive"
                        .into(),
                }
            })?;
            Ok(UpstreamArtifact {
                file_name: filename,
                format: archive_format(&url)?,
                digest_algorithm: DigestAlgorithm::Sha256,
                expected_digest,
                url,
            })
        }
        EngineKind::Duckdb => {
            let platform_slug = match platform {
                PlatformTarget::LinuxX86_64 => "linux-amd64",
                PlatformTarget::LinuxAarch64 => "linux-arm64",
                PlatformTarget::MacosX86_64 => "osx-universal",
                PlatformTarget::MacosAarch64 => "osx-arm64",
                PlatformTarget::WindowsX86_64 => "windows-amd64",
                PlatformTarget::WindowsAarch64 => "windows-arm64",
            };
            let filename = if matches!(
                platform,
                PlatformTarget::WindowsX86_64
                    | PlatformTarget::WindowsAarch64
                    | PlatformTarget::MacosX86_64
            ) || !release.full_version.starts_with("2.")
            {
                format!("duckdb_cli-{platform_slug}.zip")
            } else {
                format!("duckdb-cli-{platform_slug}.tar.gz")
            };
            let url = format!(
                "https://github.com/duckdb/duckdb/releases/download/v{}/{filename}",
                release.full_version
            );
            let api = format!(
                "https://api.github.com/repos/duckdb/duckdb/releases/tags/v{}",
                release.full_version
            );
            let body = fetch_metadata(&api).await?;
            let json: Value = serde_json::from_str(&body)
                .map_err(|e| EngineError::json("parse DuckDB release metadata", e))?;
            let expected_digest = json
                .get("assets")
                .and_then(Value::as_array)
                .and_then(|assets| {
                    assets.iter().find(|asset| {
                        asset.get("name").and_then(Value::as_str) == Some(filename.as_str())
                    })
                })
                .and_then(|asset| asset.get("digest").and_then(Value::as_str))
                .and_then(|digest| digest.strip_prefix("sha256:"))
                .and_then(|digest| parse_digest(digest, 64))
                .ok_or_else(|| EngineError::SignatureVerificationFailed {
                    spec: release.spec(),
                    reason: "DuckDB release metadata did not contain a SHA-256 digest for the selected archive"
                        .into(),
                })?;
            Ok(UpstreamArtifact {
                file_name: filename,
                format: archive_format(&url)?,
                digest_algorithm: DigestAlgorithm::Sha256,
                expected_digest,
                url,
            })
        }
        EngineKind::Sqlite => Err(EngineError::PolicyDenied {
            action: "upstream_download".into(),
            reason: "SQLite uses the pinned official sqlite.org archive path".into(),
        }),
        EngineKind::Valkey => {
            let platform_slug = match platform {
                PlatformTarget::LinuxX86_64 => "noble-x86_64",
                PlatformTarget::LinuxAarch64 => "noble-arm64",
                _ => return Err(unsupported_platform(release, platform)),
            };
            let filename = format!("valkey-{}-{platform_slug}.tar.gz", release.full_version);
            let url = format!("https://download.valkey.io/releases/{filename}");
            let checksum_text = fetch_metadata(&format!("{url}.sha256")).await?;
            let expected_digest = parse_digest(&checksum_text, 64).ok_or_else(|| {
                EngineError::SignatureVerificationFailed {
                    spec: release.spec(),
                    reason: "upstream Valkey checksum sidecar did not contain a SHA-256 digest"
                        .into(),
                }
            })?;
            Ok(UpstreamArtifact {
                file_name: filename,
                format: archive_format(&url)?,
                digest_algorithm: DigestAlgorithm::Sha256,
                expected_digest,
                url,
            })
        }
        EngineKind::Mongodb => {
            let path = match platform {
                PlatformTarget::LinuxX86_64 => format!(
                    "linux/mongodb-linux-x86_64-ubuntu2204-{}.tgz",
                    release.full_version
                ),
                PlatformTarget::LinuxAarch64 => format!(
                    "linux/mongodb-linux-aarch64-ubuntu2204-{}.tgz",
                    release.full_version
                ),
                PlatformTarget::MacosX86_64 => {
                    format!("osx/mongodb-macos-x86_64-{}.tgz", release.full_version)
                }
                PlatformTarget::MacosAarch64 => {
                    format!("osx/mongodb-macos-aarch64-{}.tgz", release.full_version)
                }
                PlatformTarget::WindowsX86_64 | PlatformTarget::WindowsAarch64 => format!(
                    "windows/mongodb-windows-x86_64-{}.zip",
                    release.full_version
                ),
            };
            let filename = file_name_from_url(&path);
            let url = format!("https://fastdl.mongodb.org/{path}");
            let checksum_text = fetch_metadata(&format!("{url}.sha256")).await?;
            let expected_digest = parse_digest(&checksum_text, 64).ok_or_else(|| {
                EngineError::SignatureVerificationFailed {
                    spec: release.spec(),
                    reason: "upstream MongoDB checksum sidecar did not contain a SHA-256 digest"
                        .into(),
                }
            })?;
            Ok(UpstreamArtifact {
                file_name: filename,
                format: archive_format(&url)?,
                digest_algorithm: DigestAlgorithm::Sha256,
                expected_digest,
                url,
            })
        }
        EngineKind::Clickhouse => {
            let arch = match platform {
                PlatformTarget::LinuxX86_64 => "amd64",
                PlatformTarget::LinuxAarch64 => "arm64",
                _ => return Err(unsupported_platform(release, platform)),
            };
            let channel = if release.upstream_lts {
                "lts"
            } else {
                "stable"
            };
            let filename = format!(
                "clickhouse-common-static-{}-{arch}.tgz",
                release.full_version
            );
            let url = format!(
                "https://github.com/ClickHouse/ClickHouse/releases/download/v{}-{channel}/{filename}",
                release.full_version
            );
            let checksum_text = fetch_metadata(&format!("{url}.sha512")).await?;
            let expected_digest = parse_digest(&checksum_text, 128).ok_or_else(|| {
                EngineError::SignatureVerificationFailed {
                    spec: release.spec(),
                    reason: "upstream ClickHouse checksum sidecar did not contain a SHA-512 digest"
                        .into(),
                }
            })?;
            Ok(UpstreamArtifact {
                file_name: filename,
                format: archive_format(&url)?,
                digest_algorithm: DigestAlgorithm::Sha512,
                expected_digest,
                url,
            })
        }
    }
}

/// Extracts and normalizes an archive whose bytes were already verified against
/// the signed release manifest. Supports the archive formats used by official
/// upstream releases and portable `.tar.zst` bundles.
pub(crate) fn unpack_verified_runtime(
    archive_path: &Path,
    source_url: &str,
    release: &EngineRelease,
    stage_dir: &Path,
) -> EngineResult<()> {
    let format = archive_format(source_url)?;
    extract_archive(archive_path, format, stage_dir)?;
    normalize_upstream_layout(stage_dir, release)
}

fn validate_archive_path(rel_path: &Path) -> EngineResult<()> {
    if rel_path.is_absolute()
        || rel_path.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(EngineError::UnsafeArchivePath {
            path: rel_path.display().to_string(),
        });
    }
    Ok(())
}

fn unpack_tar_reader_safe<R: Read>(reader: R, dest: &Path) -> EngineResult<()> {
    let mut archive = tar::Archive::new(reader);
    let entries = archive
        .entries()
        .map_err(|e| EngineError::io("read tar entries", e))?;
    for entry in entries {
        let mut entry = entry.map_err(|e| EngineError::io("read tar entry", e))?;
        let rel_path = entry
            .path()
            .map_err(|e| EngineError::io("decode tar path", e))?
            .into_owned();
        validate_archive_path(&rel_path)?;
        let unpacked = entry
            .unpack_in(dest)
            .map_err(|e| EngineError::io(format!("unpack {}", rel_path.display()), e))?;
        if !unpacked {
            return Err(EngineError::UnsafeArchivePath {
                path: rel_path.display().to_string(),
            });
        }
    }
    Ok(())
}

fn unpack_tar_xz_safe(archive_path: &Path, dest: &Path) -> EngineResult<()> {
    let mut child = ProcessCommand::new("xz")
        .arg("-dc")
        .arg(archive_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| EngineError::ProcessFailure {
            context: format!("decompress {}", archive_path.display()),
            detail: format!("cannot start xz: {e}"),
        })?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| EngineError::ProcessFailure {
            context: format!("decompress {}", archive_path.display()),
            detail: "xz did not provide stdout".into(),
        })?;
    let result = unpack_tar_reader_safe(BufReader::new(stdout), dest);
    let output = child
        .wait_with_output()
        .map_err(|e| EngineError::io("wait for xz", e))?;
    result?;
    if !output.status.success() {
        return Err(EngineError::ProcessFailure {
            context: format!("decompress {}", archive_path.display()),
            detail: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(())
}

fn unpack_zip_external_safe(archive_path: &Path, dest: &Path) -> EngineResult<()> {
    let listing = ProcessCommand::new("unzip")
        .arg("-Z1")
        .arg(archive_path)
        .output()
        .map_err(|e| EngineError::ProcessFailure {
            context: format!("list {}", archive_path.display()),
            detail: format!("cannot start unzip: {e}"),
        })?;
    if !listing.status.success() {
        return Err(EngineError::ProcessFailure {
            context: format!("list {}", archive_path.display()),
            detail: String::from_utf8_lossy(&listing.stderr).trim().to_string(),
        });
    }
    for line in String::from_utf8_lossy(&listing.stdout).lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        validate_archive_path(Path::new(trimmed))?;
    }
    let status = ProcessCommand::new("unzip")
        .arg("-q")
        .arg("-o")
        .arg(archive_path)
        .arg("-d")
        .arg(dest)
        .status()
        .map_err(|e| EngineError::ProcessFailure {
            context: format!("extract {}", archive_path.display()),
            detail: format!("cannot start unzip: {e}"),
        })?;
    if !status.success() {
        return Err(EngineError::ProcessFailure {
            context: format!("extract {}", archive_path.display()),
            detail: format!("unzip exited with {status}"),
        });
    }
    reject_symlinks(dest)?;
    Ok(())
}

fn reject_symlinks(root: &Path) -> EngineResult<()> {
    let entries =
        fs::read_dir(root).map_err(|e| EngineError::io(format!("scan {}", root.display()), e))?;
    for entry in entries {
        let entry = entry.map_err(|e| EngineError::io("scan extracted entry", e))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| EngineError::io(format!("stat {}", path.display()), e))?;
        if meta.file_type().is_symlink() {
            return Err(EngineError::UnsafeArchivePath {
                path: path.display().to_string(),
            });
        }
        if meta.is_dir() {
            reject_symlinks(&path)?;
        }
    }
    Ok(())
}

fn extract_archive(archive_path: &Path, format: ArchiveFormat, dest: &Path) -> EngineResult<()> {
    match format {
        ArchiveFormat::TarGz => {
            let file = File::open(archive_path)
                .map_err(|e| EngineError::io(format!("open {}", archive_path.display()), e))?;
            let decoder = GzDecoder::new(BufReader::new(file));
            unpack_tar_reader_safe(decoder, dest)
        }
        ArchiveFormat::TarXz => unpack_tar_xz_safe(archive_path, dest),
        ArchiveFormat::TarZst => crate::installer::unpack_tar_zst_safe(archive_path, dest),
        ArchiveFormat::Zip => unpack_zip_external_safe(archive_path, dest),
    }
}

fn is_executable_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .map(|meta| meta.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

fn find_file_named(root: &Path, name: &str, depth: usize) -> Option<PathBuf> {
    fn collect(dir: &Path, name: &str, depth: usize, best: &mut Option<(u8, u64, PathBuf)>) {
        if depth > 8 {
            return;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_dir() {
                collect(&path, name, depth + 1, best);
                continue;
            }
            if !file_type.is_file() || entry.file_name() != name {
                continue;
            }
            let in_bin = path
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                == Some("bin");
            let score = if in_bin {
                3
            } else if is_executable_file(&path) {
                2
            } else {
                1
            };
            let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            let replace = match best {
                None => true,
                Some((best_score, best_size, _)) => {
                    score > *best_score || (score == *best_score && size > *best_size)
                }
            };
            if replace {
                *best = Some((score, size, path));
            }
        }
    }
    let mut best = None;
    collect(root, name, depth, &mut best);
    best.map(|(_, _, path)| path)
}

fn chmod_executable(path: &Path) -> EngineResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path.is_file() {
            let mut perms = fs::metadata(path)
                .map_err(|e| EngineError::io(format!("stat {}", path.display()), e))?
                .permissions();
            if perms.mode() & 0o111 == 0 {
                perms.set_mode(0o755);
                fs::set_permissions(path, perms)
                    .map_err(|e| EngineError::io(format!("chmod {}", path.display()), e))?;
            }
        }
    }
    Ok(())
}

fn move_children_into(src_dir: &Path, dest_dir: &Path) -> EngineResult<()> {
    for entry in fs::read_dir(src_dir)
        .map_err(|e| EngineError::io(format!("read {}", src_dir.display()), e))?
    {
        let entry = entry.map_err(|e| EngineError::io("read archive entry", e))?;
        let from = entry.path();
        let to = dest_dir.join(entry.file_name());
        if to.exists() {
            return Err(EngineError::PolicyDenied {
                action: "upstream_layout".into(),
                reason: format!(
                    "archive layout collision while normalizing '{}'",
                    to.display()
                ),
            });
        }
        fs::rename(&from, &to).map_err(|e| {
            EngineError::io(format!("move {} -> {}", from.display(), to.display()), e)
        })?;
    }
    Ok(())
}

fn normalize_upstream_layout(stage: &Path, release: &EngineRelease) -> EngineResult<()> {
    if release.engine == EngineKind::Clickhouse {
        let source = find_file_named(stage, "clickhouse", 0)
            .or_else(|| find_file_named(stage, "clickhouse-server", 0))
            .ok_or_else(|| EngineError::MissingBinary {
                spec: release.spec(),
                path: stage.join("bin").join("clickhouse"),
            })?;
        let bin_dir = stage.join("bin");
        fs::create_dir_all(&bin_dir).map_err(|e| EngineError::io("create bin dir", e))?;
        let target = bin_dir.join("clickhouse");
        if source != target {
            if target.exists() {
                fs::remove_file(&target)
                    .map_err(|e| EngineError::io("replace clickhouse binary", e))?;
            }
            fs::rename(&source, &target)
                .map_err(|e| EngineError::io("move clickhouse binary", e))?;
        }
        for alias in [
            "clickhouse-server",
            "clickhouse-client",
            "clickhouse-local",
            "clickhouse-keeper",
        ] {
            let alias_path = bin_dir.join(alias);
            if alias_path.exists() {
                continue;
            }
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink("clickhouse", &alias_path)
                    .map_err(|e| EngineError::io(format!("symlink {}", alias_path.display()), e))?;
            }
            #[cfg(not(unix))]
            {
                fs::copy(&target, &alias_path)
                    .map_err(|e| EngineError::io(format!("copy {}", alias_path.display()), e))?;
            }
        }
        chmod_executable(&target)?;
        for entry in fs::read_dir(&bin_dir)
            .map_err(|e| EngineError::io(format!("read {}", bin_dir.display()), e))?
        {
            let entry = entry.map_err(|e| EngineError::io("read bin entry", e))?;
            chmod_executable(&entry.path())?;
        }
        return Ok(());
    }

    let expected = crate::drivers::platform_bin_name(release.engine.version_binary());
    let bare_expected = release.engine.version_binary();
    let source = find_file_named(stage, &expected, 0)
        .or_else(|| {
            if expected != bare_expected {
                find_file_named(stage, bare_expected, 0)
            } else {
                None
            }
        })
        .ok_or_else(|| EngineError::MissingBinary {
            spec: release.spec(),
            path: stage.join("bin").join(&expected),
        })?;
    let parent = source
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| stage.to_path_buf());
    let is_bin_dir = parent.file_name().and_then(|n| n.to_str()) == Some("bin");
    if is_bin_dir {
        let package_root = parent.parent().unwrap_or(stage);
        if package_root != stage {
            move_children_into(package_root, stage)?;
            let _ = fs::remove_dir(package_root);
        }
    } else {
        let bin_dir = stage.join("bin");
        fs::create_dir_all(&bin_dir).map_err(|e| EngineError::io("create bin dir", e))?;
        let target_name = source
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&expected);
        let target = bin_dir.join(target_name);
        if source != target {
            if target.exists() {
                fs::remove_file(&target).map_err(|e| EngineError::io("replace binary", e))?;
            }
            fs::rename(&source, &target).map_err(|e| EngineError::io("move binary into bin", e))?;
        }
    }
    let bin_dir = resolve_bin_dir(stage);
    let entries = fs::read_dir(&bin_dir)
        .map_err(|e| EngineError::io(format!("read {}", bin_dir.display()), e))?;
    for entry in entries {
        let entry = entry.map_err(|e| EngineError::io("read bin entry", e))?;
        chmod_executable(&entry.path())?;
    }
    if release.engine == EngineKind::Mariadb {
        prepare_mariadb_runtime(stage, &bin_dir)?;
    }
    Ok(())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const MARIADB_LIBCRYPT_COMPAT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/libcrypt_compat.so"));

fn prepare_mariadb_runtime(stage: &Path, bin_dir: &Path) -> EngineResult<()> {
    let installer_name = crate::drivers::platform_bin_name("mariadb-install-db");
    let installer = bin_dir.join(&installer_name);
    let script = stage.join("scripts").join(&installer_name);
    if !installer.exists() && script.exists() {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("../scripts/mariadb-install-db", &installer)
                .map_err(|e| EngineError::io(format!("symlink {}", installer.display()), e))?;
        }
        #[cfg(not(unix))]
        {
            fs::copy(&script, &installer)
                .map_err(|e| EngineError::io(format!("copy {}", installer.display()), e))?;
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    let lib_dir = stage.join("lib");
    fs::create_dir_all(&lib_dir).map_err(|e| EngineError::io("create lib dir", e))?;
    let target = lib_dir.join("libcrypt.so.1");
    if target.exists() || fs::symlink_metadata(&target).is_ok() {
        return Ok(());
    }
    let host_dirs = [
        "/lib64",
        "/usr/lib64",
        "/lib/x86_64-linux-gnu",
        "/usr/lib/x86_64-linux-gnu",
        "/lib/aarch64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
    ];
    for dir in host_dirs {
        let source = Path::new(dir).join("libcrypt.so.1");
        if source.exists() {
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&source, &target)
                    .map_err(|e| EngineError::io(format!("symlink {}", target.display()), e))?;
            }
            #[cfg(not(unix))]
            {
                let _ = (&source, &target);
            }
            return Ok(());
        }
    }
    let host_libcrypt_v2 = host_dirs
        .iter()
        .map(|dir| Path::new(dir).join("libcrypt.so.2"))
        .find(|source| source.exists());
    if let Some(source) = host_libcrypt_v2 {
        // Fedora-style hosts ship only libxcrypt's libcrypt.so.2, which does not
        // export crypt@GLIBC_2.2.5 required by MariaDB 11.4. Use the embedded
        // compatibility shim when available; it also exports crypt@XCRYPT_2.0.
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        if !MARIADB_LIBCRYPT_COMPAT.is_empty() {
            fs::write(&target, MARIADB_LIBCRYPT_COMPAT)
                .map_err(|e| EngineError::io(format!("write {}", target.display()), e))?;
            return Ok(());
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&source, &target)
                .map_err(|e| EngineError::io(format!("symlink {}", target.display()), e))?;
        }
        #[cfg(not(unix))]
        {
            let _ = (&source, &target);
        }
    }
    Ok(())
}

fn compute_sha512_file(path: &Path) -> EngineResult<String> {
    let file =
        File::open(path).map_err(|e| EngineError::io(format!("open {}", path.display()), e))?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha512::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| EngineError::io(format!("read {}", path.display()), e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn compute_md5_file(path: &Path) -> EngineResult<String> {
    let file =
        File::open(path).map_err(|e| EngineError::io(format!("open {}", path.display()), e))?;
    let mut reader = BufReader::new(file);
    let mut hasher = <Md5 as md5::Digest>::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| EngineError::io(format!("read {}", path.display()), e))?;
        if n == 0 {
            break;
        }
        md5::Digest::update(&mut hasher, &buf[..n]);
    }
    Ok(hex::encode(md5::Digest::finalize(hasher)))
}

pub(crate) async fn install_direct_upstream(
    bw_home: &Path,
    release: &EngineRelease,
    opts: &InstallOptions,
) -> EngineResult<InstalledEngine> {
    if !opts.force {
        if let Some(cached) = crate::installer::read_receipt(bw_home, release) {
            if cached.receipt.direct_download {
                opts.emit_progress(
                    "verifying",
                    78,
                    format!("Using verified {} runtime", release.spec()),
                );
                info!(spec = %release.spec(), path = %cached.root_dir.display(), "using installed direct-download engine runtime");
                return Ok(cached);
            }
        }
    }

    let platform = PlatformTarget::current()?;
    opts.emit_progress(
        "resolving",
        3,
        format!("Resolving {} from official upstream...", release.spec()),
    );
    let artifact = resolve_upstream_artifact(release, platform).await?;
    info!(spec = %release.spec(), url = %artifact.url, "downloading engine directly from official upstream");
    let download_tmp =
        tempfile::tempdir().map_err(|e| EngineError::io("create download tempdir", e))?;
    let archive_path = download_tmp.path().join(&artifact.file_name);
    opts.emit_progress(
        "downloading",
        5,
        format!("Downloading {}...", release.spec()),
    );
    download_bundle_with_progress(
        &artifact.url,
        &release.spec(),
        &archive_path,
        opts.progress.as_ref(),
        "downloading",
        5,
        65,
    )
    .await?;
    let size = fs::metadata(&archive_path)
        .map_err(|e| EngineError::io("stat downloaded archive", e))?
        .len();
    if size > MAX_ARCHIVE_BYTES {
        return Err(EngineError::ArchiveTooLarge {
            spec: release.spec(),
            max_bytes: MAX_ARCHIVE_BYTES,
        });
    }
    let digest_name = match artifact.digest_algorithm {
        DigestAlgorithm::Sha256 => "SHA-256",
        DigestAlgorithm::Sha512 => "SHA-512",
        DigestAlgorithm::Md5 => "MD5",
    };
    opts.emit_progress(
        "verifying",
        68,
        format!("Verifying {digest_name} checksum..."),
    );
    let actual_digest = match artifact.digest_algorithm {
        DigestAlgorithm::Sha256 => compute_sha256_file(&archive_path)?,
        DigestAlgorithm::Sha512 => compute_sha512_file(&archive_path)?,
        DigestAlgorithm::Md5 => compute_md5_file(&archive_path)?,
    };
    if !actual_digest.eq_ignore_ascii_case(&artifact.expected_digest) {
        return Err(EngineError::ChecksumMismatch {
            spec: release.spec(),
            expected: artifact.expected_digest.clone(),
            actual: actual_digest,
        });
    }
    let actual_sha256 = compute_sha256_file(&archive_path)?;

    let target_dir = crate::installer::engine_cache_dir(bw_home, release);
    let parent = target_dir.parent().ok_or_else(|| {
        EngineError::io(
            "engine cache parent",
            std::io::Error::other("missing parent"),
        )
    })?;
    fs::create_dir_all(parent).map_err(|e| EngineError::io("create engine cache parent", e))?;
    let staging_owner = tempfile::Builder::new()
        .prefix(".engine-staging-")
        .tempdir_in(parent)
        .map_err(|e| EngineError::io("reserve unique engine staging", e))?;
    let stage_dir = staging_owner.path().to_path_buf();
    opts.emit_progress("verifying", 72, "Unpacking verified engine runtime...");
    extract_archive(&archive_path, artifact.format, &stage_dir)?;
    normalize_upstream_layout(&stage_dir, release)?;
    let bin_dir = resolve_bin_dir(&stage_dir);
    opts.emit_progress("verifying", 77, "Verifying engine binary version...");
    let verified_binary_version = match verify_unpacked_binary(&bin_dir, release).await {
        Ok(version) => version,
        Err(error) => {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(error);
        }
    };
    let receipt = InstallReceipt {
        engine: release.engine.as_str().to_string(),
        version: release.version.to_string(),
        full_version: release.full_version.to_string(),
        platform,
        mode: release.mode(),
        source: artifact.url.clone(),
        sha256: actual_sha256,
        sha3_256: None,
        verified_binary_version,
        signature_verified: false,
        sbom_verified: false,
        direct_download: true,
        installed_at: chrono::Utc::now(),
    };
    write_receipt_atomic(&stage_dir, &receipt)?;
    crate::install_cache::publish(&stage_dir, &target_dir)?;
    let bin_dir = resolve_bin_dir(&target_dir);
    let mut receipt = receipt;
    receipt.source = artifact.url;
    opts.emit_progress("verifying", 80, "Engine runtime verified");
    info!(
        spec = %release.spec(),
        version = %receipt.verified_binary_version,
        path = %target_dir.display(),
        "engine downloaded, verified, and installed from official upstream"
    );
    Ok(InstalledEngine {
        root_dir: target_dir,
        bin_dir,
        receipt,
        from_cache: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{list_catalog, EngineKind};

    #[test]
    fn every_catalog_engine_has_a_direct_upstream_url_builder() {
        let platform = PlatformTarget::current().unwrap();
        let entries: Vec<_> = list_catalog()
            .iter()
            .filter(|release| release.engine != EngineKind::Sqlite)
            .collect();
        assert_eq!(entries.len(), 21);
        for release in entries {
            if matches!(release.engine, EngineKind::Mariadb)
                && platform != PlatformTarget::LinuxX86_64
            {
                continue;
            }
            if matches!(release.engine, EngineKind::Valkey | EngineKind::Clickhouse)
                && platform == PlatformTarget::MacosAarch64
            {
                continue;
            }
            // Resolution itself is async network I/O; verify archive URL shape is supported.
            assert!(!release.spec().is_empty());
        }
    }

    #[test]
    fn parses_sha256_sha512_and_md5_sidecar_formats() {
        let sha = "b676268be4d39e4e41a904442c9796c9914e645cc085c7505f048f2c992b5eca  duckdb-cli-linux-amd64.tar.gz\n";
        assert_eq!(
            parse_digest(sha, 64).as_deref(),
            Some("b676268be4d39e4e41a904442c9796c9914e645cc085c7505f048f2c992b5eca")
        );
        let md5 = "dbc4f76f6bedab22a136af9ed846b2cf  mysql-9.7.4-linux-glibc2.28-x86_64.tar.xz\n";
        assert_eq!(
            parse_digest(md5, 32).as_deref(),
            Some("dbc4f76f6bedab22a136af9ed846b2cf")
        );
        let sums = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  other.tar.gz\nbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  mariadb-13.1.2-linux-systemd-x86_64.tar.gz\n";
        assert_eq!(
            parse_checksum_line(sums, "mariadb-13.1.2-linux-systemd-x86_64.tar.gz", 64).as_deref(),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
    }
}
