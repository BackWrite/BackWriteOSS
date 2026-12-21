// SPDX-License-Identifier: Apache-2.0
//! Build-machine-only release tooling. No signing API is linked into customer runtime crates.
use anyhow::{anyhow, bail, Context, Result};
use clap::Subcommand;
use ed25519_dalek::{pkcs8::DecodePrivateKey, Signer, SigningKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    process::Command,
};
use zeroize::Zeroizing;

#[derive(Debug, Subcommand)]
pub enum ReleaseCommands {
    /// Generate an isolated development key directory; never edits production trust roots.
    GenerateDevelopmentKey {
        #[arg(long)]
        out_dir: PathBuf,
    },
    /// Add a reviewed public verification key. Private signing material is never accepted here.
    PinPublicKey {
        #[arg(long, default_value = "")]
        key_id: String,
        #[arg(long)]
        public_key: PathBuf,
        #[arg(long, default_value = "crates/bw-trust/release-public.json")]
        keyset: PathBuf,
    },
    /// Fetch trusted upstream inputs, build/package, and prove exact versions before publishing metadata.
    BuildEngines {
        #[arg(long)]
        all: bool,
        #[arg(long, default_value = "release/upstreams.json")]
        plan: PathBuf,
        #[arg(long, default_value = "dist/engines")]
        out_dir: PathBuf,
    },
    /// Sign the exact manifest bytes with a CI/offline key; never creates a customer-side signing key.
    SignManifest {
        #[arg(long, default_value = "dist/engines/manifest.json")]
        manifest: PathBuf,
        #[arg(long, default_value = "BW_SIGNING_KEY")]
        key_env: String,
        #[arg(long, default_value = "")]
        key_id: String,
    },
    /// Apply a verified complete manifest to catalog digest fields without rewriting engine logic.
    ApplyReleaseCatalog {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        signature: PathBuf,
        #[arg(long, default_value = "crates/bw-engine/src/catalog.rs")]
        catalog: PathBuf,
    },
    /// Verify a signed engine manifest against the single-source-of-truth platform matrix.
    /// Use `--host-only` or `--platform <slug>` during local dev; omit both on tagged releases
    /// to enforce every `ga` entry across the full matrix.
    VerifyTrust {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        signature: PathBuf,
        #[arg(long, default_value = "crates/bw-trust/platform-matrix.json")]
        matrix: PathBuf,
        #[arg(long)]
        platform: Option<String>,
        #[arg(long)]
        host_only: bool,
    },
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Upstream {
    engine: String,
    channel: String,
    full_version: String,
    platform: String,
    url: String,
    sha256: String,
    payload_dir: PathBuf,
    binary_path: PathBuf,
    #[serde(default)]
    build_steps: Vec<Vec<String>>,
    #[serde(default)]
    verify_runner: Vec<String>,
    #[serde(default)]
    strip_command: Vec<String>,
}

fn generate_development_key(out: &Path) -> Result<String> {
    use ring::rand::SecureRandom;
    if let Some(parent) = out.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(out)
        .context("development key directory must be new")?;
    fs::write(out.join(".gitignore"), b"*\n!.gitignore\n")?;
    let mut seed = Zeroizing::new([0u8; 32]);
    ring::rand::SystemRandom::new()
        .fill(&mut seed[..])
        .map_err(|_| anyhow!("secure key generation failed"))?;
    let key = SigningKey::from_bytes(&seed);
    let id = format!(
        "development-{}",
        &hex::encode(Sha256::digest(key.verifying_key().to_bytes()))[..16]
    );
    let encoded = Zeroizing::new(hex::encode(&seed[..]));
    let mut private = tempfile::NamedTempFile::new_in(out)?;
    private.write_all(encoded.as_bytes())?;
    private.as_file().sync_all()?;
    private.persist_noclobber(out.join("development-signing-key.hex"))?;
    let public = bw_trust::KeySet {
        keys: vec![bw_trust::PublicKey {
            key_id: id.clone(),
            ed25519_hex: hex::encode(key.verifying_key().to_bytes()),
        }],
    };
    fs::write(
        out.join("development-public.json"),
        serde_json::to_vec_pretty(&public)?,
    )?;
    fs::write(
        out.join("DEVELOPMENT-ONLY"),
        b"Not a vendor production identity. Do not pin in customer runtime roots.\n",
    )?;
    Ok(id)
}

pub fn signing_key(key_env: &str) -> Result<SigningKey> {
    let mut secret = Zeroizing::new(
        std::env::var(key_env).context("signing key environment variable is unavailable")?,
    );
    if let Some(file) = secret.strip_prefix("file:") {
        let metadata = fs::metadata(file)?;
        if !metadata.is_file() {
            bail!("signing key must be a regular file");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                bail!("signing key must not be group/world accessible");
            }
        }
        let raw = Zeroizing::new(bw_trust::read_bounded(Path::new(file), 8192)?);
        let text = Zeroizing::new(
            std::str::from_utf8(&raw)
                .map_err(|_| anyhow!("invalid signing key encoding"))?
                .to_string(),
        );
        if text.contains("-----BEGIN") {
            return SigningKey::from_pkcs8_pem(&text)
                .map_err(|_| anyhow!("invalid Ed25519 PKCS#8 signing key"));
        }
        secret = text;
    }
    let raw =
        Zeroizing::new(hex::decode(secret.trim()).map_err(|_| {
            anyhow!("signing key must be a 32-byte hex seed or file:PKCS8-PEM-path")
        })?);
    if raw.len() != 32 {
        bail!("Ed25519 seed must contain exactly 32 bytes");
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&raw);
    Ok(SigningKey::from_bytes(&seed))
}
pub fn sign_bytes(
    bytes: &[u8],
    key_env: &str,
    key_id: &str,
) -> Result<bw_trust::DetachedSignature> {
    let key = signing_key(key_env)?;
    let derived = hex::encode(Sha256::digest(key.verifying_key().to_bytes()));
    let key_id = if key_id.is_empty() {
        &derived[..16]
    } else {
        key_id
    };
    Ok(bw_trust::DetachedSignature {
        key_id: key_id.into(),
        signature_hex: hex::encode(key.sign(bytes).to_bytes()),
    })
}

fn safe_relative(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty()
        || path.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        bail!("unsafe release path");
    }
    Ok(())
}
fn execute(argv: &[String], cwd: &Path, tail: &[&std::ffi::OsStr]) -> Result<std::process::Output> {
    let (program, args) = argv
        .split_first()
        .ok_or_else(|| anyhow!("empty release command"))?;
    let output = Command::new(program)
        .args(args)
        .args(tail)
        .current_dir(cwd)
        .output()?;
    if !output.status.success() {
        bail!("release command '{}' failed with {}; stdout/stderr retained by the CI runner, not included in secret-bearing errors",program,output.status);
    }
    Ok(output)
}
fn digest(path: &Path) -> Result<String> {
    let mut input = fs::File::open(path)?;
    let mut hash = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    Ok(hex::encode(hash.finalize()))
}
fn official(upstream: &Upstream) -> Result<()> {
    let url = url::Url::parse(&upstream.url)?;
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        bail!("upstream must be an authenticated HTTPS official source");
    }
    let host = url.host_str().unwrap_or_default();
    let allowed = match upstream.engine.as_str() {
        "postgres" => host == "ftp.postgresql.org" || host == "www.postgresql.org",
        "mysql" => host == "cdn.mysql.com" || host == "dev.mysql.com",
        "mariadb" => {
            host == "archive.mariadb.org"
                || host == "downloads.mariadb.org"
                || host == "dlm.mariadb.com"
        }
        "clickhouse" => host == "packages.clickhouse.com" || host == "builds.clickhouse.com",
        "sqlite" => host == "sqlite.org" || host == "www.sqlite.org",
        "duckdb" => host == "github.com" && url.path().starts_with("/duckdb/duckdb/"),
        "valkey" => host == "github.com" && url.path().starts_with("/valkey-io/valkey/"),
        "mongodb" => host == "fastdl.mongodb.org" || host == "downloads.mongodb.com",
        _ => false,
    };
    if !allowed
        || upstream.sha256.len() != 64
        || !upstream.sha256.bytes().all(|b| b.is_ascii_hexdigit())
    {
        bail!("upstream URL or expected vendor SHA-256 is not approved");
    }
    Ok(())
}
fn unpack(path: &Path, destination: &Path, url: &str) -> Result<()> {
    let input = fs::File::open(path)?;
    let reader: Box<dyn Read> = if url.ends_with(".tar.gz") || url.ends_with(".tgz") {
        Box::new(flate2::read::GzDecoder::new(input))
    } else if url.ends_with(".tar.zst") {
        Box::new(zstd::stream::read::Decoder::new(input)?)
    } else {
        bail!("upstream archive needs an explicit supported tar.gz/tar.zst source or a reviewed unpack adapter");
    };
    let mut archive = tar::Archive::new(reader);
    let mut total = 0u64;
    let mut count = 0u32;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let kind = entry.header().entry_type();
        if !(kind.is_file() || kind.is_dir() || kind.is_symlink() || kind.is_hard_link()) {
            bail!("unsupported upstream archive entry type");
        }
        count += 1;
        total = total
            .checked_add(entry.size())
            .ok_or_else(|| anyhow!("archive size overflow"))?;
        if total > 16 * 1024 * 1024 * 1024 || count > 200000 {
            bail!("upstream archive exceeds extraction limits");
        }
        if !entry.unpack_in(destination)? {
            bail!("unsafe upstream archive path");
        }
    }
    Ok(())
}
fn pack(source: &Path, destination: &Path) -> Result<()> {
    let output = fs::File::create(destination)?;
    let encoder = zstd::stream::write::Encoder::new(output, 12)?;
    let mut archive = tar::Builder::new(encoder);
    for entry in walkdir::WalkDir::new(source)
        .follow_links(false)
        .sort_by_file_name()
    {
        let entry = entry?;
        let relative = entry.path().strip_prefix(source)?;
        if relative.as_os_str().is_empty() {
            continue;
        }
        safe_relative(relative)?;
        let metadata = fs::symlink_metadata(entry.path())?;
        let mut header = tar::Header::new_gnu();
        header.set_metadata(&metadata);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        if metadata.file_type().is_symlink() {
            let target = fs::read_link(entry.path())?;
            let resolved = fs::canonicalize(entry.path())?;
            if !resolved.starts_with(fs::canonicalize(source)?) {
                bail!("runtime symlink escapes payload");
            }
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_link_name(target)?;
            header.set_cksum();
            archive.append_data(&mut header, relative, std::io::empty())?;
        } else if metadata.is_dir() {
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            header.set_cksum();
            archive.append_data(&mut header, relative, std::io::empty())?;
        } else if metadata.is_file() {
            header.set_cksum();
            archive.append_data(&mut header, relative, fs::File::open(entry.path())?)?;
        } else {
            bail!("unsupported runtime payload object");
        }
    }
    let output = archive.into_inner()?.finish()?;
    output.sync_all()?;
    Ok(())
}
fn build(all: bool, plan: &Path, out: &Path) -> Result<()> {
    let upstreams: Vec<Upstream> =
        serde_json::from_slice(&bw_trust::read_bounded(plan, 4 * 1024 * 1024)?)?;
    if upstreams.is_empty() {
        bail!("release plan contains no approved upstream artifacts; hashes and URLs are never fabricated");
    }
    let mut identities = std::collections::HashSet::new();
    for upstream in &upstreams {
        official(upstream)?;
        safe_relative(&upstream.payload_dir)?;
        safe_relative(&upstream.binary_path)?;
        let release =
            bw_engine::catalog::resolve_spec(&format!("{}@{}", upstream.engine, upstream.channel))?;
        if release.full_version != upstream.full_version
            || !identities.insert((
                upstream.engine.clone(),
                upstream.channel.clone(),
                upstream.platform.clone(),
            ))
        {
            bail!("release plan conflicts with pinned versions or contains duplicate artifacts");
        }
    }
    if all {
        for release in bw_engine::catalog::list_catalog() {
            if release.mode() != bw_engine::catalog::RuntimeMode::Daemon {
                continue;
            }
            for platform in ["linux-x64", "linux-arm64", "darwin-arm64"] {
                if !identities.contains(&(
                    release.engine.as_str().into(),
                    release.version.into(),
                    platform.into(),
                )) {
                    bail!(
                        "--all requires all 54 daemon coordinates; missing {} ({platform})",
                        release.spec()
                    );
                }
            }
        }
    }
    fs::create_dir_all(out)?;
    let client = reqwest::blocking::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(15))
        .timeout(std::time::Duration::from_secs(1800))
        .build()?;
    let current = bw_engine::catalog::PlatformTarget::current()?.slug();
    let mut manifest = bw_trust::Manifest {
        schema_version: 1,
        artifacts: Vec::new(),
    };
    for upstream in upstreams {
        let work = tempfile::tempdir()?;
        let downloaded = work.path().join("upstream.archive");
        let mut response = client.get(&upstream.url).send()?.error_for_status()?;
        let mut file = fs::File::create(&downloaded)?;
        let copied = std::io::copy(
            &mut Read::take(&mut response, 16 * 1024 * 1024 * 1024 + 1),
            &mut file,
        )?;
        file.sync_all()?;
        drop(file);
        if copied > 16 * 1024 * 1024 * 1024
            || digest(&downloaded)? != upstream.sha256.to_ascii_lowercase()
        {
            bail!(
                "upstream checksum/size verification failed for {}",
                upstream.engine
            );
        }
        let extracted = work.path().join("source");
        fs::create_dir(&extracted)?;
        unpack(&downloaded, &extracted, &upstream.url)?;
        for step in &upstream.build_steps {
            execute(step, &extracted, &[])?;
        }
        let payload = extracted.join(&upstream.payload_dir);
        let binary = payload.join(&upstream.binary_path);
        for docs in ["share/doc", "share/man", "doc", "docs"] {
            let path = payload.join(docs);
            if path.is_dir() {
                fs::remove_dir_all(path)?;
            }
        }
        if !upstream.strip_command.is_empty() {
            execute(&upstream.strip_command, &payload, &[binary.as_os_str()])?;
        }
        let runner = if upstream.verify_runner.is_empty() {
            if upstream.platform != current {
                bail!("foreign-platform artifact requires a real verification runner; refusing unexecuted version proof");
            }
            vec![binary.to_string_lossy().into_owned()]
        } else {
            let mut command = upstream.verify_runner.clone();
            command.push(binary.to_string_lossy().into_owned());
            command
        };
        let result = execute(&runner, &payload, &[std::ffi::OsStr::new("--version")])?;
        let banner = format!(
            "{} {}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        if !bw_engine::catalog::version_matches_exact(&banner, &upstream.full_version) {
            bail!("release runtime did not report its exact pinned version");
        }
        let filename = format!(
            "{}-{}-{}.tar.zst",
            upstream.engine, upstream.full_version, upstream.platform
        );
        let bundle = out.join(&filename);
        let staged = out.join(format!(".{filename}.staging"));
        pack(&payload, &staged)?;
        fs::rename(staged, &bundle)?;
        let release =
            bw_engine::catalog::resolve_spec(&format!("{}@{}", upstream.engine, upstream.channel))?;
        let platform = match upstream.platform.as_str() {
            "linux-x64" => bw_engine::catalog::PlatformTarget::LinuxX86_64,
            "linux-arm64" => bw_engine::catalog::PlatformTarget::LinuxAarch64,
            "darwin-x64" => bw_engine::catalog::PlatformTarget::MacosX86_64,
            "darwin-arm64" => bw_engine::catalog::PlatformTarget::MacosAarch64,
            "windows-x64" => bw_engine::catalog::PlatformTarget::WindowsX86_64,
            "windows-arm64" => bw_engine::catalog::PlatformTarget::WindowsAarch64,
            _ => bail!("unsupported release target"),
        };
        let sbom = out.join(format!("{filename}.cdx.json"));
        fs::write(
            &sbom,
            serde_json::to_vec_pretty(&bw_engine::installer::generate_bundle_sbom(
                release,
                platform,
                &digest(&bundle)?,
            ))?,
        )?;
        let sbom_sha256 = Some(digest(&sbom)?);
        manifest.artifacts.push(bw_trust::Artifact {
            engine: upstream.engine,
            channel: upstream.channel,
            full_version: upstream.full_version,
            platform: upstream.platform,
            filename,
            sha256: digest(&bundle)?,
            size: bundle.metadata()?.len(),
            upstream_url: upstream.url,
            sbom_sha256,
            url: None,
            sbom_url: None,
            binary_relpath: None,
            status: Some("ga".into()),
        });
    }
    manifest.validate()?;
    let mut file = tempfile::NamedTempFile::new_in(out)?;
    file.write_all(&serde_json::to_vec_pretty(&manifest)?)?;
    file.as_file().sync_all()?;
    file.persist(out.join("manifest.json"))?;
    Ok(())
}
pub fn run(command: ReleaseCommands) -> Result<()> {
    match command {
        ReleaseCommands::GenerateDevelopmentKey { out_dir } => {
            let key_id = generate_development_key(&out_dir)?;
            println!(
                "{}",
                serde_json::json!({"development_only":true,"key_id":key_id,
                "private_key_file":out_dir.join("development-signing-key.hex"),
                "public_keyset":out_dir.join("development-public.json"),"production_trust_changed":false})
            );
            Ok(())
        }
        ReleaseCommands::PinPublicKey {
            key_id,
            public_key,
            keyset,
        } => {
            use ed25519_dalek::pkcs8::DecodePublicKey;
            let raw = fs::read_to_string(public_key)?;
            let public = if raw.contains("-----BEGIN PUBLIC KEY-----") {
                ed25519_dalek::VerifyingKey::from_public_key_pem(&raw)
                    .map_err(|_| anyhow!("invalid Ed25519 public PEM"))?
                    .to_bytes()
                    .to_vec()
            } else {
                hex::decode(raw.trim())
                    .map_err(|_| anyhow!("public key must be Ed25519 PEM or 32-byte hex"))?
            };
            let mut keys = if keyset.exists() {
                serde_json::from_slice::<bw_trust::KeySet>(&bw_trust::read_bounded(
                    &keyset, 65536,
                )?)?
            } else {
                bw_trust::KeySet { keys: Vec::new() }
            };
            let id = if key_id.is_empty() {
                hex::encode(Sha256::digest(&public))[..16].to_owned()
            } else {
                key_id
            };
            keys.keys.push(bw_trust::PublicKey {
                key_id: id,
                ed25519_hex: hex::encode(public),
            });
            keys.validate()?;
            let parent = keyset.parent().unwrap_or_else(|| Path::new("."));
            fs::create_dir_all(parent)?;
            let mut file = tempfile::NamedTempFile::new_in(parent)?;
            file.write_all(&serde_json::to_vec_pretty(&keys)?)?;
            file.as_file().sync_all()?;
            file.persist(keyset)?;
            Ok(())
        }
        ReleaseCommands::BuildEngines { all, plan, out_dir } => build(all, &plan, &out_dir),
        ReleaseCommands::SignManifest {
            manifest,
            key_env,
            key_id,
        } => {
            let bytes = bw_trust::read_bounded(&manifest, 16 * 1024 * 1024)?;
            let parsed = serde_json::from_slice::<bw_trust::Manifest>(&bytes)?;
            parsed.validate()?;
            let parent = manifest.parent().unwrap_or_else(|| Path::new("."));
            for artifact in &parsed.artifacts {
                let archive = parent.join(&artifact.filename);
                bw_trust::verify_archive(&archive, artifact)?;
                let signature = sign_bytes(artifact.sha256.as_bytes(), &key_env, &key_id)?;
                fs::write(
                    parent.join(format!("{}.sig", artifact.filename)),
                    serde_json::to_vec_pretty(&signature)?,
                )?;
            }
            let signature = sign_bytes(&bytes, &key_env, &key_id)?;
            fs::write(
                manifest.with_file_name(format!(
                    "{}.sig",
                    manifest
                        .file_name()
                        .and_then(|v| v.to_str())
                        .ok_or_else(|| anyhow!("invalid manifest filename"))?
                )),
                serde_json::to_vec_pretty(&signature)?,
            )?;
            Ok(())
        }
        ReleaseCommands::ApplyReleaseCatalog {
            manifest,
            signature,
            catalog,
        } => {
            let manifest = bw_trust::Manifest::verify_file(
                &manifest,
                &signature,
                &bw_trust::KeySet::pinned()?,
            )?;
            let mut source = fs::read_to_string(&catalog)?;
            for release in bw_engine::catalog::list_catalog() {
                if release.mode() != bw_engine::catalog::RuntimeMode::Daemon {
                    continue;
                }
                let hashes = ["linux-x64", "linux-arm64", "darwin-arm64"].map(|platform| {
                    manifest.find(release.engine.as_str(), release.version, platform)
                });
                let [a, b, c] = hashes;
                let (a, b, c) = (a?, b?, c?);
                if [a, b, c]
                    .iter()
                    .any(|artifact| artifact.full_version != release.full_version)
                {
                    bail!("manifest version differs from catalog");
                }
                let marker = format!("full_version: \"{}\"", release.full_version);
                let start = source
                    .find(&marker)
                    .ok_or_else(|| anyhow!("catalog release block missing"))?;
                let relative = source[start..]
                    .find("digests:")
                    .ok_or_else(|| anyhow!("digest field missing"))?;
                let start = start + relative;
                let end = source[start..]
                    .find("\n    },")
                    .ok_or_else(|| anyhow!("catalog release block malformed"))?
                    + start;
                source.replace_range(
                    start..end,
                    &format!(
                        "digests: TargetDigests {{ linux_x64: Some(\"{}\"), linux_arm64: Some(\"{}\"), darwin_x64: None, darwin_arm64: Some(\"{}\"), windows_x64: None, windows_arm64: None }},",
                        a.sha256, b.sha256, c.sha256
                    ),
                );
            }
            fs::write(catalog, source)?;
            Ok(())
        }
        ReleaseCommands::VerifyTrust {
            manifest,
            signature,
            matrix,
            platform,
            host_only,
        } => {
            let keys = bw_trust::KeySet::pinned()?;
            let verified = bw_trust::Manifest::verify_file(&manifest, &signature, &keys)?;
            let loaded_matrix = bw_trust::PlatformMatrix::from_file(&matrix)?;
            let filter_owned = if let Some(slug) = platform {
                Some(slug)
            } else if host_only {
                Some(
                    bw_engine::catalog::PlatformTarget::current()?
                        .slug()
                        .to_string(),
                )
            } else {
                None
            };
            let report = verified.verify_against_matrix(&loaded_matrix, filter_owned.as_deref());
            println!(
                "release_trust matrix check (manifest: {}, matrix: {}, scope: {}): {} GA verified, {} non-GA skipped, {} failed",
                manifest.display(),
                matrix.display(),
                filter_owned.as_deref().unwrap_or("all-ga"),
                report.verified_ga.len(),
                report.skipped.len(),
                report.failures.len()
            );
            if !report.is_ok() {
                for failure in &report.failures {
                    eprintln!("  FAIL: {failure}");
                }
                bail!(
                    "release_trust failed with {} missing/invalid GA artifact(s)",
                    report.failures.len()
                );
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod development_key_tests {
    use super::*;
    #[test]
    fn development_54_coordinate_archives_verify_but_are_not_runtime_releases() {
        let root = tempfile::tempdir().unwrap();
        let payload = root.path().join("payload");
        fs::create_dir(&payload).unwrap();
        let directory = root.path().join("development-keys");
        let id = generate_development_key(&directory).unwrap();
        let secret = Zeroizing::new(
            fs::read_to_string(directory.join("development-signing-key.hex")).unwrap(),
        );
        let raw = Zeroizing::new(hex::decode(secret.as_str()).unwrap());
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&raw);
        let signer = SigningKey::from_bytes(&seed);
        let keys: bw_trust::KeySet =
            serde_json::from_slice(&fs::read(directory.join("development-public.json")).unwrap())
                .unwrap();
        let mut manifest = bw_trust::Manifest {
            schema_version: 1,
            artifacts: vec![],
        };
        for release in bw_engine::catalog::list_catalog() {
            if release.mode() != bw_engine::catalog::RuntimeMode::Daemon {
                continue;
            }
            for platform in ["linux-x64", "linux-arm64", "darwin-arm64"] {
                fs::write(
                    payload.join("DEVELOPMENT-FIXTURE.json"),
                    serde_json::to_vec(&serde_json::json!({
                        "development_only": true,
                        "contains_engine_runtime": false,
                        "engine": release.engine.as_str(),
                        "version": release.full_version,
                        "platform": platform
                    }))
                    .unwrap(),
                )
                .unwrap();
                let filename = format!(
                    "development-{}-{}-{platform}.tar.zst",
                    release.engine.as_str(),
                    release.full_version
                );
                let archive = root.path().join(&filename);
                pack(&payload, &archive).unwrap();
                manifest.artifacts.push(bw_trust::Artifact {
                    engine: release.engine.as_str().into(),
                    channel: release.version.into(),
                    full_version: release.full_version.into(),
                    platform: platform.into(),
                    filename,
                    sha256: digest(&archive).unwrap(),
                    size: fs::metadata(&archive).unwrap().len(),
                    upstream_url: "https://example.invalid/development-fixture-not-upstream".into(),
                    sbom_sha256: None,
                    url: None,
                    sbom_url: None,
                    binary_relpath: None,
                    status: None,
                });
            }
        }
        assert_eq!(manifest.artifacts.len(), 54);
        let bytes = serde_json::to_vec(&manifest).unwrap();
        let signature = bw_trust::DetachedSignature {
            key_id: id,
            signature_hex: hex::encode(signer.sign(&bytes).to_bytes()),
        };
        let file = root.path().join("development-manifest.json");
        let sig = root.path().join("development-manifest.json.sig");
        fs::write(&file, &bytes).unwrap();
        fs::write(&sig, serde_json::to_vec(&signature).unwrap()).unwrap();
        let verified = bw_trust::Manifest::verify_file(&file, &sig, &keys).unwrap();
        for artifact in &verified.artifacts {
            bw_trust::verify_archive(&root.path().join(&artifact.filename), artifact).unwrap();
        }
        assert!(
            bw_trust::Manifest::verify_file(&file, &sig, &bw_trust::KeySet::pinned().unwrap())
                .is_err()
        );
        let artifact = &verified.artifacts[0];
        let archive = root.path().join(&artifact.filename);
        let mut tampered = fs::read(&archive).unwrap();
        tampered[0] ^= 1;
        fs::write(&archive, tampered).unwrap();
        assert!(bw_trust::verify_archive(&archive, artifact).is_err());
    }

    #[test]
    fn development_key_is_private_non_overwriting_and_untrusted_by_runtime() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("development");
        let id = generate_development_key(&directory).unwrap();
        assert!(id.starts_with("development-"));
        let secret = Zeroizing::new(
            fs::read_to_string(directory.join("development-signing-key.hex")).unwrap(),
        );
        let bytes = Zeroizing::new(hex::decode(secret.as_str()).unwrap());
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&bytes);
        let signer = SigningKey::from_bytes(&seed);
        let keys: bw_trust::KeySet =
            serde_json::from_slice(&fs::read(directory.join("development-public.json")).unwrap())
                .unwrap();
        let signature = bw_trust::DetachedSignature {
            key_id: id,
            signature_hex: hex::encode(signer.sign(b"development-check").to_bytes()),
        };
        assert!(keys.verify(b"development-check", &signature).is_ok());
        assert!(bw_trust::KeySet::pinned()
            .unwrap()
            .verify(b"development-check", &signature)
            .is_err());
        assert!(generate_development_key(&directory).is_err());
        std::env::set_var(
            "BW_DEVELOPMENT_KEY_TEST",
            format!(
                "file:{}",
                directory.join("development-signing-key.hex").display()
            ),
        );
        let loaded = signing_key("BW_DEVELOPMENT_KEY_TEST").unwrap();
        std::env::remove_var("BW_DEVELOPMENT_KEY_TEST");
        assert_eq!(
            loaded.verifying_key().to_bytes(),
            signer.verifying_key().to_bytes()
        );
        assert_eq!(
            &*secret,
            &fs::read_to_string(directory.join("development-signing-key.hex")).unwrap()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(directory.join("development-signing-key.hex"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o077,
                0
            );
        }
    }
}
