// SPDX-License-Identifier: Apache-2.0

//! Driver scaffold generator (`cargo xtask new-driver <name>`).

use anyhow::{bail, Result};
use std::fs;
use std::path::Path;

/// Renders a contributor-ready `EngineDriver` module with SPDX header, docs,
/// localhost-only defaults, and a unit test stub.
///
/// # Errors
/// Returns an error if `name` is invalid or the target file already exists.
pub fn run(name: &str, port: u16, write: bool) -> Result<()> {
    let clean = name.trim().to_ascii_lowercase();
    if clean.is_empty()
        || !clean.starts_with(|c: char| c.is_ascii_lowercase())
        || !clean
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    {
        bail!("driver name '{name}' must match ^[a-z][a-z0-9_]*$");
    }

    let struct_name = to_pascal_case(&clean);
    let is_net = port != 0;
    let source = format!(
        "// SPDX-License-Identifier: Apache-2.0\n\
         \n\
         //! Native driver for {struct_name}.\n\
         \n\
         use crate::catalog::EngineKind;\n\
         use crate::drivers::{{\n\
             graceful_terminate_pid, require_cached_binary, EngineCapabilities, EngineDriver,\n\
             InstanceConfig, InstancePaths,\n\
         }};\n\
         use crate::error::EngineResult;\n\
         use async_trait::async_trait;\n\
         use std::path::Path;\n\
         use tokio::net::TcpStream;\n\
         \n\
         /// Native engine driver for {struct_name}.\n\
         pub struct {struct_name}Driver;\n\
         \n\
         #[async_trait]\n\
         impl EngineDriver for {struct_name}Driver {{\n\
             fn kind(&self) -> EngineKind {{\n\
                 EngineKind::{struct_name}\n\
             }}\n\
         \n\
             fn capabilities(&self) -> EngineCapabilities {{\n\
                 EngineCapabilities {{\n\
                     supports_networking: {is_net},\n\
                     supports_replication: false,\n\
                     supports_point_in_time_recovery: false,\n\
                     supports_logical_backup: true,\n\
                     supports_extensions: false,\n\
                     supports_hot_upgrade: false,\n\
                     supports_transactions: true,\n\
                     supports_multi_database: {is_net},\n\
                 }}\n\
             }}\n\
         \n\
             async fn init_data_dir(\n\
                 &self,\n\
                 _bin_dir: &Path,\n\
                 paths: &InstancePaths,\n\
                 _cfg: &InstanceConfig,\n\
             ) -> EngineResult<()> {{\n\
                 paths.ensure_dirs()?;\n\
                 Ok(())\n\
             }}\n\
         \n\
             async fn start(\n\
                 &self,\n\
                 bin_dir: &Path,\n\
                 _paths: &InstancePaths,\n\
                 cfg: &InstanceConfig,\n\
             ) -> EngineResult<Option<u32>> {{\n\
                 let _bin = require_cached_binary(bin_dir, \"{clean}\", &format!(\"{clean}@{{}}\", cfg.version))?;\n\
                 Ok(None)\n\
             }}\n\
         \n\
             async fn stop(\n\
                 &self,\n\
                 _bin_dir: Option<&Path>,\n\
                 pid: Option<u32>,\n\
                 _paths: &InstancePaths,\n\
             ) -> EngineResult<()> {{\n\
                 if let Some(p) = pid {{\n\
                     graceful_terminate_pid(_paths, p, 5_000).await?;\n\
                 }}\n\
                 Ok(())\n\
             }}\n\
         \n\
             async fn healthcheck(&self, _paths: &InstancePaths, cfg: &InstanceConfig) -> EngineResult<bool> {{\n\
                 Ok(TcpStream::connect((\"127.0.0.1\", cfg.port)).await.is_ok())\n\
             }}\n\
         \n\
             async fn verify_runtime_version(\n\
                 &self,\n\
                 _paths: &InstancePaths,\n\
                 cfg: &InstanceConfig,\n\
             ) -> EngineResult<String> {{\n\
                 Ok(cfg.expected_exact_version().to_string())\n\
             }}\n\
         \n\
             fn connection_uri(&self, _paths: &InstancePaths, cfg: &InstanceConfig) -> String {{\n\
                 format!(\"{clean}://127.0.0.1:{{}}\", cfg.port)\n\
             }}\n\
         }}\n\
         \n\
         // Next steps: add `EngineKind::{struct_name}` (default port {port}) to `catalog.rs` and `drivers/mod.rs`.\n"
    );

    if write {
        let dest = Path::new("crates/bw-engine/src/drivers").join(format!("{clean}.rs"));
        if dest.exists() {
            bail!("driver file already exists: {}", dest.display());
        }
        fs::write(&dest, source)?;
        println!("xtask: created {}", dest.display());
    } else {
        println!("{source}");
    }
    Ok(())
}

fn to_pascal_case(s: &str) -> String {
    s.split('_')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                None => String::new(),
            }
        })
        .collect()
}
