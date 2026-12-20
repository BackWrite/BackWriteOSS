// SPDX-License-Identifier: Apache-2.0

//! Repository automation and code generators (`cargo xtask`).
//!
//! Provides deterministic generators for engine checksum manifests (`gen-catalog`)
//! and boilerplate `EngineDriver` scaffolds (`new-driver`).

mod gen_catalog;
mod new_driver;
mod release;

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "xtask",
    about = "Backwrite repository automation and code generators"
)]
struct Cli {
    #[command(subcommand)]
    command: XtaskCommand,
}

#[derive(Subcommand, Debug)]
enum XtaskCommand {
    #[command(flatten)]
    Release(release::ReleaseCommands),
    /// Emit or verify the deterministic JSON/Rust SHA-256 catalog manifest from local bundles.
    GenCatalog {
        /// Directory containing `<engine>-<full_version>-<platform>.tar.zst` release bundles.
        #[arg(long)]
        bundles_dir: Option<PathBuf>,
        #[arg(long, default_value = "dist/engines/manifest.json")]
        manifest: PathBuf,
        #[arg(long, default_value = "dist/engines/manifest.json.sig")]
        signature: PathBuf,
        #[arg(long, default_value = "crates/bw-engine/src/catalog.rs")]
        catalog: PathBuf,

        /// Output JSON manifest path (prints to stdout when omitted).
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Audit catalog invariants and (for release builds) fail if any daemon digest is unset.
    VerifyCatalog {
        /// Fail with non-zero exit if any daemon artifact has an unset (`None`) SHA-256 digest.
        #[arg(long)]
        require_digests: bool,
    },

    /// Package a local engine binary directory into a deterministic `.tar.zst`,
    /// SHA-256 checksum, Ed25519 signature, and CycloneDX 1.5 SBOM for air-gapped installs.
    BuildLocalBundle {
        /// Target catalog specifier (e.g., `postgres@19`, `mariadb@11.8`).
        #[arg(long)]
        spec: String,
        /// Directory containing `bin/<engine>` binaries to package.
        #[arg(long)]
        src_dir: PathBuf,
        /// Output directory where `.tar.zst`, `.sha256`, `.sig`, `.pub`, and `.cdx.json` are written.
        #[arg(long)]
        out_dir: PathBuf,
    },

    /// Generate a clean `EngineDriver` module and unit test scaffold for a new engine.
    NewDriver {
        /// Lowercase engine identifier (e.g., `cockroach`, `surreal`).
        name: String,

        /// Default localhost TCP port (use `0` for embedded zero-daemon engines).
        #[arg(long, default_value_t = 5432)]
        port: u16,

        /// Write the generated file into `crates/bw-engine/src/drivers/<name>.rs` instead of stdout.
        #[arg(long)]
        write: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        XtaskCommand::Release(command) => release::run(command),
        XtaskCommand::GenCatalog {
            bundles_dir,
            out,
            manifest,
            signature,
            catalog,
        } => {
            if let Some(directory) = bundles_dir {
                gen_catalog::run(&directory, out.as_deref())
            } else {
                release::run(release::ReleaseCommands::ApplyReleaseCatalog {
                    manifest,
                    signature,
                    catalog,
                })
            }
        }
        XtaskCommand::VerifyCatalog { require_digests } => gen_catalog::verify(require_digests),
        XtaskCommand::BuildLocalBundle {
            spec,
            src_dir,
            out_dir,
        } => gen_catalog::build_local_bundle(&spec, &src_dir, &out_dir),
        XtaskCommand::NewDriver { name, port, write } => new_driver::run(&name, port, write),
    }
}
