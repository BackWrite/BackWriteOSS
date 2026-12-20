// SPDX-License-Identifier: Apache-2.0

//! `backwrite guard check|parse`.

use anyhow::Result;
use bw_ast::{parse, Policy};
use clap::{Args, Subcommand};

/// Subcommands under `backwrite guard`.
#[derive(Subcommand, Debug)]
pub enum GuardCommands {
    /// Classify one statement and print the guard decision.
    Check(GuardArgs),
    /// Print the parsed statement shape.
    Parse(GuardArgs),
}

/// Statement input.
#[derive(Args, Debug)]
pub struct GuardArgs {
    /// Statement text to inspect.
    #[arg(long)]
    pub sql: String,
}

/// Runs one guard subcommand.
///
/// # Errors
/// Returns an error for an empty statement.
pub fn handle_guard(json: bool, action: GuardCommands) -> Result<()> {
    match action {
        GuardCommands::Check(GuardArgs { sql }) => {
            let verdict = Policy::check(&sql)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&verdict)?);
            } else {
                println!(
                    "{} ({}){}",
                    if verdict.allowed { "allow" } else { "block" },
                    verdict.rule,
                    if verdict.route_to_branch {
                        " -> route to branch"
                    } else {
                        ""
                    }
                );
            }
        }
        GuardCommands::Parse(GuardArgs { sql }) => {
            let statement = parse(&sql)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&statement)?);
            } else {
                println!(
                    "{:?} object={} where={}",
                    statement.kind,
                    statement.object.as_deref().unwrap_or("-"),
                    statement.has_where
                );
            }
        }
    }
    Ok(())
}
