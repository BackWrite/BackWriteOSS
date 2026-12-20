// SPDX-License-Identifier: Apache-2.0

//! CLI subcommands for `backwrite multiplayer`.

use anyhow::Result;
use bw_multiplayer::{AgentEventKind, MultiplayerConfig, MultiplayerHub};
use clap::Subcommand;
use std::path::Path;

#[derive(Subcommand, Debug)]
pub enum MultiplayerCommands {
    /// Claim an exclusive branch or table lock for an AI coding/ops agent.
    Claim {
        #[arg(long, default_value = "app-db")]
        instance: String,
        #[arg(long)]
        branch: String,
        #[arg(long)]
        agent: String,
        #[arg(long, value_delimiter = ',')]
        tables: Vec<String>,
        #[arg(long, default_value = "")]
        intent: String,
        #[arg(long)]
        ttl_sec: Option<u64>,
    },
    /// Renew an active agent lock lease.
    Renew {
        #[arg(long, default_value = "app-db")]
        instance: String,
        #[arg(long)]
        branch: String,
        #[arg(long)]
        agent: String,
        #[arg(long)]
        ttl_sec: Option<u64>,
    },
    /// Release agent lock leases on a branch.
    Release {
        #[arg(long, default_value = "app-db")]
        instance: String,
        #[arg(long)]
        branch: String,
        #[arg(long)]
        agent: Option<String>,
    },
    /// List active branch & table locks.
    Locks {
        #[arg(long)]
        instance: Option<String>,
        #[arg(long)]
        branch: Option<String>,
    },
    /// Atomically hand off a branch + lock lease + encrypted context note to another agent.
    Handoff {
        #[arg(long, default_value = "app-db")]
        instance: String,
        #[arg(long)]
        branch: String,
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        summary: String,
        #[arg(long)]
        ttl_sec: Option<u64>,
    },
    /// Publish a PII-scrubbed, AES-256-GCM encrypted shared agent memory note.
    Note {
        #[arg(long, default_value = "app-db")]
        instance: String,
        #[arg(long)]
        branch: String,
        #[arg(long)]
        agent: String,
        #[arg(long)]
        title: String,
        #[arg(long)]
        body: String,
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,
    },
    /// Semantically search shared encrypted agent notes.
    SearchNotes {
        #[arg(long)]
        query: String,
        #[arg(long)]
        instance: Option<String>,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value_t = 10)]
        limit: usize,
    },
    /// Broadcast a typed multiplayer agent status event.
    Broadcast {
        #[arg(long, default_value = "app-db")]
        instance: String,
        #[arg(long)]
        branch: String,
        #[arg(long)]
        agent: String,
        #[arg(long, default_value = "agent.status")]
        kind: String,
        #[arg(long)]
        summary: String,
    },
    /// Tail recent multiplayer agent events.
    Events {
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
}

pub async fn handle_multiplayer(
    bw_home: &Path,
    action: MultiplayerCommands,
    json: bool,
) -> Result<()> {
    let hub = MultiplayerHub::open(bw_home, MultiplayerConfig::default())?;
    match action {
        MultiplayerCommands::Claim {
            instance,
            branch,
            agent,
            tables,
            intent,
            ttl_sec,
        } => {
            let recs = hub
                .claim_branch(&instance, &branch, &agent, &tables, &intent, ttl_sec)
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&recs)?);
            } else {
                println!(
                    "backwrite multiplayer: '{}' claimed {} scope(s) on {}/{}",
                    agent,
                    recs.len(),
                    instance,
                    branch
                );
            }
        }
        MultiplayerCommands::Renew {
            instance,
            branch,
            agent,
            ttl_sec,
        } => {
            let recs = hub
                .renew_branch(&instance, &branch, &agent, ttl_sec)
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&recs)?);
            } else {
                println!(
                    "backwrite multiplayer: renewed {} lock(s) for '{}'",
                    recs.len(),
                    agent
                );
            }
        }
        MultiplayerCommands::Release {
            instance,
            branch,
            agent,
        } => {
            let n = hub
                .release_branch(&instance, &branch, agent.as_deref())
                .await?;
            if json {
                println!("{}", serde_json::json!({ "released": n }));
            } else {
                println!("backwrite multiplayer: released {n} lock(s)");
            }
        }
        MultiplayerCommands::Locks { instance, branch } => {
            let locks = hub
                .locks()
                .list_active(instance.as_deref(), branch.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&locks)?);
            } else {
                for l in &locks {
                    println!(
                        "{}/{}::{}  agent={}  expires={}",
                        l.instance, l.branch, l.table_scope, l.agent_id, l.expires_at
                    );
                }
            }
        }
        MultiplayerCommands::Handoff {
            instance,
            branch,
            from,
            to,
            summary,
            ttl_sec,
        } => {
            let rec = hub
                .handoff_branch(&instance, &branch, &from, &to, &summary, ttl_sec)
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rec)?);
            } else {
                println!(
                    "backwrite multiplayer: handed off {}/{} from '{}' -> '{}' (note={})",
                    instance, branch, from, to, rec.note.note_id
                );
            }
        }
        MultiplayerCommands::Note {
            instance,
            branch,
            agent,
            title,
            body,
            tags,
        } => {
            let note = hub
                .publish_note(&instance, &branch, &agent, &title, &body, &tags)
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&note)?);
            } else {
                println!(
                    "backwrite multiplayer: encrypted note '{}' ({})",
                    note.title, note.note_id
                );
            }
        }
        MultiplayerCommands::SearchNotes {
            query,
            instance,
            branch,
            limit,
        } => {
            let hits =
                hub.memory()
                    .search(&query, instance.as_deref(), branch.as_deref(), limit)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&hits)?);
            } else {
                for h in &hits {
                    println!(
                        "[{:.2}] ({}/{}) {} — {}",
                        h.score, h.note.agent_id, h.note.branch, h.note.title, h.note.body
                    );
                }
            }
        }
        MultiplayerCommands::Broadcast {
            instance,
            branch,
            agent,
            kind,
            summary,
        } => {
            let k = AgentEventKind::parse_strict(&kind)
                .ok_or_else(|| anyhow::anyhow!("unknown event kind '{kind}'"))?;
            let ev = hub
                .broadcast_status(k, &instance, &branch, &agent, &summary)
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&ev)?);
            } else {
                println!(
                    "backwrite multiplayer: broadcast {} on {}",
                    ev.kind.as_slug(),
                    ev.subject
                );
            }
        }
        MultiplayerCommands::Events { branch, limit } => {
            let events = hub.bus().tail(branch.as_deref(), limit)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&events)?);
            } else {
                for ev in &events {
                    println!(
                        "{}  {}  {}  {}",
                        ev.timestamp,
                        ev.kind.as_slug(),
                        ev.agent_id,
                        ev.summary
                    );
                }
            }
        }
    }
    Ok(())
}
