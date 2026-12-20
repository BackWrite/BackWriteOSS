// SPDX-License-Identifier: Apache-2.0

//! CLI subcommands for `backwrite cdc`.

use anyhow::Result;
use bw_cdc::{
    install_sqlite_cdc_triggers, parse_postgres_wal_line, CdcBrokerConfig, CdcPipeline,
    CdcScrubConfig, CdcSourceEngine, CdcStreamConfig,
};
use clap::Subcommand;
use std::path::{Path, PathBuf};

#[derive(Subcommand, Debug)]
pub enum CdcCommands {
    /// Register or update a logical-replication CDC stream.
    Register {
        /// Unique stream ID.
        #[arg(long)]
        stream_id: String,
        /// Target instance name.
        #[arg(long, default_value = "app-db")]
        instance: String,
        /// Target branch name.
        #[arg(long, default_value = "main")]
        branch: String,
        /// Source engine (`postgres_wal`, `mysql_binlog`, `mariadb_binlog`, `mongo_oplog`, `sqlite_wal`).
        #[arg(long, default_value = "sqlite_wal")]
        engine: String,
        /// Optional Valkey 8 URL (`redis://127.0.0.1:6379`).
        #[arg(long, default_value = "")]
        valkey_url: String,
        /// Optional NATS JetStream URL (`nats://127.0.0.1:4222`).
        #[arg(long, default_value = "")]
        nats_url: String,
    },
    /// List registered CDC streams.
    Streams,
    /// Install SQLite CDC triggers on a local branch SQLite table.
    InstallSqliteTriggers {
        /// Path to branch SQLite database file.
        #[arg(long)]
        db_path: PathBuf,
        /// Table name to track.
        #[arg(long)]
        table: String,
        /// Comma-separated columns to capture.
        #[arg(long, value_delimiter = ',')]
        columns: Vec<String>,
    },
    /// Poll a local SQLite CDC outbox, scrub PII via `bw-gateway`, and publish.
    PollSqlite {
        /// Stream ID.
        #[arg(long)]
        stream_id: String,
        /// Path to branch SQLite database file.
        #[arg(long)]
        db_path: PathBuf,
        /// Max events to ingest in one batch.
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    /// Ingest a PostgreSQL logical WAL `test_decoding` line through the PII scrubber.
    IngestWal {
        /// Registered stream ID.
        #[arg(long)]
        stream_id: String,
        /// Replication LSN coordinate.
        #[arg(long, default_value = "0/1")]
        lsn: String,
        /// Raw PostgreSQL `test_decoding` line.
        #[arg(long)]
        line: String,
    },
    /// Tail recent PII-scrubbed CDC events.
    Events {
        /// Optional stream filter.
        #[arg(long)]
        stream_id: Option<String>,
        /// Max events to return.
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
    /// Inspect a stream's durable checkpoint.
    Checkpoint {
        /// Stream ID.
        #[arg(long)]
        stream_id: String,
    },
}

pub async fn handle_cdc(bw_home: &Path, action: CdcCommands, json: bool) -> Result<()> {
    let pipeline = CdcPipeline::open(bw_home)?;
    match action {
        CdcCommands::Register {
            stream_id,
            instance,
            branch,
            engine,
            valkey_url,
            nats_url,
        } => {
            let eng = CdcSourceEngine::parse_strict(&engine)
                .ok_or_else(|| anyhow::anyhow!("unsupported CDC engine '{engine}'"))?;
            let cfg = CdcStreamConfig {
                stream_id,
                instance,
                branch,
                engine: eng,
                slot_or_namespace: String::new(),
                include_tables: Vec::new(),
                brokers: CdcBrokerConfig {
                    valkey_url,
                    nats_url,
                    ..CdcBrokerConfig::default()
                },
                scrub: CdcScrubConfig::default(),
            };
            pipeline.register_stream(&cfg)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&cfg)?);
            } else {
                println!(
                    "backwrite cdc: registered stream '{}' ({} on {}/{})",
                    cfg.stream_id,
                    cfg.engine.as_str(),
                    cfg.instance,
                    cfg.branch
                );
            }
        }
        CdcCommands::Streams => {
            let streams = pipeline.store().list_streams()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&streams)?);
            } else {
                for s in &streams {
                    println!(
                        "{}  {}  {}/{}",
                        s.stream_id,
                        s.engine.as_str(),
                        s.instance,
                        s.branch
                    );
                }
            }
        }
        CdcCommands::InstallSqliteTriggers {
            db_path,
            table,
            columns,
        } => {
            install_sqlite_cdc_triggers(&db_path, &table, &columns)?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({ "installed": true, "table": table, "columns": columns })
                );
            } else {
                println!("backwrite cdc: installed SQLite triggers on '{table}'");
            }
        }
        CdcCommands::PollSqlite {
            stream_id,
            db_path,
            limit,
        } => {
            let outcomes = pipeline
                .poll_and_ingest_sqlite(&stream_id, &db_path, limit)
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&outcomes)?);
            } else {
                println!(
                    "backwrite cdc: scrubbed & ingested {} SQLite change(s) on '{}'",
                    outcomes.len(),
                    stream_id
                );
            }
        }
        CdcCommands::IngestWal {
            stream_id,
            lsn,
            line,
        } => {
            let cfg = pipeline.store().get_stream(&stream_id)?;
            let ev = parse_postgres_wal_line(&stream_id, &cfg.instance, &cfg.branch, &lsn, &line)?;
            let out = pipeline.ingest_event(ev).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!(
                    "backwrite cdc: ingested {} (scrubbed={:?}, valkey={}, nats={})",
                    out.event.event_id,
                    out.event.scrubbed_columns,
                    out.receipt.delivered_valkey,
                    out.receipt.delivered_nats
                );
            }
        }
        CdcCommands::Events { stream_id, limit } => {
            let events = pipeline.store().tail_events(stream_id.as_deref(), limit)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&events)?);
            } else {
                for ev in &events {
                    println!(
                        "{}  {}  {}.{}  scrubbed={:?}",
                        ev.coordinate,
                        ev.operation.as_str(),
                        ev.schema_name,
                        ev.table_name,
                        ev.scrubbed_columns
                    );
                }
            }
        }
        CdcCommands::Checkpoint { stream_id } => {
            let cp = pipeline.store().get_checkpoint(&stream_id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&cp)?);
            } else if let Some(c) = cp {
                println!(
                    "{}  coord={}  processed={}",
                    c.stream_id, c.coordinate, c.events_processed
                );
            } else {
                println!("backwrite cdc: no checkpoint yet for '{stream_id}'");
            }
        }
    }
    Ok(())
}
