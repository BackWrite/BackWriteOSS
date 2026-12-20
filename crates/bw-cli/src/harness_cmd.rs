// SPDX-License-Identifier: Apache-2.0

//! CLI subcommands for `backwrite harness` (all 8 lightweight air-gapped test harnesses).

use anyhow::Result;
use bw_harnesses::{
    generate_synthetic_seed, replay_sqlite_shadow_workload, HarnessSuite, RecordCassetteInput,
};
use clap::Subcommand;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Subcommand, Debug)]
pub enum HarnessCommands {
    /// Inspect summary status of all 8 local test harnesses.
    Status,
    /// List captured emails in the Mailpit/SMTP inbox.
    Mail {
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        search: Option<String>,
    },
    /// List captured outbound webhooks.
    Webhooks {
        #[arg(long)]
        branch: Option<String>,
    },
    /// Capture an outbound SMS/OTP message or list captured SMS messages.
    Sms {
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        to: Option<String>,
        /// Optional message body to capture directly.
        #[arg(long)]
        capture_body: Option<String>,
    },
    /// Store an object in the local S3 stub.
    S3Put {
        #[arg(long)]
        bucket: String,
        #[arg(long)]
        key: String,
        #[arg(long)]
        content: String,
    },
    /// Generate deterministic synthetic PII fixture rows + SQL INSERTs.
    Seed {
        #[arg(long, default_value = "customers")]
        table: String,
        #[arg(long, default_value_t = 5)]
        count: usize,
        #[arg(long, default_value = "backwrite-seed")]
        seed: String,
    },
    /// Issue a local HS256 JWT + Postgres `SET LOCAL` RLS snippet.
    JwtIssue {
        #[arg(long)]
        sub: String,
        #[arg(long, default_value = "authenticated")]
        role: String,
        #[arg(long, default_value = "local")]
        org_id: String,
        #[arg(long, default_value = "tenant_01")]
        tenant_id: String,
        #[arg(long, default_value_t = 3600)]
        ttl_secs: u64,
    },
    /// Verify a local test JWT issued by Backwrite.
    JwtVerify {
        #[arg(long)]
        token: String,
    },
    /// Record an offline HTTP VCR cassette entry.
    CassetteRecord {
        #[arg(long)]
        cassette: String,
        #[arg(long, default_value = "GET")]
        method: String,
        #[arg(long)]
        url: String,
        #[arg(long, default_value_t = 200)]
        status: u16,
        #[arg(long)]
        response_body: String,
    },
    /// Replay a read-only shadow SQL workload against a SQLite branch file.
    ShadowReplay {
        #[arg(long)]
        db_path: PathBuf,
        #[arg(long = "query", required = true)]
        queries: Vec<String>,
    },
}

pub fn handle_harness(bw_home: &Path, action: HarnessCommands, json: bool) -> Result<()> {
    let suite = HarnessSuite::open(bw_home)?;
    match action {
        HarnessCommands::Status => {
            let st = suite.status()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else {
                println!(
                    "harnesses: mail={} webhooks={} sms={} cassettes={} s3={}",
                    st.mail_count, st.webhook_count, st.sms_count, st.cassette_count, st.s3_root
                );
            }
        }
        HarnessCommands::Mail { branch, search } => {
            let list = suite.mail.list(branch.as_deref(), search.as_deref(), 50)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else {
                for m in &list {
                    println!("{}  [{}] {} -> {:?}", m.id, m.branch, m.subject, m.to_addrs);
                }
            }
        }
        HarnessCommands::Webhooks { branch } => {
            let list = suite.webhooks.list(branch.as_deref(), 50)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else {
                for w in &list {
                    println!("{}  [{}] {} {}", w.id, w.branch, w.method, w.path);
                }
            }
        }
        HarnessCommands::Sms {
            branch,
            to,
            capture_body,
        } => {
            if let Some(body) = capture_body {
                let msg = suite.sms.capture(
                    branch.as_deref().unwrap_or("default"),
                    "sms",
                    to.as_deref().unwrap_or("+15550100"),
                    "Backwrite",
                    &body,
                )?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&msg)?);
                } else {
                    println!("captured sms {} (otp={:?})", msg.id, msg.extracted_otp);
                }
            } else {
                let list = suite.sms.list(branch.as_deref(), to.as_deref(), 50)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&list)?);
                } else {
                    for s in &list {
                        println!(
                            "{}  to={}  otp={:?}  {}",
                            s.id, s.to_number, s.extracted_otp, s.body
                        );
                    }
                }
            }
        }
        HarnessCommands::S3Put {
            bucket,
            key,
            content,
        } => {
            let meta = suite.s3.put_object(&bucket, &key, content.as_bytes())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&meta)?);
            } else {
                println!(
                    "s3://{}/{} ({} bytes, sha256={})",
                    meta.bucket, meta.key, meta.size_bytes, meta.etag_sha256
                );
            }
        }
        HarnessCommands::Seed { table, count, seed } => {
            let batch = generate_synthetic_seed(&table, count, &seed)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&batch)?);
            } else {
                print!("{}", batch.insert_sql);
            }
        }
        HarnessCommands::JwtIssue {
            sub,
            role,
            org_id,
            tenant_id,
            ttl_secs,
        } => {
            let issued = suite
                .jwt
                .issue(&sub, &role, &org_id, &tenant_id, ttl_secs)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&issued)?);
            } else {
                println!("{}", issued.token);
            }
        }
        HarnessCommands::JwtVerify { token } => {
            let claims = suite.jwt.verify(&token)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&claims)?);
            } else {
                println!(
                    "valid JWT: sub={} role={} org={} tenant={}",
                    claims.sub, claims.role, claims.org_id, claims.tenant_id
                );
            }
        }
        HarnessCommands::CassetteRecord {
            cassette,
            method,
            url,
            status,
            response_body,
        } => {
            let hdrs = BTreeMap::new();
            let entry = suite.cassettes.record(RecordCassetteInput {
                cassette: &cassette,
                method: &method,
                url: &url,
                request_body: "",
                response_status: status,
                response_headers: &hdrs,
                response_body: &response_body,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&entry)?);
            } else {
                println!(
                    "recorded cassette '{}' {} {} -> HTTP {}",
                    entry.cassette, entry.method, entry.url, entry.response_status
                );
            }
        }
        HarnessCommands::ShadowReplay { db_path, queries } => {
            let report = replay_sqlite_shadow_workload(&db_path, &queries)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "shadow replay: {}/{} passed (p50={}us, p95={}us)",
                    report.passed, report.total_queries, report.p50_us, report.p95_us
                );
            }
        }
    }
    Ok(())
}
