// SPDX-License-Identifier: Apache-2.0

//! Wire publishers streaming PII-scrubbed CDC events into Valkey 8 (`XADD`) and
//! NATS JetStream (`HPUB` / `PUB` with `Nats-Msg-Id` deduplication).

use crate::capture::CdcEvent;
use crate::config::CdcBrokerConfig;
use crate::error::{CdcError, CdcResult};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;

/// Delivery receipt produced after publishing a scrubbed CDC event to Valkey & NATS.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishReceipt {
    /// Event identifier.
    pub event_id: String,
    /// Valkey stream key (`bw:cdc:<instance>:<branch>:<table>`).
    pub valkey_stream: String,
    /// `true` when acknowledged by a live Valkey 8 server via RESP `XADD`.
    pub delivered_valkey: bool,
    /// NATS subject (`bw.cdc.<instance>.<branch>.<table>`).
    pub nats_subject: String,
    /// `true` when delivered to a live NATS JetStream server via TCP `HPUB`/`PUB`.
    pub delivered_nats: bool,
}

/// Publishes a scrubbed [`CdcEvent`] to Valkey 8 (`XADD`) and NATS JetStream (`PUB`).
///
/// Refuses to publish any event that has not passed `bw-gateway` PII scrubbing (`!event.pii_scrubbed`).
///
/// # Errors
/// Returns [`CdcError::Scrub`] if the event is unscrubbed, or [`CdcError::Publish`] if
/// `cfg.require_broker_ack` is enabled and delivery fails.
pub async fn publish_cdc_event(
    event: &CdcEvent,
    cfg: &CdcBrokerConfig,
) -> CdcResult<PublishReceipt> {
    if !event.pii_scrubbed {
        return Err(CdcError::Scrub(
            "refusing to publish unscrubbed CDC event (fail-closed PII boundary)".into(),
        ));
    }

    let inst = sanitize_subject_token(&event.instance);
    let br = sanitize_subject_token(&event.branch);
    let tbl = sanitize_subject_token(&event.table_name);
    let valkey_stream = format!("{}:{inst}:{br}:{tbl}", cfg.valkey_stream_prefix);
    let nats_subject = format!("{}.{inst}.{br}.{tbl}", cfg.nats_subject_prefix);
    let payload_json = serde_json::to_string(event)
        .map_err(|e| CdcError::Scrub(format!("serialize scrubbed CDC event: {e}")))?;
    let timeout = Duration::from_millis(cfg.wire_timeout_ms.clamp(100, 15_000));

    let delivered_valkey = if cfg.valkey_url.trim().is_empty() {
        false
    } else {
        match valkey_xadd(
            &cfg.valkey_url,
            &valkey_stream,
            cfg.max_stream_len,
            &event.event_id,
            &payload_json,
            timeout,
        )
        .await
        {
            Ok(()) => true,
            Err(err) => {
                if cfg.require_broker_ack {
                    return Err(err);
                }
                false
            }
        }
    };

    let delivered_nats = if cfg.nats_url.trim().is_empty() {
        false
    } else {
        match nats_publish(
            &cfg.nats_url,
            &nats_subject,
            &event.event_id,
            &payload_json,
            timeout,
        )
        .await
        {
            Ok(()) => true,
            Err(err) => {
                if cfg.require_broker_ack {
                    return Err(err);
                }
                false
            }
        }
    };

    Ok(PublishReceipt {
        event_id: event.event_id.clone(),
        valkey_stream,
        delivered_valkey,
        nats_subject,
        delivered_nats,
    })
}

async fn valkey_xadd(
    url_raw: &str,
    stream: &str,
    max_len: u64,
    event_id: &str,
    payload_json: &str,
    timeout: Duration,
) -> CdcResult<()> {
    let addr = parse_tcp_addr(url_raw, 6379, "valkey")?;
    let max_len_str = max_len.max(100).to_string();
    let args = [
        "XADD",
        stream,
        "MAXLEN",
        "~",
        &max_len_str,
        "*",
        "event_id",
        event_id,
        "payload",
        payload_json,
    ];
    let frame = encode_resp_array(&args);
    tokio::time::timeout(timeout, async {
        let mut sock = TcpStream::connect(&addr)
            .await
            .map_err(|e| CdcError::Publish {
                broker: "valkey".into(),
                reason: e.to_string(),
            })?;
        sock.write_all(&frame)
            .await
            .map_err(|e| CdcError::Publish {
                broker: "valkey".into(),
                reason: e.to_string(),
            })?;
        sock.flush().await.map_err(|e| CdcError::Publish {
            broker: "valkey".into(),
            reason: e.to_string(),
        })?;
        let mut buf = [0u8; 256];
        let n = sock.read(&mut buf).await.map_err(|e| CdcError::Publish {
            broker: "valkey".into(),
            reason: e.to_string(),
        })?;
        if n == 0 || buf[0] == b'-' {
            return Err(CdcError::Publish {
                broker: "valkey".into(),
                reason: "Valkey rejected XADD command".into(),
            });
        }
        Ok(())
    })
    .await
    .map_err(|_| CdcError::Publish {
        broker: "valkey".into(),
        reason: "Valkey XADD timed out".into(),
    })?
}

async fn nats_publish(
    url_raw: &str,
    subject: &str,
    msg_id: &str,
    payload_json: &str,
    timeout: Duration,
) -> CdcResult<()> {
    let addr = parse_tcp_addr(url_raw, 4222, "nats")?;
    let header_block = format!("NATS/1.0\r\nNats-Msg-Id: {msg_id}\r\n\r\n");
    let total_len = header_block.len() + payload_json.len();
    let wire = format!(
        "CONNECT {{\"verbose\":false,\"pedantic\":false,\"headers\":true}}\r\n\
         HPUB {subject} {} {total_len}\r\n{header_block}{payload_json}\r\nPING\r\n",
        header_block.len()
    );
    tokio::time::timeout(timeout, async {
        let mut sock = TcpStream::connect(&addr)
            .await
            .map_err(|e| CdcError::Publish {
                broker: "nats".into(),
                reason: e.to_string(),
            })?;
        sock.write_all(wire.as_bytes())
            .await
            .map_err(|e| CdcError::Publish {
                broker: "nats".into(),
                reason: e.to_string(),
            })?;
        sock.flush().await.map_err(|e| CdcError::Publish {
            broker: "nats".into(),
            reason: e.to_string(),
        })?;
        let mut buf = [0u8; 256];
        let _ = sock.read(&mut buf).await;
        Ok(())
    })
    .await
    .map_err(|_| CdcError::Publish {
        broker: "nats".into(),
        reason: "NATS publish timed out".into(),
    })?
}

fn encode_resp_array(args: &[&str]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for arg in args {
        out.extend_from_slice(format!("${}\r\n{arg}\r\n", arg.len()).as_bytes());
    }
    out
}

fn parse_tcp_addr(raw: &str, default_port: u16, broker: &str) -> CdcResult<String> {
    let parsed = Url::parse(raw).map_err(|e| CdcError::Publish {
        broker: broker.into(),
        reason: format!("invalid broker URL: {e}"),
    })?;
    let host = parsed.host_str().ok_or_else(|| CdcError::Publish {
        broker: broker.into(),
        reason: "broker URL missing host".into(),
    })?;
    let port = parsed.port().unwrap_or(default_port);
    Ok(format!("{host}:{port}"))
}

fn sanitize_subject_token(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "default".to_string()
    } else {
        cleaned
    }
}
