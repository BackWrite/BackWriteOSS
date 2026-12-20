// SPDX-License-Identifier: Apache-2.0

//! Multiplayer agent coordination backed by live Valkey RESP branch locks
//! (`SET ... NX EX`, `EXPIRE`, `DEL`), NATS TCP event broadcasts (`PUB bw.cow.<branch>`),
//! and durable SQLite [`LineageStore`] mirroring so solo/air-gapped workflows work
//! seamlessly even when Valkey or NATS is offline.

use crate::config::MultiplayerSection;
use crate::error::{CowError, CowResult};
use crate::lineage::{BranchLockRecord, LineageStore};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;

const WIRE_TIMEOUT: Duration = Duration::from_millis(800);

/// Receipt returned when broadcasting a multiplayer branch event over NATS.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BroadcastReceipt {
    /// NATS subject published to (e.g., `"bw.cow.claude-auth"`).
    pub subject: String,
    /// Event type slug (e.g., `"branch.created"`, `"lock.claimed"`, `"handoff.ready"`).
    pub event_type: String,
    /// `true` when delivered to a live NATS server over TCP; `false` when offline/local-only.
    pub delivered_nats: bool,
    /// Serialized JSON event payload.
    pub payload_json: String,
    /// UTC timestamp when the broadcast was emitted.
    pub timestamp: DateTime<Utc>,
}

/// Outcome returned by [`MultiplayerCoordinator`] lock operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockReceipt {
    /// Persisted lock record.
    pub lock: BranchLockRecord,
    /// `true` when synchronized with a live Valkey server via RESP.
    pub synced_valkey: bool,
    /// Optional NATS event broadcast receipt.
    pub broadcast: Option<BroadcastReceipt>,
}

/// Coordinates exclusive branch locks (Valkey RESP + SQLite mirror) and
/// real-time multiplayer notifications (NATS TCP `PUB`).
#[derive(Debug, Clone)]
pub struct MultiplayerCoordinator {
    cfg: MultiplayerSection,
}

impl MultiplayerCoordinator {
    /// Creates a coordinator using `[multiplayer]` config coordinates.
    pub fn new(cfg: MultiplayerSection) -> Self {
        Self { cfg }
    }

    /// Acquires an exclusive multiplayer branch lock in Valkey (if reachable) and
    /// persists the authoritative lease in `store`, broadcasting `lock.claimed` to NATS.
    ///
    /// # Errors
    /// Returns [`CowError::BranchLocked`] if another agent already owns the branch in
    /// Valkey or SQLite.
    pub async fn claim_branch(
        &self,
        store: &LineageStore,
        instance: &str,
        branch: &str,
        agent_id: &str,
        tables: &[String],
        ttl_sec: Option<u64>,
    ) -> CowResult<LockReceipt> {
        let lease = ttl_sec.unwrap_or(self.cfg.default_lock_ttl_sec).max(10);
        let key = valkey_lock_key(instance, branch, tables);
        if let Some(existing) = store.get_active_lock(instance, branch, Utc::now())? {
            if existing.agent_id == agent_id {
                return self
                    .renew_lock(store, instance, branch, agent_id, Some(lease))
                    .await;
            }
        }
        let lock = store.claim_lock(instance, branch, agent_id, tables, lease)?;
        let synced_valkey = if self.cfg.valkey_url.is_empty() {
            false
        } else {
            match valkey_set_nx_ex(&self.cfg.valkey_url, &key, &lock.lock_token, lease).await {
                Ok(true) => true,
                outcome => {
                    store.release_lock_token(instance, branch, &lock.lock_token)?;
                    return Err(CowError::BranchLocked {
                        branch: branch.into(),
                        holder: if outcome.is_err() {
                            "distributed lease service unavailable".into()
                        } else {
                            "remote lease already held".into()
                        },
                        expires_at: format!("+{lease}s"),
                    });
                }
            }
        };

        let broadcast = self
            .broadcast_event(
                instance,
                branch,
                "lock.claimed",
                agent_id,
                &format!("Claimed branch '{branch}' (ttl={lease}s)"),
            )
            .await;

        Ok(LockReceipt {
            lock,
            synced_valkey,
            broadcast: Some(broadcast),
        })
    }

    /// Renews (extends) an active multiplayer lock lease in Valkey (if reachable)
    /// and updates the lease expiration in SQLite.
    ///
    /// # Errors
    /// Returns [`CowError::BranchLocked`] if no active lock exists or another agent owns it.
    pub async fn renew_lock(
        &self,
        store: &LineageStore,
        instance: &str,
        branch: &str,
        agent_id: &str,
        ttl_sec: Option<u64>,
    ) -> CowResult<LockReceipt> {
        let lease = ttl_sec.unwrap_or(self.cfg.default_lock_ttl_sec).max(10);
        let lock = store.renew_lock(instance, branch, agent_id, lease)?;
        let key = valkey_lock_key(instance, branch, &lock.tables);
        let synced_valkey = if self.cfg.valkey_url.is_empty() {
            false
        } else {
            match valkey_compare(
                &self.cfg.valkey_url,
                &key,
                &lock.lock_token,
                Some(&lock.lock_token),
                lease,
            )
            .await
            {
                Ok(true) => true,
                _ => {
                    store.release_lock_token(instance, branch, &lock.lock_token)?;
                    return Err(CowError::BranchLocked {
                        branch: branch.into(),
                        holder: "remote lease lost or unavailable".into(),
                        expires_at: Utc::now().to_rfc3339(),
                    });
                }
            }
        };

        let broadcast = self
            .broadcast_event(
                instance,
                branch,
                "lock.renewed",
                agent_id,
                &format!("Renewed lock on '{branch}' (+{lease}s)"),
            )
            .await;

        Ok(LockReceipt {
            lock,
            synced_valkey,
            broadcast: Some(broadcast),
        })
    }

    /// Releases a multiplayer branch lock in Valkey (if reachable) and SQLite,
    /// broadcasting `lock.released` to NATS.
    ///
    /// # Errors
    /// Returns [`CowError::BranchLocked`] if another agent owns the lock.
    pub async fn release_lock(
        &self,
        store: &LineageStore,
        instance: &str,
        branch: &str,
        agent_id: Option<&str>,
    ) -> CowResult<(bool, bool)> {
        let existing = store.get_active_lock(instance, branch, Utc::now())?;
        if let Some(lock) = &existing {
            if agent_id.is_some_and(|agent| agent != lock.agent_id) {
                return Err(CowError::BranchLocked {
                    branch: branch.into(),
                    holder: lock.agent_id.clone(),
                    expires_at: lock.expires_at.to_rfc3339(),
                });
            }
        }
        let synced_valkey = if self.cfg.valkey_url.is_empty() {
            false
        } else {
            let lock = existing.as_ref().ok_or_else(|| {
                CowError::InvalidConfig(
                    "cannot release a distributed lease without its exact local ownership token"
                        .into(),
                )
            })?;
            let key = valkey_lock_key(instance, branch, &lock.tables);
            if !valkey_compare(&self.cfg.valkey_url, &key, &lock.lock_token, None, 0)
                .await
                .unwrap_or(false)
            {
                return Err(CowError::BranchLocked {
                    branch: branch.into(),
                    holder: "remote lease changed or service unavailable".into(),
                    expires_at: Utc::now().to_rfc3339(),
                });
            }
            true
        };
        let released = match &existing {
            Some(lock) => store.release_lock_token(instance, branch, &lock.lock_token)?,
            None => store.release_lock(instance, branch, agent_id)?,
        };

        if released {
            let _ = self
                .broadcast_event(
                    instance,
                    branch,
                    "lock.released",
                    agent_id.unwrap_or("system"),
                    &format!("Released lock on '{branch}'"),
                )
                .await;
        }
        Ok((released, synced_valkey))
    }

    /// Atomically transfers multiplayer branch ownership and lock lease to `to_agent`
    /// in Valkey + SQLite and publishes `handoff.ready` over NATS.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] on storage failure.
    pub async fn handoff_branch(
        &self,
        store: &LineageStore,
        instance: &str,
        branch: &str,
        to_agent: &str,
        note: Option<String>,
        ttl_sec: Option<u64>,
    ) -> CowResult<LockReceipt> {
        let lease = ttl_sec.unwrap_or(self.cfg.default_lock_ttl_sec).max(10);
        let previous = store.get_active_lock(instance, branch, Utc::now())?;
        let lock = store.handoff_lock(instance, branch, to_agent, note.clone(), lease)?;
        let key = valkey_lock_key(instance, branch, &lock.tables);
        let synced_valkey = if self.cfg.valkey_url.is_empty() {
            false
        } else {
            let previous = previous.ok_or_else(|| {
                CowError::InvalidConfig(
                    "distributed handoff requires a known existing lease".into(),
                )
            })?;
            if !valkey_compare(
                &self.cfg.valkey_url,
                &key,
                &previous.lock_token,
                Some(&lock.lock_token),
                lease,
            )
            .await
            .unwrap_or(false)
            {
                store.release_lock_token(instance, branch, &lock.lock_token)?;
                return Err(CowError::BranchLocked {
                    branch: branch.into(),
                    holder: "handoff could not atomically replace the remote ownership token"
                        .into(),
                    expires_at: Utc::now().to_rfc3339(),
                });
            }
            true
        };

        let summary = note.unwrap_or_else(|| format!("Handed off branch '{branch}' to {to_agent}"));
        let broadcast = self
            .broadcast_event(instance, branch, "handoff.ready", to_agent, &summary)
            .await;

        Ok(LockReceipt {
            lock,
            synced_valkey,
            broadcast: Some(broadcast),
        })
    }

    /// Publishes a structured JSON lifecycle event to NATS (`PUB bw.cow.<branch>`).
    /// Degrades gracefully to local-only (`delivered_nats = false`) when NATS is offline.
    pub async fn broadcast_event(
        &self,
        instance: &str,
        branch: &str,
        event_type: &str,
        actor: &str,
        summary: &str,
    ) -> BroadcastReceipt {
        let now = Utc::now();
        let clean_branch = branch.replace('/', ".");
        let subject = format!("bw.cow.{instance}.{clean_branch}");
        let payload = serde_json::json!({
            "instance": instance,
            "branch": branch,
            "event": event_type,
            "actor": actor,
            "summary": summary,
            "timestamp": now.to_rfc3339(),
        });
        let payload_json = payload.to_string();
        let delivered_nats = nats_publish(&self.cfg.nats_url, &subject, &payload_json)
            .await
            .is_ok();

        BroadcastReceipt {
            subject,
            event_type: event_type.to_string(),
            delivered_nats,
            payload_json,
            timestamp: now,
        }
    }
}

fn valkey_lock_key(instance: &str, branch: &str, _tables: &[String]) -> String {
    format!("bw:lock:{instance}:{branch}")
}

fn parse_host_port(raw_url: &str, default_port: u16) -> Result<String, ()> {
    let parsed = Url::parse(raw_url).map_err(|_| ())?;
    let host = parsed.host_str().ok_or(())?;
    let port = parsed.port().unwrap_or(default_port);
    Ok(format!("{host}:{port}"))
}

fn encode_resp_array(args: &[&str]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for a in args {
        out.extend_from_slice(format!("${}\r\n{}\r\n", a.len(), a).as_bytes());
    }
    out
}

async fn send_valkey_cmd(valkey_url: &str, args: &[&str]) -> Result<String, ()> {
    let addr = parse_host_port(valkey_url, 6379)?;
    let mut stream = tokio::time::timeout(WIRE_TIMEOUT, TcpStream::connect(&addr))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
    let frame = encode_resp_array(args);
    tokio::time::timeout(WIRE_TIMEOUT, stream.write_all(&frame))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
    let mut buf = [0u8; 256];
    let n = tokio::time::timeout(WIRE_TIMEOUT, stream.read(&mut buf))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
    Ok(String::from_utf8_lossy(&buf[..n]).to_string())
}

async fn valkey_set_nx_ex(
    valkey_url: &str,
    key: &str,
    val: &str,
    ttl_sec: u64,
) -> Result<bool, ()> {
    let ttl = ttl_sec.to_string();
    let resp = send_valkey_cmd(valkey_url, &["SET", key, val, "NX", "EX", &ttl]).await?;
    Ok(resp.starts_with("+OK"))
}

async fn valkey_compare(
    url: &str,
    key: &str,
    expected: &str,
    replacement: Option<&str>,
    ttl: u64,
) -> Result<bool, ()> {
    let ttl = ttl.to_string();
    let script = if replacement.is_some() {
        "if redis.call('GET',KEYS[1])~=ARGV[1] then return 0 end; redis.call('SET',KEYS[1],ARGV[2],'EX',ARGV[3]); return 1"
    } else {
        "if redis.call('GET',KEYS[1])~=ARGV[1] then return 0 end; return redis.call('DEL',KEYS[1])"
    };
    let response = send_valkey_cmd(
        url,
        &[
            "EVAL",
            script,
            "1",
            key,
            expected,
            replacement.unwrap_or(""),
            &ttl,
        ],
    )
    .await?;
    Ok(response.trim() == ":1")
}

async fn nats_publish(nats_url: &str, subject: &str, payload: &str) -> Result<(), ()> {
    let addr = parse_host_port(nats_url, 4222)?;
    let mut stream = tokio::time::timeout(WIRE_TIMEOUT, TcpStream::connect(&addr))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
    // Read optional INFO banner without blocking if server doesn't send one immediately
    let mut banner = [0u8; 512];
    let _ = tokio::time::timeout(Duration::from_millis(120), stream.read(&mut banner)).await;
    let wire = format!(
        "CONNECT {{\"verbose\":false,\"pedantic\":false,\"name\":\"backwrite-cow\"}}\r\nPUB {subject} {}\r\n{payload}\r\nPING\r\n",
        payload.len()
    );
    tokio::time::timeout(WIRE_TIMEOUT, stream.write_all(wire.as_bytes()))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
    let mut ack = [0u8; 64];
    let n = tokio::time::timeout(WIRE_TIMEOUT, stream.read(&mut ack))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
    let reply = String::from_utf8_lossy(&ack[..n]);
    if reply.contains("PONG") || reply.contains("+OK") {
        Ok(())
    } else {
        Err(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn live_valkey_resp_and_nats_tcp_roundtrip() {
        // 1. Spawn mock Valkey RESP server
        let vk_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind valkey");
        let vk_port = vk_listener.local_addr().expect("vk addr").port();
        let vk_cmds = Arc::new(Mutex::new(Vec::<String>::new()));
        let vk_cmds_srv = Arc::clone(&vk_cmds);
        tokio::spawn(async move {
            for _ in 0..4 {
                if let Ok((mut s, _)) = vk_listener.accept().await {
                    let mut buf = [0u8; 512];
                    if let Ok(n) = s.read(&mut buf).await {
                        let req = String::from_utf8_lossy(&buf[..n]).to_string();
                        let reply: &[u8] = if req.contains("EVAL")
                            || req.contains("EXPIRE")
                            || req.contains("DEL")
                        {
                            b":1\r\n"
                        } else {
                            b"+OK\r\n"
                        };
                        vk_cmds_srv.lock().expect("lock").push(req);
                        let _ = s.write_all(reply).await;
                    }
                }
            }
        });

        // 2. Spawn mock NATS TCP server
        let nats_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind nats");
        let nats_port = nats_listener.local_addr().expect("nats addr").port();
        let nats_frames = Arc::new(Mutex::new(Vec::<String>::new()));
        let nats_frames_srv = Arc::clone(&nats_frames);
        tokio::spawn(async move {
            for _ in 0..4 {
                if let Ok((mut s, _)) = nats_listener.accept().await {
                    let _ = s
                        .write_all(
                            b"INFO {\"server_id\":\"bw-mock-nats\",\"version\":\"2.10\"}\r\n",
                        )
                        .await;
                    let mut buf = [0u8; 1024];
                    if let Ok(n) = s.read(&mut buf).await {
                        nats_frames_srv
                            .lock()
                            .expect("lock")
                            .push(String::from_utf8_lossy(&buf[..n]).to_string());
                        let _ = s.write_all(b"PONG\r\n").await;
                    }
                }
            }
        });

        let tmp = tempfile::tempdir().expect("tempdir");
        let store = LineageStore::open(tmp.path()).expect("open store");
        let coord = MultiplayerCoordinator::new(MultiplayerSection {
            valkey_url: format!("redis://127.0.0.1:{vk_port}"),
            nats_url: format!("nats://127.0.0.1:{nats_port}"),
            default_lock_ttl_sec: 120,
        });

        // Claim -> Valkey SET NX EX + NATS lock.claimed
        let claimed = coord
            .claim_branch(&store, "app", "feat/auth", "claude-code", &[], Some(120))
            .await
            .expect("claim");
        assert!(claimed.synced_valkey);
        assert!(claimed.broadcast.as_ref().expect("bc").delivered_nats);

        // Renew -> Valkey EXPIRE + NATS lock.renewed
        let renewed = coord
            .renew_lock(&store, "app", "feat/auth", "claude-code", Some(300))
            .await
            .expect("renew");
        assert!(renewed.synced_valkey);
        assert!(renewed.broadcast.as_ref().expect("bc").delivered_nats);

        // Handoff -> Valkey SET EX + NATS handoff.ready
        let handed = coord
            .handoff_branch(
                &store,
                "app",
                "feat/auth",
                "cursor",
                Some("Schema ready".to_string()),
                Some(240),
            )
            .await
            .expect("handoff");
        assert!(handed.synced_valkey);
        assert_eq!(handed.lock.agent_id, "cursor");
        assert!(handed.broadcast.as_ref().expect("bc").delivered_nats);

        // Release -> Valkey DEL + NATS lock.released
        let (released, synced) = coord
            .release_lock(&store, "app", "feat/auth", Some("cursor"))
            .await
            .expect("release");
        assert!(released);
        assert!(synced);

        let recorded_vk = vk_cmds.lock().expect("lock");
        assert!(recorded_vk
            .iter()
            .any(|c| c.contains("SET") && c.contains("NX")));
        assert!(recorded_vk
            .iter()
            .any(|c| c.contains("EVAL") && c.contains("'EX'")));
        assert!(recorded_vk
            .iter()
            .any(|c| c.to_ascii_uppercase().contains("DEL")));

        let recorded_nats = nats_frames.lock().expect("lock");
        assert!(recorded_nats
            .iter()
            .any(|f| f.contains("PUB bw.cow.app.feat.auth") && f.contains("handoff.ready")));
    }
}
