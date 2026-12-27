// SPDX-License-Identifier: Apache-2.0

//! Active Connection Tracker & Unified Instant Kill-Switch (`ProxyConnTracker`).
//!
//! Tracks every live TCP/HTTP proxy session by `conn_id`, `token_id`, `agent_id`,
//! `branch`, `engine`, and `tunnel_id` with a `tokio::sync::watch` kill handle.
//! Calling `revoke_agent`, `revoke_token`, `revoke_tunnel`, `revoke_all`, or
//! `set_emergency_paused(true)` immediately triggers every matching session's
//! kill signal so live sockets drop in `<100ms`.

use bw_engine::catalog::EngineKind;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use tokio::sync::watch;

/// Metadata describing one live proxy connection tracked by [`ProxyConnTracker`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveConnectionInfo {
    pub conn_id: String,
    pub agent_id: String,
    pub token_id: Option<String>,
    pub branch_id: String,
    pub engine: EngineKind,
    pub tunnel_id: Option<String>,
    pub connected_at: DateTime<Utc>,
}

struct TrackedEntry {
    info: ActiveConnectionInfo,
    kill_tx: watch::Sender<bool>,
}

/// Thread-safe tracker of all active wire proxy connections with `<100ms` kill-switch revocation.
#[derive(Clone, Default)]
pub struct ProxyConnTracker {
    entries: Arc<RwLock<HashMap<String, TrackedEntry>>>,
    emergency_paused: Arc<AtomicBool>,
}

impl std::fmt::Debug for ProxyConnTracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyConnTracker")
            .field("active_count", &self.active_count())
            .field("emergency_paused", &self.is_emergency_paused())
            .finish()
    }
}

/// RAII guard returned by [`ProxyConnTracker::register`] that automatically unregisters
/// the connection when the socket task exits, and exposes a `kill_rx` receiver for `tokio::select!`.
pub struct TrackedConnGuard {
    conn_id: String,
    tracker: ProxyConnTracker,
    pub kill_rx: watch::Receiver<bool>,
}

impl TrackedConnGuard {
    /// Returns the unique connection ID (`conn-...`).
    pub fn conn_id(&self) -> &str {
        &self.conn_id
    }

    /// Returns `true` if this connection has already been killed or emergency-paused.
    pub fn is_killed(&self) -> bool {
        *self.kill_rx.borrow() || self.tracker.is_emergency_paused()
    }

    /// Resolves immediately once this connection's kill-switch fires.
    pub async fn wait_killed(&mut self) {
        if self.is_killed() {
            return;
        }
        while self.kill_rx.changed().await.is_ok() {
            if *self.kill_rx.borrow() {
                return;
            }
        }
    }
}

impl Drop for TrackedConnGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.tracker.entries.write() {
            guard.remove(&self.conn_id);
        }
    }
}

impl ProxyConnTracker {
    /// Creates an empty [`ProxyConnTracker`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a live connection and returns its RAII [`TrackedConnGuard`].
    /// If `emergency_paused` is already active, the returned guard starts pre-killed.
    pub fn register(
        &self,
        agent_id: impl Into<String>,
        token_id: Option<String>,
        branch_id: impl Into<String>,
        engine: EngineKind,
        tunnel_id: Option<String>,
    ) -> TrackedConnGuard {
        let conn_id = format!("conn-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        let pre_killed = self.is_emergency_paused();
        let (kill_tx, kill_rx) = watch::channel(pre_killed);
        let info = ActiveConnectionInfo {
            conn_id: conn_id.clone(),
            agent_id: agent_id.into(),
            token_id,
            branch_id: branch_id.into(),
            engine,
            tunnel_id,
            connected_at: Utc::now(),
        };
        if let Ok(mut guard) = self.entries.write() {
            guard.insert(conn_id.clone(), TrackedEntry { info, kill_tx });
        }
        TrackedConnGuard {
            conn_id,
            tracker: self.clone(),
            kill_rx,
        }
    }

    /// Immediately terminates all live connections belonging to `agent_id`. Returns count killed.
    pub fn revoke_agent(&self, agent_id: &str) -> usize {
        self.kill_matching(|info| info.agent_id == agent_id)
    }

    /// Immediately terminates all live connections authenticated with `token_id`. Returns count killed.
    pub fn revoke_token(&self, token_id: &str) -> usize {
        self.kill_matching(|info| info.token_id.as_deref() == Some(token_id))
    }

    /// Immediately terminates all live connections arriving via `tunnel_id`. Returns count killed.
    pub fn revoke_tunnel(&self, tunnel_id: &str) -> usize {
        self.kill_matching(|info| info.tunnel_id.as_deref() == Some(tunnel_id))
    }

    /// Immediately terminates ALL live proxy connections. Returns count killed.
    pub fn revoke_all(&self) -> usize {
        self.kill_matching(|_| true)
    }

    /// Toggles the global emergency pause flag. Setting `paused = true` immediately terminates
    /// all currently active connections and rejects new sessions until cleared.
    pub fn set_emergency_paused(&self, paused: bool) -> usize {
        self.emergency_paused.store(paused, Ordering::SeqCst);
        if paused {
            self.revoke_all()
        } else {
            0
        }
    }

    /// Returns `true` when the global emergency kill-switch is engaged.
    pub fn is_emergency_paused(&self) -> bool {
        self.emergency_paused.load(Ordering::SeqCst)
    }

    /// Returns a snapshot of all currently active connections.
    pub fn list_active(&self) -> Vec<ActiveConnectionInfo> {
        self.entries
            .read()
            .map(|g| g.values().map(|e| e.info.clone()).collect())
            .unwrap_or_default()
    }

    /// Returns the count of currently tracked live connections.
    pub fn active_count(&self) -> usize {
        self.entries.read().map(|g| g.len()).unwrap_or(0)
    }

    fn kill_matching<F>(&self, predicate: F) -> usize
    where
        F: Fn(&ActiveConnectionInfo) -> bool,
    {
        let mut killed = 0usize;
        if let Ok(guard) = self.entries.read() {
            for entry in guard.values() {
                if predicate(&entry.info) {
                    let _ = entry.kill_tx.send(true);
                    killed += 1;
                }
            }
        }
        killed
    }
}
