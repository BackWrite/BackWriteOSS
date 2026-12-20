// SPDX-License-Identifier: Apache-2.0

//! Configuration for Valkey 8 lock synchronization, NATS JetStream broadcasts, and shared memory.

use serde::{Deserialize, Serialize};

/// Configuration for [`crate::MultiplayerHub`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiplayerConfig {
    /// Optional Valkey 8 RESP endpoint (`redis://127.0.0.1:6379`). Empty runs local SQLite-only mode.
    #[serde(default)]
    pub valkey_url: String,
    /// Optional NATS JetStream TCP endpoint (`nats://127.0.0.1:4222`). Empty runs local broadcast-only mode.
    #[serde(default)]
    pub nats_url: String,
    /// Default lock lease TTL in seconds (minimum 10s).
    #[serde(default = "default_lock_ttl_sec")]
    pub default_lock_ttl_sec: u64,
    /// Network timeout for Valkey/NATS wire operations in milliseconds.
    #[serde(default = "default_wire_timeout_ms")]
    pub wire_timeout_ms: u64,
    /// In-process broadcast channel buffer size for live SSE/WebSocket canvas subscribers.
    #[serde(default = "default_event_channel_capacity")]
    pub event_channel_capacity: usize,
}

fn default_lock_ttl_sec() -> u64 {
    300
}

fn default_wire_timeout_ms() -> u64 {
    800
}

fn default_event_channel_capacity() -> usize {
    256
}

impl Default for MultiplayerConfig {
    fn default() -> Self {
        Self {
            valkey_url: String::new(),
            nats_url: String::new(),
            default_lock_ttl_sec: default_lock_ttl_sec(),
            wire_timeout_ms: default_wire_timeout_ms(),
            event_channel_capacity: default_event_channel_capacity(),
        }
    }
}
