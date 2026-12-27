// SPDX-License-Identifier: Apache-2.0

//! Per-agent rate limiting (QPS), concurrency caps (per-agent & per-branch RAII
//! permits), slow-exfiltration row/byte-per-minute budgets, and automatic
//! circuit breakers tripping after `N` consecutive `DENY` violations.

use crate::config::LimitsConfig;
use crate::error::{GatewayError, GatewayResult};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Default)]
struct AgentState {
    qps_window: VecDeque<Instant>,
    egress_window: VecDeque<(Instant, u64, u64)>, // (ts, rows, bytes)
    active_conns: u32,
    consecutive_denies: u32,
    circuit_open_until: Option<Instant>,
}

/// Thread-safe rate limiter, concurrency limiter, exfiltration guard, and circuit breaker.
#[derive(Clone, Debug)]
pub struct RateLimiter {
    cfg: LimitsConfig,
    agents: Arc<Mutex<HashMap<String, AgentState>>>,
    branch_conns: Arc<Mutex<HashMap<String, u32>>>,
}

/// RAII connection permit decrementing per-agent and per-branch active counters on drop.
#[derive(Debug)]
pub struct ConnectionPermit {
    limiter: RateLimiter,
    agent_id: String,
    branch_id: String,
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        if let Ok(mut agents) = self.limiter.agents.lock() {
            if let Some(st) = agents.get_mut(&self.agent_id) {
                st.active_conns = st.active_conns.saturating_sub(1);
            }
        }
        if let Ok(mut branches) = self.limiter.branch_conns.lock() {
            if let Some(cnt) = branches.get_mut(&self.branch_id) {
                *cnt = cnt.saturating_sub(1);
            }
        }
    }
}

impl RateLimiter {
    /// Creates a new [`RateLimiter`] enforcing `cfg`.
    pub fn new(cfg: LimitsConfig) -> Self {
        Self {
            cfg,
            agents: Arc::new(Mutex::new(HashMap::new())),
            branch_conns: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Acquires a bounded concurrent connection slot for `(agent_id, branch_id)`.
    ///
    /// # Errors
    /// Returns [`GatewayError::RateLimited`] if the circuit breaker is open or
    /// agent/branch concurrency limits are reached.
    pub fn acquire_connection(
        &self,
        agent_id: &str,
        branch_id: &str,
    ) -> GatewayResult<ConnectionPermit> {
        let now = Instant::now();
        {
            let mut agents = self
                .agents
                .lock()
                .map_err(|_| GatewayError::RateLimited("limiter lock poisoned".to_string()))?;
            let st = agents.entry(agent_id.to_string()).or_default();
            if let Some(until) = st.circuit_open_until {
                if now < until {
                    return Err(GatewayError::RateLimited(format!(
                        "circuit breaker open for agent '{agent_id}' after repeated DENY violations"
                    )));
                }
                st.circuit_open_until = None;
                st.consecutive_denies = 0;
            }
            if st.active_conns >= self.cfg.max_connections_per_agent {
                return Err(GatewayError::RateLimited(format!(
                    "agent '{agent_id}' reached max_connections_per_agent ({})",
                    self.cfg.max_connections_per_agent
                )));
            }
            st.active_conns = st.active_conns.saturating_add(1);
        }

        let branch_ok = {
            let mut branches = self
                .branch_conns
                .lock()
                .map_err(|_| GatewayError::RateLimited("branch limiter lock poisoned".into()))?;
            let entry = branches.entry(branch_id.to_string()).or_insert(0);
            if *entry >= self.cfg.max_connections_per_branch {
                false
            } else {
                *entry = entry.saturating_add(1);
                true
            }
        };

        if !branch_ok {
            if let Ok(mut agents) = self.agents.lock() {
                if let Some(st) = agents.get_mut(agent_id) {
                    st.active_conns = st.active_conns.saturating_sub(1);
                }
            }
            return Err(GatewayError::RateLimited(format!(
                "branch '{branch_id}' reached max_connections_per_branch ({})",
                self.cfg.max_connections_per_branch
            )));
        }

        Ok(ConnectionPermit {
            limiter: self.clone(),
            agent_id: agent_id.to_string(),
            branch_id: branch_id.to_string(),
        })
    }

    /// Checks circuit-breaker state and per-agent 1-second sliding-window QPS cap.
    ///
    /// # Errors
    /// Returns [`GatewayError::RateLimited`] if circuit is open or QPS cap exceeded.
    pub fn check_query_rate(&self, agent_id: &str) -> GatewayResult<()> {
        let now = Instant::now();
        let cutoff = now.checked_sub(Duration::from_secs(1)).unwrap_or(now);
        let mut agents = self
            .agents
            .lock()
            .map_err(|_| GatewayError::RateLimited("limiter lock poisoned".to_string()))?;
        let st = agents.entry(agent_id.to_string()).or_default();

        if let Some(until) = st.circuit_open_until {
            if now < until {
                return Err(GatewayError::RateLimited(format!(
                    "circuit breaker open for agent '{agent_id}' (cooldown active)"
                )));
            }
            st.circuit_open_until = None;
            st.consecutive_denies = 0;
        }

        while st.qps_window.front().is_some_and(|t| *t < cutoff) {
            st.qps_window.pop_front();
        }
        let current_qps = u32::try_from(st.qps_window.len()).unwrap_or(u32::MAX);
        if current_qps >= self.cfg.max_qps_per_agent {
            return Err(GatewayError::RateLimited(format!(
                "agent '{agent_id}' exceeded max_qps_per_agent ({})",
                self.cfg.max_qps_per_agent
            )));
        }
        st.qps_window.push_back(now);
        Ok(())
    }

    /// Records returned rows and payload bytes for `agent_id` in a 60-second sliding
    /// window, blocking slow data-exfiltration loops (`LIMIT 100` scraping).
    ///
    /// # Errors
    /// Returns [`GatewayError::RateLimited`] if row or byte egress budgets are exceeded.
    pub fn record_egress(&self, agent_id: &str, rows: u64, bytes: u64) -> GatewayResult<()> {
        let now = Instant::now();
        let cutoff = now.checked_sub(Duration::from_secs(60)).unwrap_or(now);
        let mut agents = self
            .agents
            .lock()
            .map_err(|_| GatewayError::RateLimited("limiter lock poisoned".to_string()))?;
        let st = agents.entry(agent_id.to_string()).or_default();

        while st
            .egress_window
            .front()
            .is_some_and(|(t, _, _)| *t < cutoff)
        {
            st.egress_window.pop_front();
        }
        st.egress_window.push_back((now, rows, bytes));

        let total_rows: u64 = st.egress_window.iter().map(|(_, r, _)| *r).sum();
        let total_bytes: u64 = st.egress_window.iter().map(|(_, _, b)| *b).sum();

        if total_rows > self.cfg.max_rows_per_minute {
            return Err(GatewayError::RateLimited(format!(
                "agent '{agent_id}' exceeded max_rows_per_minute ({total_rows} > {})",
                self.cfg.max_rows_per_minute
            )));
        }
        if total_bytes > self.cfg.max_bytes_per_minute {
            return Err(GatewayError::RateLimited(format!(
                "agent '{agent_id}' exceeded max_bytes_per_minute ({total_bytes} > {})",
                self.cfg.max_bytes_per_minute
            )));
        }
        Ok(())
    }

    /// Records an allowed query, resetting consecutive `DENY` streak for `agent_id`.
    pub fn record_allow(&self, agent_id: &str) {
        if let Ok(mut agents) = self.agents.lock() {
            if let Some(st) = agents.get_mut(agent_id) {
                st.consecutive_denies = 0;
            }
        }
    }

    /// Records a `DENY` violation and trips the circuit breaker when the consecutive
    /// streak reaches `circuit_breaker_denies`. Returns `true` if the breaker tripped.
    pub fn record_deny(&self, agent_id: &str) -> bool {
        let Ok(mut agents) = self.agents.lock() else {
            return false;
        };
        let st = agents.entry(agent_id.to_string()).or_default();
        st.consecutive_denies = st.consecutive_denies.saturating_add(1);
        if st.consecutive_denies >= self.cfg.circuit_breaker_denies {
            st.circuit_open_until =
                Some(Instant::now() + Duration::from_secs(self.cfg.circuit_breaker_cooldown_sec));
            return true;
        }
        false
    }

    /// Returns `true` if the circuit breaker is currently open for `agent_id`.
    pub fn is_circuit_open(&self, agent_id: &str) -> bool {
        let now = Instant::now();
        self.agents
            .lock()
            .ok()
            .and_then(|m| m.get(agent_id).and_then(|s| s.circuit_open_until))
            .is_some_and(|until| now < until)
    }

    /// Manually resets an agent's tripped circuit breaker (admin override).
    pub fn reset_circuit(&self, agent_id: &str) {
        if let Ok(mut agents) = self.agents.lock() {
            if let Some(st) = agents.get_mut(agent_id) {
                st.consecutive_denies = 0;
                st.circuit_open_until = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_qps_concurrency_exfiltration_and_circuit_breaker() {
        let cfg = LimitsConfig {
            max_qps_per_agent: 3,
            max_connections_per_agent: 2,
            max_connections_per_branch: 2,
            max_rows_per_minute: 100,
            max_bytes_per_minute: 1024,
            circuit_breaker_denies: 2,
            circuit_breaker_cooldown_sec: 60,
            ..LimitsConfig::default()
        };
        let limiter = RateLimiter::new(cfg);

        // QPS throttle allows 3 queries/sec and rejects the 4th.
        limiter.check_query_rate("claude").expect("q1");
        limiter.check_query_rate("claude").expect("q2");
        limiter.check_query_rate("claude").expect("q3");
        assert!(limiter.check_query_rate("claude").is_err());

        // Concurrency RAII permits enforce cap and release on drop.
        let p1 = limiter.acquire_connection("cursor", "main").expect("c1");
        let _p2 = limiter.acquire_connection("cursor", "main").expect("c2");
        assert!(limiter.acquire_connection("cursor", "main").is_err());
        drop(p1);
        let _p3 = limiter.acquire_connection("cursor", "main").expect("c3");

        // Slow-exfiltration byte cap rejects once cumulative bytes > 1024.
        limiter.record_egress("grok", 50, 600).expect("e1");
        assert!(limiter.record_egress("grok", 50, 600).is_err());

        // Circuit breaker trips after 2 consecutive denies.
        assert!(!limiter.record_deny("rogue-agent"));
        assert!(limiter.record_deny("rogue-agent"));
        assert!(limiter.is_circuit_open("rogue-agent"));
        assert!(limiter.check_query_rate("rogue-agent").is_err());
        limiter.reset_circuit("rogue-agent");
        assert!(!limiter.is_circuit_open("rogue-agent"));
    }
}
