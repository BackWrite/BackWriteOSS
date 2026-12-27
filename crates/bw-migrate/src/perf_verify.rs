// SPDX-License-Identifier: Apache-2.0

//! Phase 8.4–8.9 — Perf/N+1/Lock Advisor (`bw perf`), Deterministic Fintech Seeder (`bw seed`),
//! Financial & Reconciliation Integrity Verifier (`bw verify`), Replay Regression Comparator (`bw replay`),
//! and Safe Batched Backfill Runner (`bw ops`).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};

// ============================================================================
// 8.4 Slow-Query Fingerprinter, N+1 Loop Detector & Lock Blocking-Tree Inspector
// ============================================================================

/// Normalizes SQL literals (`'...'`, numbers) into `?` to produce a stable query fingerprint.
pub fn fingerprint_sql(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut chars = sql.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\'' {
            out.push('?');
            while let Some(c) = chars.next() {
                if c == '\'' {
                    if chars.peek() == Some(&'\'') {
                        chars.next();
                    } else {
                        break;
                    }
                }
            }
        } else if ch.is_ascii_digit() {
            out.push('?');
            while chars
                .peek()
                .is_some_and(|c| c.is_ascii_digit() || *c == '.')
            {
                chars.next();
            }
        } else if ch.is_whitespace() {
            if !out.ends_with(' ') {
                out.push(' ');
            }
        } else {
            out.push(ch.to_ascii_lowercase());
        }
    }
    out.trim().to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NPlusOneAlert {
    pub fingerprint: String,
    pub executions: usize,
    pub recommendation: String,
}

/// Detects AI-generated N+1 query loops when the same normalized query shape fires
/// `>= threshold` times inside a single agent session/window.
pub fn detect_n_plus_one(queries: &[&str], threshold: usize) -> Vec<NPlusOneAlert> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for q in queries {
        *counts.entry(fingerprint_sql(q)).or_insert(0) += 1;
    }
    counts
        .into_iter()
        .filter(|(_, c)| *c >= threshold.max(2))
        .map(|(fp, executions)| NPlusOneAlert {
            fingerprint: fp,
            executions,
            recommendation:
                "Replace repeated per-row lookups with a single batched `WHERE id IN (...)` or JOIN."
                    .into(),
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockEdge {
    pub blocked_pid: u32,
    pub blocking_pid: u32,
    pub agent_id: String,
}

/// Identifies root blocker PIDs and deadlock cycles from live lock wait edges.
pub fn analyze_blocking_tree(edges: &[LockEdge]) -> (Vec<u32>, bool) {
    let blocked_set: HashSet<u32> = edges.iter().map(|e| e.blocked_pid).collect();
    let mut roots: Vec<u32> = edges
        .iter()
        .map(|e| e.blocking_pid)
        .filter(|pid| !blocked_set.contains(pid))
        .collect();
    roots.sort_unstable();
    roots.dedup();

    // Detect deadlock cycle via parent pointer walk
    let parent: HashMap<u32, u32> = edges
        .iter()
        .map(|e| (e.blocked_pid, e.blocking_pid))
        .collect();
    let mut has_cycle = false;
    for &start in parent.keys() {
        let mut seen = HashSet::new();
        let mut cur = start;
        while let Some(&next) = parent.get(&cur) {
            if !seen.insert(cur) {
                has_cycle = true;
                break;
            }
            cur = next;
        }
        if has_cycle {
            break;
        }
    }
    (roots, has_cycle)
}

// ============================================================================
// 8.5 Deterministic Edge-Case Fintech Seeder (`bw seed`)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FintechLedgerFixture {
    pub tx_id: String,
    pub idempotency_key: String,
    pub currency: String,
    pub debit_cents: i64,
    pub credit_cents: i64,
    pub memo: String,
}

/// Generates deterministic, balanced double-entry fintech fixtures (multi-currency,
/// Unicode edge cases, zero-PII synthetic counterparties) for repeatable branch seeding.
pub fn generate_fintech_seed_rows(seed: &str, count: usize) -> Vec<FintechLedgerFixture> {
    let currencies = ["USD", "KES", "NGN", "EUR", "GBP"];
    let mut rows = Vec::with_capacity(count);
    for i in 0..count {
        let mut h = Sha256::new();
        h.update(seed.as_bytes());
        h.update((i as u64).to_be_bytes());
        let digest = h.finalize();
        let amount = ((u64::from_be_bytes(digest[0..8].try_into().unwrap()) % 50_000) + 100) as i64;
        let cur = currencies[i % currencies.len()];
        rows.push(FintechLedgerFixture {
            tx_id: format!("tx_{:08x}", u32::from_be_bytes(digest[8..12].try_into().unwrap())),
            idempotency_key: format!("idem_{seed}_{i}"),
            currency: cur.to_string(),
            debit_cents: amount,
            credit_cents: amount,
            memo: if i % 5 == 0 {
                format!("Settlement M-Pesa Café #{i}")
            } else {
                format!("Synthetic settlement #{i}")
            },
        });
    }
    rows
}

// ============================================================================
// 8.7 Financial & Data-Integrity Verifier (`bw verify`)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub idempotency_key: String,
    pub account_id: String,
    pub debit_cents: i64,
    pub credit_cents: i64,
    pub resulting_balance_cents: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityReport {
    pub passed: bool,
    pub total_debits: i64,
    pub total_credits: i64,
    pub violations: Vec<String>,
}

/// Verifies core financial invariants: debits == credits, zero negative balances,
/// and zero duplicate idempotency keys.
pub fn verify_ledger_invariants(entries: &[LedgerEntry]) -> IntegrityReport {
    let mut total_debits = 0i64;
    let mut total_credits = 0i64;
    let mut seen_keys = HashSet::new();
    let mut violations = Vec::new();

    for e in entries {
        total_debits += e.debit_cents;
        total_credits += e.credit_cents;
        if e.resulting_balance_cents < 0 {
            violations.push(format!(
                "negative balance ({}) on account '{}'",
                e.resulting_balance_cents, e.account_id
            ));
        }
        if !seen_keys.insert(e.idempotency_key.as_str()) {
            violations.push(format!("duplicate idempotency_key '{}'", e.idempotency_key));
        }
    }
    if total_debits != total_credits {
        violations.push(format!(
            "unbalanced ledger: total_debits={total_debits} != total_credits={total_credits}"
        ));
    }

    IntegrityReport {
        passed: violations.is_empty(),
        total_debits,
        total_credits,
        violations,
    }
}

/// Order-independent SHA-256 checksum across serialized rows for post-migration reconciliation.
pub fn checksum_rows(rows: &[String]) -> String {
    let mut sorted: Vec<&str> = rows.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    let mut h = Sha256::new();
    for r in sorted {
        h.update(r.as_bytes());
        h.update(b"\n");
    }
    let out = h.finalize();
    let mut s = String::with_capacity(64);
    for b in out {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

// ============================================================================
// 8.8 Replay Regression Comparator & 8.9 Safe Batched Backfill Runner
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayComparison {
    pub baseline_p95_ms: f64,
    pub candidate_p95_ms: f64,
    pub regression_pct: f64,
    pub regressed: bool,
}

/// Compares baseline vs. candidate branch replay latencies (flags >20% p95 regression).
pub fn compare_replay_latencies(
    mut baseline_ms: Vec<f64>,
    mut candidate_ms: Vec<f64>,
) -> ReplayComparison {
    let p95 = |v: &mut Vec<f64>| -> f64 {
        if v.is_empty() {
            return 0.0;
        }
        v.sort_by(|a, b| a.total_cmp(b));
        let idx = (((v.len() as f64) * 0.95).ceil() as usize)
            .saturating_sub(1)
            .min(v.len() - 1);
        v[idx]
    };
    let b = p95(&mut baseline_ms);
    let c = p95(&mut candidate_ms);
    let regression_pct = if b > 0.0 { ((c - b) / b) * 100.0 } else { 0.0 };
    ReplayComparison {
        baseline_p95_ms: b,
        candidate_p95_ms: c,
        regression_pct,
        regressed: regression_pct > 20.0,
    }
}

/// Generates throttled, primary-key-chunked backfill SQL batches (`batch_size` rows per chunk)
/// so large `UPDATE` jobs never hold long locks or spike replication lag.
pub fn plan_batched_backfill(
    table: &str,
    pk_col: &str,
    set_clause: &str,
    min_id: u64,
    max_id: u64,
    batch_size: u64,
) -> Vec<String> {
    let step = batch_size.max(1);
    let mut batches = Vec::new();
    let mut cur = min_id;
    while cur <= max_id {
        let end = cur.saturating_add(step - 1).min(max_id);
        batches.push(format!(
            "UPDATE {table} SET {set_clause} WHERE {pk_col} BETWEEN {cur} AND {end};"
        ));
        if end == max_id {
            break;
        }
        cur = end + 1;
    }
    batches
}
