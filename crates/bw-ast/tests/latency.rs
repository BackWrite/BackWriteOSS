// SPDX-License-Identifier: Apache-2.0

//! Guard latency stays under 0.5 ms per statement on this machine.

use bw_ast::Policy;
use std::time::Instant;

#[test]
fn parse_latency_stays_under_half_a_millisecond() {
    let samples = [
        "SELECT id, email FROM users WHERE id = 42",
        "UPDATE accounts SET balance = balance - 10 WHERE id = 7",
        "INSERT INTO events (kind, payload) VALUES ('click', '{}')",
        "DELETE FROM sessions WHERE expires_at < now()",
        "SELECT * FROM orders o JOIN items i ON i.order_id = o.id WHERE o.id = 9",
    ];
    // Warm the branch predictor and the allocator.
    for sql in samples {
        let _ = Policy::check(sql).expect("parse");
    }
    let rounds = 2_000;
    let started = Instant::now();
    for _ in 0..rounds {
        for sql in samples {
            let _ = Policy::check(sql).expect("parse");
        }
    }
    let per_statement = started.elapsed() / (rounds * samples.len()) as u32;
    assert!(
        per_statement.as_micros() < 500,
        "guard parse took {per_statement:?} per statement"
    );
}
