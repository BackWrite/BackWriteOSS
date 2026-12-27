// SPDX-License-Identifier: Apache-2.0

//! Phase 2 edge-hardening test suite verifying:
//! 1. Binary/compressed RESP magic-byte & NUL guard + RESP3 verbatim string (`=`) redaction
//! 2. DLP false-positive controls (UUIDs, ISO timestamps, per-column/key-prefix allowlists)
//! 3. PCI DSS 4.0.1 BIN-preserving PAN (`first6_last4`) + IPv6 / cloud metadata / Neon / Supabase / Azure / CloudSQL error scrubbing
//! 4. Scoped DeploymentMode overrides (`table` > `branch` > `engine` > global), JIT break-glass elevation + audit trail
//! 5. Self-scrubbing audit logs, external `(seq, head_hash)` head anchoring, per-engine DLP latency p50/p95/p99, and non-blocking AsyncExporterPipeline with dead-letter fallback

use bw_engine::catalog::EngineKind;
use bw_gateway::audit::AuditQueryInput;
use bw_gateway::crypto::{mask_pan_bin_preserving, mask_read_format, scrub_error_message};
use bw_gateway::dlp::{scan_content_dlp, scan_content_dlp_with_options, DlpOptions};
use bw_gateway::exporters::AsyncExporterPipeline;
use bw_gateway::wire::resp::{is_likely_text_payload, redact_resp_reply_dlp};
use bw_gateway::{open_gateway_pipeline, DeploymentMode, EnforcementOutcome, GatewayRole};

#[test]
fn resp_skips_binary_compressed_blobs_and_redacts_resp3_verbatim_strings() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let pipeline = open_gateway_pipeline(tmp.path()).expect("pipeline");

    // 1. Gzipped & NUL-containing binary payloads are skipped verbatim (zero corruption)
    let gzip_blob = b"$20\r\n\x1f\x8b\x08\x004532015112830366\r\n";
    assert!(!is_likely_text_payload(b"\x1f\x8b\x08\x00hello"));
    assert!(!is_likely_text_payload(b"proto\x00payload"));
    assert_eq!(
        redact_resp_reply_dlp(gzip_blob, &pipeline.audit.metrics()),
        gzip_blob
    );

    // 2. RESP3 verbatim string (`=30\r\ntxt:card 4532-0151-1283-0366 !\r\n`) preserves `txt:` and updates length
    let resp3 = b"=30\r\ntxt:card 4532-0151-1283-0366 !\r\n";
    let redacted = redact_resp_reply_dlp(resp3, &pipeline.audit.metrics());
    let s = std::str::from_utf8(&redacted).expect("utf8");
    assert!(s.starts_with('='));
    assert!(s.contains("txt:card [REDACTED_PAN] !"));
    let (hdr, rest) = s.split_once("\r\n").unwrap();
    let declared: usize = hdr.strip_prefix('=').unwrap().parse().unwrap();
    let payload = rest.strip_suffix("\r\n").unwrap();
    assert_eq!(declared, payload.len());

    // 3. Per-engine DLP latency percentiles recorded
    let snap = pipeline.audit.metrics().snapshot_json();
    assert_eq!(snap["dlp_latency_us_by_engine"]["valkey"]["samples"], 1);
}

#[test]
fn dlp_false_positive_controls_bin_pan_and_ipv6_cloud_error_scrub() {
    // 1. UUIDs and ISO-8601 timestamps produce zero DLP hits
    assert!(scan_content_dlp("550e8400-e29b-41d4-a716-446655440000").is_empty());
    assert!(scan_content_dlp("2026-12-27T19:45:00.123456Z").is_empty());

    // 2. Per-column and per-key-prefix allowlists skip scanning cleanly
    let mut opts = DlpOptions::default();
    opts.allowlisted_columns.insert("raw_webhooks.body".into());
    opts.allowlisted_key_prefixes.push("cache:metrics:".into());
    assert!(scan_content_dlp_with_options(
        "card 4532-0151-1283-0366",
        "raw_webhooks.body",
        &opts
    )
    .is_empty());
    assert!(scan_content_dlp_with_options(
        "card 4532-0151-1283-0366",
        "cache:metrics:cards",
        &opts
    )
    .is_empty());

    // 3. PCI DSS 4.0.1 BIN-preserving PAN (`first6_last4`)
    assert_eq!(
        mask_pan_bin_preserving("4532-0151-1283-0366"),
        "4532-01**-****-0366"
    );
    assert_eq!(
        mask_read_format("4532-0151-1283-0366", "card_bin_first6_last4"),
        "4532-01**-****-0366"
    );

    // 4. IPv6, cloud metadata (169.254.169.254), Neon/Supabase/Azure/CloudSQL, and Redis DSN scrubbing
    let err = "connect [fe80::1]:5432 and 169.254.169.254 and ep-cool.neon.tech and db.abc.supabase.co and redis://:supersecret@10.0.0.5:6379";
    let clean = scrub_error_message(err);
    assert!(!clean.contains("fe80::1"));
    assert!(!clean.contains("169.254.169.254"));
    assert!(!clean.contains("neon.tech"));
    assert!(!clean.contains("supabase.co"));
    assert!(!clean.contains("supersecret"));
}

#[test]
fn scoped_deployment_mode_jit_break_glass_self_scrub_audit_and_head_anchor() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut pipeline = open_gateway_pipeline(tmp.path()).expect("pipeline");

    // 1. Scoped DeploymentMode: Enforce on payments, Observe on analytics
    pipeline.config.gateway.deployment_mode = DeploymentMode::Enforce;
    pipeline
        .config
        .gateway
        .deployment_mode_overrides
        .insert("analytics".into(), DeploymentMode::Observe);
    pipeline
        .config
        .gateway
        .deployment_mode_overrides
        .insert("payments".into(), DeploymentMode::Enforce);

    assert_eq!(
        pipeline
            .config
            .gateway
            .effective_deployment_mode("postgres", "main", Some("analytics")),
        DeploymentMode::Observe
    );
    assert_eq!(
        pipeline
            .config
            .gateway
            .effective_deployment_mode("postgres", "main", Some("payments")),
        DeploymentMode::Enforce
    );

    // 2. JIT break-glass requires non-empty reason + ticket_id and writes to gateway_audit
    assert!(pipeline
        .auth
        .issue_break_glass_grant("oncall-sre", GatewayRole::Admin, "", "INC-101", 300, &pipeline.audit)
        .is_err());
    let grant = pipeline
        .auth
        .issue_break_glass_grant(
            "oncall-sre",
            GatewayRole::Admin,
            "investigating stuck payout",
            "INC-4042",
            600,
            &pipeline.audit,
        )
        .expect("break-glass grant");
    assert!(grant.is_active());

    // 3. Self-scrubbing audit log never stores plaintext secrets inside gateway_audit
    let rec = pipeline
        .audit
        .record_query(&AuditQueryInput {
            trace_id: "tr-scrub-1",
            agent_id: "claude-code",
            role: GatewayRole::BranchDev,
            branch_id: "main",
            engine: EngineKind::Postgres,
            raw_sql: concat!("SELECT 1 -- leaked key sk_", "live_51NxYzAbCdEfGhIjKlMnOpQrStUv"),
            tables_touched: &[],
            columns_masked: &[],
            rows_returned: 0,
            outcome: EnforcementOutcome::Deny,
            latency_us: 10,
        })
        .expect("record");
    assert!(!rec.redacted_sql.contains("sk_live_51NxYz"));
    assert!(rec.redacted_sql.contains("[REDACTED_SECRET]"));

    // 4. External `(seq, head_hash)` anchor & dry-run risk report breakdown
    let anchor = pipeline
        .audit
        .latest_head_anchor()
        .expect("anchor")
        .expect("non-empty anchor");
    assert!(anchor.seq >= 2);
    assert_eq!(anchor.head_hash.len(), 64);

    let risk = pipeline.audit.generate_risk_report().expect("risk report");
    assert!(risk["would_block_by_role"].is_object());
    assert!(risk["would_block_by_engine"].is_object());
    assert_eq!(risk["head_anchor"]["seq"], anchor.seq);
}

#[tokio::test]
async fn async_exporter_pipeline_is_non_blocking_and_writes_dead_letter_on_failure() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dlq = tmp.path().join("exporter_dlq.jsonl");

    // Failing sink triggers backoff + dead-letter fallback without blocking caller
    let exporter = AsyncExporterPipeline::spawn(2, 1, dlq.clone(), |_ev| async {
        Err("simulated webhook 503".to_string())
    });
    assert!(exporter.try_enqueue(serde_json::json!({ "event": "test-1" })));

    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    let (delivered, dead_letter, _dropped) = exporter.stats_snapshot();
    assert_eq!(delivered, 0);
    assert_eq!(dead_letter, 1);
    let dlq_content = std::fs::read_to_string(&dlq).expect("read dlq");
    assert!(dlq_content.contains("test-1"));
}

#[test]
fn vaultless_tokenization_nested_resp3_signed_checkpoint_dedup_and_auto_cedar() {
    use bw_gateway::cedar_abac::CedarAbacEngine;
    use bw_gateway::exporters::AlertDeduplicator;

    let tmp = tempfile::tempdir().expect("tempdir");
    let pipeline = open_gateway_pipeline(tmp.path()).expect("pipeline");

    // 1. Deterministic vaultless HMAC tokenization (JOIN/COUNT(DISTINCT) safe, tenant-isolated)
    let t1 = pipeline
        .crypto
        .deterministic_token("tenant_a", "pan", "4532-0151-1283-0366")
        .expect("tok1");
    let t2 = pipeline
        .crypto
        .deterministic_token("tenant_a", "pan", "4532-0151-1283-0366")
        .expect("tok2");
    let t_other = pipeline
        .crypto
        .deterministic_token("tenant_b", "pan", "4532-0151-1283-0366")
        .expect("tok_b");
    assert!(t1.starts_with("tok_pan_"));
    assert_eq!(t1, t2, "same tenant + value must produce identical token for JOIN/GROUP BY");
    assert_ne!(t1, t_other, "different tenants must produce unlinkable tokens");

    // 2. Nested RESP3 map (`%`) redaction
    let resp3_map = b"%1\r\n$4\r\nnote\r\n$26\r\ncard 4532-0151-1283-0366 !\r\n";
    let redacted_map = redact_resp_reply_dlp(resp3_map, &pipeline.audit.metrics());
    let map_str = std::str::from_utf8(&redacted_map).expect("utf8");
    assert!(map_str.starts_with("%1\r\n$4\r\nnote\r\n$21\r\ncard [REDACTED_PAN] !\r\n"));

    // 3. Postgres DETAIL/HINT/CONTEXT lines + Google Cloud internal domain scrubbing
    let pg_err = "ERROR: duplicate key\nDETAIL:  Key (iban)=(DE89 3704 0044 0532 0130 00) already exists on db.internal.cloud.google.com\nHINT: check constraint";
    let clean_pg = scrub_error_message(pg_err);
    assert!(!clean_pg.contains("DE89 3704"));
    assert!(!clean_pg.contains("cloud.google.com"));

    // 4. Signed Ed25519 external checkpoint + tamper detection
    pipeline
        .audit
        .record_query(&AuditQueryInput {
            trace_id: "tr-cp-1",
            agent_id: "analyst-1",
            role: GatewayRole::ReadOnlyAnalyst,
            branch_id: "main",
            engine: EngineKind::Postgres,
            raw_sql: "SELECT id FROM orders",
            tables_touched: &["orders".into()],
            columns_masked: &[],
            rows_returned: 5,
            outcome: EnforcementOutcome::Allow,
            latency_us: 100,
        })
        .expect("record");
    let mut cp = pipeline
        .audit
        .checkpoint_wal_and_sign()
        .expect("checkpoint")
        .expect("some checkpoint");
    assert!(cp.verify(), "Ed25519 checkpoint must verify");
    cp.anchor.seq += 1;
    assert!(!cp.verify(), "tampered checkpoint seq must fail Ed25519 verification");

    // 5. AlertDeduplicator suppresses flood bursts
    let dedup = AlertDeduplicator::new(std::time::Duration::from_secs(60));
    assert!(dedup
        .check_and_build("blocked_burst", "loop-bot", "prod", "DROP TABLE")
        .is_some());
    assert!(dedup
        .check_and_build("blocked_burst", "loop-bot", "prod", "DROP TABLE")
        .is_none());

    // 6. Auto-generated Cedar policy from observed audit traffic compiles cleanly
    let cedar_src = pipeline
        .audit
        .generate_recommended_cedar_policy()
        .expect("auto policy");
    assert!(
        CedarAbacEngine::from_cedar_str(&cedar_src).is_ok(),
        "auto-generated Cedar policy must compile cleanly:\n{cedar_src}"
    );
}

#[tokio::test]
async fn dlq_rotates_with_0600_permissions_and_expired_break_glass_cuts_off_mid_session() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dlq = tmp.path().join("siem_dlq.jsonl");

    // 1. DLQ rotates when exceeding 128-byte cap and enforces 0o600 on Unix
    let exporter = AsyncExporterPipeline::spawn_with_dlq_cap(8, 0, dlq.clone(), 128, |_ev| async {
        Err("siem offline".to_string())
    });
    for i in 0..6 {
        assert!(exporter.try_enqueue(serde_json::json!({
            "seq": i,
            "payload": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        })));
    }
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    assert!(dlq.exists(), "active DLQ file must exist");
    let rotated = dlq.with_extension("jsonl.1");
    assert!(rotated.exists(), "rotated DLQ generation must exist once cap exceeded");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&dlq).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "DLQ file must have strict 0600 permissions");
    }

    // 2. Active-session break-glass expiration cuts off the very next query mid-connection
    let pipeline = open_gateway_pipeline(tmp.path()).expect("pipeline");
    let grant = pipeline
        .auth
        .issue_break_glass_grant(
            "oncall-sre",
            GatewayRole::Admin,
            "emergency check",
            "INC-9001",
            60,
            &pipeline.audit,
        )
        .expect("grant");
    let mut sess = grant.token.session.clone();
    // Active grant succeeds
    assert!(pipeline
        .prepare_sql(
            &sess,
            "main",
            EngineKind::Postgres,
            bw_gateway::TargetEnvironment::CowBranch,
            "SELECT 1",
            &std::collections::HashMap::new(),
        )
        .is_ok());
    // Simulate clock passing expiration on an already-open socket -> immediate per-query cutoff!
    sess.expires_at = Some(chrono::Utc::now() - chrono::Duration::seconds(1));
    let expired_res = pipeline.prepare_sql(
        &sess,
        "main",
        EngineKind::Postgres,
        bw_gateway::TargetEnvironment::CowBranch,
        "SELECT 1",
        &std::collections::HashMap::new(),
    );
    assert!(
        expired_res.is_err(),
        "expired break-glass session must be cut off immediately on next query"
    );
}
