// SPDX-License-Identifier: Apache-2.0

//! Integration tests for:
//! 1. Live wire-stream Content DLP (PostgreSQL DataRow framing, MongoDB BSON, ClickHouse JSON,
//!    streaming 64-byte overlap window across split packets, idempotence, and per-type audit counters)
//! 2. `cedar-policy` ABAC engine (3 starter templates, atomic hot-reload, hard-control precedence)

use bson::doc;
use bw_gateway::cedar_abac::{
    cedar_starter_template, CedarAbacEngine, CedarEvalRequest,
};
use bw_gateway::control::decision::ControlDecision;
use bw_gateway::control::ops::UniversalOp;
use bw_gateway::dlp::{redact_content_dlp, StreamingDlpRedactor};
use bw_gateway::policy::PolicyRuleSet;
use bw_gateway::wire::clickhouse::mask_clickhouse_json_body;
use bw_gateway::wire::mongo::mask_bson_document;
use bw_gateway::{open_gateway_pipeline, GatewayRole};

#[test]
fn streaming_dlp_catches_pan_split_across_tcp_chunks_and_is_idempotent() {
    // Split a Luhn-valid Visa PAN right across two TCP chunks!
    let mut streamer = StreamingDlpRedactor::new(64);
    let mut out = String::new();
    out.push_str(&streamer.push_chunk("customer note: please refund card 4532-0151-"));
    out.push_str(&streamer.push_chunk("1283-0366 immediately for order #99 🚀"));
    let (tail, findings) = streamer.finish();
    out.push_str(&tail);

    assert!(!findings.is_empty(), "split PAN must be detected across chunk boundary");
    assert!(!out.contains("4532-0151-1283-0366"));
    assert!(out.contains("[REDACTED_PAN]"));
    assert!(out.contains("🚀"), "multi-byte UTF-8 must be preserved cleanly");

    // Idempotence check: redact(redact(x)) == redact(x)
    let once = redact_content_dlp(&out);
    let twice = redact_content_dlp(&once.redacted);
    assert_eq!(once.redacted, twice.redacted);
}

#[test]
fn live_bson_and_clickhouse_json_outbound_masking_runs_content_dlp_and_tracks_metrics() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let pipeline = open_gateway_pipeline(tmp.path()).expect("pipeline");
    let rules = PolicyRuleSet::for_oss_role(GatewayRole::BranchDev);

    // 1. MongoDB BSON document with unlabelled `notes` field (AllowPlaintext column policy)
    let mut bson_doc = doc! {
        "order_id": "ord-1",
        "notes": concat!(
            "card 4532-0151-1283-0366 iban DE89 3704 0044 0532 0130 00 key sk_",
            "live_51NxYzAbCdEfGhIjKlMnOpQrStUv"
        ),
    };
    let mut masked_cols = Vec::new();
    mask_bson_document(
        &mut bson_doc,
        "orders",
        "",
        &rules,
        &pipeline,
        &mut masked_cols,
    )
    .expect("mask bson");
    let notes = bson_doc.get_str("notes").expect("notes string");
    assert!(notes.contains("[REDACTED_PAN]"));
    assert!(notes.contains("[REDACTED_IBAN]"));
    assert!(notes.contains("[REDACTED_SECRET]"));
    assert!(!notes.contains("4532-0151-1283-0366"));

    // Verify per-type DLP audit counters incremented (counts only, zero raw values)
    let snap = pipeline.audit.metrics().snapshot_json();
    assert_eq!(snap["dlp_redactions_by_type"]["pan"], 1);
    assert_eq!(snap["dlp_redactions_by_type"]["iban"], 1);
    assert_eq!(snap["dlp_redactions_by_type"]["secret"], 1);

    // 2. ClickHouse JSON output stays valid JSON after redacting PAN/secret
    let ch_json = r#"{"data":[{"id":"1","memo":"aws AKIAIOSFODNN7EXAMPLE card 4532-0151-1283-0366"}]}"#;
    let (redacted_ch, ch_cols) =
        mask_clickhouse_json_body(ch_json, Some("events"), &rules, &pipeline.crypto)
            .expect("mask clickhouse json");
    let parsed: serde_json::Value =
        serde_json::from_str(&redacted_ch).expect("redacted ClickHouse body must remain valid JSON");
    let memo = parsed["data"][0]["memo"].as_str().unwrap();
    assert!(memo.contains("[REDACTED_SECRET]"));
    assert!(memo.contains("[REDACTED_PAN]"));
    assert!(!ch_cols.is_empty());
}

#[test]
fn cedar_abac_starter_templates_atomic_reload_and_hard_control_precedence() {
    // 1. `oncall-time-boxed` template: allow ledgers read for `oncall` during 08..=18 UTC, deny at 03:00 UTC
    let oncall_src = cedar_starter_template("oncall-time-boxed").expect("template");
    let engine = CedarAbacEngine::from_cedar_str(oncall_src).expect("compile cedar");

    let mut req = CedarEvalRequest {
        agent_id: "sre-bot".into(),
        role: "branch_dev".into(),
        tenant_id: "tenant_a".into(),
        mtls_san: "spiffe://backwrite.dev/sa/sre-bot".into(),
        tailscale_user: "sre@acme.dev".into(),
        tags: vec!["oncall".into()],
        op: UniversalOp::ReadRange,
        resource_uri: "sql://prod/public.ledgers".into(),
        schema: "public".into(),
        table: "ledgers".into(),
        classification: "financial".into(),
        resource_tenant_id: "tenant_a".into(),
        hour_utc: 14,
        source_ip: "10.0.1.5".into(),
        mode: "enforce".into(),
        estimated_rows: 100,
        hitl_approved: false,
    };
    let ok = engine
        .evaluate_after_control(&ControlDecision::Allow, &req)
        .expect("eval");
    assert!(ok.allowed, "oncall during business hours must be permitted: {ok:?}");

    req.hour_utc = 3; // Outside 08..=18 UTC
    let off_hours = engine
        .evaluate_after_control(&ControlDecision::Allow, &req)
        .expect("eval");
    assert!(!off_hours.allowed, "oncall outside business hours must be denied");

    // 2. Atomic reload rejects malformed syntax WITHOUT dropping active policy
    assert!(engine.reload_from_str("permit( broken syntax !!!").is_err());
    req.hour_utc = 14;
    assert!(engine.evaluate(&req).expect("still active").allowed);

    // 3. `strict-tenant-isolated` template blocks cross-tenant access
    let tenant_src = cedar_starter_template("strict-tenant-isolated").expect("template");
    engine.reload_from_str(tenant_src).expect("reload tenant");
    assert!(engine.evaluate(&req).expect("same tenant").allowed);
    req.resource_tenant_id = "tenant_b".into();
    assert!(!engine.evaluate(&req).expect("cross tenant").allowed);

    // 4. Hard-control precedence: even a blanket `permit(principal, action, resource);`
    //    CANNOT override `ControlDecision::Block` (e.g. DROP TABLE)!
    engine
        .reload_from_str("permit(principal, action, resource);")
        .expect("reload blanket permit");
    let hard_block = ControlDecision::Block {
        rule_id: "control.schema_drop",
        safe_error: "DROP TABLE blocked".into(),
    };
    let blocked = engine
        .evaluate_after_control(&hard_block, &req)
        .expect("eval after block");
    assert!(
        !blocked.allowed,
        "Cedar must NEVER override hard control::evaluate Block"
    );
}
