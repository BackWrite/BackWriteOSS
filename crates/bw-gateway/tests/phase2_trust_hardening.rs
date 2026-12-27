// SPDX-License-Identifier: Apache-2.0

//! Phase 2 Trust & Fintech Hardening test suite:
//! 1. Strict `x509-parser` rejection of malformed/truncated/trailing-garbage DER certs
//! 2. Tamper-evident SHA-256 hash-chain + Ed25519 audit signing & tamper detection (`verify_chain`)
//! 3. `O(1)` Streaming Content DLP (Luhn PAN, mod-97 IBAN, Gitleaks prefixes + Shannon entropy, SSN, PEM keys)

use bw_engine::catalog::EngineKind;
use bw_gateway::audit::{AuditLogger, AuditQueryInput};
use bw_gateway::dlp::{
    is_valid_iban_mod97, is_valid_luhn, redact_content_dlp, scan_content_dlp, DlpEntityKind,
};
use bw_gateway::wire::upstream::extract_mtls_peer_details;
use bw_gateway::{EnforcementOutcome, GatewayRole};
use rustls::pki_types::CertificateDer;

#[test]
fn x509_parser_rejects_malformed_and_truncated_der_certificates() {
    let garbage = [CertificateDer::from(vec![0x30, 0x05, 0x01, 0x02, 0x03])];
    assert!(
        extract_mtls_peer_details(Some(&garbage)).is_none(),
        "x509-parser must reject malformed/truncated DER"
    );
}

#[test]
fn audit_hash_chain_and_ed25519_signatures_detect_row_and_signature_tampering() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let logger = AuditLogger::open(tmp.path(), 7, 32).expect("open audit");

    for i in 1..=3 {
        logger
            .record_query(&AuditQueryInput {
                trace_id: &format!("tr-{i:03}"),
                agent_id: "claude-code",
                role: GatewayRole::BranchDev,
                branch_id: "main",
                engine: EngineKind::Postgres,
                raw_sql: &format!("SELECT id FROM orders WHERE id = {i}"),
                tables_touched: &["orders".into()],
                columns_masked: &[],
                rows_returned: 1,
                outcome: EnforcementOutcome::Allow,
                latency_us: 120,
            })
            .expect("record");
    }

    // 1. Clean chain verifies with 3 signed entries
    let ok = logger.verify_chain().expect("verify clean");
    assert!(ok.valid, "clean chain must verify: {ok:?}");
    assert_eq!(ok.entries_checked, 3);
    assert_eq!(ok.signed_entries_verified, 3);
    assert!(ok.head_hash.is_some());
    assert_eq!(ok.public_key_hex.len(), 64);

    // 2. Append-only SQLite trigger blocks direct SQL UPDATE/DELETE tampering!
    let db_path = tmp.path().join("state").join("gateway_audit.sqlite");
    let conn = rusqlite::Connection::open(&db_path).expect("open raw sqlite");
    assert!(
        conn.execute(
            "UPDATE gateway_audit SET redacted_sql = 'SELECT 1' WHERE id = 2",
            [],
        )
        .is_err(),
        "BEFORE UPDATE immutability trigger must block direct SQL tampering"
    );
    assert!(
        conn.execute("DELETE FROM gateway_audit WHERE id = 2", [])
            .is_err(),
        "BEFORE DELETE immutability trigger must block direct SQL deletion"
    );

    // Drop trigger to simulate offline file tampering -> SHA-256 hash chain catches row 2
    conn.execute("DROP TRIGGER trg_gw_audit_no_update", [])
        .expect("drop trigger for offline tamper sim");
    conn.execute(
        "UPDATE gateway_audit SET redacted_sql = 'SELECT 1' WHERE id = 2",
        [],
    )
    .expect("tamper row 2");
    let tampered = logger.verify_chain().expect("verify tampered");
    assert!(!tampered.valid);
    assert_eq!(tampered.first_broken_id, Some(2));

    // Offline signature tampering on a fresh ledger -> Ed25519 signature check catches it
    drop(conn);
    let tmp2 = tempfile::tempdir().expect("tempdir2");
    let logger2 = AuditLogger::open(tmp2.path(), 7, 32).expect("open audit2");
    logger2
        .record_query(&AuditQueryInput {
            trace_id: "tr-sig-1",
            agent_id: "claude-code",
            role: GatewayRole::BranchDev,
            branch_id: "main",
            engine: EngineKind::Postgres,
            raw_sql: "SELECT 1",
            tables_touched: &[],
            columns_masked: &[],
            rows_returned: 1,
            outcome: EnforcementOutcome::Allow,
            latency_us: 50,
        })
        .expect("record");
    let conn2 = rusqlite::Connection::open(tmp2.path().join("state").join("gateway_audit.sqlite"))
        .expect("open raw sqlite2");
    conn2
        .execute("DROP TRIGGER trg_gw_audit_no_update", [])
        .expect("drop trigger2");
    conn2
        .execute(
            "UPDATE gateway_audit SET signature = ?1 WHERE id = 1",
            ["00".repeat(64)],
        )
        .expect("tamper sig");
    let bad_sig = logger2.verify_chain().expect("verify bad sig");
    assert!(!bad_sig.valid);
    assert_eq!(bad_sig.first_broken_id, Some(1));
    assert!(bad_sig
        .reason
        .as_deref()
        .unwrap_or("")
        .contains("Ed25519 signature"));
}

#[test]
fn streaming_content_dlp_detects_luhn_pan_mod97_iban_secrets_and_ignores_invalid_checksums() {
    // 1. Luhn verification
    assert!(is_valid_luhn("4532-0151-1283-0366"));
    assert!(!is_valid_luhn("4532-0151-1283-0367")); // bad check digit -> ignored!
    assert!(!is_valid_luhn("0000-0000-0000-0000")); // all-zero -> ignored!

    // 2. ISO 13616 mod-97 IBAN verification
    assert!(is_valid_iban_mod97("DE89 3704 0044 0532 0130 00"));
    assert!(is_valid_iban_mod97("GB29 NWBK 6016 1331 9268 19"));
    assert!(!is_valid_iban_mod97("DE89 3704 0044 0532 0130 01")); // bad mod-97 -> ignored!

    // 3. Unlabelled JSON/notes blob redaction
    let blob = concat!(
        r#"{"note":"card 4532-0151-1283-0366 iban DE89 3704 0044 0532 0130 00 aws AKIA"#,
        r#"IOSFODNN7EXAMPLE stripe sk_"#,
        r#"live_51NxYzAbCdEfGhIjKlMnOpQrStUv ssn 123-45-6789"}"#
    );
    let res = redact_content_dlp(blob);
    assert!(res.findings.iter().any(|f| f.kind == DlpEntityKind::CreditCardPan));
    assert!(res.findings.iter().any(|f| f.kind == DlpEntityKind::Iban));
    assert!(res.findings.iter().any(|f| f.kind == DlpEntityKind::ApiSecret));
    assert!(res.findings.iter().any(|f| f.kind == DlpEntityKind::Ssn));
    assert!(!res.redacted.contains("4532-0151-1283-0366"));
    assert!(!res.redacted.contains("DE89 3704"));
    assert!(!res.redacted.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(!res.redacted.contains("sk_live_51NxYz"));
    assert!(!res.redacted.contains("123-45-6789"));
    assert!(res.redacted.contains("[REDACTED_PAN]"));
    assert!(res.redacted.contains("[REDACTED_IBAN]"));
    assert!(res.redacted.contains("[REDACTED_SECRET]"));
    assert!(res.redacted.contains("[REDACTED_SSN]"));

    // 4. Benign text with invalid-Luhn reference ID produces ZERO false positives
    let benign = r#"{"order_ref":"4532-0151-1283-0367","status":"settled","amount":120.50}"#;
    assert!(scan_content_dlp(benign).is_empty());
}

#[test]
fn phase2_exit_gate_roles_observe_mode_error_scrub_resp_dlp_and_exporters() {
    use bw_gateway::crypto::{mask_read_format, scrub_error_message};
    use bw_gateway::exporters::{
        build_security_webhook_alert, export_compliance_bundle, format_otlp_logs_json,
        format_splunk_hec_event, format_syslog_rfc5424, ComplianceStandard,
    };
    use bw_gateway::wire::resp::redact_resp_reply_dlp;
    use bw_gateway::{open_gateway_pipeline, DeploymentMode, SessionContext, TargetEnvironment};

    // 1. Format-preserving PAN last-4 & country-preserving IBAN
    assert_eq!(
        mask_read_format("4532-0151-1283-0366", "card_number"),
        "****-****-****-0366"
    );
    assert_eq!(
        mask_read_format("DE89 3704 0044 0532 0130 00", "iban"),
        "DE89 **** **** **** **00"
    );

    // 2. Hardened error sanitization strips VPC IPs, RDS hostnames, stack traces, and DLP secrets
    let dirty_err = "connection to 10.0.1.42:5432 (prod-db.abc.rds.amazonaws.com) failed for IBAN DE89 3704 0044 0532 0130 00\nstack backtrace:\n  0: panic";
    let clean_err = scrub_error_message(dirty_err);
    assert!(!clean_err.contains("10.0.1.42"));
    assert!(!clean_err.contains("rds.amazonaws.com"));
    assert!(!clean_err.contains("DE89 3704"));
    assert!(clean_err.contains("<redacted_host>"));
    assert!(clean_err.contains("<redacted_stacktrace>"));

    // 3. Valkey/RESP bulk-string outbound DLP redaction recomputes exact $<len>\r\n header
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut pipeline = open_gateway_pipeline(tmp.path()).expect("pipeline");
    let resp_in = b"$26\r\ncard 4532-0151-1283-0366 !\r\n";
    let resp_out = redact_resp_reply_dlp(resp_in, &pipeline.audit.metrics());
    let resp_str = std::str::from_utf8(&resp_out).expect("utf8");
    assert!(resp_str.contains("[REDACTED_PAN]"));
    assert!(!resp_str.contains("4532-0151-1283-0366"));
    // Verify RESP length prefix matches payload byte length
    let (hdr, rest) = resp_str.split_once("\r\n").unwrap();
    let declared_len: usize = hdr.strip_prefix('$').unwrap().parse().unwrap();
    let payload = rest.strip_suffix("\r\n").unwrap();
    assert_eq!(declared_len, payload.len());

    // 4. MigrationProposer & OpsResponder roles + DeploymentMode::Observe
    assert_eq!(
        GatewayRole::parse("migration-proposer"),
        Some(GatewayRole::MigrationProposer)
    );
    assert_eq!(
        GatewayRole::parse("ops-responder"),
        Some(GatewayRole::OpsResponder)
    );
    pipeline.config.gateway.deployment_mode = DeploymentMode::Observe;
    let ops_sess = SessionContext {
        agent_id: "oncall-1".into(),
        role: GatewayRole::OpsResponder,
        tenant_id: None,
        branch_scope: None,
        token_id: None,
        expires_at: None,
    };
    // Would normally be denied on Prod, but Observe mode logs and allows!
    let obs = pipeline.prepare_sql(
        &ops_sess,
        "prod",
        EngineKind::Postgres,
        TargetEnvironment::Prod,
        "SELECT id FROM orders LIMIT 5",
        &std::collections::HashMap::new(),
    );
    assert!(obs.is_ok(), "Observe mode must log would-be deny without blocking");

    // 5. Risk report, Compliance Export (PCI-DSS), Syslog RFC 5424, Splunk HEC, OTLP JSON, Webhook
    let risk = pipeline.audit.generate_risk_report().expect("risk report");
    assert_eq!(risk["chain_verified"], true);
    let bundle = export_compliance_bundle(&pipeline.audit, ComplianceStandard::PciDss, 50)
        .expect("pci bundle");
    assert_eq!(bundle["standard"], "pci-dss");
    assert_eq!(bundle["chain_verification"]["valid"], true);

    let recs = pipeline
        .audit
        .tail(&bw_gateway::AuditFilter::default())
        .expect("tail");
    assert!(!recs.is_empty());
    let syslog = format_syslog_rfc5424(&recs[0], "gw-01");
    assert!(syslog.contains("backwrite-gateway"));
    let splunk = format_splunk_hec_event(&recs[0], "security");
    assert_eq!(splunk["sourcetype"], "backwrite:gateway:audit");
    let otlp = format_otlp_logs_json(&recs, "backwrite-gateway");
    assert!(otlp["resourceLogs"][0]["scopeLogs"][0]["logRecords"].is_array());
    let alert = build_security_webhook_alert("shadow_pii", "oncall-1", "prod", "PAN detected");
    assert!(alert["text"].as_str().unwrap().contains("shadow_pii"));
}
