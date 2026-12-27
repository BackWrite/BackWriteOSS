// SPDX-License-Identifier: Apache-2.0

//! Phase 3 Exit-Gate Test Suite:
//! - `ProxyConnTracker` instant kill-switch drops a live TCP proxy socket in `<100ms`
//! - Durable `HitlApprovalQueue` holds a pending destructive write with `ShadowDryRunDiff` + pre-change snapshot ID + auto-generated inverse rollback SQL, wakes immediately on async approval, enforces idempotency keys, and times out cleanly
//! - Slack Block Kit interactive approval card + constant-time HMAC-SHA256 2-way webhook verification

use bw_engine::catalog::EngineKind;
use bw_gateway::hitl::{
    build_slack_hitl_approval_card, generate_inverse_rollback_sql, sign_hitl_webhook_payload,
    verify_hitl_webhook_signature, HitlStatus, ShadowDryRunDiff,
};
use bw_gateway::{
    open_gateway_pipeline, GatewayRole, GatewayServer, StartProxyOptions, TargetEnvironment,
};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn live_tcp_kill_switch_drops_active_agent_socket_under_100ms() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let pipeline = open_gateway_pipeline(tmp.path()).expect("pipeline");

    // Spawn minimal mock Valkey upstream that stays open
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind up");
    let upstream_addr = upstream_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = upstream_listener.accept().await {
            let mut buf = [0u8; 256];
            while let Ok(n) = sock.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                let _ = sock.write_all(b"+PONG\r\n").await;
            }
        }
    });

    let issued = pipeline
        .auth
        .issue_proxy_token("rogue-bot", GatewayRole::BranchDev, None, Some("main".into()), 300)
        .expect("issue real token");

    let server = GatewayServer::new(pipeline.clone());
    let route = server
        .start_proxy(StartProxyOptions {
            instance: "cache".into(),
            branch_id: "main".into(),
            engine: EngineKind::Valkey,
            environment: TargetEnvironment::CowBranch,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            upstream_addr,
            default_session: issued.session,
            tls_config: None,
        })
        .await
        .expect("start resp proxy");

    // Connect a live client and verify normal PING -> +PONG works
    let mut client = TcpStream::connect(route.listen_addr).await.expect("connect");
    client
        .write_all(b"*1\r\n$4\r\nPING\r\n")
        .await
        .expect("write ping");
    let mut pong = [0u8; 32];
    let n = client.read(&mut pong).await.expect("read pong");
    assert!(std::str::from_utf8(&pong[..n]).unwrap().contains("PONG"));
    assert_eq!(pipeline.conn_tracker.active_count(), 1);

    // Fire instant kill-switch for `rogue-bot` and verify live TCP socket drops in <100ms!
    let t0 = Instant::now();
    let killed = pipeline.conn_tracker.revoke_agent("rogue-bot");
    assert_eq!(killed, 1);

    let mut kill_buf = [0u8; 256];
    let kn = tokio::time::timeout(Duration::from_millis(100), client.read(&mut kill_buf))
        .await
        .expect("kill-switch must terminate live socket within 100ms")
        .expect("read kill err");
    let elapsed_ms = t0.elapsed().as_millis();
    assert!(
        elapsed_ms < 100,
        "kill-switch latency was {elapsed_ms}ms (must be <100ms)"
    );
    let msg = std::str::from_utf8(&kill_buf[..kn]).unwrap_or("");
    assert!(
        msg.contains("kill-switch") || kn == 0,
        "expected kill-switch error or EOF, got: {msg:?}"
    );

    server.stop_all_and_wait().await.expect("stop");
}

#[tokio::test]
async fn hitl_pause_hold_queue_shadow_diff_rollback_slack_card_and_signed_webhook() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let pipeline = open_gateway_pipeline(tmp.path()).expect("pipeline");

    // 1. Inverse rollback SQL generation
    assert_eq!(
        generate_inverse_rollback_sql("ALTER TABLE payments ADD COLUMN risk_tier TEXT").as_deref(),
        Some("ALTER TABLE payments DROP COLUMN IF EXISTS risk_tier;")
    );
    assert_eq!(
        generate_inverse_rollback_sql("CREATE INDEX CONCURRENTLY idx_orders_ts ON orders(created_at)").as_deref(),
        Some("DROP INDEX IF EXISTS idx_orders_ts;")
    );

    // 2. Enqueue pending HITL approval with shadow dry-run diff + pre-change CoW snapshot ID
    let diff = ShadowDryRunDiff {
        affected_rows: 12_400,
        schema_changes: vec!["+ column payments.risk_tier TEXT".into()],
        pre_snapshot_id: Some("snap-20261227-001".into()),
        inverse_rollback_sql: None, // auto-derived
        warnings: vec!["table rewrite lock avoided (nullable column)".into()],
    };
    let (rec, rx) = pipeline
        .hitl
        .enqueue(
            "idem-mig-001",
            "migration-bot",
            "main",
            EngineKind::Postgres,
            "ALTER TABLE payments ADD COLUMN risk_tier TEXT",
            "DDL requires human sign-off",
            diff,
        )
        .expect("enqueue");
    assert_eq!(rec.status, HitlStatus::Pending);
    assert_eq!(
        rec.dry_run_diff.inverse_rollback_sql.as_deref(),
        Some("ALTER TABLE payments DROP COLUMN IF EXISTS risk_tier;")
    );

    // 3. Build Slack Block Kit interactive card + sign & verify 2-way HMAC-SHA256 webhook
    let card = build_slack_hitl_approval_card(&rec, "https://gw.backwrite.dev/v1/hitl/callback");
    assert_eq!(card["approval_id"], rec.approval_id);
    let body = serde_json::to_vec(&card).unwrap();
    let secret = b"whsec_backwrite_test_secret";
    let ts = chrono::Utc::now().timestamp();
    let sig = sign_hitl_webhook_payload(secret, ts, &body).expect("sign");
    assert!(verify_hitl_webhook_signature(secret, ts, &body, &sig, 300));
    assert!(
        !verify_hitl_webhook_signature(secret, ts, b"tampered", &sig, 300),
        "tampered webhook body must fail HMAC verification"
    );
    assert!(
        !verify_hitl_webhook_signature(secret, ts - 600, &body, &sig, 300),
        "replayed stale timestamp must fail verification"
    );

    // 4. Hold caller asynchronously and wake immediately upon operator approval
    let hitl_bg = pipeline.hitl.clone();
    let apr_id = rec.approval_id.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(25)).await;
        hitl_bg
            .approve(&apr_id, "simwa@backwrite.dev", Some("LGTM INC-501"))
            .expect("approve");
    });
    let res = pipeline
        .hitl
        .wait_for_resolution(&rec.approval_id, rx, Duration::from_secs(5))
        .await
        .expect("wait");
    assert_eq!(res.status, HitlStatus::Approved);
    assert_eq!(res.decided_by.as_deref(), Some("simwa@backwrite.dev"));

    // 5. Idempotency check: re-enqueuing same key returns already-Approved without duplicating
    let (dup_rec, _dup_rx) = pipeline
        .hitl
        .enqueue(
            "idem-mig-001",
            "migration-bot",
            "main",
            EngineKind::Postgres,
            "ALTER TABLE payments ADD COLUMN risk_tier TEXT",
            "retry",
            ShadowDryRunDiff::default(),
        )
        .expect("idempotent retry");
    assert_eq!(dup_rec.approval_id, rec.approval_id);
    assert_eq!(dup_rec.status, HitlStatus::Approved);

    // 6. Timeout path marks record `timed_out` cleanly
    let (t_rec, t_rx) = pipeline
        .hitl
        .enqueue(
            "idem-timeout-001",
            "migration-bot",
            "main",
            EngineKind::Postgres,
            "DROP TABLE legacy_tmp",
            "destructive drop",
            ShadowDryRunDiff::default(),
        )
        .expect("enqueue timeout");
    let timed = pipeline
        .hitl
        .wait_for_resolution(&t_rec.approval_id, t_rx, Duration::from_millis(30))
        .await
        .expect("wait timeout");
    assert_eq!(timed.status, HitlStatus::TimedOut);

    // 7. No self-approval: requesting agent cannot approve its own HITL request
    let (self_rec, _self_rx) = pipeline
        .hitl
        .enqueue(
            "idem-self-001",
            "migration-bot",
            "main",
            EngineKind::Postgres,
            "ALTER TABLE invoices ADD COLUMN tax_code TEXT",
            "self-approval test",
            ShadowDryRunDiff::default(),
        )
        .expect("enqueue self-approval");
    let self_err = pipeline
        .hitl
        .approve(&self_rec.approval_id, "migration-bot", Some("trying to self-approve"))
        .expect_err("requesting agent must never self-approve");
    assert!(
        self_err.to_string().contains("self-approval"),
        "expected self-approval rejection, got: {self_err}"
    );

    // 8. Atomic double-click guard: two concurrent Approve clicks -> exactly 1 succeeds, 1 fails
    let h1 = pipeline.hitl.clone();
    let h2 = pipeline.hitl.clone();
    let id1 = self_rec.approval_id.clone();
    let id2 = self_rec.approval_id.clone();
    let (r1, r2) = tokio::join!(
        tokio::task::spawn_blocking(move || h1.approve(&id1, "op-a@backwrite.dev", Some("click 1"))),
        tokio::task::spawn_blocking(move || h2.approve(&id2, "op-b@backwrite.dev", Some("click 2"))),
    );
    let ok_count = usize::from(r1.expect("join 1").is_ok()) + usize::from(r2.expect("join 2").is_ok());
    assert_eq!(
        ok_count, 1,
        "atomic WHERE status = 'pending' guard must allow exactly one concurrent approval"
    );
}
