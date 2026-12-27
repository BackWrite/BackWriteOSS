// SPDX-License-Identifier: Apache-2.0
//! End-to-end test for Tailscale LocalAPI WhoIs over a real Unix domain socket
//! (`/var/run/tailscale/tailscaled.sock` protocol) and automatic `GatewayPipeline`
//! `SessionContext` binding without any proxy token.

#[cfg(unix)]
#[tokio::test]
async fn tailscale_unix_socket_whois_auto_binds_gateway_session_without_token() {
    use bw_connectivity::tunnels::{is_tailscale_ip, TailscaleWhoIsClient};
    use bw_gateway::auth::{GatewayRole, SessionContext};
    use bw_gateway::open_gateway_pipeline;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    // 1. Verify Tailnet IP range classification
    assert!(is_tailscale_ip("100.64.0.12".parse().unwrap()));
    assert!(is_tailscale_ip("100.127.255.254".parse().unwrap()));
    assert!(is_tailscale_ip("fd7a:115c:a1e0::42".parse().unwrap()));
    assert!(!is_tailscale_ip("10.0.1.5".parse().unwrap()));
    assert!(!is_tailscale_ip("127.0.0.1".parse().unwrap()));

    // 2. Spin up a real Unix domain socket mimicking `tailscaled.sock` with HTTP/1.1 chunked reply
    let tmp = tempfile::tempdir().expect("tempdir");
    let sock_path = tmp.path().join("tailscaled.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind unix socket");
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut req = [0u8; 1024];
            let n = stream.read(&mut req).await.unwrap_or(0);
            let req_str = String::from_utf8_lossy(&req[..n]);
            assert!(
                req_str.contains("GET /localapi/v0/whois?addr=100.64.0.12:54321 HTTP/1.1"),
                "unexpected request: {req_str}"
            );
            assert!(req_str.contains("Sec-Tailscale: localapi"));
            let json = r#"{"Node":{"Name":"ops-macbook.tail9a2b.ts.net.","Tags":["tag:backwrite-ops"]},"UserProfile":{"LoginName":"simwa@backwrite.dev","DisplayName":"Simwa"}}"#;
            let chunked = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{json}\r\n0\r\n\r\n",
                json.len()
            );
            let _ = stream.write_all(chunked.as_bytes()).await;
        }
    });

    // 3. Wire Unix-socket TailscaleWhoIsClient into GatewayPipeline and auto-bind SessionContext
    let pipeline = open_gateway_pipeline(tmp.path()).expect("pipeline");
    let ts_client =
        Arc::new(TailscaleWhoIsClient::from_unix_socket(&sock_path).expect("unix whois client"));
    pipeline.set_tailscale_whois(Some(ts_client), false);

    let default_sess = SessionContext {
        agent_id: "anonymous".into(),
        role: GatewayRole::ReadOnlyAnalyst,
        tenant_id: None,
        branch_scope: Some("main".into()),
        token_id: None,
        expires_at: None,
    };

    // Tailnet peer auto-binds to `ts:simwa@backwrite.dev` + `OpsResponder` with zero token!
    let bound = pipeline
        .resolve_tailnet_session("100.64.0.12:54321".parse().unwrap(), default_sess.clone())
        .await;
    assert_eq!(bound.agent_id, "ts:simwa@backwrite.dev");
    assert_eq!(bound.role, GatewayRole::OpsResponder);

    // Non-Tailnet IP skips WhoIs and keeps default session
    let non_ts = pipeline
        .resolve_tailnet_session("127.0.0.1:54321".parse().unwrap(), default_sess)
        .await;
    assert_eq!(non_ts.agent_id, "anonymous");
    assert_eq!(non_ts.role, GatewayRole::ReadOnlyAnalyst);
}
