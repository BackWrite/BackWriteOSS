// SPDX-License-Identifier: Apache-2.0

use bw_sdk::{
    BackwriteClient, UriExportFormat, VirtualAccessMode, VirtualEngine, VirtualUriSpec,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn rust_sdk_client_and_virtual_uri_minting_work_end_to_end() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        for _ in 0..3 {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut req = [0u8; 2048];
                let n = sock.read(&mut req).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req[..n]);
                let body = if req_str.contains("/v1/health") {
                    r#"{"ok":true,"version":"0.1.0"}"#
                } else if req_str.contains("/approve") {
                    r#"{"approval_id":"apr-1","status":"approved"}"#
                } else {
                    r#"{"revoked_sockets":2}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        }
    });

    let client = BackwriteClient::new(format!("http://{addr}"), Some("op-admin-jwt".into()))
        .expect("client");
    let health = client.health().await.expect("health");
    assert_eq!(health["ok"], true);

    let approved = client
        .approve_hitl("apr-1", Some("LGTM"))
        .await
        .expect("approve");
    assert_eq!(approved["status"], "approved");

    let revoked = client
        .revoke_agent("rogue-agent", Some("incident"))
        .await
        .expect("revoke");
    assert_eq!(revoked["revoked_sockets"], 2);

    let gha = BackwriteClient::mint_virtual_uri(
        &VirtualUriSpec {
            alias: "payments-prod-ro".into(),
            branch: "main".into(),
            engine: VirtualEngine::Postgres,
            proxy_host: "pg-prod.bw.internal".into(),
            proxy_port: 5432,
            agent_role: "read_only_analyst".into(),
            proxy_token: "bw_tok_sdk_test_123".into(),
            mode: VirtualAccessMode::Ro,
            ttl_label: "15m".into(),
            require_tls: true,
        },
        UriExportFormat::Gha,
    )
    .expect("mint GHA uri");
    assert!(gha.contains("::add-mask::bw_tok_sdk_test_123"));
}
