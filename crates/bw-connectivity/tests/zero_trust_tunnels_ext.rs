// SPDX-License-Identifier: Apache-2.0
//! End-to-end verification for:
//! 1. `parse_zrok_share_token` across banner, JSON, and key=value outputs
//! 2. Native pure-Rust `OpenZitiClient` mTLS Edge Controller auth, Bind session, and dark-port relay
//! 3. `WireGuardTunnelConfig` key validation & optional `boringtun` feature flag
//! 4. NetBird & Headscale peer-identity webhook HMAC verification and ACL translation

use bw_connectivity::egress::{EgressGuard, EgressPolicy};
use bw_connectivity::openziti::OpenZitiClient;
use bw_connectivity::tunnels::{
    parse_zrok_share_token, translate_mesh_webhook, verify_mesh_webhook_hmac, HeadscaleNode,
    HeadscaleWebhookPayload, MeshPeerWebhook, NetBirdPeer, NetBirdWebhookPayload,
};
use bw_connectivity::wireguard::{decode_wg_key, WireGuardTunnelConfig};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::io::BufReader;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn mtls_acceptor() -> TlsAcceptor {
    let certs = rustls_pemfile::certs(&mut BufReader::new(
        std::fs::File::open(fixture("gateway.pem")).unwrap(),
    ))
    .collect::<std::io::Result<Vec<_>>>()
    .unwrap();
    let key = rustls_pemfile::private_key(&mut BufReader::new(
        std::fs::File::open(fixture("gateway.key")).unwrap(),
    ))
    .unwrap()
    .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut BufReader::new(
        std::fs::File::open(fixture("ca.pem")).unwrap(),
    )) {
        roots.add(cert.unwrap()).unwrap();
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .unwrap();
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .unwrap();
    TlsAcceptor::from(Arc::new(cfg))
}

#[test]
fn zrok_share_token_parser_extracts_from_banner_json_and_kv() {
    assert_eq!(
        parse_zrok_share_token("access your zrok share: zrok access private abc123xyz987"),
        Some("abc123xyz987".to_string())
    );
    assert_eq!(
        parse_zrok_share_token(r#"{"share_token":"tok9876543210","frontend":"private"}"#),
        Some("tok9876543210".to_string())
    );
    assert_eq!(
        parse_zrok_share_token("INFO share token: qwerty123456"),
        Some("qwerty123456".to_string())
    );
    assert_eq!(parse_zrok_share_token("no token on this line"), None);
}

#[tokio::test]
async fn openziti_native_mtls_auth_bind_and_dark_port_relay() {
    let acceptor = mtls_acceptor();

    // 1. Local Backwrite loopback echo server representing the target gateway.
    let local_gw = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_gw_addr = local_gw.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = local_gw.accept().await {
            let mut buf = [0u8; 64];
            if let Ok(n) = s.read(&mut buf).await {
                let _ = s.write_all(&buf[..n]).await;
            }
        }
    });

    // 2. Mock OpenZiti Edge Router (mTLS) accepting ZITI-BIND/1 and sending dark-port payload.
    let edge_router = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_router_addr = edge_router.local_addr().unwrap();
    let er_acceptor = acceptor.clone();
    let er_task = tokio::spawn(async move {
        let (tcp, _) = edge_router.accept().await.unwrap();
        let mut tls = er_acceptor.accept(tcp).await.unwrap();
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        while tls.read_exact(&mut b).await.is_ok() {
            line.push(b[0]);
            if b[0] == b'\n' {
                break;
            }
        }
        let header = String::from_utf8_lossy(&line);
        assert!(header.starts_with("ZITI-BIND/1 bind-tok-99 svc-pg-1"));
        tls.write_all(b"OK BOUND\r\n").await.unwrap();
        tls.write_all(b"SELECT 42;").await.unwrap();
        tls.flush().await.unwrap();

        let mut echoed = [0u8; 10];
        tls.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"SELECT 42;");
        let _ = tls.shutdown().await;
    });

    // 3. Mock OpenZiti Edge Controller (mTLS) serving authenticate, services, and sessions.
    let ctrl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctrl_addr = ctrl.local_addr().unwrap();
    let ctrl_acceptor = acceptor.clone();
    let er_url = format!("tls://127.0.0.1:{}", edge_router_addr.port());
    tokio::spawn(async move {
        for _ in 0..3 {
            let (tcp, _) = ctrl.accept().await.unwrap();
            let mut tls = ctrl_acceptor.accept(tcp).await.unwrap();
            let mut buf = [0u8; 4096];
            let n = tls.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            let resp_body = if req.starts_with("POST /edge/client/v1/authenticate") {
                serde_json::json!({"data": {"token": "zt-sess-123"}}).to_string()
            } else if req.starts_with("GET /edge/client/v1/services") {
                assert!(req.contains("zt-session: zt-sess-123"));
                serde_json::json!({"data": [{"id": "svc-pg-1", "name": "backwrite-pg"}]})
                    .to_string()
            } else {
                assert!(req.starts_with("POST /edge/client/v1/sessions"));
                serde_json::json!({
                    "data": {
                        "id": "sess-1",
                        "token": "bind-tok-99",
                        "edgeRouters": [{"name": "er-local", "urls": {"tls": er_url}}]
                    }
                })
                .to_string()
            };
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            tls.write_all(http.as_bytes()).await.unwrap();
            let _ = tls.shutdown().await;
        }
    });

    let id_json = serde_json::json!({
        "ztAPI": format!("https://127.0.0.1:{}", ctrl_addr.port()),
        "id": {
            "cert": format!("pem:{}", std::fs::read_to_string(fixture("gateway.pem")).unwrap()),
            "key": format!("pem:{}", std::fs::read_to_string(fixture("gateway.key")).unwrap()),
            "ca": format!("pem:{}", std::fs::read_to_string(fixture("ca.pem")).unwrap()),
        }
    })
    .to_string();

    let egress = EgressGuard::new(EgressPolicy {
        allow_loopback: true,
        ..Default::default()
    })
    .unwrap();
    let client = OpenZitiClient::from_identity_json(&id_json, egress)
        .unwrap()
        .with_server_name_override("gateway.test");
    let zt_session = client.authenticate().await.unwrap();
    assert_eq!(zt_session.as_str(), "zt-sess-123");

    let bind_session = client
        .create_bind_session(&zt_session, "backwrite-pg")
        .await
        .unwrap();
    assert_eq!(bind_session.service_id, "svc-pg-1");
    assert_eq!(bind_session.token, "bind-tok-99");

    let (rx, tx) = client
        .bind_and_relay_once(&bind_session, local_gw_addr)
        .await
        .unwrap();
    assert_eq!(rx, 10);
    assert_eq!(tx, 10);
    er_task.await.unwrap();
}

#[test]
fn wireguard_config_validates_32_byte_keys_and_cidr() {
    use base64::Engine;
    let valid_key = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    assert_eq!(decode_wg_key(&valid_key).unwrap().len(), 32);
    assert!(decode_wg_key("not-a-32-byte-key").is_err());

    let cfg = WireGuardTunnelConfig {
        listen_addr: "127.0.0.1:51820".parse().unwrap(),
        peer_endpoint: "127.0.0.1:51821".parse().unwrap(),
        private_key_b64: valid_key.clone(),
        peer_public_key_b64: valid_key,
        preshared_key_b64: None,
        persistent_keepalive_sec: Some(25),
        tunnel_cidr: "10.200.0.2/24".to_string(),
    };
    assert!(cfg.validate().is_ok());
}

#[test]
fn mesh_webhook_hmac_and_acl_translation_cover_netbird_and_headscale() {
    let secret = "mesh-webhook-super-secret";
    let nb = MeshPeerWebhook::Netbird(NetBirdWebhookPayload {
        policy_version: 5,
        peers: vec![
            NetBirdPeer {
                id: "p1".into(),
                name: "analyst-laptop".into(),
                ip: "100.80.0.5".into(),
                connected: true,
                groups: vec!["backwrite-dev".into(), "schema:analytics".into()],
                user_email: Some("alice@acme.com".into()),
            },
            NetBirdPeer {
                id: "p2".into(),
                name: "revoked-box".into(),
                ip: "100.80.0.6".into(),
                connected: false,
                groups: vec!["backwrite-ops".into()],
                user_email: None,
            },
        ],
    });
    let body = serde_json::to_vec(&nb).unwrap();
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(&body);
    let sig_hex: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    assert!(verify_mesh_webhook_hmac(
        secret,
        &body,
        &format!("sha256={sig_hex}")
    ));
    assert!(!verify_mesh_webhook_hmac(secret, &body, "sha256=deadbeef"));

    let deltas = translate_mesh_webhook(&nb);
    assert_eq!(deltas.len(), 2);
    assert_eq!(deltas[0].agent_id, "nb:alice@acme.com");
    assert!(deltas[0].active);
    assert_eq!(deltas[0].role, "branch_dev");
    assert_eq!(deltas[0].allowed_schemas, vec!["analytics"]);
    assert_eq!(deltas[1].agent_id, "nb:revoked-box");
    assert!(!deltas[1].active);

    let hs = MeshPeerWebhook::Headscale(HeadscaleWebhookPayload {
        policy_version: 9,
        nodes: vec![HeadscaleNode {
            id: "n1".into(),
            name: "prod-agent".into(),
            user: "ops".into(),
            online: true,
            forced_tags: vec!["tag:backwrite-ops".into(), "tag:deny-payments".into()],
            ip_addresses: vec!["100.64.0.9".into()],
        }],
    });
    let hs_deltas = translate_mesh_webhook(&hs);
    assert_eq!(hs_deltas[0].agent_id, "hs:prod-agent@ops");
    assert_eq!(hs_deltas[0].role, "ops_responder");
    assert!(hs_deltas[0]
        .blocked_tables
        .contains(&"payments".to_string()));
}

#[cfg(feature = "wireguard-boringtun")]
#[test]
fn boringtun_two_peer_noise_handshake_and_encrypted_ipv4_roundtrip() {
    use base64::Engine;
    use bw_connectivity::wireguard::native::BoringTunSession;

    let priv_a_bytes = [11u8; 32];
    let priv_b_bytes = [22u8; 32];
    let pub_a =
        boringtun::x25519::PublicKey::from(&boringtun::x25519::StaticSecret::from(priv_a_bytes));
    let pub_b =
        boringtun::x25519::PublicKey::from(&boringtun::x25519::StaticSecret::from(priv_b_bytes));
    let b64 = base64::engine::general_purpose::STANDARD;

    let cfg_a = WireGuardTunnelConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        peer_endpoint: "127.0.0.1:51821".parse().unwrap(),
        private_key_b64: b64.encode(priv_a_bytes),
        peer_public_key_b64: b64.encode(pub_b.as_bytes()),
        preshared_key_b64: None,
        persistent_keepalive_sec: Some(25),
        tunnel_cidr: "10.200.0.1/24".to_string(),
    };
    let cfg_b = WireGuardTunnelConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        peer_endpoint: "127.0.0.1:51820".parse().unwrap(),
        private_key_b64: b64.encode(priv_b_bytes),
        peer_public_key_b64: b64.encode(pub_a.as_bytes()),
        preshared_key_b64: None,
        persistent_keepalive_sec: Some(25),
        tunnel_cidr: "10.200.0.2/24".to_string(),
    };

    let mut peer_a = BoringTunSession::new(&cfg_a, 1).unwrap();
    let mut peer_b = BoringTunSession::new(&cfg_b, 2).unwrap();

    // 1. Peer A initiates Noise_IKpsk2 handshake -> Peer B responds.
    let init = peer_a.format_handshake_initiation().unwrap();
    let resp = peer_b
        .decapsulate_udp(&init)
        .unwrap()
        .to_network
        .expect("Peer B must return WireGuard handshake response");

    // 2. Peer A processes handshake response -> emits keepalive to finalize session on Peer B.
    if let Some(pkt) = peer_a.decapsulate_udp(&resp).unwrap().to_network {
        let _ = peer_b.decapsulate_udp(&pkt).unwrap();
    }

    // 3. Minimal valid IPv4 header (20 bytes) + payload "BACKWRITE"
    let mut ipv4 = vec![
        0x45, 0x00, 0x00, 29, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00, 10, 200, 0, 1, 10,
        200, 0, 2,
    ];
    ipv4.extend_from_slice(b"BACKWRITE");
    let wire_datagram = peer_a.encapsulate_ip_packet(&ipv4).unwrap();
    assert!(!wire_datagram.is_empty());
    assert_ne!(wire_datagram, ipv4);

    let decrypted = peer_b
        .decapsulate_udp(&wire_datagram)
        .unwrap()
        .to_tunnel
        .expect("Peer B decrypted IPv4 packet");
    assert_eq!(decrypted, ipv4);
}
