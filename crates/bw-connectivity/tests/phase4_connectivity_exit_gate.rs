// SPDX-License-Identifier: Apache-2.0
//! Phase 4 Exit Gate Integration Tests:
//! - Virtual URIs & all 8 export formats (zero raw password exposure)
//! - SSRF EgressGuard (169.254.169.254, IPv4-mapped IPv6, metadata hostnames) & HandshakeRateLimiter
//! - Fail-closed read-replica routing & UpstreamPool reuse / dirty-socket discard
//! - Live OpenBao HTTP secret resolution + SCRAM-SHA-256 (RFC 7677) round-trip
//! - OIDC PKCE + real ES256 & RS256 JWKS JWT verification + Cloudflare Access assertion
//! - Live Tailscale LocalAPI WhoIs identity-to-RBAC binding

use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use base64::Engine;
use bw_connectivity::egress::{EgressGuard, EgressPolicy, HandshakeRateLimiter};
use bw_connectivity::oidc::{
    JwkKey, JwkSet, JwksVerifier, PkceChallenge, RefreshableJwksVerifier,
};
use bw_connectivity::router::{
    is_read_only_sql, AliasRegistry, AliasRoute, PoolConfig, UpstreamEndpoint, UpstreamPool,
};
use bw_connectivity::tunnels::{
    render_cloudflared_ingress_yaml, CloudflareAccessVerifier, CloudPeeringAdapter,
    TailscaleWhoIsClient, ZrokShareSpec,
};
use bw_connectivity::uri_gen::{
    export_virtual_uri, generate_virtual_uri, UriExportFormat, VirtualAccessMode, VirtualEngine,
    VirtualUriSpec,
};
use bw_connectivity::vault::{
    scram_hi, scram_server_first, scram_server_verify_final, ChainedSecretResolver,
    OpenBaoSecretResolver, SecretResolver,
};
use hmac::{Hmac, Mac};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use rsa::pkcs1v15::Pkcs1v15Sign;
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn virtual_uri_exports_all_formats_and_rejects_raw_db_passwords() {
    let bad = VirtualUriSpec {
        alias: "payments-prod-ro".into(),
        branch: "main".into(),
        engine: VirtualEngine::Postgres,
        proxy_host: "pg-prod.bw.internal".into(),
        proxy_port: 5432,
        agent_role: "read_only_analyst".into(),
        proxy_token: "super_secret_prod_password".into(),
        mode: VirtualAccessMode::Ro,
        ttl_label: "1h".into(),
        require_tls: true,
    };
    assert!(
        generate_virtual_uri(&bad).is_err(),
        "must reject raw DB passwords that are not bw_tok_*"
    );

    let spec = VirtualUriSpec {
        proxy_token: "bw_tok_abc123_sig999".into(),
        ..bad
    };
    for fmt in [
        UriExportFormat::Raw,
        UriExportFormat::Env,
        UriExportFormat::DockerCompose,
        UriExportFormat::Mcp,
        UriExportFormat::Prisma,
        UriExportFormat::Drizzle,
        UriExportFormat::Sqlalchemy,
        UriExportFormat::Gha,
    ] {
        let out = export_virtual_uri(&spec, fmt).expect("export format");
        assert!(out.contains("pg-prod.bw.internal"));
        assert!(out.contains("bw_tok_abc123_sig999"));
        assert!(out.contains("sslmode=verify-full"));
    }
}

#[test]
fn egress_guard_blocks_imds_ipv6_mapped_and_rate_limiter_throttles_bursts() {
    let guard = EgressGuard::new(EgressPolicy {
        allowed_hosts: vec![],
        allowed_cidrs: vec![],
        allow_loopback: false,
        allow_private_vpc: true,
    })
    .expect("guard");

    // AWS/GCP/Azure IMDS + IPv4-mapped IPv6 bypass + Alibaba + Azure WireServer + AWS IPv6 IMDS + loopback
    for blocked in [
        "169.254.169.254",
        "::ffff:169.254.169.254",
        "100.100.100.200",
        "168.63.129.16",
        "fd00:ec2::254",
        "127.0.0.1",
        "::1",
    ] {
        let ip: IpAddr = blocked.parse().unwrap();
        assert!(
            guard.check_ip(ip).is_err(),
            "EgressGuard MUST block {blocked}"
        );
    }
    assert!(guard.check_host("metadata.google.internal").is_err());
    // Private VPC IP is permitted when allow_private_vpc = true
    assert!(guard.check_ip("10.0.1.42".parse().unwrap()).is_ok());

    let limiter = HandshakeRateLimiter::new(3, Duration::from_secs(10));
    assert!(limiter.check_and_record("10.1.2.3").is_ok());
    assert!(limiter.check_and_record("10.1.2.3").is_ok());
    assert!(limiter.check_and_record("10.1.2.3").is_ok());
    assert!(
        limiter.check_and_record("10.1.2.3").is_err(),
        "4th handshake in window must be throttled"
    );
}

#[test]
fn alias_registry_routes_select_to_replica_and_fails_closed_when_replica_only() {
    let reg = AliasRegistry::new();
    reg.upsert(AliasRoute {
        alias: "payments-prod-ro".into(),
        sni_hostname: "pg-prod.bw.internal".into(),
        engine: VirtualEngine::Postgres,
        credential_ref: "openbao://database/creds/payments-ro".into(),
        primary: UpstreamEndpoint {
            host: "10.0.1.10".into(),
            port: 5432,
            tls_server_name: Some("pg-primary.internal".into()),
            ca_file: None,
            healthy: true,
            replication_lag_ms: 0,
        },
        replicas: vec![UpstreamEndpoint {
            host: "10.0.1.11".into(),
            port: 5432,
            tls_server_name: Some("pg-replica-1.internal".into()),
            ca_file: None,
            healthy: true,
            replication_lag_ms: 45,
        }],
        replica_only: true,
        max_replica_lag_ms: 500,
    })
    .expect("upsert");

    // SNI lookup finds the exact route
    let by_sni = reg.get_by_sni("pg-prod.bw.internal").expect("sni route");
    assert_eq!(by_sni.alias, "payments-prod-ro");

    // Read-only SELECT routes to replica
    assert!(is_read_only_sql("SELECT id, amount FROM payments LIMIT 10"));
    assert!(!is_read_only_sql(
        "SELECT id FROM payments FOR UPDATE"
    ));
    assert!(!is_read_only_sql(
        "WITH x AS (DELETE FROM payments RETURNING *) SELECT * FROM x"
    ));

    let (ep, tier) = reg
        .select_endpoint("payments-prod-ro", true)
        .expect("select replica");
    assert_eq!(tier, "replica");
    assert_eq!(ep.host, "10.0.1.11");

    // Write under replica_only MUST be denied
    assert!(reg.select_endpoint("payments-prod-ro", false).is_err());

    // Lagged replica under replica_only MUST fail closed (never fall back to primary!)
    reg.update_replica_status("payments-prod-ro", "10.0.1.11", 5432, true, 5_000)
        .expect("update lag");
    let err = reg
        .select_endpoint("payments-prod-ro", true)
        .expect_err("must fail closed when all replicas exceed lag threshold");
    assert!(err.to_string().contains("fail-closed"));
}

#[tokio::test]
async fn upstream_pool_reuses_clean_sockets_and_discards_dirty_ones() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let accept_task = tokio::spawn(async move {
        let mut accepted = 0usize;
        while let Ok((mut s, _)) = listener.accept().await {
            accepted += 1;
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                let _ = s.read(&mut buf).await;
            });
            if accepted >= 2 {
                break;
            }
        }
    });

    let egress = EgressGuard::new(EgressPolicy {
        allow_loopback: true,
        allow_private_vpc: true,
        ..Default::default()
    })
    .expect("egress");
    let pool = UpstreamPool::new(PoolConfig::default(), egress);

    // 1. Fresh checkout -> release_clean -> next checkout reuses socket
    let conn1 = pool.acquire("127.0.0.1", addr.port()).await.expect("c1");
    assert!(!conn1.was_reused());
    conn1.release_clean();
    assert_eq!(pool.idle_count("127.0.0.1", addr.port()), 1);

    let conn2 = pool.acquire("127.0.0.1", addr.port()).await.expect("c2");
    assert!(conn2.was_reused());
    // Drop WITHOUT calling release_clean (simulating kill-switch / dirty tx) -> discarded!
    conn2.discard().await;
    assert_eq!(pool.idle_count("127.0.0.1", addr.port()), 0);

    // Next checkout must dial a brand-new connection
    let conn3 = pool.acquire("127.0.0.1", addr.port()).await.expect("c3");
    assert!(!conn3.was_reused());
    drop(conn3);
    let _ = accept_task.await;
}

#[tokio::test]
async fn openbao_resolver_fetches_dynamic_lease_and_scram_sha256_verifies_client() {
    // 1. Spin up a local mock OpenBao HTTP server returning a dynamic DB lease
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut req = [0u8; 1024];
            let _ = sock.read(&mut req).await;
            let body = r#"{"lease_id":"database/creds/payments-ro/9f8a","lease_duration":3600,"data":{"username":"v-token-ro-1","password":"vaulted_ephemeral_pw_42"}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let egress = EgressGuard::new(EgressPolicy {
        allow_loopback: true,
        allow_private_vpc: true,
        ..Default::default()
    })
    .expect("egress");
    let bao = Arc::new(
        OpenBaoSecretResolver::new(format!("http://{addr}"), "hvs.test-token", None, egress)
            .expect("bao"),
    );
    let resolver = ChainedSecretResolver::new().with_openbao(bao);
    let creds = resolver
        .resolve("openbao://database/creds/payments-ro")
        .await
        .expect("resolve openbao");
    assert_eq!(creds.username, "v-token-ro-1");
    assert_eq!(creds.password.as_str(), "vaulted_ephemeral_pw_42");
    assert_eq!(
        creds.lease_id.as_deref(),
        Some("database/creds/payments-ro/9f8a")
    );
    // Second resolve hits lease cache without needing another HTTP accept
    let cached = resolver
        .resolve("openbao://database/creds/payments-ro")
        .await
        .expect("cached");
    assert_eq!(cached.username, "v-token-ro-1");

    // 2. Full RFC 7677 SCRAM-SHA-256 server-side handshake against ephemeral token
    let token = "bw_tok_scram_test_99";
    let client_first = "n,,n=read_only_analyst,r=rOprNGfwEbeRWgbNEkqO";
    let (server_first, state) = scram_server_first(client_first, 4096).expect("server_first");
    assert!(server_first.starts_with("r=rOprNGfwEbeRWgbNEkqO"));

    // Compute valid client proof per RFC 7677
    let without_proof = format!("c=biws,r={}", state.combined_nonce);
    let auth_msg = format!(
        "{},{},{}",
        state.client_first_bare, state.server_first_message, without_proof
    );
    let salted = scram_hi(token.as_bytes(), &state.salt, state.iterations).unwrap();
    let mut mac = Hmac::<Sha256>::new_from_slice(&*salted).unwrap();
    mac.update(b"Client Key");
    let client_key = mac.finalize().into_bytes();
    let stored_key = Sha256::digest(client_key);
    let mut sig_mac = Hmac::<Sha256>::new_from_slice(&stored_key).unwrap();
    sig_mac.update(auth_msg.as_bytes());
    let client_sig = sig_mac.finalize().into_bytes();
    let mut proof = [0u8; 32];
    for i in 0..32 {
        proof[i] = client_key[i] ^ client_sig[i];
    }
    let client_final = format!("{without_proof},p={}", B64.encode(proof));
    let server_final =
        scram_server_verify_final(&state, &client_final, token).expect("valid scram proof");
    assert!(server_final.starts_with("v="));

    // Wrong token must fail constant-time proof check
    assert!(scram_server_verify_final(&state, &client_final, "bw_tok_wrong").is_err());

    // Channel-binding mismatch (`n,,` client-first with `c=eSws` / `y,,` client-final) must fail
    let bad_cb_final = format!("c=eSws,r={},p={}", state.combined_nonce, B64.encode(proof));
    assert!(scram_server_verify_final(&state, &bad_cb_final, token).is_err());

    // Unsupported `p=tls-server-end-point` channel binding must fail cleanly with SASL error
    assert!(scram_server_first("p=tls-server-end-point,,n=user,r=rOprNGfwEbeRWgbNEkqO", 4096)
        .is_err());
}

#[tokio::test]
async fn oidc_pkce_rs256_es256_jwks_cloudflare_access_and_tailscale_whois() {
    // 1. OIDC PKCE S256 challenge URL
    let pkce = PkceChallenge::generate();
    let auth_url = pkce
        .build_authorize_url(
            "https://idp.acme.com/oauth2/authorize",
            "backwrite-cli",
            "http://127.0.0.1:8765/callback",
            &["openid", "email"],
        )
        .expect("pkce url");
    assert!(auth_url.contains("code_challenge_method=S256"));
    assert!(auth_url.contains(&pkce.code_challenge));

    // 2. Real ES256 (ECDSA P-256) JWKS verification
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
        .unwrap();
    let pub_bytes = kp.public_key().as_ref(); // 0x04 || X(32) || Y(32)
    let ec_jwk = JwkKey {
        kty: "EC".into(),
        kid: Some("ec-kid-1".into()),
        alg: Some("ES256".into()),
        n: None,
        e: None,
        crv: Some("P-256".into()),
        x: Some(B64URL.encode(&pub_bytes[1..33])),
        y: Some(B64URL.encode(&pub_bytes[33..65])),
    };

    // 3. Real RS256 (RSA-2048) JWKS verification (also tested through CloudflareAccessVerifier)
    let mut rsa_rng = rand::thread_rng();
    let rsa_priv = RsaPrivateKey::new(&mut rsa_rng, 2048).expect("rsa2048");
    let rsa_pub = rsa_priv.to_public_key();
    let rsa_jwk = JwkKey {
        kty: "RSA".into(),
        kid: Some("rsa-kid-1".into()),
        alg: Some("RS256".into()),
        n: Some(B64URL.encode(rsa_pub.n().to_bytes_be())),
        e: Some(B64URL.encode(rsa_pub.e().to_bytes_be())),
        crv: None,
        x: None,
        y: None,
    };

    let verifier = JwksVerifier::from_jwk_set(
        JwkSet {
            keys: vec![ec_jwk, rsa_jwk],
        },
        "https://acme.cloudflareaccess.com",
        "backwrite-prod-aud",
    )
    .expect("jwks verifier");

    let exp = chrono::Utc::now().timestamp() + 600;
    let claims_json = serde_json::json!({
        "sub": "user-42",
        "email": "alice@acme.com",
        "tenant_id": "tenant_kenya",
        "role": "branch_dev",
        "groups": ["fintech-eng"],
        "iss": "https://acme.cloudflareaccess.com",
        "aud": ["backwrite-prod-aud"],
        "exp": exp
    });
    let payload_b64 = B64URL.encode(claims_json.to_string().as_bytes());

    // Sign with ES256
    let ec_header_b64 = B64URL.encode(br#"{"alg":"ES256","kid":"ec-kid-1","typ":"JWT"}"#);
    let ec_input = format!("{ec_header_b64}.{payload_b64}");
    let ec_sig = kp.sign(&rng, ec_input.as_bytes()).unwrap();
    let ec_jwt = format!("{ec_input}.{}", B64URL.encode(ec_sig.as_ref()));
    let verified_ec = verifier.verify_jwt(&ec_jwt).expect("verify ES256");
    assert_eq!(verified_ec.tenant_id.as_deref(), Some("tenant_kenya"));

    // Sign with RS256 (RFC 8017 SHA-256 DigestInfo + PKCS#1 v1.5) and verify via CloudflareAccessVerifier
    let rsa_header_b64 = B64URL.encode(br#"{"alg":"RS256","kid":"rsa-kid-1","typ":"JWT"}"#);
    let rsa_input = format!("{rsa_header_b64}.{payload_b64}");
    let rsa_digest = Sha256::digest(rsa_input.as_bytes());
    let mut digest_info = vec![
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    digest_info.extend_from_slice(&rsa_digest);
    let rsa_sig = rsa_priv
        .sign(Pkcs1v15Sign::new_unprefixed(), &digest_info)
        .unwrap();
    let rsa_jwt = format!("{rsa_input}.{}", B64URL.encode(&rsa_sig));
    let cf = CloudflareAccessVerifier::new(verifier.clone());
    let (_, cf_id) = cf.verify_assertion(&rsa_jwt).expect("verify CF Access");
    assert_eq!(cf_id.agent_id, "cf:alice@acme.com");
    assert_eq!(cf_id.role, "branch_dev");

    // Reject alg=none downgrade
    let none_hdr = B64URL.encode(br#"{"alg":"none"}"#);
    assert!(verifier
        .verify_jwt(&format!("{none_hdr}.{payload_b64}."))
        .is_err());

    // Rate-limited RefreshableJwksVerifier rejects unknown-kid DDoS without refetching
    let refreshable = RefreshableJwksVerifier::new(
        "https://acme.cloudflareaccess.com/cdn-cgi/access/certs",
        "https://acme.cloudflareaccess.com",
        "backwrite-prod-aud",
        EgressGuard::new(EgressPolicy::default()).unwrap(),
        verifier.clone(),
        Duration::from_secs(60),
    );
    let bogus_kid_hdr = B64URL.encode(br#"{"alg":"RS256","kid":"random-attacker-kid","typ":"JWT"}"#);
    let bogus_jwt = format!("{bogus_kid_hdr}.{payload_b64}.{}", B64URL.encode(&rsa_sig));
    let rl_err = refreshable
        .verify_jwt_with_refresh(&bogus_jwt)
        .await
        .expect_err("unknown kid must be rate-limited");
    assert!(rl_err.to_string().contains("rate-limited"));

    // 4. Live Tailscale LocalAPI WhoIs identity binding
    let ts_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ts");
    let ts_addr = ts_listener.local_addr().expect("ts addr");
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = ts_listener.accept().await {
            let mut req = [0u8; 512];
            let _ = sock.read(&mut req).await;
            let body = r#"{"Node":{"Name":"eng-laptop.tail9a2b.ts.net.","Tags":["tag:backwrite-ops"]},"UserProfile":{"LoginName":"simwa@backwrite.dev","DisplayName":"Simwa"}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let ts_client = TailscaleWhoIsClient::new(format!("http://{ts_addr}")).expect("ts client");
    let bound = ts_client
        .whois("100.64.0.12:51234".parse().unwrap())
        .await
        .expect("whois");
    assert_eq!(bound.provider, "tailscale-whois");
    assert_eq!(bound.agent_id, "ts:simwa@backwrite.dev");
    assert_eq!(bound.role, "ops_responder");
    assert_eq!(bound.magic_dns.as_deref(), Some("eng-laptop.tail9a2b.ts.net"));

    // 5. Verify zrok, cloudflared, and cloud peering helpers
    let zrok = ZrokShareSpec {
        unique_name: "bw-mcp".into(),
        backend_mode: "proxy".into(),
        target_loopback: "http://127.0.0.1:7432".into(),
        oauth_provider: Some("github".into()),
    };
    assert!(zrok.share_args().contains(&"--oauth-provider".to_string()));
    assert!(render_cloudflared_ingress_yaml("tun-1", "pg.acme.com", "tcp://127.0.0.1:5432")
        .contains("noTLSVerify: false"));
    let peering = CloudPeeringAdapter::AwsPrivateLink {
        vpc_endpoint_service: "com.amazonaws.vpce.us-east-1.vpce-svc-123".into(),
        region: "us-east-1".into(),
        ssm_target_instance: None,
    };
    assert!(peering.dial_hint().contains("vpce.amazonaws.com"));
}
