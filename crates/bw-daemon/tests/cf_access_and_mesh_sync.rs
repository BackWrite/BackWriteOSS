// SPDX-License-Identifier: Apache-2.0
//! Integration tests for:
//! 1. Cloudflare Access Axum middleware (`Cf-Access-Jwt-Assertion` verification on HTTP/MCP)
//! 2. NetBird & Headscale peer-identity HMAC webhook sync into `AgentAclPolicy` (`POST /v1/gateway/sync/mesh-peers`)

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use bw_connectivity::oidc::{JwkKey, JwkSet, JwksVerifier};
use bw_connectivity::tunnels::CloudflareAccessVerifier;
use bw_daemon::{build_router, DaemonState};
use hmac::{Hmac, Mac};
use rsa::pkcs1v15::Pkcs1v15Sign;
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tempfile::tempdir;
use tower::ServiceExt;

fn mint_rs256_cf_jwt(
    priv_key: &RsaPrivateKey,
    kid: &str,
    iss: &str,
    aud: &str,
    email: &str,
) -> String {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let header = serde_json::json!({"alg": "RS256", "kid": kid, "typ": "JWT"});
    let now = chrono::Utc::now().timestamp();
    let claims = serde_json::json!({
        "iss": iss,
        "sub": "cf-user-1",
        "aud": [aud],
        "exp": now + 300,
        "iat": now,
        "email": email,
        "groups": ["engineering", "backwrite-dev"],
    });
    let signing_input = format!(
        "{}.{}",
        b64.encode(header.to_string().as_bytes()),
        b64.encode(claims.to_string().as_bytes())
    );
    let digest = Sha256::digest(signing_input.as_bytes());
    let mut digest_info = vec![
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    digest_info.extend_from_slice(&digest);
    let sig = priv_key
        .sign(Pkcs1v15Sign::new_unprefixed(), &digest_info)
        .unwrap();
    format!("{signing_input}.{}", b64.encode(&sig))
}

#[tokio::test]
async fn cf_access_middleware_enforces_valid_jwt_assertion() {
    let dir = tempdir().unwrap();
    let mut rng = rand::thread_rng();
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let jwks = JwkSet {
        keys: vec![JwkKey {
            kty: "RSA".into(),
            kid: Some("cf-k1".into()),
            alg: Some("RS256".into()),
            n: Some(b64.encode(priv_key.n().to_bytes_be())),
            e: Some(b64.encode(priv_key.e().to_bytes_be())),
            crv: None,
            x: None,
            y: None,
        }],
    };
    let iss = "https://acme.cloudflareaccess.com";
    let aud = "cf-aud-backwrite-prod";
    let verifier = Arc::new(CloudflareAccessVerifier::new(
        JwksVerifier::from_jwk_set(jwks, iss, aud).unwrap(),
    ));

    let state = DaemonState::new(dir.path(), "app-db")
        .with_auth_token("dev-secret-token")
        .with_cloudflare_access(verifier, true);
    let app = build_router(state);

    // 1. /v1/health bypasses Cloudflare Access.
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // 2. Missing Cf-Access-Jwt-Assertion -> 401.
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/gateway/engines")
                .header("authorization", "Bearer dev-secret-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // 3. Tampered Cf-Access-Jwt-Assertion -> 401.
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/gateway/engines")
                .header("authorization", "Bearer dev-secret-token")
                .header(
                    "cf-access-jwt-assertion",
                    "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.bad",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // 4. Valid RS256-signed Cf-Access-Jwt-Assertion -> 200 OK.
    let jwt = mint_rs256_cf_jwt(&priv_key, "cf-k1", iss, aud, "simwa@backwrite.dev");
    let res = app
        .oneshot(
            Request::builder()
                .uri("/v1/gateway/engines")
                .header("authorization", "Bearer dev-secret-token")
                .header("cf-access-jwt-assertion", jwt)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn mesh_peer_webhook_syncs_netbird_and_headscale_into_gateway_acls() {
    let dir = tempdir().unwrap();
    let secret = "netbird-headscale-hmac-secret";
    let state = DaemonState::new(dir.path(), "app-db")
        .with_auth_token("dev-token")
        .with_mesh_webhook_secret(secret);
    let app = build_router(state);

    let payload = serde_json::json!({
        "provider": "netbird",
        "policy_version": 3,
        "peers": [
            {
                "id": "nb-1",
                "name": "agent-1",
                "ip": "100.80.1.10",
                "connected": true,
                "groups": ["backwrite-dev", "schema:public"],
                "user_email": "agent1@backwrite.dev"
            },
            {
                "id": "nb-2",
                "name": "offline-agent",
                "ip": "100.80.1.11",
                "connected": false,
                "groups": ["backwrite-ops"],
                "user_email": "stale@backwrite.dev"
            }
        ]
    });
    let raw = serde_json::to_vec(&payload).unwrap();

    // 1. Bad signature rejected with 401.
    let bad = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/gateway/sync/mesh-peers")
                .header("authorization", "Bearer dev-token")
                .header("content-type", "application/json")
                .header("x-backwrite-signature", "sha256=0000")
                .body(Body::from(raw.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);

    // 2. Valid HMAC-SHA256 signature accepted and synced.
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(&raw);
    let sig_hex: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let ok = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/gateway/sync/mesh-peers")
                .header("authorization", "Bearer dev-token")
                .header("content-type", "application/json")
                .header("x-backwrite-signature", format!("sha256={sig_hex}"))
                .body(Body::from(raw))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(ok.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["synced"], 2);
    assert_eq!(json["upserted"], 1);
    assert_eq!(json["revoked"], 1);
}
