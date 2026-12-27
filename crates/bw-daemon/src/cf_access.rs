// SPDX-License-Identifier: Apache-2.0
//! Axum middleware verifying Cloudflare Access `Cf-Access-Jwt-Assertion` headers
//! on incoming HTTP and MCP requests to `bw-daemon`.

use crate::DaemonState;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use bw_connectivity::tunnels::{BoundTunnelIdentity, CloudflareAccessVerifier};
use serde_json::json;
use std::sync::Arc;

/// Verified Cloudflare Access identity attached to Axum request extensions.
#[derive(Debug, Clone)]
pub struct VerifiedCloudflareIdentity(pub BoundTunnelIdentity);

/// Runtime Cloudflare Access verifier configuration attached to [`DaemonState`].
#[derive(Clone, Debug)]
pub struct CloudflareAccessGuard {
    pub verifier: Arc<CloudflareAccessVerifier>,
    /// When `true`, requests without a valid `Cf-Access-Jwt-Assertion` are rejected with `401`
    /// (except `/v1/health` and `/v1/ready`).
    pub required: bool,
}

/// Axum middleware that reads `Cf-Access-Jwt-Assertion`, cryptographically verifies
/// RS256/ES256 signature + `iss` + `aud` + `exp` via [`CloudflareAccessVerifier`],
/// and attaches [`VerifiedCloudflareIdentity`] to request extensions.
pub async fn cf_access_middleware(
    State(state): State<DaemonState>,
    mut req: Request,
    next: Next,
) -> Response {
    let Some(guard) = state.cloudflare_access_guard() else {
        return next.run(req).await;
    };

    let path = req.uri().path();
    if path == "/v1/health" || path == "/v1/ready" {
        return next.run(req).await;
    }

    let assertion = req
        .headers()
        .get("cf-access-jwt-assertion")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let Some(jwt) = assertion else {
        if guard.required {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": "missing Cf-Access-Jwt-Assertion header",
                    "provider": "cloudflare-access",
                })),
            )
                .into_response();
        }
        return next.run(req).await;
    };

    match guard.verifier.verify_assertion(jwt) {
        Ok((_claims, identity)) => {
            req.extensions_mut()
                .insert(VerifiedCloudflareIdentity(identity));
            next.run(req).await
        }
        Err(err) => (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": format!("invalid Cf-Access-Jwt-Assertion: {err}"),
                "provider": "cloudflare-access",
            })),
        )
            .into_response(),
    }
}
