// SPDX-License-Identifier: Apache-2.0

//! Official Backwrite Rust SDK (`bw-sdk`).
//!
//! Provides a typed async client for the Backwrite daemon API (health, HITL approvals,
//! active-socket kill-switch revocation, Observe-mode risk reports), zero-password
//! virtual URI minting, and CI/CD gate helpers.

use anyhow::{ensure, Context, Result};
pub use bw_connectivity::uri_gen::{
    export_virtual_uri, generate_virtual_uri, UriExportFormat, VirtualAccessMode, VirtualEngine,
    VirtualUriSpec,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;
use zeroize::Zeroizing;

/// Typed client for the Backwrite control-plane daemon (`http://127.0.0.1:7432`).
#[derive(Clone)]
pub struct BackwriteClient {
    base_url: String,
    operator_token: Option<Zeroizing<String>>,
    http: reqwest::Client,
}

/// Summary returned by `POST /v1/gateway/revoke`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeReceipt {
    pub revoked_sockets: usize,
    #[serde(default)]
    pub revoked_tokens: usize,
}

impl BackwriteClient {
    /// Creates a new client with system proxies and HTTP redirects disabled.
    pub fn new(base_url: impl Into<String>, operator_token: Option<String>) -> Result<Self> {
        let base_url = base_url.into().trim().trim_end_matches('/').to_string();
        ensure!(!base_url.is_empty(), "base_url must not be empty");
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .context("build BackwriteClient HTTP client")?;
        Ok(Self {
            base_url,
            operator_token: operator_token.map(Zeroizing::new),
            http,
        })
    }

    fn apply_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Some(tok) = &self.operator_token {
            req.bearer_auth(tok.as_str())
        } else {
            req
        }
    }

    /// `GET /v1/health`
    pub async fn health(&self) -> Result<Value> {
        let url = format!("{}/v1/health", self.base_url);
        let resp = self
            .apply_auth(self.http.get(&url))
            .send()
            .await
            .context("GET /v1/health")?;
        let status = resp.status();
        let text = resp.text().await.context("read health body")?;
        ensure!(status.is_success(), "health returned HTTP {status}: {text}");
        serde_json::from_str(&text).context("parse health JSON")
    }

    /// `GET /v1/gateway/approvals`
    pub async fn list_approvals(&self) -> Result<Value> {
        let url = format!("{}/v1/gateway/approvals", self.base_url);
        let resp = self
            .apply_auth(self.http.get(&url))
            .send()
            .await
            .context("GET /v1/gateway/approvals")?;
        let status = resp.status();
        let text = resp.text().await.context("read approvals body")?;
        ensure!(
            status.is_success(),
            "list_approvals returned HTTP {status}: {text}"
        );
        serde_json::from_str(&text).context("parse approvals JSON")
    }

    /// `POST /v1/gateway/approvals/{id}/approve` (human operator token required).
    pub async fn approve_hitl(&self, approval_id: &str, note: Option<&str>) -> Result<Value> {
        let url = format!(
            "{}/v1/gateway/approvals/{approval_id}/approve",
            self.base_url
        );
        let body = json!({ "note": note });
        let resp = self
            .apply_auth(self.http.post(&url))
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .context("POST approve HITL")?;
        let status = resp.status();
        let text = resp.text().await.context("read approve response")?;
        ensure!(
            status.is_success(),
            "approve_hitl returned HTTP {status}: {text}"
        );
        serde_json::from_str(&text).context("parse approve JSON")
    }

    /// `POST /v1/gateway/approvals/{id}/reject` (human operator token required).
    pub async fn reject_hitl(&self, approval_id: &str, note: Option<&str>) -> Result<Value> {
        let url = format!(
            "{}/v1/gateway/approvals/{approval_id}/reject",
            self.base_url
        );
        let body = json!({ "note": note });
        let resp = self
            .apply_auth(self.http.post(&url))
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .context("POST reject HITL")?;
        let status = resp.status();
        let text = resp.text().await.context("read reject response")?;
        ensure!(
            status.is_success(),
            "reject_hitl returned HTTP {status}: {text}"
        );
        serde_json::from_str(&text).context("parse reject JSON")
    }

    /// `POST /v1/gateway/revoke` — immediately kills active sockets for an agent or token.
    pub async fn revoke_agent(&self, agent_id: &str, reason: Option<&str>) -> Result<Value> {
        let url = format!("{}/v1/gateway/revoke", self.base_url);
        let body = json!({ "agent_id": agent_id, "reason": reason });
        let resp = self
            .apply_auth(self.http.post(&url))
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .context("POST /v1/gateway/revoke")?;
        let status = resp.status();
        let text = resp.text().await.context("read revoke response")?;
        ensure!(
            status.is_success(),
            "revoke_agent returned HTTP {status}: {text}"
        );
        serde_json::from_str(&text).context("parse revoke JSON")
    }

    /// `GET /v1/gateway/audit/risk-report` — fetches Observe-mode risk report JSON.
    pub async fn fetch_risk_report(&self) -> Result<Value> {
        let url = format!("{}/v1/gateway/audit/risk-report", self.base_url);
        let resp = self
            .apply_auth(self.http.get(&url))
            .send()
            .await
            .context("GET /v1/gateway/audit/risk-report")?;
        let status = resp.status();
        let text = resp.text().await.context("read risk-report response")?;
        ensure!(
            status.is_success(),
            "fetch_risk_report returned HTTP {status}: {text}"
        );
        serde_json::from_str(&text).context("parse risk-report JSON")
    }

    /// Mints a zero-password virtual URI in any supported export format (`raw|env|mcp|gha|...`).
    pub fn mint_virtual_uri(spec: &VirtualUriSpec, format: UriExportFormat) -> Result<String> {
        export_virtual_uri(spec, format)
    }
}
