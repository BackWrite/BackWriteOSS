// SPDX-License-Identifier: Apache-2.0

//! HTTP routes exposing all 8 built-in air-gapped `bw-harnesses` test harnesses:
//! Mailpit/SMTP, Webhook Sink & Replay, SMS/OTP, Local S3 Stub, Synthetic PII Seeder,
//! Local JWT/OIDC Stub, HTTP Cassette/VCR Mocker, and Shadow Query Replayer.

use crate::{ApiError, DaemonState};
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use bw_harnesses::{
    generate_synthetic_seed, replay_sqlite_shadow_workload, CapturedEmail, CapturedSms,
    CapturedWebhook, CassetteEntry, HarnessStatus, HarnessSuite, IssuedTestJwt,
    RecordCassetteInput, S3ObjectMeta, ShadowReplayReport, SyntheticSeedBatch, TestJwtClaims,
    WebhookReplayResult,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::PathBuf;

impl From<bw_harnesses::HarnessError> for ApiError {
    fn from(err: bw_harnesses::HarnessError) -> Self {
        match err {
            bw_harnesses::HarnessError::InvalidInput(_) => ApiError::BadRequest(err.to_string()),
            bw_harnesses::HarnessError::NotFound(_) => ApiError::NotFound(err.to_string()),
            bw_harnesses::HarnessError::Crypto(_) => ApiError::Unauthorized(err.to_string()),
            _ => ApiError::Internal(err.to_string()),
        }
    }
}

fn open_suite(state: &DaemonState) -> Result<HarnessSuite, ApiError> {
    HarnessSuite::open(&state.bw_home).map_err(ApiError::from)
}

#[derive(Debug, Deserialize)]
pub(crate) struct BranchSearchQuery {
    branch: Option<String>,
    q: Option<String>,
    to: Option<String>,
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CaptureMailPayload {
    #[serde(default)]
    branch: String,
    from_addr: String,
    to_addrs: Vec<String>,
    subject: String,
    body: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CaptureWebhookPayload {
    #[serde(default)]
    branch: String,
    #[serde(default = "default_post")]
    method: String,
    path: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    body: String,
}

fn default_post() -> String {
    "POST".to_string()
}

#[derive(Debug, Deserialize)]
pub(crate) struct ReplayWebhookPayload {
    target_url: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CaptureSmsPayload {
    #[serde(default)]
    branch: String,
    #[serde(default)]
    channel: String,
    to_number: String,
    #[serde(default)]
    from_number: String,
    body: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct PutS3Payload {
    content: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct SeedPayload {
    table: String,
    #[serde(default = "default_seed_count")]
    count: usize,
    #[serde(default)]
    seed: String,
}

fn default_seed_count() -> usize {
    10
}

#[derive(Debug, Deserialize)]
pub(crate) struct IssueJwtPayload {
    sub: String,
    #[serde(default)]
    role: String,
    #[serde(default)]
    org_id: String,
    #[serde(default)]
    tenant_id: String,
    #[serde(default = "default_jwt_ttl")]
    ttl_secs: u64,
}

fn default_jwt_ttl() -> u64 {
    3600
}

#[derive(Debug, Deserialize)]
pub(crate) struct VerifyJwtPayload {
    token: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RecordCassettePayload {
    cassette: String,
    method: String,
    url: String,
    #[serde(default)]
    request_body: String,
    response_status: u16,
    #[serde(default)]
    response_headers: BTreeMap<String, String>,
    response_body: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct MatchCassettePayload {
    cassette: String,
    method: String,
    url: String,
    #[serde(default)]
    request_body: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ShadowReplayPayload {
    db_path: PathBuf,
    queries: Vec<String>,
}

pub(crate) async fn status(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Json<HarnessStatus>, ApiError> {
    state.check_auth(&headers)?;
    Ok(Json(open_suite(&state)?.status()?))
}

pub(crate) async fn list_mail(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(q): Query<BranchSearchQuery>,
) -> Result<Json<Vec<CapturedEmail>>, ApiError> {
    state.check_auth(&headers)?;
    let suite = open_suite(&state)?;
    Ok(Json(suite.mail.list(
        q.branch.as_deref(),
        q.q.as_deref(),
        q.limit.unwrap_or(50),
    )?))
}

pub(crate) async fn capture_mail(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(p): Json<CaptureMailPayload>,
) -> Result<Json<CapturedEmail>, ApiError> {
    state.check_auth(&headers)?;
    let suite = open_suite(&state)?;
    Ok(Json(suite.mail.capture(
        &p.branch,
        &p.from_addr,
        &p.to_addrs,
        &p.subject,
        &p.body,
    )?))
}

pub(crate) async fn clear_mail(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(q): Query<BranchSearchQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.check_auth(&headers)?;
    let cleared = open_suite(&state)?.mail.clear(q.branch.as_deref())?;
    Ok(Json(serde_json::json!({ "cleared": cleared })))
}

pub(crate) async fn list_webhooks(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(q): Query<BranchSearchQuery>,
) -> Result<Json<Vec<CapturedWebhook>>, ApiError> {
    state.check_auth(&headers)?;
    Ok(Json(
        open_suite(&state)?
            .webhooks
            .list(q.branch.as_deref(), q.limit.unwrap_or(50))?,
    ))
}

pub(crate) async fn capture_webhook(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(p): Json<CaptureWebhookPayload>,
) -> Result<Json<CapturedWebhook>, ApiError> {
    state.check_auth(&headers)?;
    Ok(Json(open_suite(&state)?.webhooks.capture(
        &p.branch, &p.method, &p.path, &p.headers, &p.body,
    )?))
}

pub(crate) async fn replay_webhook(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(p): Json<ReplayWebhookPayload>,
) -> Result<Json<WebhookReplayResult>, ApiError> {
    state.check_auth(&headers)?;
    let res = open_suite(&state)?
        .webhooks
        .replay(&id, &p.target_url)
        .await?;
    Ok(Json(res))
}

pub(crate) async fn list_sms(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(q): Query<BranchSearchQuery>,
) -> Result<Json<Vec<CapturedSms>>, ApiError> {
    state.check_auth(&headers)?;
    Ok(Json(open_suite(&state)?.sms.list(
        q.branch.as_deref(),
        q.to.as_deref(),
        q.limit.unwrap_or(50),
    )?))
}

pub(crate) async fn capture_sms(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(p): Json<CaptureSmsPayload>,
) -> Result<Json<CapturedSms>, ApiError> {
    state.check_auth(&headers)?;
    Ok(Json(open_suite(&state)?.sms.capture(
        &p.branch,
        &p.channel,
        &p.to_number,
        &p.from_number,
        &p.body,
    )?))
}

pub(crate) async fn list_s3(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(bucket): Path<String>,
) -> Result<Json<Vec<S3ObjectMeta>>, ApiError> {
    state.check_auth(&headers)?;
    Ok(Json(open_suite(&state)?.s3.list_objects(&bucket, None)?))
}

pub(crate) async fn put_s3(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path((bucket, key)): Path<(String, String)>,
    Json(p): Json<PutS3Payload>,
) -> Result<Json<S3ObjectMeta>, ApiError> {
    state.check_auth(&headers)?;
    Ok(Json(open_suite(&state)?.s3.put_object(
        &bucket,
        &key,
        p.content.as_bytes(),
    )?))
}

pub(crate) async fn get_s3(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path((bucket, key)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.check_auth(&headers)?;
    let bytes = open_suite(&state)?.s3.get_object(&bucket, &key)?;
    let content = String::from_utf8_lossy(&bytes).to_string();
    Ok(Json(serde_json::json!({
        "bucket": bucket,
        "key": key,
        "size_bytes": bytes.len(),
        "content": content,
    })))
}

pub(crate) async fn seed_pii(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(p): Json<SeedPayload>,
) -> Result<Json<SyntheticSeedBatch>, ApiError> {
    state.check_auth(&headers)?;
    Ok(Json(generate_synthetic_seed(&p.table, p.count, &p.seed)?))
}

pub(crate) async fn issue_jwt(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(p): Json<IssueJwtPayload>,
) -> Result<Json<IssuedTestJwt>, ApiError> {
    state.check_auth(&headers)?;
    Ok(Json(open_suite(&state)?.jwt.issue(
        &p.sub,
        &p.role,
        &p.org_id,
        &p.tenant_id,
        p.ttl_secs,
    )?))
}

pub(crate) async fn verify_jwt(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(p): Json<VerifyJwtPayload>,
) -> Result<Json<TestJwtClaims>, ApiError> {
    state.check_auth(&headers)?;
    Ok(Json(open_suite(&state)?.jwt.verify(&p.token)?))
}

pub(crate) async fn jwks(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.check_auth(&headers)?;
    Ok(Json(open_suite(&state)?.jwt.jwks_document()))
}

pub(crate) async fn list_cassettes(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(q): Query<BranchSearchQuery>,
) -> Result<Json<Vec<CassetteEntry>>, ApiError> {
    state.check_auth(&headers)?;
    Ok(Json(open_suite(&state)?.cassettes.list(q.q.as_deref())?))
}

pub(crate) async fn record_cassette(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(p): Json<RecordCassettePayload>,
) -> Result<Json<CassetteEntry>, ApiError> {
    state.check_auth(&headers)?;
    let entry = open_suite(&state)?.cassettes.record(RecordCassetteInput {
        cassette: &p.cassette,
        method: &p.method,
        url: &p.url,
        request_body: &p.request_body,
        response_status: p.response_status,
        response_headers: &p.response_headers,
        response_body: &p.response_body,
    })?;
    Ok(Json(entry))
}

pub(crate) async fn match_cassette(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(p): Json<MatchCassettePayload>,
) -> Result<Json<CassetteEntry>, ApiError> {
    state.check_auth(&headers)?;
    let entry = open_suite(&state)?.cassettes.replay_match(
        &p.cassette,
        &p.method,
        &p.url,
        &p.request_body,
    )?;
    Ok(Json(entry))
}

pub(crate) async fn shadow_replay(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(p): Json<ShadowReplayPayload>,
) -> Result<Json<ShadowReplayReport>, ApiError> {
    state.check_auth(&headers)?;
    Ok(Json(replay_sqlite_shadow_workload(&p.db_path, &p.queries)?))
}
