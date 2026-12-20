// SPDX-License-Identifier: Apache-2.0

//! HTTP routes exposing `bw-multiplayer` (branch/table exclusive locks, NATS/broadcast event bus,
//! atomic handoffs, and encrypted shared agent memory search).

use crate::{ApiError, DaemonState};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::Json;
use bw_multiplayer::{
    AgentEvent, AgentEventKind, AgentLockRecord, AgentNote, AgentNoteMatch, HandoffReceipt,
    MultiplayerConfig, MultiplayerHub,
};
use serde::Deserialize;

impl From<bw_multiplayer::MultiplayerError> for ApiError {
    fn from(err: bw_multiplayer::MultiplayerError) -> Self {
        match err {
            bw_multiplayer::MultiplayerError::InvalidInput(_) => {
                ApiError::BadRequest(err.to_string())
            }
            bw_multiplayer::MultiplayerError::LockConflict { .. } => {
                ApiError::Conflict(err.to_string())
            }
            bw_multiplayer::MultiplayerError::NotFound(_) => ApiError::NotFound(err.to_string()),
            _ => ApiError::Internal(err.to_string()),
        }
    }
}

pub(crate) fn open_hub(state: &DaemonState) -> Result<MultiplayerHub, ApiError> {
    MultiplayerHub::open(&state.bw_home, MultiplayerConfig::default()).map_err(ApiError::from)
}

#[derive(Debug, Deserialize)]
pub(crate) struct LockListQuery {
    instance: Option<String>,
    branch: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ClaimMpPayload {
    instance: Option<String>,
    branch: String,
    agent_id: String,
    #[serde(default)]
    tables: Vec<String>,
    #[serde(default)]
    intent: String,
    ttl_sec: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RenewMpPayload {
    instance: Option<String>,
    branch: String,
    agent_id: String,
    ttl_sec: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ReleaseMpPayload {
    instance: Option<String>,
    branch: String,
    agent_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct HandoffMpPayload {
    instance: Option<String>,
    branch: String,
    from_agent: String,
    to_agent: String,
    summary: String,
    ttl_sec: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct PublishNotePayload {
    instance: Option<String>,
    branch: String,
    agent_id: String,
    title: String,
    body: String,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct SearchNotesQuery {
    q: Option<String>,
    instance: Option<String>,
    branch: Option<String>,
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct EventsQuery {
    branch: Option<String>,
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct BroadcastMpPayload {
    instance: Option<String>,
    branch: String,
    agent_id: String,
    kind: String,
    summary: String,
}

pub(crate) async fn list_locks(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(q): Query<LockListQuery>,
) -> Result<Json<Vec<AgentLockRecord>>, ApiError> {
    state.check_auth(&headers)?;
    let hub = open_hub(&state)?;
    Ok(Json(
        hub.locks()
            .list_active(q.instance.as_deref(), q.branch.as_deref())?,
    ))
}

pub(crate) async fn claim_locks(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(p): Json<ClaimMpPayload>,
) -> Result<Json<Vec<AgentLockRecord>>, ApiError> {
    state.check_auth(&headers)?;
    let hub = open_hub(&state)?;
    let inst = state.resolve_instance(p.instance.as_deref());
    let recs = hub
        .claim_branch(
            &inst,
            &p.branch,
            &p.agent_id,
            &p.tables,
            &p.intent,
            p.ttl_sec,
        )
        .await?;
    Ok(Json(recs))
}

pub(crate) async fn renew_locks(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(p): Json<RenewMpPayload>,
) -> Result<Json<Vec<AgentLockRecord>>, ApiError> {
    state.check_auth(&headers)?;
    let hub = open_hub(&state)?;
    let inst = state.resolve_instance(p.instance.as_deref());
    let recs = hub
        .renew_branch(&inst, &p.branch, &p.agent_id, p.ttl_sec)
        .await?;
    Ok(Json(recs))
}

pub(crate) async fn release_locks(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(p): Json<ReleaseMpPayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.check_auth(&headers)?;
    let hub = open_hub(&state)?;
    let inst = state.resolve_instance(p.instance.as_deref());
    let released = hub
        .release_branch(&inst, &p.branch, p.agent_id.as_deref())
        .await?;
    Ok(Json(serde_json::json!({ "released": released })))
}

pub(crate) async fn reap_locks(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.check_auth(&headers)?;
    let hub = open_hub(&state)?;
    let reaped = hub.locks().reap_expired()?;
    Ok(Json(serde_json::json!({ "reaped": reaped })))
}

pub(crate) async fn handoff_branch(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(p): Json<HandoffMpPayload>,
) -> Result<Json<HandoffReceipt>, ApiError> {
    state.check_auth(&headers)?;
    let hub = open_hub(&state)?;
    let inst = state.resolve_instance(p.instance.as_deref());
    let receipt = hub
        .handoff_branch(
            &inst,
            &p.branch,
            &p.from_agent,
            &p.to_agent,
            &p.summary,
            p.ttl_sec,
        )
        .await?;
    Ok(Json(receipt))
}

pub(crate) async fn publish_note(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(p): Json<PublishNotePayload>,
) -> Result<Json<AgentNote>, ApiError> {
    state.check_auth(&headers)?;
    let hub = open_hub(&state)?;
    let inst = state.resolve_instance(p.instance.as_deref());
    let note = hub
        .publish_note(&inst, &p.branch, &p.agent_id, &p.title, &p.body, &p.tags)
        .await?;
    Ok(Json(note))
}

pub(crate) async fn search_notes(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(q): Query<SearchNotesQuery>,
) -> Result<Json<Vec<AgentNoteMatch>>, ApiError> {
    state.check_auth(&headers)?;
    let hub = open_hub(&state)?;
    let hits = hub.memory().search(
        q.q.as_deref().unwrap_or(""),
        q.instance.as_deref(),
        q.branch.as_deref(),
        q.limit.unwrap_or(20),
    )?;
    Ok(Json(hits))
}

pub(crate) async fn list_events(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(q): Query<EventsQuery>,
) -> Result<Json<Vec<AgentEvent>>, ApiError> {
    state.check_auth(&headers)?;
    let hub = open_hub(&state)?;
    Ok(Json(
        hub.bus().tail(q.branch.as_deref(), q.limit.unwrap_or(50))?,
    ))
}

pub(crate) async fn broadcast_event(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(p): Json<BroadcastMpPayload>,
) -> Result<Json<AgentEvent>, ApiError> {
    state.check_auth(&headers)?;
    let hub = open_hub(&state)?;
    let kind = AgentEventKind::parse_strict(&p.kind).ok_or_else(|| {
        ApiError::BadRequest(format!("unknown multiplayer event kind '{}'", p.kind))
    })?;
    let inst = state.resolve_instance(p.instance.as_deref());
    let ev = hub
        .broadcast_status(kind, &inst, &p.branch, &p.agent_id, &p.summary)
        .await?;
    Ok(Json(ev))
}
