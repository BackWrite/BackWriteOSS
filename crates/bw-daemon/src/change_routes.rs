// SPDX-License-Identifier: Apache-2.0

//! HTTP, SSE, and WebSocket route handlers for `bw-git` (`change`, `changeset`, and `release`).
//!
//! All synchronous SQLite operations execute inside `tokio::task::spawn_blocking` so
//! database locks never block Tokio worker threads.

use crate::{ApiError, DaemonState};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::IntoResponse;
use axum::Json;
use bw_engine::catalog::EngineKind;
use bw_git::{
    compute_schema_hash, format_unified_ansi, promote_release, rollback_release,
    run_release_checks, AuthorType, ChangeEngineConfig, CreateReleaseRequest, DryRunRollbackCheck,
    ExternalPostgresPromoter, HistoryFilter, LocalSqlitePromoter, LockRiskCheck,
    PendingChangeRecord, PendingStatus, PiiPolicyCheck, ReleaseCheck, ReleaseComment, ReleaseEvent,
    ReleaseRecord, ReleaseState, ReleasesConfig, SaveChangesetRequest, ShadowQueryCheck,
    ShadowQueryShape, SqlFileCaptureOpts, SqliteIntrospector, VendorPromoter,
};
use futures::stream::Stream;
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::broadcast;
use tokio_stream::wrappers::ReceiverStream;

#[derive(Debug, Deserialize)]
pub(crate) struct PendingQuery {
    branch: Option<String>,
    live_schema_hash: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CapturePayload {
    branch: String,
    #[serde(default)]
    ddl: bool,
    base_db: Option<String>,
    branch_db: Option<String>,
    sql_file: Option<String>,
    rollback_file: Option<String>,
    table: Option<String>,
    #[serde(default)]
    seed_allowlist: Vec<String>,
    #[serde(default)]
    allow_irreversible: bool,
    custom_rollback_sql: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ClearPendingQuery {
    branch: Option<String>,
    change_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct SaveChangesetPayload {
    branch: String,
    message: String,
    #[serde(default = "default_author")]
    author: String,
    author_type: Option<String>,
    live_schema_hash: Option<String>,
    #[serde(default)]
    allow_irreversible: bool,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ChangesetListQuery {
    branch: Option<String>,
    author: Option<String>,
    author_type: Option<String>,
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CreateReleasePayload {
    source_branch: String,
    target: String,
    title: String,
    #[serde(default)]
    description: String,
    #[serde(default = "default_author")]
    author: String,
    changeset_id: Option<String>,
    base_schema_hash: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ListReleasesQuery {
    state: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RunChecksPayload {
    target_db: Option<String>,
    target_uri: Option<String>,
    #[serde(default = "default_pg_schema")]
    schema: String,
    #[serde(default)]
    shadow_queries: Vec<ShadowQueryShape>,
}

fn default_pg_schema() -> String {
    "public".to_string()
}

#[derive(Debug, Deserialize)]
pub(crate) struct OverrideRollbackPayload {
    branch: String,
    rollback_sql: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CreateTagPayload {
    name: String,
    changeset_id: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ApplyChangesetPayload {
    target_branch: String,
    #[serde(default = "default_author")]
    author: String,
    author_type: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct AddCommentPayload {
    #[serde(default = "default_author")]
    author: String,
    line_number: Option<u32>,
    body: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct PromoteRollbackPayload {
    #[serde(default)]
    fence: Option<bw_git::fencing::MutationFence>,
    target_db: Option<String>,
    target_uri: Option<String>,
    #[serde(default = "default_author")]
    applied_by: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct ReleaseDiffResponse {
    release_id: String,
    changeset_id: String,
    forward_sql: String,
    rollback_sql: String,
    unified_diff: String,
}

fn default_author() -> String {
    "studio-user".to_string()
}

pub(crate) async fn get_pending_changes(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(q): Query<PendingQuery>,
) -> Result<Json<PendingStatus>, ApiError> {
    state.check_auth(&headers)?;
    let branch = q.branch.unwrap_or_else(|| "main".to_string());
    let live_hash = q.live_schema_hash;
    let store = state.change_store()?;
    let res = tokio::task::spawn_blocking(move || {
        store
            .capture()
            .pending_status(&branch, live_hash.as_deref())
    })
    .await
    .map_err(|e| ApiError::Internal(format!("pending_status task failed: {e}")))??;
    Ok(Json(res))
}

pub(crate) async fn capture_changes(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<CapturePayload>,
) -> Result<(StatusCode, Json<PendingChangeRecord>), ApiError> {
    state.check_auth(&headers)?;
    let mut cfg = ChangeEngineConfig::default();
    if !payload.seed_allowlist.is_empty() {
        cfg.changes.seed_table_allowlist = payload.seed_allowlist.clone();
    }
    let bw_home = state.bw_home.clone();
    let rec =
        tokio::task::spawn_blocking(move || -> Result<PendingChangeRecord, bw_git::GitError> {
            let store = bw_git::ChangeStore::open(&bw_home, cfg)?;
            if let Some(ref table) = payload.table {
                let base_db = PathBuf::from(payload.base_db.as_deref().ok_or_else(|| {
                    bw_git::GitError::InvalidConfig(
                        "base_db is required when capturing a seed table".to_string(),
                    )
                })?);
                let branch_db = PathBuf::from(payload.branch_db.as_deref().ok_or_else(|| {
                    bw_git::GitError::InvalidConfig(
                        "branch_db is required when capturing a seed table".to_string(),
                    )
                })?);
                let base_hash =
                    compute_schema_hash(&SqliteIntrospector::new(&base_db).introspect_sync()?);
                let live_hash =
                    compute_schema_hash(&SqliteIntrospector::new(&branch_db).introspect_sync()?);
                return store.capture().capture_seed_table(
                    &payload.branch,
                    &base_db,
                    &branch_db,
                    table,
                    &base_hash,
                    &live_hash,
                );
            }
            if let Some(ref sql_path) = payload.sql_file {
                let fwd = PathBuf::from(sql_path);
                let rb = payload.rollback_file.as_ref().map(PathBuf::from);
                return store.capture().capture_sql_file(&SqlFileCaptureOpts {
                    branch_id: &payload.branch,
                    engine: EngineKind::Sqlite,
                    forward_file: &fwd,
                    rollback_file: rb.as_deref(),
                    base_schema_hash: "",
                    live_schema_hash: "",
                    allow_irreversible: payload.allow_irreversible,
                });
            }
            if !payload.ddl && payload.base_db.is_none() && payload.branch_db.is_none() {
                return Err(bw_git::GitError::InvalidConfig(
                    "specify one capture mode: ddl=true with base_db & branch_db, sql_file, or table"
                        .to_string(),
                ));
            }
            let base_db = PathBuf::from(payload.base_db.as_deref().ok_or_else(|| {
                bw_git::GitError::InvalidConfig(
                    "base_db and branch_db are required for DDL capture".to_string(),
                )
            })?);
            let branch_db = PathBuf::from(payload.branch_db.as_deref().ok_or_else(|| {
                bw_git::GitError::InvalidConfig(
                    "base_db and branch_db are required for DDL capture".to_string(),
                )
            })?);
            let base_ast = SqliteIntrospector::new(&base_db).introspect_sync()?;
            let branch_ast = SqliteIntrospector::new(&branch_db).introspect_sync()?;
            store.capture().capture_ddl(
                &payload.branch,
                &base_ast,
                &branch_ast,
                payload.allow_irreversible,
                payload.custom_rollback_sql.as_deref(),
            )
        })
        .await
        .map_err(|e| ApiError::Internal(format!("capture task failed: {e}")))??;

    Ok((StatusCode::CREATED, Json(rec)))
}

pub(crate) async fn clear_pending_changes(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(q): Query<ClearPendingQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.check_auth(&headers)?;
    let branch = q.branch.unwrap_or_else(|| "main".to_string());
    let change_id = q.change_id;
    let store = state.change_store()?;
    let cleared =
        tokio::task::spawn_blocking(move || store.capture().clear(&branch, change_id.as_deref()))
            .await
            .map_err(|e| ApiError::Internal(format!("clear pending task failed: {e}")))??;
    Ok(Json(serde_json::json!({ "cleared": cleared })))
}

pub(crate) async fn save_changeset(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<SaveChangesetPayload>,
) -> Result<(StatusCode, Json<bw_git::ChangesetRecord>), ApiError> {
    state.check_auth(&headers)?;
    let author_type = match payload.author_type.as_deref() {
        Some(raw) => AuthorType::parse_strict(raw).ok_or_else(|| {
            ApiError::BadRequest(format!(
                "invalid author_type '{raw}'; use 'human' or 'agent'"
            ))
        })?,
        None => AuthorType::infer_from_id(&payload.author),
    };
    let store = state.change_store()?;
    let rec = tokio::task::spawn_blocking(move || {
        store.changesets().save_changeset(&SaveChangesetRequest {
            branch_id: payload.branch,
            author_type,
            author_id: payload.author,
            message: payload.message,
            live_schema_hash: payload.live_schema_hash,
            allow_irreversible: payload.allow_irreversible,
        })
    })
    .await
    .map_err(|e| ApiError::Internal(format!("save_changeset task failed: {e}")))??;
    Ok((StatusCode::CREATED, Json(rec)))
}

pub(crate) async fn list_changesets(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(q): Query<ChangesetListQuery>,
) -> Result<Json<Vec<bw_git::ChangesetRecord>>, ApiError> {
    state.check_auth(&headers)?;
    let author_type = match q.author_type.as_deref() {
        Some(raw) => Some(
            AuthorType::parse_strict(raw)
                .ok_or_else(|| ApiError::BadRequest(format!("invalid author_type '{raw}'")))?,
        ),
        None => None,
    };
    let store = state.change_store()?;
    let rows = tokio::task::spawn_blocking(move || {
        store.changesets().history(&HistoryFilter {
            branch_id: q.branch,
            author_id: q.author,
            author_type,
            limit: q.limit.unwrap_or(50),
        })
    })
    .await
    .map_err(|e| ApiError::Internal(format!("list_changesets task failed: {e}")))??;
    Ok(Json(rows))
}

pub(crate) async fn inspect_changeset(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<bw_git::ChangesetRecord>, ApiError> {
    state.check_auth(&headers)?;
    let store = state.change_store()?;
    let rec = tokio::task::spawn_blocking(move || store.changesets().inspect(&id))
        .await
        .map_err(|e| ApiError::Internal(format!("inspect_changeset task failed: {e}")))??;
    Ok(Json(rec))
}

pub(crate) async fn create_release(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<CreateReleasePayload>,
) -> Result<(StatusCode, Json<ReleaseRecord>), ApiError> {
    state.check_auth(&headers)?;
    let store = state.change_store()?;
    let rel_store = state.release_store()?;
    let rec = tokio::task::spawn_blocking(move || -> Result<ReleaseRecord, bw_git::GitError> {
        let cs_id = match payload.changeset_id {
            Some(id) => id,
            None => store
                .changesets()
                .head(&payload.source_branch)?
                .ok_or_else(|| bw_git::GitError::NotFound {
                    kind: "changeset",
                    id: format!("HEAD({})", payload.source_branch),
                })?,
        };
        rel_store.create_release(&CreateReleaseRequest {
            source_branch: payload.source_branch,
            target_name: payload.target,
            changeset_id: cs_id,
            base_schema_hash: payload.base_schema_hash.unwrap_or_default(),
            title: payload.title,
            description: payload.description,
            author_id: payload.author,
        })
    })
    .await
    .map_err(|e| ApiError::Internal(format!("create_release task failed: {e}")))??;
    Ok((StatusCode::CREATED, Json(rec)))
}

pub(crate) async fn list_releases(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(q): Query<ListReleasesQuery>,
) -> Result<Json<Vec<ReleaseRecord>>, ApiError> {
    state.check_auth(&headers)?;
    let state_filter = match q.state.as_deref() {
        Some(raw) => Some(
            ReleaseState::parse_strict(raw)
                .ok_or_else(|| ApiError::BadRequest(format!("invalid release state '{raw}'")))?,
        ),
        None => None,
    };
    let rel_store = state.release_store()?;
    let list = tokio::task::spawn_blocking(move || rel_store.list_releases(state_filter))
        .await
        .map_err(|e| ApiError::Internal(format!("list_releases task failed: {e}")))??;
    Ok(Json(list))
}

pub(crate) async fn inspect_release(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<ReleaseRecord>, ApiError> {
    state.check_auth(&headers)?;
    let rel_store = state.release_store()?;
    let rec = tokio::task::spawn_blocking(move || rel_store.get_release(&id))
        .await
        .map_err(|e| ApiError::Internal(format!("inspect_release task failed: {e}")))??;
    Ok(Json(rec))
}

pub(crate) async fn release_diff(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<ReleaseDiffResponse>, ApiError> {
    state.check_auth(&headers)?;
    let store = state.change_store()?;
    let rel_store = state.release_store()?;
    let resp =
        tokio::task::spawn_blocking(move || -> Result<ReleaseDiffResponse, bw_git::GitError> {
            let rel = rel_store.get_release(&id)?;
            let cs = store.changesets().inspect(&rel.changeset_id)?;
            let synthetic_diff = bw_git::SchemaDiff {
                base_schema_hash: rel.base_schema_hash.clone(),
                target_schema_hash: cs.schema_hash.clone(),
                forward_statements: bw_git::split_sql_statements(&cs.forward_sql),
                rollback_statements: bw_git::split_sql_statements(&cs.rollback_sql),
                irreversible_operations: Vec::new(),
                touched_columns: Vec::new(),
                hunks: vec![bw_git::DiffHunk {
                    object: format!("release:{}", rel.release_id),
                    header: format!("{} -> {}", rel.source_branch, rel.target_name),
                    irreversible: false,
                    lines: cs
                        .forward_sql
                        .lines()
                        .map(|l| bw_git::HunkLine {
                            kind: bw_git::HunkLineKind::Added,
                            text: l.to_string(),
                        })
                        .collect(),
                }],
            };
            let unified_diff = format_unified_ansi(&synthetic_diff, false);
            Ok(ReleaseDiffResponse {
                release_id: rel.release_id,
                changeset_id: cs.changeset_id,
                forward_sql: cs.forward_sql,
                rollback_sql: cs.rollback_sql,
                unified_diff,
            })
        })
        .await
        .map_err(|e| ApiError::Internal(format!("release_diff task failed: {e}")))??;
    Ok(Json(resp))
}

pub(crate) async fn run_checks(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(payload): Json<RunChecksPayload>,
) -> Result<Json<ReleaseRecord>, ApiError> {
    state.check_auth(&headers)?;
    if payload.target_db.is_some() == payload.target_uri.is_some()
        || payload.shadow_queries.is_empty()
    {
        return Err(ApiError::BadRequest(
            "exactly one real target and nonempty representative shadow_queries are required"
                .into(),
        ));
    }
    let store = state.change_store()?;
    let rel_store = state.release_store()?;
    let gw_policy = state
        .gateway()
        .map(|g| Arc::new(g.pipeline().policy.clone()))
        .map_err(|_| {
            ApiError::BadRequest(
                "configured gateway policy is unavailable; release checks cannot be certified"
                    .into(),
            )
        })?;

    let id_c = id.clone();
    let rel_c = rel_store.clone();
    let (rel, cs) = tokio::task::spawn_blocking(move || -> Result<_, bw_git::GitError> {
        let rel = rel_c.get_release(&id_c)?;
        let cs = store.changesets().inspect(&rel.changeset_id)?;
        Ok((rel, cs))
    })
    .await
    .map_err(|e| ApiError::Internal(format!("load release for checks failed: {e}")))??;

    let mut checks: Vec<Box<dyn ReleaseCheck>> = vec![
        Box::new(LockRiskCheck {
            engine: if payload.target_db.is_some() {
                EngineKind::Sqlite
            } else {
                EngineKind::Postgres
            },
            strict_concurrent_index: payload.target_db.is_none(),
        }),
        Box::new(PiiPolicyCheck {
            policy: gw_policy,
            touched_columns: Vec::new(),
        }),
    ];
    if let Some(ref target_db) = payload.target_db {
        let db_path = PathBuf::from(target_db);
        checks.push(Box::new(DryRunRollbackCheck::for_sqlite_file(
            &db_path, true,
        )));
        checks.push(Box::new(ShadowQueryCheck::for_sqlite_file(
            &db_path,
            payload.shadow_queries,
        )));
    } else if let Some(ref target_uri) = payload.target_uri {
        checks.push(Box::new(DryRunRollbackCheck::for_postgres(
            target_uri,
            &payload.schema,
            true,
        )));
        checks.push(Box::new(ShadowQueryCheck::for_postgres(
            target_uri,
            payload.shadow_queries,
        )));
    }

    let updated = run_release_checks(
        &rel_store,
        &rel.release_id,
        &cs.forward_sql,
        &cs.rollback_sql,
        &rel.base_schema_hash,
        &checks,
    )
    .await?;
    Ok(Json(updated))
}

pub(crate) async fn add_release_comment(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(payload): Json<AddCommentPayload>,
) -> Result<(StatusCode, Json<ReleaseComment>), ApiError> {
    state.check_auth(&headers)?;
    let rel_store = state.release_store()?;
    let cmt = tokio::task::spawn_blocking(move || {
        rel_store.add_comment(&id, &payload.author, payload.line_number, &payload.body)
    })
    .await
    .map_err(|e| ApiError::Internal(format!("add_comment task failed: {e}")))??;
    Ok((StatusCode::CREATED, Json(cmt)))
}

pub(crate) async fn stream_release_events_sse(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    state.check_auth(&headers)?;
    let rel_store = state.release_store()?;
    let id_c = id.clone();
    let rel_c = rel_store.clone();
    let stored = tokio::task::spawn_blocking(move || {
        let _ = rel_c.get_release(&id_c)?;
        rel_c.list_events_for_release(&id_c)
    })
    .await
    .map_err(|e| ApiError::Internal(format!("load release events failed: {e}")))??;
    let mut rx = rel_store.subscribe();

    let (tx, out_rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(64);
    tokio::spawn(async move {
        for ev in stored {
            match serde_json::to_string(&ev) {
                Ok(data) => {
                    if tx
                        .send(Ok(Event::default().event(ev.event_type).data(data)))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "failed to serialize stored release SSE event")
                }
            }
        }
        while let Ok(ev) = rx.recv().await {
            if ev.release_id != id {
                continue;
            }
            match serde_json::to_string(&ev) {
                Ok(data) => {
                    if tx
                        .send(Ok(Event::default().event(ev.event_type).data(data)))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                Err(e) => tracing::warn!(error = %e, "failed to serialize live release SSE event"),
            }
        }
    });
    Ok(Sse::new(ReceiverStream::new(out_rx)).keep_alive(KeepAlive::default()))
}

pub(crate) async fn stream_release_events_ws(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    ws: WebSocketUpgrade,
) -> Result<impl IntoResponse, ApiError> {
    state.check_auth(&headers)?;
    let rel_store = state.release_store()?;
    let id_c = id.clone();
    let rel_c = rel_store.clone();
    let stored = tokio::task::spawn_blocking(move || {
        let _ = rel_c.get_release(&id_c)?;
        rel_c.list_events_for_release(&id_c)
    })
    .await
    .map_err(|e| ApiError::Internal(format!("load release WS events failed: {e}")))??;
    let rx = rel_store.subscribe();
    Ok(ws.on_upgrade(move |socket| serve_release_ws(socket, id, stored, rx)))
}

async fn serve_release_ws(
    mut socket: WebSocket,
    release_id: String,
    stored: Vec<ReleaseEvent>,
    mut rx: broadcast::Receiver<ReleaseEvent>,
) {
    for ev in stored {
        match serde_json::to_string(&ev) {
            Ok(data) => {
                if socket.send(Message::Text(data.into())).await.is_err() {
                    return;
                }
            }
            Err(e) => tracing::warn!(error = %e, "failed to serialize stored release WS event"),
        }
    }
    while let Ok(ev) = rx.recv().await {
        if ev.release_id != release_id {
            continue;
        }
        match serde_json::to_string(&ev) {
            Ok(data) => {
                if socket.send(Message::Text(data.into())).await.is_err() {
                    return;
                }
            }
            Err(e) => tracing::warn!(error = %e, "failed to serialize live release WS event"),
        }
    }
}

pub(crate) async fn override_pending_rollback(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(change_id): Path<String>,
    Json(payload): Json<OverrideRollbackPayload>,
) -> Result<Json<PendingChangeRecord>, ApiError> {
    state.check_auth(&headers)?;
    let store = state.change_store()?;
    let updated = tokio::task::spawn_blocking(move || {
        store
            .capture()
            .override_rollback_sql(&payload.branch, &change_id, &payload.rollback_sql)
    })
    .await
    .map_err(|e| ApiError::Internal(format!("override_rollback task failed: {e}")))??;
    Ok(Json(updated))
}

pub(crate) async fn create_changeset_tag(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<CreateTagPayload>,
) -> Result<(StatusCode, Json<bw_git::ChangesetTag>), ApiError> {
    state.check_auth(&headers)?;
    let store = state.change_store()?;
    let tag = tokio::task::spawn_blocking(move || {
        store.changesets().tag(&payload.name, &payload.changeset_id)
    })
    .await
    .map_err(|e| ApiError::Internal(format!("create_tag task failed: {e}")))??;
    Ok((StatusCode::CREATED, Json(tag)))
}

pub(crate) async fn list_changeset_tags(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Json<Vec<bw_git::ChangesetTag>>, ApiError> {
    state.check_auth(&headers)?;
    let store = state.change_store()?;
    let tags = tokio::task::spawn_blocking(move || store.changesets().list_tags())
        .await
        .map_err(|e| ApiError::Internal(format!("list_tags task failed: {e}")))??;
    Ok(Json(tags))
}

pub(crate) async fn apply_changeset_route(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(payload): Json<ApplyChangesetPayload>,
) -> Result<(StatusCode, Json<bw_git::ChangesetRecord>), ApiError> {
    state.check_auth(&headers)?;
    let store = state.change_store()?;
    let author_type = match payload.author_type.as_deref() {
        Some("human") => AuthorType::Human,
        Some("agent") => AuthorType::Agent,
        _ => AuthorType::infer_from_id(&payload.author),
    };
    let rec = tokio::task::spawn_blocking(move || {
        store.changesets().apply_changeset(
            &id,
            &payload.target_branch,
            author_type,
            &payload.author,
        )
    })
    .await
    .map_err(|e| ApiError::Internal(format!("apply_changeset task failed: {e}")))??;
    Ok((StatusCode::CREATED, Json(rec)))
}

pub(crate) async fn close_release_route(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<ReleaseRecord>, ApiError> {
    state.check_auth(&headers)?;
    let rel_store = state.release_store()?;
    let closed = tokio::task::spawn_blocking(move || rel_store.close_release(&id))
        .await
        .map_err(|e| ApiError::Internal(format!("close_release task failed: {e}")))??;
    Ok(Json(closed))
}

pub(crate) async fn promote_release_route(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(payload): Json<PromoteRollbackPayload>,
) -> Result<Json<ReleaseRecord>, ApiError> {
    state.check_auth(&headers)?;
    let store = state.change_store()?;
    let rel_store = state.release_store()?;
    let promoter = build_promoter(
        payload.target_db.as_deref(),
        payload.target_uri.as_deref(),
        payload.fence.clone(),
    )?;
    let updated = promote_release(
        &rel_store,
        &store.changesets(),
        &id,
        promoter.as_ref(),
        &payload.applied_by,
    )
    .await?;
    Ok(Json(updated))
}

pub(crate) async fn rollback_release_route(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(payload): Json<PromoteRollbackPayload>,
) -> Result<Json<ReleaseRecord>, ApiError> {
    state.check_auth(&headers)?;
    let store = state.change_store()?;
    let rel_store = state.release_store()?;
    let promoter = build_promoter(
        payload.target_db.as_deref(),
        payload.target_uri.as_deref(),
        payload.fence.clone(),
    )?;
    let updated = rollback_release(
        &rel_store,
        &store.changesets(),
        &id,
        promoter.as_ref(),
        &payload.applied_by,
    )
    .await?;
    Ok(Json(updated))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FenceClaimPayload {
    target_db: String,
    owner: String,
    ttl_sec: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FenceChangePayload {
    target_db: String,
    fence: bw_git::fencing::MutationFence,
    ttl_sec: Option<u64>,
}
pub(crate) async fn claim_mutation_fence(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<FenceClaimPayload>,
) -> Result<axum::response::Response, ApiError> {
    state.check_auth(&headers)?;
    let claim = tokio::task::spawn_blocking(move || {
        bw_git::fencing::claim_sqlite_fence(
            std::path::Path::new(&payload.target_db),
            &payload.owner,
            payload.ttl_sec,
        )
    })
    .await
    .map_err(|e| ApiError::Internal(format!("fence claim task failed: {e}")))??;
    Ok(axum::response::IntoResponse::into_response((
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(claim),
    )))
}
pub(crate) async fn renew_mutation_fence(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<FenceChangePayload>,
) -> Result<axum::response::Response, ApiError> {
    state.check_auth(&headers)?;
    let ttl = payload
        .ttl_sec
        .ok_or_else(|| ApiError::BadRequest("ttl_sec is required for renewal".into()))?;
    let claim = tokio::task::spawn_blocking(move || {
        bw_git::fencing::renew_sqlite_fence(
            std::path::Path::new(&payload.target_db),
            &payload.fence,
            ttl,
        )
    })
    .await
    .map_err(|e| ApiError::Internal(format!("fence renewal task failed: {e}")))??;
    Ok(axum::response::IntoResponse::into_response((
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(claim),
    )))
}
pub(crate) async fn release_mutation_fence(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<FenceChangePayload>,
) -> Result<StatusCode, ApiError> {
    state.check_auth(&headers)?;
    tokio::task::spawn_blocking(move || {
        bw_git::fencing::release_sqlite_fence(
            std::path::Path::new(&payload.target_db),
            &payload.fence,
        )
    })
    .await
    .map_err(|e| ApiError::Internal(format!("fence release task failed: {e}")))??;
    Ok(StatusCode::NO_CONTENT)
}

fn build_promoter(
    target_db: Option<&str>,
    target_uri: Option<&str>,
    fence: Option<bw_git::fencing::MutationFence>,
) -> Result<Box<dyn VendorPromoter>, ApiError> {
    if let Some(path) = target_db {
        let promoter = LocalSqlitePromoter::new(path, "local-main", 3_000);
        return Ok(Box::new(match fence {
            Some(fence) => promoter.with_fence(fence),
            None => promoter,
        }));
    }
    if let Some(uri) = target_uri {
        if fence.is_some() || std::env::var_os("BW_MUTATION_FENCE_FILE").is_some() {
            return Err(ApiError::BadRequest(
                "a SQLite fence cannot authorize an unfenced PostgreSQL target".into(),
            ));
        }
        return Ok(Box::new(ExternalPostgresPromoter::new(
            "external-postgres",
            uri,
            "public",
            ReleasesConfig::default(),
        )));
    }
    Err(ApiError::BadRequest(
        "either target_db (local SQLite) or target_uri (external Postgres) is required".to_string(),
    ))
}
