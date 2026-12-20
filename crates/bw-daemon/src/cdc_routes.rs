// SPDX-License-Identifier: Apache-2.0

//! HTTP routes exposing `bw-cdc` stream registration, PII-scrubbed event ingestion,
//! checkpoint inspection, and live SQLite outbox polling.

use crate::{ApiError, DaemonState};
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use bw_cdc::{
    parse_mongo_oplog_entry, parse_mysql_binlog_event, parse_postgres_wal_line, CdcEvent,
    CdcOperation, CdcPipeline, CdcSourceEngine, CdcStreamConfig,
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::path::PathBuf;
use uuid::Uuid;

impl From<bw_cdc::CdcError> for ApiError {
    fn from(err: bw_cdc::CdcError) -> Self {
        match err {
            bw_cdc::CdcError::InvalidConfig(_) | bw_cdc::CdcError::Decode { .. } => {
                ApiError::BadRequest(err.to_string())
            }
            bw_cdc::CdcError::NotFound(_) => ApiError::NotFound(err.to_string()),
            bw_cdc::CdcError::Scrub(_) => ApiError::Forbidden(err.to_string()),
            _ => ApiError::Internal(err.to_string()),
        }
    }
}

fn open_cdc(state: &DaemonState) -> Result<CdcPipeline, ApiError> {
    CdcPipeline::open(&state.bw_home).map_err(ApiError::from)
}

#[derive(Debug, Deserialize)]
pub(crate) struct EventsQuery {
    stream_id: Option<String>,
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct IngestPayload {
    stream_id: String,
    engine: Option<CdcSourceEngine>,
    #[serde(default)]
    schema_name: Option<String>,
    #[serde(default)]
    table_name: Option<String>,
    #[serde(default)]
    operation: Option<CdcOperation>,
    #[serde(default)]
    coordinate: Option<String>,
    #[serde(default)]
    raw_wal_line: Option<String>,
    #[serde(default)]
    raw_frame: Option<Value>,
    #[serde(default)]
    before: Option<Map<String, Value>>,
    #[serde(default)]
    after: Option<Map<String, Value>>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct PollSqlitePayload {
    stream_id: String,
    db_path: PathBuf,
    limit: Option<usize>,
}

pub(crate) async fn list_streams(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Json<Vec<CdcStreamConfig>>, ApiError> {
    state.check_auth(&headers)?;
    let cdc = open_cdc(&state)?;
    Ok(Json(cdc.store().list_streams()?))
}

pub(crate) async fn register_stream(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(cfg): Json<CdcStreamConfig>,
) -> Result<Json<CdcStreamConfig>, ApiError> {
    state.check_auth(&headers)?;
    let cdc = open_cdc(&state)?;
    cdc.register_stream(&cfg)?;
    Ok(Json(cfg))
}

pub(crate) async fn ingest_event(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<IngestPayload>,
) -> Result<Json<bw_cdc::IngestOutcome>, ApiError> {
    state.check_auth(&headers)?;
    let cdc = open_cdc(&state)?;
    let stream_cfg = cdc.store().get_stream(&payload.stream_id)?;
    let engine = payload.engine.unwrap_or(stream_cfg.engine);
    let event = if let Some(ref line) = payload.raw_wal_line {
        parse_postgres_wal_line(
            &stream_cfg.stream_id,
            &stream_cfg.instance,
            &stream_cfg.branch,
            payload.coordinate.as_deref().unwrap_or("0/0"),
            line,
        )?
    } else if let Some(ref frame) = payload.raw_frame {
        match engine {
            CdcSourceEngine::MysqlBinlog | CdcSourceEngine::MariaDbBinlog => {
                parse_mysql_binlog_event(
                    &stream_cfg.stream_id,
                    &stream_cfg.instance,
                    &stream_cfg.branch,
                    engine,
                    frame,
                )?
            }
            CdcSourceEngine::MongoOplog => parse_mongo_oplog_entry(
                &stream_cfg.stream_id,
                &stream_cfg.instance,
                &stream_cfg.branch,
                frame,
            )?,
            _ => {
                return Err(ApiError::BadRequest(
                    "raw_frame is only supported for mysql_binlog, mariadb_binlog, or mongo_oplog"
                        .into(),
                ));
            }
        }
    } else {
        let table_name = payload
            .table_name
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| ApiError::BadRequest("table_name is required".into()))?;
        CdcEvent {
            event_id: Uuid::new_v4().to_string(),
            stream_id: stream_cfg.stream_id.clone(),
            engine,
            instance: stream_cfg.instance.clone(),
            branch: stream_cfg.branch.clone(),
            schema_name: payload.schema_name.unwrap_or_else(|| "public".to_string()),
            table_name,
            operation: payload.operation.unwrap_or(CdcOperation::Insert),
            coordinate: payload.coordinate.unwrap_or_else(|| "manual:0".to_string()),
            before: payload.before,
            after: payload.after,
            scrubbed_columns: Vec::new(),
            pii_scrubbed: false,
            captured_at: Utc::now(),
        }
    };
    let outcome = cdc.ingest_event(event).await?;
    Ok(Json(outcome))
}

pub(crate) async fn tail_events(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(q): Query<EventsQuery>,
) -> Result<Json<Vec<CdcEvent>>, ApiError> {
    state.check_auth(&headers)?;
    let cdc = open_cdc(&state)?;
    Ok(Json(cdc.store().tail_events(
        q.stream_id.as_deref(),
        q.limit.unwrap_or(50),
    )?))
}

pub(crate) async fn get_checkpoint(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(stream_id): Path<String>,
) -> Result<Json<Option<bw_cdc::CdcCheckpoint>>, ApiError> {
    state.check_auth(&headers)?;
    let cdc = open_cdc(&state)?;
    Ok(Json(cdc.store().get_checkpoint(&stream_id)?))
}

pub(crate) async fn poll_sqlite(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<PollSqlitePayload>,
) -> Result<Json<Vec<bw_cdc::IngestOutcome>>, ApiError> {
    state.check_auth(&headers)?;
    let cdc = open_cdc(&state)?;
    let out = cdc
        .poll_and_ingest_sqlite(
            &payload.stream_id,
            &payload.db_path,
            payload.limit.unwrap_or(100),
        )
        .await?;
    Ok(Json(out))
}
