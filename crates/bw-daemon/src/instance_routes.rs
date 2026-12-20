// SPDX-License-Identifier: Apache-2.0
use crate::{map_engine_error, ApiError, DaemonState};
use axum::{
    extract::{Path, State},
    http::HeaderMap,
    Json,
};
use bw_cow::{CowAction, PolicyRole};
use bw_engine::{installer::InstallOptions, UpOptions};
use serde::Deserialize;
use serde_json::{json, Value};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Operation {
    action: String,
    confirmation: Option<String>,
}
pub(crate) async fn operate(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(p): Json<Operation>,
) -> Result<Json<Value>, ApiError> {
    state.check_auth(&headers)?;
    let cow = state.open_cow()?;
    if !matches!(p.action.as_str(), "inspect" | "logs") {
        cow.enforce_policy(&name, state.policy_role, &CowAction::BranchReset, false)?;
    }
    let engine = state.open_engine();
    let value = match p.action.as_str() {
        "inspect" => json!(engine.status(&name).await.map_err(map_engine_error)?),
        "logs" => json!({"logs":engine.logs(&name,200).map_err(map_engine_error)?}),
        "stop" => {
            engine.down(&name).await.map_err(map_engine_error)?;
            json!({"stopped":true,"instance":name})
        }
        "start" | "restart" | "switch" => {
            if p.action == "restart" {
                engine.down(&name).await.map_err(map_engine_error)?;
            }
            let config = bw_engine::supervisor::load_instance_config(&state.bw_home, &name)
                .map_err(map_engine_error)?;
            let status = engine
                .up(UpOptions {
                    name: name.clone(),
                    engine_spec: format!("{}@{}", config.engine.as_str(), config.version),
                    port: Some(config.port),
                    auto_port: false,
                    memory_mb: Some(config.memory_mb),
                    extensions: config.extensions,
                    config_overrides: config.config_overrides,
                    init_scripts: config.init_scripts,
                    install: InstallOptions::default(),
                    auto_switch: p.action == "switch",
                    readiness_timeout_ms: 30_000,
                })
                .await
                .map_err(map_engine_error)?;
            json!(status)
        }
        "delete" => {
            if !matches!(state.policy_role, PolicyRole::SoloOss | PolicyRole::Admin) {
                return Err(ApiError::Forbidden(
                    "database removal requires workspace administrator authority".into(),
                ));
            }
            if p.confirmation.as_deref() != Some(&name) {
                return Err(ApiError::BadRequest(
                    "type the exact database name to confirm deletion".into(),
                ));
            }
            if !cow.list_snapshots(&name)?.is_empty()
                || cow.list_branches(&name)?.iter().any(|b| b.name != "main")
                || !cow.list_locks(&name)?.is_empty()
            {
                return Err(ApiError::Conflict("remove dependent snapshots/branches and release locks before deleting this database".into()));
            }
            engine.rm(&name, false).await.map_err(map_engine_error)?;
            json!({"deleted":true,"instance":name})
        }
        _ => return Err(ApiError::BadRequest("unknown database operation".into())),
    };
    Ok(Json(value))
}
