// SPDX-License-Identifier: Apache-2.0
//! Authenticated branch telemetry and existing runtime/retention controls.
use crate::{ApiError, DaemonState, InstanceQuery};
use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    Json,
};
use bw_cow::{CowAction, CowManager};
use serde::Deserialize;
use serde_json::{json, Value};

pub(crate) async fn overview(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(q): Query<InstanceQuery>,
) -> Result<Json<Value>, ApiError> {
    state.check_auth(&headers)?;
    let instance = state.resolve_instance(q.instance.as_deref());
    // Directory accounting can be slow; never block the async server executor.
    let values = tokio::task::spawn_blocking(move || -> Result<Vec<Value>, ApiError> {
        let cow = state.open_cow()?;
        let mut values = Vec::new();
        for record in cow.list_branches(&instance)? {
            let mut value =
                serde_json::to_value(&record).map_err(|e| ApiError::Internal(e.to_string()))?;
            value["pinned"] = json!(cow.store().branch_pinned(&instance, &record.name)?);
            value["safety_policy"] =
                json!(cow.store().get_branch_policy(&instance, &record.name)?);
            match cow.inspect_branch(&instance, &record.name) {
                Ok(info) => {
                    value["disk_usage"] = json!(info.disk_usage);
                    value["connection_uri"] = json!(info.dsn);
                    value["branch_lock"] = json!(info.active_lock);
                }
                Err(error) => {
                    value["inspection_error"] = json!(error.to_string());
                }
            }
            values.push(value);
        }
        Ok(values)
    })
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))??;
    Ok(Json(json!(values)))
}

#[derive(Deserialize)]
pub(crate) struct ControlPayload {
    instance: Option<String>,
    #[serde(default)]
    extend_minutes: u32,
    pinned: Option<bool>,
}
fn authorize(
    state: &DaemonState,
    headers: &HeaderMap,
    payload: &ControlPayload,
) -> Result<(CowManager, String), ApiError> {
    state.check_auth(headers)?;
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(payload.instance.as_deref());
    cow.enforce_policy(&instance, state.policy_role, &CowAction::BranchReset, false)?;
    Ok((cow, instance))
}
pub(crate) fn require_unlocked(
    state: &DaemonState,
    cow: &CowManager,
    instance: &str,
    name: &str,
) -> Result<(), ApiError> {
    if cow
        .store()
        .get_active_lock(instance, name, chrono::Utc::now())?
        .is_some()
        || !crate::multiplayer_routes::open_hub(state)?
            .locks()
            .list_active(Some(instance), Some(name))?
            .is_empty()
    {
        return Err(ApiError::Conflict(
            "release all active branch/table locks before this operation".into(),
        ));
    }
    Ok(())
}
pub(crate) async fn sleep(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(payload): Json<ControlPayload>,
) -> Result<Json<Value>, ApiError> {
    let (cow, instance) = authorize(&state, &headers, &payload)?;
    require_unlocked(&state, &cow, &instance, &name)?;
    cow.sleep_branch(&instance, &name).await?;
    Ok(Json(
        json!({"branch":name,"instance":instance,"state":"SLEEPING"}),
    ))
}
pub(crate) async fn wake(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(payload): Json<ControlPayload>,
) -> Result<Json<Value>, ApiError> {
    let (cow, instance) = authorize(&state, &headers, &payload)?;
    let result = cow.wake_branch(&instance, &name).await?;
    Ok(Json(json!(result)))
}
pub(crate) async fn retention(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(payload): Json<ControlPayload>,
) -> Result<Json<Value>, ApiError> {
    let (cow, instance) = authorize(&state, &headers, &payload)?;
    if payload.extend_minutes > 525_600 {
        return Err(ApiError::BadRequest(
            "TTL extension exceeds one year".into(),
        ));
    }
    cow.set_branch_retention(&instance, &name, payload.extend_minutes, payload.pinned)?;
    Ok(Json(
        json!({"branch":name,"instance":instance,"pinned":cow.store().branch_pinned(&instance,&name)?}),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn branch_controls_require_auth_before_opening_storage() {
        let state = DaemonState::new("/not-used-by-unauthorized-test", "test-db")
            .with_auth_token("test-token");
        let payload = || ControlPayload {
            instance: None,
            extend_minutes: 0,
            pinned: None,
        };
        assert!(overview(
            State(state.clone()),
            HeaderMap::new(),
            Query(InstanceQuery { instance: None })
        )
        .await
        .is_err());
        assert!(sleep(
            State(state.clone()),
            HeaderMap::new(),
            Path("main".into()),
            Json(payload())
        )
        .await
        .is_err());
        assert!(wake(
            State(state.clone()),
            HeaderMap::new(),
            Path("main".into()),
            Json(payload())
        )
        .await
        .is_err());
        assert!(retention(
            State(state),
            HeaderMap::new(),
            Path("main".into()),
            Json(payload())
        )
        .await
        .is_err());
    }
}
