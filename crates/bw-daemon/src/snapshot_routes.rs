// SPDX-License-Identifier: Apache-2.0
//! Instance-scoped snapshot lifecycle. Storage mutations use CowManager's real executors.
use crate::{ApiError, DaemonState, InstanceQuery};
use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    Json,
};
use bw_cow::{CowAction, CowManager};
use serde::Deserialize;
use serde_json::{json, Value};

fn access(
    state: &DaemonState,
    headers: &HeaderMap,
    instance: Option<&str>,
    mutation: bool,
) -> Result<(CowManager, String), ApiError> {
    state.check_auth(headers)?;
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(instance);
    if mutation {
        cow.enforce_policy(
            &instance,
            state.policy_role,
            &CowAction::BranchSnapshot,
            false,
        )?;
    }
    Ok((cow, instance))
}
pub(crate) async fn list(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(q): Query<InstanceQuery>,
) -> Result<Json<Value>, ApiError> {
    let (cow, instance) = access(&state, &headers, q.instance.as_deref(), false)?;
    let values = tokio::task::spawn_blocking(move || cow.snapshot_catalog(&instance))
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))??;
    Ok(Json(json!(values)))
}
pub(crate) async fn inspect(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<InstanceQuery>,
) -> Result<Json<Value>, ApiError> {
    let (cow, instance) = access(&state, &headers, q.instance.as_deref(), false)?;
    let value = tokio::task::spawn_blocking(move || cow.inspect_snapshot(&instance, &id))
        .await
        .map_err(|error| ApiError::Internal(error.to_string()))??;
    Ok(Json(value))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SnapshotCreate {
    instance: Option<String>,
    branch: String,
    tag: Option<String>,
    note: Option<String>,
    trigger: Option<String>,
    author: Option<String>,
    #[serde(default)]
    pinned: bool,
    #[serde(default = "yes")]
    quiesce: bool,
    #[serde(default = "yes")]
    verify: bool,
}
fn yes() -> bool {
    true
}
pub(crate) async fn create(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(p): Json<SnapshotCreate>,
) -> Result<Json<Value>, ApiError> {
    let (cow, instance) = access(&state, &headers, p.instance.as_deref(), true)?;
    if !p.quiesce {
        return Err(ApiError::BadRequest(
            "Consistent engine quiesce cannot be disabled".into(),
        ));
    }
    let trigger = p.trigger.as_deref().unwrap_or("manual");
    if ![
        "manual",
        "pre-migration",
        "pre-agent",
        "scheduled",
        "quiesce-fence",
    ]
    .contains(&trigger)
    {
        return Err(ApiError::BadRequest("invalid snapshot trigger".into()));
    }
    if p.note.as_ref().is_some_and(|n| n.len() > 4096)
        || p.tag.as_ref().is_some_and(|n| n.len() > 256)
        || p.author.as_ref().is_some_and(|n| n.len() > 256)
    {
        return Err(ApiError::BadRequest(
            "snapshot label or provenance is too long".into(),
        ));
    }
    let actor = state.actor_label(&headers);
    let snapshot = cow
        .create_snapshot(&instance, &p.branch, p.tag, None)
        .await?;
    state.record_audit_event(
        &cow,
        &instance,
        &actor,
        "snapshot:create",
        &snapshot.snapshot_id,
        "allow",
        &format!("branch={} trigger={}", p.branch, trigger),
    );
    let metadata = json!({"trigger":trigger,"author":p.author,"note":p.note,"quiesce":"engine-native","recorded_at":chrono::Utc::now()});
    cow.store()
        .set_snapshot_annotations(&instance, &snapshot.snapshot_id, &metadata)?;
    if p.pinned {
        cow.pin_snapshot(&instance, &snapshot.snapshot_id)?;
    }
    let verified = if p.verify {
        cow.verify_snapshot(&instance, &snapshot.snapshot_id)?
    } else {
        Value::Null
    };
    Ok(Json(
        json!({"snapshot_id":snapshot.snapshot_id,"snapshot":cow.store().get_snapshot(&instance,&snapshot.snapshot_id)?,"provenance":metadata,"verification":verified}),
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Operation {
    instance: Option<String>,
    action: String,
    pinned: Option<bool>,
    new_branch: Option<String>,
    against: Option<String>,
    #[serde(default)]
    against_snapshot: bool,
    confirmation: Option<String>,
}
pub(crate) async fn operate(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(p): Json<Operation>,
) -> Result<Json<Value>, ApiError> {
    let (cow, instance) = access(&state, &headers, p.instance.as_deref(), true)?;
    let result = match p.action.as_str() {
        "verify" => cow.verify_snapshot(&instance, &id)?,
        "pin" => json!(if p.pinned.unwrap_or(true) {
            cow.pin_snapshot(&instance, &id)?
        } else {
            cow.unpin_snapshot(&instance, &id)?
        }),
        "delete" => {
            if p.confirmation.as_deref() != Some(&id) {
                return Err(ApiError::BadRequest(
                    "type the exact snapshot ID to confirm deletion".into(),
                ));
            }
            cow.delete_snapshot(&instance, &id)?
        }
        "clone" => {
            let actor = state.actor_label(&headers);
            cow.enforce_policy(
                &instance,
                state.policy_role,
                &CowAction::BranchCreate,
                false,
            )?;
            cow.verify_snapshot(&instance, &id)?;
            let name = p
                .new_branch
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| ApiError::BadRequest("new branch name is required".into()))?;
            let branch = cow.clone_snapshot(&instance, &id, name).await?;
            cow.wake_branch(&instance, &branch.name).await?;
            state.record_audit_event(
                &cow,
                &instance,
                &actor,
                "snapshot:restore",
                &branch.name,
                "allow",
                &format!("snapshot={} mode=fork", id),
            );
            json!(branch)
        }
        "diff" => cow.compare_snapshots(
            &instance,
            &id,
            p.against
                .as_deref()
                .ok_or_else(|| ApiError::BadRequest("comparison target is required".into()))?,
            p.against_snapshot,
        )?,
        _ => return Err(ApiError::BadRequest("unknown snapshot action".into())),
    };
    Ok(Json(result))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Restore {
    instance: Option<String>,
    snapshot: String,
    branch: String,
    #[serde(default = "fork")]
    mode: String,
    #[serde(default = "snapshot_target")]
    target_kind: String,
    coordinate: Option<String>,
    confirmation: Option<String>,
    #[serde(default)]
    execute: bool,
}
fn fork() -> String {
    "fork".into()
}
fn snapshot_target() -> String {
    "snapshot".into()
}
pub(crate) async fn restore(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(p): Json<Restore>,
) -> Result<Json<Value>, ApiError> {
    let (cow, instance) = access(&state, &headers, p.instance.as_deref(), true)?;
    let snapshot = cow
        .store()
        .get_snapshot(&instance, &p.snapshot)?
        .ok_or_else(|| ApiError::NotFound("snapshot is not in the selected database".into()))?;
    let verified = cow.verify_snapshot(&instance, &snapshot.snapshot_id)?;
    bw_cow::storage::validate_branch_name(&p.branch)?;
    if p.mode != "fork" && p.mode != "inplace" {
        return Err(ApiError::BadRequest(
            "restore mode must be fork or inplace".into(),
        ));
    }
    validate_restore_destination(&cow, &instance, &p, &snapshot)?;
    let (role, ent) = (state.policy_role, false);
    let action = if p.mode == "fork" {
        CowAction::BranchCreate
    } else {
        CowAction::BranchReset
    };
    cow.enforce_policy(&instance, role, &action, ent)?;
    if p.mode == "inplace" {
        require_restore_unlocked(&state, &cow, &instance, &p.branch)?;
    }
    let mut plan = json!({"database":instance,"snapshot":snapshot.snapshot_id,"engine":snapshot.engine,"mode":p.mode,"destination":p.branch,"source_unchanged":p.mode=="fork","continuity":"not reported","ready":true,"steps":["verify sealed snapshot hash and runtime identity","reserve destination and enforce policy","materialize isolated engine state","validate destination before routing"]});
    let target = if p.target_kind == "snapshot" {
        None
    } else {
        let value = p
            .coordinate
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| ApiError::BadRequest("recovery coordinate is required".into()))?;
        let parsed = bw_cow::pitr::PitrTarget::parse(snapshot.engine, &p.target_kind, value)?;
        plan["coordinate"] = json!(parsed);
        match recovery_runtime(&state, &instance, &snapshot, &verified) {
            Ok(runtime) => {
                plan["continuity"] =
                    json!("native replay must verify retained coverage; no zero-gap claim");
                plan["runtime"] =
                    json!({"archive_dir":runtime.archive_dir,"dump_dir":runtime.dump_dir});
            }
            Err(reason) => {
                plan["ready"] = json!(false);
                plan["reason"] = json!(reason);
            }
        }
        Some(parsed)
    };
    if !p.execute {
        return Ok(Json(plan));
    }
    let actor = state.actor_label(&headers);
    if plan["ready"] == false {
        return Err(ApiError::Conflict(
            plan["reason"]
                .as_str()
                .unwrap_or("recovery window unavailable")
                .into(),
        ));
    }
    if let Some(mut target) = target {
        if p.mode != "fork" {
            return Err(ApiError::Conflict("precise log replay uses Safe Fork; verify the recovered branch before approved in-place publication".into()));
        }
        cow.enforce_policy(
            &instance,
            state.policy_role,
            &CowAction::BranchCreate,
            false,
        )?;
        target.runtime = Some(
            recovery_runtime(&state, &instance, &snapshot, &verified)
                .map_err(ApiError::Conflict)?,
        );
        let result = cow
            .restore_point_in_time(&instance, &snapshot.snapshot_id, &p.branch, &target)
            .await?;
        if result.execution.as_ref().map_or(true, |e| !e.promoted) {
            return Err(ApiError::Conflict(
                "native engine did not confirm replay completion".into(),
            ));
        }
        return Ok(Json(
            json!({"result":result,"restore_kind":"native_log_replay","verification":verified}),
        ));
    }
    let result = if p.mode == "fork" {
        cow.enforce_policy(
            &instance,
            state.policy_role,
            &CowAction::BranchCreate,
            false,
        )?;
        let branch = cow
            .clone_snapshot(&instance, &snapshot.snapshot_id, &p.branch)
            .await?;
        cow.wake_branch(&instance, &branch.name).await?;
        json!({"branch":branch,"restore_kind":"sealed_snapshot_fork"})
    } else {
        if p.branch == "main" {
            return Err(ApiError::Forbidden("in-place main restore requires the protected-main approval executor; use Safe Fork".into()));
        }
        if p.confirmation.as_deref() != Some(&p.branch) {
            return Err(ApiError::BadRequest(
                "type the exact destination branch name to confirm rollback".into(),
            ));
        }
        require_restore_unlocked(&state, &cow, &instance, &p.branch)?;
        cow.enforce_policy(&instance, state.policy_role, &CowAction::BranchReset, false)?;
        let safety = cow
            .create_snapshot(
                &instance,
                &p.branch,
                Some(format!("pre-rollback-{}", chrono::Utc::now().timestamp())),
                None,
            )
            .await?;
        let safety = cow.pin_snapshot(&instance, &safety.snapshot_id)?;
        let restored = cow
            .reset_branch(&instance, &p.branch, Some(&snapshot.snapshot_id))
            .await?;
        json!({"branch":restored,"safety_snapshot":safety,"restore_kind":"sealed_snapshot_inplace"})
    };
    state.record_audit_event(
        &cow,
        &instance,
        &actor,
        "snapshot:restore",
        &p.branch,
        "allow",
        &format!("snapshot={} mode={}", p.snapshot, p.mode),
    );
    Ok(Json(json!({"verification":verified,"result":result})))
}

fn require_restore_unlocked(
    state: &DaemonState,
    cow: &CowManager,
    instance: &str,
    branch: &str,
) -> Result<(), ApiError> {
    let hub = bw_multiplayer::MultiplayerHub::open(
        &state.bw_home,
        bw_multiplayer::MultiplayerConfig::default(),
    )?;
    if cow
        .store()
        .get_active_lock(instance, branch, chrono::Utc::now())?
        .is_some()
        || !hub
            .locks()
            .list_active(Some(instance), Some(branch))?
            .is_empty()
    {
        return Err(ApiError::Conflict(
            "release all active branch/table locks before restore".into(),
        ));
    }
    Ok(())
}

// Advisory preflight is repeated at execution; the core executor owns operation locks.
fn validate_restore_destination(
    cow: &CowManager,
    instance: &str,
    request: &Restore,
    snapshot: &bw_cow::SnapshotRecord,
) -> Result<(), ApiError> {
    let destination = cow.store().get_branch(instance, &request.branch)?;
    if request.mode == "fork" {
        if request.branch == "main"
            || request
                .branch
                .replace('/', "__")
                .starts_with("bw-internal-")
        {
            return Err(ApiError::Forbidden(
                "restore destination is reserved".into(),
            ));
        }
        if destination.is_some() {
            return Err(ApiError::Conflict(
                "restore destination already exists; choose a new branch name".into(),
            ));
        }
    } else {
        if request.branch == "main" {
            return Err(ApiError::Forbidden("in-place main restore requires the protected-main approval executor; use Safe Fork".into()));
        }
        if request.target_kind != "snapshot" {
            return Err(ApiError::Conflict("precise log replay uses Safe Fork; verify the recovered branch before approved in-place publication".into()));
        }
        let destination = destination.ok_or_else(|| {
            ApiError::NotFound("in-place destination is not in the selected database".into())
        })?;
        if destination.engine != snapshot.engine {
            return Err(ApiError::BadRequest(
                "snapshot engine differs from destination engine".into(),
            ));
        }
        if !matches!(
            destination.state,
            bw_cow::BranchState::Running | bw_cow::BranchState::Sleeping
        ) {
            return Err(ApiError::Conflict(
                "restore destination must be running or sleeping".into(),
            ));
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryResources {
    snapshot_id: String,
    archive_dir: Option<String>,
    dump_dir: Option<String>,
    verify_database: Option<String>,
}
fn recovery_runtime(
    state: &DaemonState,
    instance: &str,
    snapshot: &bw_cow::SnapshotRecord,
    verified: &Value,
) -> Result<bw_cow::PitrRuntime, String> {
    use bw_engine::catalog::EngineKind;
    if matches!(
        snapshot.engine,
        EngineKind::Sqlite | EngineKind::Duckdb | EngineKind::Valkey | EngineKind::Clickhouse
    ) {
        return Err("This engine supports verified sealed-snapshot restore here, not arbitrary WAL/binlog/oplog recovery coordinates".into());
    }
    let root = state.bw_home.join("instances").join(instance);
    let config = root
        .join("recovery")
        .join(format!("{}.json", snapshot.snapshot_id));
    let file=std::fs::File::open(&config).map_err(|e|format!("Missing qualified recovery resource descriptor '{}': {e}. Configure retained logs/dump for this exact snapshot; a timestamp alone is not replay coverage",config.display()))?;
    use std::io::Read;
    let mut bytes = Vec::new();
    file.take(16385)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > 16384 {
        return Err("recovery descriptor exceeds 16 KB".into());
    }
    let config: RecoveryResources =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid recovery descriptor: {e}"))?;
    if config.snapshot_id != snapshot.snapshot_id {
        return Err("recovery resources belong to another snapshot".into());
    }
    let resolve = |name: Option<String>| -> Result<Option<std::path::PathBuf>, String> {
        name.map(|name| {
            let relative = std::path::Path::new(&name);
            if relative.is_absolute()
                || relative
                    .components()
                    .any(|c| !matches!(c, std::path::Component::Normal(_)))
            {
                return Err("recovery paths must be relative managed directories".into());
            }
            let canonical = root
                .join(relative)
                .canonicalize()
                .map_err(|e| e.to_string())?;
            let trusted = root.canonicalize().map_err(|e| e.to_string())?;
            if !canonical.starts_with(trusted) || !canonical.is_dir() {
                return Err("recovery resource escapes this database".into());
            }
            Ok(canonical)
        })
        .transpose()
    };
    let archive = resolve(config.archive_dir)?;
    let dump = resolve(config.dump_dir)?;
    if snapshot.engine == EngineKind::Mongodb {
        if dump
            .as_ref()
            .map_or(true, |p| !p.join("oplog.bson").is_file())
        {
            return Err("MongoDB recovery needs its retained mongodump oplog.bson".into());
        }
    } else if archive.as_ref().map_or(true, |p| {
        std::fs::read_dir(p)
            .map(|mut e| e.next().is_none())
            .unwrap_or(true)
    }) {
        return Err("No retained WAL/binlog segments are available".into());
    }
    let version = verified
        .get("version")
        .and_then(Value::as_str)
        .ok_or("snapshot runtime has no pinned version")?;
    let release =
        bw_engine::catalog::resolve_spec(&format!("{}@{}", snapshot.engine.as_str(), version))
            .map_err(|e| e.to_string())?;
    let installed = bw_engine::installer::require_verified_cached(&state.bw_home, release)
        .map_err(|e| e.to_string())?;
    Ok(bw_cow::PitrRuntime {
        bin_dir: installed.bin_dir,
        archive_dir: archive,
        dump_dir: dump,
        verify_sql: None,
        verify_database: config.verify_database,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request(branch: &str, mode: &str) -> Restore {
        serde_json::from_value(json!({"snapshot":"snap-test","branch":branch,"mode":mode})).unwrap()
    }
    fn snapshot() -> bw_cow::SnapshotRecord {
        bw_cow::SnapshotRecord {
            snapshot_id: "snap-test".into(),
            tag: None,
            instance: "db".into(),
            source_branch: "main".into(),
            engine: bw_engine::catalog::EngineKind::Sqlite,
            tree_sha256: "0".repeat(64),
            wal_coordinate: None,
            data_dir: "unused".into(),
            created_at: chrono::Utc::now(),
            pinned: false,
            pinned_at: None,
        }
    }
    #[test]
    fn restore_preflight_rejects_protected_and_missing_destinations() {
        let home = tempfile::tempdir().unwrap();
        let cow = CowManager::open(home.path()).unwrap();
        let snapshot = snapshot();
        assert!(
            validate_restore_destination(&cow, "db", &request("main", "fork"), &snapshot).is_err()
        );
        assert!(
            validate_restore_destination(&cow, "db", &request("main", "inplace"), &snapshot)
                .is_err()
        );
        assert!(validate_restore_destination(
            &cow,
            "db",
            &request("bw-internal-hidden", "fork"),
            &snapshot
        )
        .is_err());
        assert!(validate_restore_destination(
            &cow,
            "db",
            &request("missing", "inplace"),
            &snapshot
        )
        .is_err());
        assert!(
            validate_restore_destination(&cow, "db", &request("restored", "fork"), &snapshot)
                .is_ok()
        );
        let parsed = request("restored", "fork");
        assert!(!parsed.execute);
        assert_eq!(parsed.target_kind, "snapshot");
    }
    #[tokio::test]
    async fn snapshot_routes_require_auth_before_opening_storage() {
        let home = tempfile::tempdir().unwrap();
        let missing = home.path().join("not-created");
        let state = DaemonState::new(&missing, "db").with_auth_token("test-token");
        assert!(matches!(
            list(
                State(state.clone()),
                HeaderMap::new(),
                Query(InstanceQuery { instance: None })
            )
            .await,
            Err(ApiError::Unauthorized(_))
        ));
        assert!(matches!(
            restore(
                State(state.clone()),
                HeaderMap::new(),
                Json(request("restored", "fork"))
            )
            .await,
            Err(ApiError::Unauthorized(_))
        ));
        assert!(!missing.exists());
    }
}
