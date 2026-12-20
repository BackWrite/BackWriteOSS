// SPDX-License-Identifier: Apache-2.0
//! Startup recovery, readiness, and cancellation-safe maintenance ownership.
use crate::DaemonState;
use axum::{extract::State, http::StatusCode, Json};
use bw_cow::{BranchState, CowManager};
use chrono::Utc;
use serde::Serialize;

pub(crate) async fn recover(state: &DaemonState) -> std::io::Result<()> {
    let cow = CowManager::open(&state.bw_home).map_err(std::io::Error::other)?;
    cow.reconcile_all_on_startup()
        .await
        .map_err(std::io::Error::other)?;
    // Reconcile only this daemon's instance. Another instance in the same home
    // may be served by another daemon, so its intents are never touched here.
    // Recovery asks native clients (MongoDB waits for `mongosh`), so it runs on
    // the blocking pool and never on this async worker.
    let journal = bw_cow::quiesce::journal::QuiesceJournal::open(&state.bw_home)
        .map_err(std::io::Error::other)?;
    let journal = journal
        .recover_for_instance_async(state.default_instance())
        .await
        .map_err(std::io::Error::other)?;
    for finding in &journal {
        if finding.outcome.blocks_operations() {
            tracing::warn!(
                intent = %finding.intent_id,
                operation = %finding.operation_id,
                instance = %finding.instance,
                engine = %finding.engine,
                outcome = finding.outcome.label(),
                detail = %finding.detail,
                "retained remote-quiesce intent requires operator resolution"
            );
        }
    }
    Ok(())
}

pub(crate) struct Reaper(tokio::task::JoinHandle<()>);
impl Drop for Reaper {
    fn drop(&mut self) {
        self.0.abort();
    }
}
pub(crate) fn spawn_reaper(state: DaemonState) -> Reaper {
    Reaper(tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            interval.tick().await;
            let result = async {
                let cow = CowManager::open(&state.bw_home)?;
                for instance in cow.store().instance_names()? {
                    if cow
                        .sweep_idle_branches(&instance, Utc::now())
                        .await
                        .is_err()
                    {
                        tracing::error!(instance, "branch maintenance failed");
                    }
                }
                Ok::<(), bw_cow::CowError>(())
            }
            .await;
            if result.is_err() {
                tracing::error!("branch maintenance metadata unavailable");
            }
        }
    }))
}

/// One named reason that blocks mutations.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ReadinessBlocker {
    /// Short machine label, for example `quiesce_intent`.
    pub(crate) kind: &'static str,
    /// Owning instance, when the blocker has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) instance: Option<String>,
    /// Retained intent identity, when the blocker is a quiesce intent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) intent_id: Option<String>,
    /// Recovery outcome label, when the blocker is a quiesce intent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) outcome: Option<&'static str>,
    /// Human-readable reason. Contains no secrets.
    pub(crate) detail: String,
}

fn blocker(kind: &'static str, instance: Option<String>, detail: String) -> ReadinessBlocker {
    ReadinessBlocker {
        kind,
        instance,
        intent_id: None,
        outcome: None,
        detail,
    }
}

pub(crate) struct Readiness {
    pub(crate) ready: bool,
    pub(crate) blockers: Vec<ReadinessBlocker>,
}

async fn assess(state: &DaemonState) -> bw_cow::CowResult<Readiness> {
    let mut blockers = Vec::new();
    let instance = state.default_instance().to_string();
    let cow = CowManager::open(&state.bw_home)?;
    // Inspect saved engines too: malformed configuration is not silently healthy.
    let engines = bw_engine::supervisor::list_instances(&state.bw_home).await?;
    for status in engines.iter().filter(|s| s.pid.is_some() && !s.running) {
        blockers.push(blocker(
            "engine_process",
            Some(status.name.clone()),
            format!(
                "engine '{}' has a recorded process identity but does not answer",
                status.name
            ),
        ));
    }
    for engine in &engines {
        let cfg = bw_engine::supervisor::load_instance_config(&state.bw_home, &engine.name)?;
        let paths = bw_engine::drivers::InstancePaths::for_instance(&state.bw_home, &engine.name);
        if (!cfg.init_scripts.is_empty() || !cfg.extensions.is_empty())
            && !paths.config_dir.join(".init-applied").is_file()
        {
            blockers.push(blocker(
                "engine_init",
                Some(engine.name.clone()),
                format!(
                    "engine '{}' has pending init scripts or extensions that are not applied",
                    engine.name
                ),
            ));
        }
    }
    // Only this daemon's instance can fence its own data. Other instances are
    // reported nowhere and left untouched for their own daemon.
    let journal = bw_cow::quiesce::journal::QuiesceJournal::open(&state.bw_home)?;
    for finding in journal
        .recover_for_instance_async(&instance)
        .await?
        .into_iter()
        .filter(|finding| finding.outcome.blocks_operations())
    {
        tracing::warn!(
            intent = %finding.intent_id,
            outcome = finding.outcome.label(),
            detail = %finding.detail,
            "quiesce intent blocks mutations"
        );
        // An unreadable record has no instance identity; attribute it to this
        // daemon, because it may be this instance's fence.
        let owner = if finding.instance.is_empty() {
            instance.clone()
        } else {
            finding.instance.clone()
        };
        blockers.push(ReadinessBlocker {
            kind: "quiesce_intent",
            instance: Some(owner),
            intent_id: Some(finding.intent_id.clone()),
            outcome: Some(finding.outcome.label()),
            detail: finding.detail.clone(),
        });
    }
    for name in cow.store().instance_names()? {
        for branch in cow.store().list_branches(&name)? {
            match branch.state {
                BranchState::Creating | BranchState::Deleting | BranchState::Error => {
                    blockers.push(blocker(
                        "branch_state",
                        Some(name.clone()),
                        format!(
                            "branch '{}/{}' is in state {:?}",
                            name, branch.name, branch.state
                        ),
                    ));
                }
                BranchState::Running => {
                    if !bw_cow::runtime::inspect_branch_runtime(&state.bw_home, &branch)
                        .await?
                        .running
                    {
                        blockers.push(blocker(
                            "branch_runtime",
                            Some(name.clone()),
                            format!("branch '{}/{}' is not answering", name, branch.name),
                        ));
                    }
                }
                BranchState::Sleeping | BranchState::Frozen => {}
                _ => blockers.push(blocker(
                    "branch_state",
                    Some(name.clone()),
                    format!(
                        "branch '{}/{}' is in state {:?}",
                        name, branch.name, branch.state
                    ),
                )),
            }
        }
    }
    Ok(Readiness {
        ready: blockers.is_empty(),
        blockers,
    })
}

pub(crate) async fn ready(
    State(state): State<DaemonState>,
) -> (StatusCode, Json<serde_json::Value>) {
    let instance = state.default_instance().to_string();
    let readiness = match assess(&state).await {
        Ok(readiness) => readiness,
        Err(error) => {
            tracing::error!(%error, "readiness assessment failed");
            Readiness {
                ready: false,
                blockers: vec![blocker(
                    "assessment_error",
                    Some(instance.clone()),
                    "readiness assessment failed; see daemon logs".into(),
                )],
            }
        }
    };
    (
        if readiness.ready {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
        Json(serde_json::json!({
            "status": if readiness.ready { "ready" } else { "unready" },
            "instance": instance,
            "mutations_allowed": readiness.ready,
            "blockers": readiness.blockers,
        })),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn dropping_server_maintenance_owner_aborts_task() {
        let task = tokio::spawn(std::future::pending::<()>());
        let abort = task.abort_handle();
        drop(Reaper(task));
        tokio::task::yield_now().await;
        assert!(abort.is_finished());
    }
}
