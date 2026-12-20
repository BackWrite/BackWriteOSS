// SPDX-License-Identifier: Apache-2.0

//! Durable, operation-owned remote-quiesce intents and conservative recovery.
//!
//! A quiesce fence is taken on a *remote* engine (a held SQL session,
//! `fsyncLock()`, `BACKUP STAGE`, a frozen part, ...). An async cleanup task is
//! not power-loss or process-death recovery: if the owning process dies between
//! "fence acquired" and "fence released", nothing on this host remembers that a
//! remote engine may still be frozen. This journal records that ownership on
//! disk *before* the fence is published and again before it is released.
//!
//! Recovery here is deliberately conservative:
//!
//! * A record whose owning operation is still alive is left alone.
//! * A record left in `acquired` state never releases the remote fence. The
//!   remote identity cannot be proven after process death, and another
//!   operation may now own that engine or data directory.
//! * A record left in `releasing` state is reported as an *ambiguous
//!   acknowledgement*. The unlock command is never replayed.
//! * Only a record that reached `released` is cleaned up automatically.
//!
//! Everything else is retained, reported, and requires an explicit operator
//! resolution. An operator can confirm a release or abandon a retained intent;
//! the original record is preserved in a recovery receipt in both cases.

use crate::error::{CowError, CowResult};
use bw_engine::catalog::EngineKind;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::Read,
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// Journal record schema version.
pub const INTENT_SCHEMA: u32 = 1;
/// Maximum accepted record size. A larger record is retained and reported.
const MAX_RECORD_BYTES: u64 = 16 * 1024;
/// Directory below `<bw_home>` that holds intent records and recovery receipts.
const JOURNAL_SUBDIR: &str = "state/quiesce-intents";
/// Subdirectory for operator-abandoned records (evidence retained).
const ABANDONED_SUBDIR: &str = "abandoned";

/// Publication boundary of a remote quiesce fence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentPhase {
    /// Durable intent written; the remote fence may or may not have been published.
    Recorded,
    /// The remote fence is confirmed held and must be released.
    Acquired,
    /// Release is being attempted; the acknowledgement may have been lost.
    Releasing,
    /// Release was confirmed. The record is only waiting for cleanup.
    Released,
}

/// A durable, operation-owned remote-quiesce intent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuiesceIntentRecord {
    /// Record schema version.
    pub schema: u32,
    /// Unique intent identity (UUID).
    pub intent_id: String,
    /// Identity of the local operation that owns the fence.
    pub operation_id: String,
    /// Owning instance name.
    pub instance: String,
    /// Engine family.
    pub engine: String,
    /// Native quiesce method label.
    pub method: String,
    /// Canonical source data directory bound at acquisition time.
    pub source_dir: String,
    /// Remote coordinate (`127.0.0.1:<port>`, snapshot name, ...) if any.
    pub remote_coordinate: Option<String>,
    /// Engine-reported fence coordinate (for example a held-lock label), when
    /// the engine exposes one. Never replaces [`Self::remote_coordinate`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wal_coordinate: Option<String>,
    /// Current publication boundary.
    pub phase: IntentPhase,
    /// Owner process ID.
    pub owner_pid: u32,
    /// Boot identity of the owner host, when the platform exposes one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_boot: Option<String>,
    /// Owner process start time in clock ticks, when the platform exposes one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_start_ticks: Option<u64>,
    /// RFC 3339 creation time.
    pub created_at: String,
    /// RFC 3339 last transition time.
    pub updated_at: String,
}

/// Input for [`QuiesceJournal::begin`].
#[derive(Debug, Clone)]
pub struct IntentSpec {
    /// Identity of the owning local operation.
    pub operation_id: String,
    /// Owning instance name.
    pub instance: String,
    /// Engine family name.
    pub engine: String,
    /// Native quiesce method label.
    pub method: String,
    /// Source data directory.
    pub source_dir: PathBuf,
    /// Remote coordinate, if the engine exposes one.
    pub remote_coordinate: Option<String>,
}

/// Classification of a retained intent after owner death.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryOutcome {
    /// The owning operation is still alive; nothing is done.
    InFlight,
    /// Release was confirmed before the crash; the record was removed.
    ReleasedConfirmed,
    /// The intent was recorded but no fence confirmation exists. Unknown.
    AmbiguousAcquire,
    /// A fence was confirmed held by an owner that is now gone.
    OrphanedHeld,
    /// A release was attempted but never acknowledged. Never replayed.
    AmbiguousRelease,
    /// The record cannot be parsed or is oversized. Retained for inspection.
    Unreadable,
    /// The record no longer matches the current instance/data identity.
    IdentityMismatch,
    /// The engine itself reported that no matching fence is held. Cleaned up.
    FenceVerifiedAbsent,
}

impl RecoveryOutcome {
    /// `true` when this outcome must block mutation readiness until resolved.
    pub fn blocks_operations(self) -> bool {
        matches!(
            self,
            Self::AmbiguousAcquire
                | Self::OrphanedHeld
                | Self::AmbiguousRelease
                | Self::Unreadable
                | Self::IdentityMismatch
        )
    }

    /// Stable label used in readiness responses and receipts.
    pub fn label(self) -> &'static str {
        match self {
            Self::InFlight => "in_flight",
            Self::ReleasedConfirmed => "released_confirmed",
            Self::AmbiguousAcquire => "ambiguous_acquire",
            Self::OrphanedHeld => "orphaned_held",
            Self::AmbiguousRelease => "ambiguous_release",
            Self::Unreadable => "unreadable",
            Self::IdentityMismatch => "identity_mismatch",
            Self::FenceVerifiedAbsent => "fence_verified_absent",
        }
    }
}

/// One recovery observation for a retained intent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryFinding {
    /// Intent identity.
    pub intent_id: String,
    /// Owning operation identity.
    pub operation_id: String,
    /// Instance name.
    pub instance: String,
    /// Engine family.
    pub engine: String,
    /// Native quiesce method.
    pub method: String,
    /// Last recorded boundary.
    pub phase: Option<IntentPhase>,
    /// Whether the owning operation is still alive.
    pub owner_alive: bool,
    /// Classification.
    pub outcome: RecoveryOutcome,
    /// Human-readable detail. Contains no secrets or remote credentials.
    pub detail: String,
    /// RFC 3339 observation time.
    pub observed_at: String,
    /// Preserved record when it was readable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_record: Option<QuiesceIntentRecord>,
    /// Operator resolution label, when this receipt records one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolution: Option<String>,
}

/// Explicit operator decision for a retained intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorResolution {
    /// The operator verified that the remote fence is released.
    ConfirmedReleased,
    /// The operator accepts that the remote state is unknown; nothing is unlocked.
    AbandonedHeld,
}

impl OperatorResolution {
    fn label(self) -> &'static str {
        match self {
            Self::ConfirmedReleased => "operator_confirmed_released",
            Self::AbandonedHeld => "operator_abandoned_held",
        }
    }
}

/// Owning handle for one durable intent. Dropping it without [`Self::released`]
/// leaves the record in place exactly as a crash would.
pub struct QuiesceIntent {
    root: PathBuf,
    record: QuiesceIntentRecord,
    /// Held exclusively for the lifetime of the intent. The OS releases it if
    /// this process dies, which is what recovery uses to detect owner death.
    owner: Option<File>,
    finished: bool,
}

impl QuiesceIntent {
    /// Current record.
    pub fn record(&self) -> &QuiesceIntentRecord {
        &self.record
    }

    /// Marks the fence as confirmed held and records the observed coordinate.
    ///
    /// The recorded engine endpoint is never replaced: recovery needs it to ask
    /// the engine whether the fence still exists.
    ///
    /// # Errors
    /// Returns [`CowError::InvalidConfig`] for a wrong phase and
    /// [`CowError::Io`] when the durable update fails.
    pub fn acquired(&mut self, observed: Option<String>) -> CowResult<()> {
        if self.record.phase != IntentPhase::Recorded {
            return Err(CowError::InvalidConfig(
                "quiesce intent is not in the recorded phase".into(),
            ));
        }
        self.record.phase = IntentPhase::Acquired;
        if observed.is_some() {
            self.record.wal_coordinate = observed;
        }
        self.persist()
    }

    /// Durably records that a release is about to be attempted.
    ///
    /// # Errors
    /// Returns [`CowError::InvalidConfig`] for a wrong phase and
    /// [`CowError::Io`] when the durable update fails.
    pub fn releasing(&mut self) -> CowResult<()> {
        if self.record.phase != IntentPhase::Acquired {
            return Err(CowError::InvalidConfig(
                "quiesce intent is not held; release is not publishable".into(),
            ));
        }
        self.record.phase = IntentPhase::Releasing;
        self.persist()
    }

    /// Records a confirmed release and removes the active record.
    ///
    /// # Errors
    /// Returns [`CowError::InvalidConfig`] for a wrong phase and
    /// [`CowError::Io`] when the durable update or cleanup fails.
    pub fn released(mut self) -> CowResult<()> {
        if !matches!(
            self.record.phase,
            IntentPhase::Releasing | IntentPhase::Acquired
        ) {
            return Err(CowError::InvalidConfig(
                "quiesce intent is not held; release is not publishable".into(),
            ));
        }
        self.record.phase = IntentPhase::Released;
        self.persist()?;
        self.finished = true;
        let record_path = self.record_path();
        remove_if_present(&record_path)?;
        remove_if_present(&self.lock_path())?;
        sync_dir(&self.root)?;
        Ok(())
    }

    /// Removes the intent when acquisition failed before any fence was published.
    ///
    /// This is only valid in the [`IntentPhase::Recorded`] phase, where the
    /// remote engine never confirmed a fence. A confirmed or ambiguous fence is
    /// always retained for recovery.
    ///
    /// # Errors
    /// Returns [`CowError::InvalidConfig`] for a held fence and
    /// [`CowError::Io`] when cleanup fails.
    pub fn abandon_before_fence(mut self) -> CowResult<()> {
        if self.record.phase != IntentPhase::Recorded {
            return Err(CowError::InvalidConfig(
                "refusing to discard a published quiesce fence".into(),
            ));
        }
        self.finished = true;
        remove_if_present(&self.record_path())?;
        remove_if_present(&self.lock_path())?;
        sync_dir(&self.root)?;
        Ok(())
    }

    fn record_path(&self) -> PathBuf {
        self.root.join(format!("{}.json", self.record.intent_id))
    }

    fn lock_path(&self) -> PathBuf {
        operation_lock_path(&self.root, &self.record.instance, &self.record.operation_id)
    }

    fn persist(&mut self) -> CowResult<()> {
        self.record.updated_at = now();
        self.record.schema = INTENT_SCHEMA;
        let bytes = serde_json::to_vec_pretty(&self.record)
            .map_err(|e| CowError::json("encode quiesce intent", e))?;
        crate::operation::write_atomic(&self.record_path(), &bytes)
    }
}

impl Drop for QuiesceIntent {
    fn drop(&mut self) {
        // Drop the owner lock so a crashed owner is detectable. The record stays
        // in place: recovery must decide, never this destructor.
        self.owner.take();
        if !self.finished {
            tracing::warn!(
                intent = %self.record.intent_id,
                operation = %self.record.operation_id,
                phase = ?self.record.phase,
                "quiesce intent retained for crash reconciliation"
            );
        }
    }
}

/// On-disk quiesce intent journal for one Backwrite home.
#[derive(Debug, Clone)]
pub struct QuiesceJournal {
    root: PathBuf,
    home: PathBuf,
}

impl QuiesceJournal {
    /// Opens (and creates with `0o700`) the journal root below `home`.
    ///
    /// # Errors
    /// Returns [`CowError::Io`] when the journal directory cannot be created.
    pub fn open(home: &Path) -> CowResult<Self> {
        let root = home.join(JOURNAL_SUBDIR);
        fs::create_dir_all(&root)
            .map_err(|e| CowError::io("create quiesce intent directory", e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
                .map_err(|e| CowError::io("protect quiesce intent directory", e))?;
        }
        Ok(Self {
            root,
            home: home.to_path_buf(),
        })
    }

    /// Returns the journal directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Writes the durable intent before any remote fence is published.
    ///
    /// # Errors
    /// Returns [`CowError::Io`] on I/O failure, or [`CowError::InvalidConfig`]
    /// when another live intent already owns the same operation.
    pub fn begin(&self, spec: IntentSpec) -> CowResult<QuiesceIntent> {
        if spec.operation_id.trim().is_empty()
            || spec.operation_id.len() > 128
            || spec.instance.trim().is_empty()
        {
            return Err(CowError::InvalidConfig(
                "quiesce intent requires a bounded operation and instance identity".into(),
            ));
        }
        let source_dir = fs::canonicalize(&spec.source_dir)
            .map_err(|e| CowError::io("resolve quiesce source directory", e))?;
        let intent_id = uuid::Uuid::new_v4().to_string();
        let lock_path = operation_lock_path(&self.root, &spec.instance, &spec.operation_id);
        let owner = open_owner_lock(&lock_path)?.ok_or_else(|| {
            CowError::InvalidConfig(
                "another live operation owns a quiesce intent for this instance".into(),
            )
        })?;
        let timestamp = now();
        let pid = std::process::id();
        let incarnation = process_incarnation(pid);
        let mut intent = QuiesceIntent {
            root: self.root.clone(),
            record: QuiesceIntentRecord {
                schema: INTENT_SCHEMA,
                intent_id,
                operation_id: spec.operation_id,
                instance: spec.instance,
                engine: spec.engine,
                method: spec.method,
                source_dir: source_dir.display().to_string(),
                remote_coordinate: spec.remote_coordinate,
                wal_coordinate: None,
                phase: IntentPhase::Recorded,
                owner_pid: pid,
                owner_boot: incarnation.as_ref().map(|(boot, _)| boot.clone()),
                owner_start_ticks: incarnation.map(|(_, ticks)| ticks),
                created_at: timestamp.clone(),
                updated_at: timestamp,
            },
            owner: Some(owner),
            finished: false,
        };
        intent.persist()?;
        Ok(intent)
    }

    /// Lists active intent records, sorted by identity.
    ///
    /// # Errors
    /// Returns [`CowError::Io`] when the journal cannot be read.
    pub fn list(&self) -> CowResult<Vec<QuiesceIntentRecord>> {
        let mut records = Vec::new();
        for entry in self.entries()? {
            if let Ok(record) = read_record(&entry) {
                records.push(record);
            }
        }
        records.sort_by(|a, b| a.intent_id.cmp(&b.intent_id));
        Ok(records)
    }

    /// Reconciles retained intents without an expected-identity check.
    ///
    /// # Errors
    /// Returns [`CowError::Io`] on I/O failure.
    pub fn recover(&self) -> CowResult<Vec<RecoveryFinding>> {
        self.recover_verified(|_| Ok(None))
    }

    /// Reconciles retained intents against a caller-supplied identity check.
    ///
    /// `verify` returns `Some(reason)` when the record no longer matches the
    /// live instance/data identity. A mismatch is never acted on and always
    /// blocks readiness.
    ///
    /// # Errors
    /// Returns [`CowError::Io`] on I/O failure.
    pub fn recover_verified(
        &self,
        verify: impl Fn(&QuiesceIntentRecord) -> CowResult<Option<String>>,
    ) -> CowResult<Vec<RecoveryFinding>> {
        self.recover_scoped(None, verify)
    }

    /// Reconciles only the retained intents of `instance`.
    ///
    /// Records for other instances are not read, not classified, and not
    /// cleaned up, so one daemon never acts on another instance's fence.
    /// Unreadable records have no instance identity and are always reported:
    /// they may belong to this instance, so they stay in the blocking set.
    ///
    /// # Errors
    /// Returns [`CowError::Io`] on I/O failure.
    pub fn recover_for_instance(&self, instance: &str) -> CowResult<Vec<RecoveryFinding>> {
        self.recover_scoped(Some(instance), |_| Ok(None))
    }

    /// Async wrapper for [`Self::recover_for_instance`].
    ///
    /// Recovery runs native clients and can wait on them (MongoDB waits for
    /// `mongosh`), so it runs on the blocking pool and never on an async worker
    /// thread.
    ///
    /// # Errors
    /// Returns [`CowError::Io`] on I/O or task failure.
    pub async fn recover_for_instance_async(
        &self,
        instance: &str,
    ) -> CowResult<Vec<RecoveryFinding>> {
        let journal = self.clone();
        let scope = instance.to_string();
        run_on_blocking_pool(
            format!("run quiesce recovery for instance '{instance}' on the blocking pool"),
            move || journal.recover_for_instance(&scope),
        )
        .await
    }

    fn recover_scoped(
        &self,
        instance: Option<&str>,
        verify: impl Fn(&QuiesceIntentRecord) -> CowResult<Option<String>>,
    ) -> CowResult<Vec<RecoveryFinding>> {
        static RECOVERY_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _recovery_guard = RECOVERY_SERIAL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut findings = Vec::new();
        for entry in self.entries()? {
            let id = entry
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_string();
            let record = match read_record(&entry) {
                Ok(record) => record,
                Err(detail) => {
                    findings.push(RecoveryFinding {
                        intent_id: id,
                        operation_id: String::new(),
                        instance: String::new(),
                        engine: String::new(),
                        method: String::new(),
                        phase: None,
                        owner_alive: false,
                        outcome: RecoveryOutcome::Unreadable,
                        detail,
                        observed_at: now(),
                        last_record: None,
                        resolution: None,
                    });
                    continue;
                }
            };
            if let Some(scope) = instance {
                if record.instance != scope {
                    continue;
                }
            }
            let lock_path = operation_lock_path(&self.root, &record.instance, &record.operation_id);
            // The owning process is the authority. The lock file cannot prove
            // liveness on every platform, so it is only a second guard.
            if owner_alive(&record, &lock_path)? {
                findings.push(finding(
                    &record,
                    true,
                    RecoveryOutcome::InFlight,
                    "owning operation still holds the quiesce intent".into(),
                ));
                continue;
            }
            let owner = open_owner_lock(&lock_path)?;
            if owner.is_none() && record.phase == IntentPhase::Released {
                findings.push(finding(
                    &record,
                    true,
                    RecoveryOutcome::InFlight,
                    "owner lock is still held; cleanup deferred".into(),
                ));
                continue;
            }
            let mut cleanup = false;
            let finding = match record.phase {
                IntentPhase::Released => {
                    cleanup = true;
                    finding(
                        &record,
                        false,
                        RecoveryOutcome::ReleasedConfirmed,
                        "release was confirmed before owner exit; record cleaned up".into(),
                    )
                }
                IntentPhase::Recorded => finding(
                    &record,
                    false,
                    RecoveryOutcome::AmbiguousAcquire,
                    "owner died before the remote fence was confirmed; nothing is released"
                        .into(),
                ),
                IntentPhase::Acquired => match verify(&record)? {
                    Some(reason) => {
                        finding(&record, false, RecoveryOutcome::IdentityMismatch, reason)
                    }
                    None => match without_starving_tokio(|| self.probe_fence(&record)) {
                        Some(FenceObservation::Absent) => {
                            cleanup = true;
                            finding(
                                &record,
                                false,
                                RecoveryOutcome::FenceVerifiedAbsent,
                                format!(
                                    "{} reports no held fence; record cleaned up",
                                    record.engine
                                ),
                            )
                        }
                        Some(FenceObservation::Held) => finding(
                            &record,
                            false,
                            RecoveryOutcome::OrphanedHeld,
                            format!(
                                "{} confirms the fence is still held; release it before resolving",
                                record.engine
                            ),
                        ),
                        Some(FenceObservation::Unknown(reason)) => finding(
                            &record,
                            false,
                            RecoveryOutcome::OrphanedHeld,
                            format!(
                                "a confirmed fence outlived its owner and cannot be verified ({reason}); verify and release manually"
                            ),
                        ),
                        None => finding(
                            &record,
                            false,
                            RecoveryOutcome::OrphanedHeld,
                            "a confirmed remote fence outlived its owner; verify and release manually"
                                .into(),
                        ),
                    },
                },
                IntentPhase::Releasing => finding(
                    &record,
                    false,
                    RecoveryOutcome::AmbiguousRelease,
                    "release acknowledgement is unknown; the unlock is never replayed".into(),
                ),
            };
            drop(owner);
            self.write_receipt(&record.intent_id, &finding)?;
            if cleanup {
                remove_if_present(&entry)?;
                remove_if_present(&lock_path)?;
                sync_dir(&self.root)?;
            }
            findings.push(finding);
        }
        Ok(findings)
    }

    /// Findings that must block new mutations until an operator resolves them.
    ///
    /// # Errors
    /// Returns [`CowError::Io`] on I/O failure.
    pub fn attention_required(&self) -> CowResult<Vec<RecoveryFinding>> {
        Ok(self
            .recover()?
            .into_iter()
            .filter(|f| f.outcome.blocks_operations())
            .collect())
    }

    /// Blocking findings for one instance only.
    ///
    /// # Errors
    /// Returns [`CowError::Io`] on I/O failure.
    pub fn attention_required_for_instance(
        &self,
        instance: &str,
    ) -> CowResult<Vec<RecoveryFinding>> {
        self.recover_for_instance(instance).map(blocking_findings)
    }

    /// Async wrapper for [`Self::attention_required_for_instance`].
    ///
    /// Uses the same filter as the sync variant, so both return the same
    /// blocking findings.
    ///
    /// # Errors
    /// Returns [`CowError::Io`] on I/O or blocking-task failure.
    pub async fn attention_required_for_instance_async(
        &self,
        instance: &str,
    ) -> CowResult<Vec<RecoveryFinding>> {
        Ok(blocking_findings(
            self.recover_for_instance_async(instance).await?,
        ))
    }

    /// Applies an explicit operator resolution to a retained intent.
    ///
    /// The owner must be dead, and the original record is preserved in the
    /// receipt. No remote command is ever issued here.
    ///
    /// # Errors
    /// Returns [`CowError::InvalidConfig`] for an unknown intent or a live
    /// owner, and [`CowError::Io`] on I/O failure.
    pub fn resolve(
        &self,
        intent_id: &str,
        resolution: OperatorResolution,
    ) -> CowResult<RecoveryFinding> {
        let id = uuid::Uuid::parse_str(intent_id)
            .map_err(|_| CowError::InvalidConfig("invalid quiesce intent identity".into()))?
            .to_string();
        let record_path = self.root.join(format!("{id}.json"));
        let record = read_record(&record_path)
            .map_err(|detail| CowError::InvalidConfig(format!("cannot resolve: {detail}")))?;
        let lock_path = operation_lock_path(&self.root, &record.instance, &record.operation_id);
        if owner_alive(&record, &lock_path)? {
            return Err(CowError::InvalidConfig(
                "the quiesce intent owner is still alive; recovery is not permitted".into(),
            ));
        }
        let owner = open_owner_lock(&lock_path)?.ok_or_else(|| {
            CowError::InvalidConfig(
                "the quiesce intent owner lock is still held; retry after it is released".into(),
            )
        })?;
        let outcome = match resolution {
            OperatorResolution::ConfirmedReleased => RecoveryOutcome::ReleasedConfirmed,
            OperatorResolution::AbandonedHeld => RecoveryOutcome::OrphanedHeld,
        };
        let mut finding = finding(
            &record,
            false,
            outcome,
            format!("resolved by operator: {}", resolution.label()),
        );
        finding.resolution = Some(resolution.label().into());
        self.write_receipt(&id, &finding)?;
        match resolution {
            OperatorResolution::ConfirmedReleased => {
                remove_if_present(&record_path)?;
                remove_if_present(&lock_path)?;
            }
            OperatorResolution::AbandonedHeld => {
                let abandoned = self.root.join(ABANDONED_SUBDIR);
                fs::create_dir_all(&abandoned)
                    .map_err(|e| CowError::io("create abandoned intent directory", e))?;
                let destination = abandoned.join(format!("{id}.json"));
                fs::rename(&record_path, &destination)
                    .map_err(|e| CowError::io("retain abandoned quiesce intent", e))?;
                sync_dir(&abandoned)?;
            }
        }
        drop(owner);
        sync_dir(&self.root)?;
        Ok(finding)
    }

    /// Asks the engine itself whether the recorded fence still exists.
    ///
    /// Returns `None` when this build has no native probe for the recorded
    /// quiesce method, so the caller keeps the conservative default.
    fn probe_fence(&self, record: &QuiesceIntentRecord) -> Option<FenceObservation> {
        let (engine, checks): (EngineKind, &[&str]) = match record.method.as_str() {
            "mysql_flush_tables_read_lock" => (EngineKind::Mysql, &[MYSQL_GLOBAL_READ_LOCK_CHECK]),
            "mariadb_backup_stage" => (EngineKind::Mariadb, &[MARIADB_BACKUP_LOCK_CHECK]),
            // ClickHouse keeps the snapshot as hard links under its data
            // directory, so the fence is checked there rather than over HTTP.
            "clickhouse_freeze_parts" => {
                return Some(observe(super::fence_probe::clickhouse(Path::new(
                    &record.source_dir,
                ))))
            }
            "valkey_forkless_snapshot" => {
                return Some(engine_probe(record, |port| {
                    observe(super::fence_probe::valkey(port))
                }))
            }
            "postgres_backup_fence" => {
                return Some(engine_probe(record, |port| {
                    observe(super::fence_probe::postgres(port))
                }))
            }
            "mongo_fsync_lock" => {
                return Some(engine_probe(
                    record,
                    |port| match super::find_cached_engine_binary(
                        &self.home,
                        EngineKind::Mongodb,
                        "mongosh",
                    ) {
                        Some(binary) => observe(super::fence_probe::mongodb(&binary, port)),
                        None => FenceObservation::Unknown(
                            "no cached mongosh client is available to ask the engine".into(),
                        ),
                    },
                ))
            }
            _ => return None,
        };
        let Some(port) = record
            .remote_coordinate
            .as_deref()
            .and_then(|coordinate| coordinate.rsplit(':').next())
            .and_then(|port| port.parse::<u16>().ok())
            .filter(|port| *port != 0)
        else {
            return Some(FenceObservation::Unknown(
                "no TCP coordinate was recorded for the fence".into(),
            ));
        };
        if !tcp_reachable(port) {
            return Some(FenceObservation::Unknown(
                "the recorded TCP endpoint does not answer".into(),
            ));
        }
        let candidates: &[&str] = match engine {
            EngineKind::Mysql => &["mysql"],
            _ => &["mariadb", "mysql"],
        };
        let Some(binary) = candidates
            .iter()
            .find_map(|name| super::find_cached_engine_binary(&self.home, engine, name))
        else {
            return Some(FenceObservation::Unknown(
                "no cached client binary is available to ask the engine".into(),
            ));
        };
        let mut last = "the engine did not report a fence state".to_string();
        for sql in checks {
            match run_fence_query(&binary, port, sql) {
                Ok(stdout) if stdout.contains("BW_FENCE_HELD") => {
                    return Some(FenceObservation::Held)
                }
                Ok(stdout) if stdout.contains("BW_FENCE_RELEASED") => {
                    return Some(FenceObservation::Absent)
                }
                Ok(_) => last = "the engine returned an unexpected answer".into(),
                Err(detail) if detail.contains(MARIADB_LOCK_WAIT) => {
                    return Some(FenceObservation::Held)
                }
                Err(detail) => last = detail,
            }
        }
        Some(FenceObservation::Unknown(last))
    }

    fn write_receipt(&self, intent_id: &str, finding: &RecoveryFinding) -> CowResult<()> {
        let bytes = serde_json::to_vec_pretty(finding)
            .map_err(|e| CowError::json("encode quiesce recovery receipt", e))?;
        crate::operation::write_atomic(
            &self.root.join(format!("{intent_id}.recovery.json")),
            &bytes,
        )
    }

    fn entries(&self) -> CowResult<Vec<PathBuf>> {
        let mut entries = Vec::new();
        let read = match fs::read_dir(&self.root) {
            Ok(read) => read,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(entries),
            Err(e) => return Err(CowError::io("read quiesce intent directory", e)),
        };
        for entry in read {
            let entry = entry.map_err(|e| CowError::io("read quiesce intent entry", e))?;
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.ends_with(".recovery.json") || name.ends_with(".owner.lock") {
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) == Some("json")
                && entry.file_type().map(|t| t.is_file()).unwrap_or(false)
            {
                entries.push(path);
            }
        }
        entries.sort();
        Ok(entries)
    }
}

/// Keeps only the findings that must block new mutations.
///
/// The sync and async recovery paths both use this filter, so they cannot
/// drift apart.
fn blocking_findings(findings: Vec<RecoveryFinding>) -> Vec<RecoveryFinding> {
    findings
        .into_iter()
        .filter(|f| f.outcome.blocks_operations())
        .collect()
}

/// Runs blocking recovery work on the Tokio blocking pool.
///
async fn run_on_blocking_pool<T, F>(context: String, work: F) -> CowResult<T>
where
    T: Send + 'static,
    F: FnOnce() -> CowResult<T> + Send + 'static,
{
    match tokio::task::spawn_blocking(work).await {
        Ok(result) => result,
        Err(error) => Err(CowError::io(context, std::io::Error::other(error))),
    }
}

/// Runs blocking engine I/O without starving a multi-thread Tokio runtime.
///
/// A sync caller inside a Tokio worker (the CLI dispatches from
/// `#[tokio::main]`) would hold that worker for the whole probe, which can wait
/// seconds for a native client. `block_in_place` hands the worker back so other
/// tasks keep running. A current-thread runtime forbids `block_in_place`, and
/// there is no runtime outside async, so those callers run the work directly.
fn without_starving_tokio<T>(work: impl FnOnce() -> T) -> T {
    use tokio::runtime::{Handle, RuntimeFlavor};
    match Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(work)
        }
        _ => work(),
    }
}

/// Stable per-operation owner lock path. Operation-scoped, so a second live
/// operation cannot publish a second intent for the same instance.
fn operation_lock_path(root: &Path, instance: &str, operation_id: &str) -> PathBuf {
    let digest = Sha256::digest(format!("{instance}\0{operation_id}").as_bytes());
    root.join(format!("{}.owner.lock", hex::encode(&digest[..16])))
}

/// Returns `true` when the recorded owner process is still running.
///
/// On Linux the process incarnation (boot identity + start ticks) is the
/// authority, so PID reuse and a crashed owner are both detected without
/// trusting an advisory lock. Elsewhere the owner lock is used.
fn owner_alive(record: &QuiesceIntentRecord, lock_path: &Path) -> CowResult<bool> {
    if let (Some(boot), Some(ticks)) = (&record.owner_boot, record.owner_start_ticks) {
        return Ok(matches!(
            process_incarnation(record.owner_pid),
            Some((current_boot, current_ticks))
                if current_boot == *boot && current_ticks == ticks
        ));
    }
    Ok(open_owner_lock(lock_path)?.is_none())
}

#[cfg(target_os = "linux")]
fn process_incarnation(pid: u32) -> Option<(String, u64)> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let fields = stat.rsplit_once(')')?.1;
    let mut fields = fields.split_whitespace();
    let state = fields.next()?;
    let start_ticks = fields.nth(18)?.parse::<u64>().ok()?;
    if start_ticks == 0 || matches!(state, "Z" | "X" | "x") {
        return None;
    }
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    Some((boot.trim().to_string(), start_ticks))
}

#[cfg(not(target_os = "linux"))]
fn process_incarnation(_pid: u32) -> Option<(String, u64)> {
    None
}

/// Opens the owner lock file, returning `None` when a live owner holds it.
fn open_owner_lock(path: &Path) -> CowResult<Option<File>> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Exclusive sharing: a second open fails while the owner is alive.
        options.share_mode(0);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        #[cfg(windows)]
        Err(e) if e.raw_os_error() == Some(32) => return Ok(None),
        Err(e) => return Err(CowError::io("open quiesce intent owner lock", e)),
    };
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: `file` owns a valid descriptor for the duration of the call.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let error = std::io::Error::last_os_error();
            if matches!(
                error.raw_os_error(),
                Some(code) if code == libc::EWOULDBLOCK || code == libc::EAGAIN
            ) {
                return Ok(None);
            }
            return Err(CowError::io("lock quiesce intent owner record", error));
        }
    }
    Ok(Some(file))
}

fn read_record(path: &Path) -> Result<QuiesceIntentRecord, String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot inspect quiesce intent record: {e}"))?;
    if !metadata.file_type().is_file() {
        return Err("quiesce intent record is not a regular file; retained".into());
    }
    if metadata.len() > MAX_RECORD_BYTES {
        return Err("quiesce intent record is oversized; retained".into());
    }
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|f| f.take(MAX_RECORD_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("cannot read quiesce intent record: {e}"))?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err("quiesce intent record is oversized; retained".into());
    }
    let record: QuiesceIntentRecord = serde_json::from_slice(&bytes)
        .map_err(|_| "quiesce intent record is invalid; retained for inspection".to_string())?;
    if record.schema != INTENT_SCHEMA
        || record.intent_id.trim().is_empty()
        || record.operation_id.trim().is_empty()
    {
        return Err("quiesce intent record has an unsupported identity; retained".into());
    }
    Ok(record)
}

fn finding(
    record: &QuiesceIntentRecord,
    owner_alive: bool,
    outcome: RecoveryOutcome,
    detail: String,
) -> RecoveryFinding {
    RecoveryFinding {
        intent_id: record.intent_id.clone(),
        operation_id: record.operation_id.clone(),
        instance: record.instance.clone(),
        engine: record.engine.clone(),
        method: record.method.clone(),
        phase: Some(record.phase),
        owner_alive,
        outcome,
        detail,
        observed_at: now(),
        last_record: Some(record.clone()),
        resolution: None,
    }
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339()
}

fn remove_if_present(path: &Path) -> CowResult<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CowError::io(format!("remove {}", path.display()), e)),
    }
}

fn sync_dir(path: &Path) -> CowResult<()> {
    #[cfg(unix)]
    File::open(path)
        .and_then(|f| f.sync_all())
        .map_err(|e| CowError::io("sync quiesce intent directory", e))?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Native answer from the engine about a recorded fence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FenceObservation {
    /// The engine reports a matching fence is still held.
    Held,
    /// The engine reports that no matching fence is held.
    Absent,
    /// The engine could not be asked, or its answer is not trustworthy.
    Unknown(String),
}

/// MySQL keeps the `FLUSH TABLES WITH READ LOCK` global read lock as an
/// explicit `GLOBAL`/`SHARED` metadata lock while the session is idle.
const MYSQL_GLOBAL_READ_LOCK_CHECK: &str = "SELECT IF(COUNT(*)>0,'BW_FENCE_HELD','BW_FENCE_RELEASED') FROM performance_schema.metadata_locks WHERE OBJECT_TYPE='GLOBAL' AND LOCK_TYPE='SHARED'";

/// MariaDB has no default-visible catalogue for its backup lock, so the probe
/// asks the engine directly: a zero-wait `BACKUP STAGE START` fails with a
/// lock-wait timeout while any session holds a backup stage. When no fence is
/// held the probe takes the stage and ends it in the same session, so it never
/// leaves a fence behind.
const MARIADB_BACKUP_LOCK_CHECK: &str = "SET STATEMENT lock_wait_timeout=0 FOR BACKUP STAGE START; BACKUP STAGE END; SELECT 'BW_FENCE_RELEASED'";

/// Error text a MariaDB server returns when the backup lock is already held.
const MARIADB_LOCK_WAIT: &str = "Lock wait timeout";

/// Maps a per-engine probe answer onto the shared observation contract.
fn observe(answer: super::fence_probe::Answer) -> FenceObservation {
    match answer {
        super::fence_probe::Answer::Held => FenceObservation::Held,
        super::fence_probe::Answer::Absent => FenceObservation::Absent,
        super::fence_probe::Answer::Unknown(reason) => FenceObservation::Unknown(reason),
    }
}

/// Reads the recorded TCP port from the intent coordinate.
fn recorded_port(record: &QuiesceIntentRecord) -> Option<u16> {
    record
        .remote_coordinate
        .as_deref()
        .and_then(|coordinate| coordinate.rsplit(':').next())
        .and_then(|port| port.parse::<u16>().ok())
        .filter(|port| *port != 0)
}

/// Runs an engine probe, or reports that no endpoint was recorded.
fn engine_probe(
    record: &QuiesceIntentRecord,
    probe: impl FnOnce(u16) -> FenceObservation,
) -> FenceObservation {
    match recorded_port(record) {
        Some(port) => probe(port),
        None => FenceObservation::Unknown("no TCP coordinate was recorded for the fence".into()),
    }
}

/// Runs one read-only fence probe through the cached native client.
fn run_fence_query(binary: &Path, port: u16, sql: &str) -> Result<String, String> {
    let port = port.to_string();
    let mut child = Command::new(binary)
        .args([
            "--no-defaults",
            "--protocol=TCP",
            "-h",
            "127.0.0.1",
            "-P",
            &port,
            "-u",
            "root",
            "--batch",
            "--raw",
            "--skip-column-names",
            "--connect-timeout=2",
            "--execute",
            sql,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("the cached client could not run: {e}"))?;
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("the engine did not answer in time".into());
            }
            Err(error) => {
                let _ = child.kill();
                return Err(format!("the probe could not wait for the client: {error}"));
            }
        }
    };
    let mut out = String::new();
    if let Some(stream) = stdout.as_mut() {
        let _ = stream.read_to_string(&mut out);
    }
    let mut err = String::new();
    if let Some(stream) = stderr.as_mut() {
        let _ = stream.read_to_string(&mut err);
    }
    if !status.success() {
        return Err(failure_detail(&err));
    }
    Ok(out)
}

/// Keeps the engine's real error line and drops client warnings such as
/// "option --ssl-verify-server-cert is disabled".
fn failure_detail(text: &str) -> String {
    let line = text
        .lines()
        .map(str::trim)
        .rfind(|line| !line.is_empty() && !line.starts_with("WARNING:"))
        .unwrap_or("");
    if line.is_empty() {
        "the engine rejected the fence probe".into()
    } else {
        line.chars().take(200).collect()
    }
}

fn tcp_reachable(port: u16) -> bool {
    let Ok(address) = format!("127.0.0.1:{port}").parse::<SocketAddr>() else {
        return false;
    };
    TcpStream::connect_timeout(&address, Duration::from_millis(250)).is_ok()
}

/// Builds a recovery identity check for one instance data directory.
///
/// The check canonicalizes the configured path and compares it with the path
/// recorded when the fence was taken. A different path means the record belongs
/// to another instance or a replaced data directory and must not be acted on.
pub fn path_identity_check(
    expected: PathBuf,
) -> impl Fn(&QuiesceIntentRecord) -> CowResult<Option<String>> {
    move |record| {
        let expected = fs::canonicalize(&expected)
            .map_err(|e| CowError::io("resolve expected quiesce data directory", e))?;
        if Path::new(&record.source_dir) != expected {
            return Ok(Some(
                "recorded source directory no longer matches the instance data directory".into(),
            ));
        }
        Ok(None)
    }
}

/// Opens the journal for `home`.
///
/// # Errors
/// Returns [`CowError::Io`] when the journal cannot be created.
pub fn open(home: &Path) -> CowResult<QuiesceJournal> {
    QuiesceJournal::open(home)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(operation: &str, dir: &Path) -> IntentSpec {
        IntentSpec {
            operation_id: operation.into(),
            instance: "app".into(),
            engine: "mariadb".into(),
            method: "mariadb_backup_stage".into(),
            source_dir: dir.to_path_buf(),
            remote_coordinate: Some("127.0.0.1:5510".into()),
        }
    }

    fn fixture() -> (tempfile::TempDir, QuiesceJournal, PathBuf) {
        let home = tempfile::tempdir().unwrap();
        let data = home.path().join("instances/app");
        fs::create_dir_all(&data).unwrap();
        let journal = QuiesceJournal::open(home.path()).unwrap();
        (home, journal, data)
    }

    /// Real crash fixture: a separate process publishes the intent and exits
    /// without running any destructor, so the OS releases its owner lock.
    fn crash_in_child(home: &Path, data: &Path, phase: &str, operation: &str) {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "quiesce::journal::tests::crash_helper_process",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("BW_JOURNAL_CRASH_HOME", home)
            .env("BW_JOURNAL_CRASH_DATA", data)
            .env("BW_JOURNAL_CRASH_PHASE", phase)
            .env("BW_JOURNAL_CRASH_OP", operation)
            .status()
            .expect("spawn crash helper");
        assert!(status.success(), "crash helper failed for phase {phase}");
    }

    #[test]
    fn crash_helper_process() {
        let Ok(home) = std::env::var("BW_JOURNAL_CRASH_HOME") else {
            return;
        };
        let data = PathBuf::from(std::env::var("BW_JOURNAL_CRASH_DATA").unwrap());
        let phase = std::env::var("BW_JOURNAL_CRASH_PHASE").unwrap();
        let operation = std::env::var("BW_JOURNAL_CRASH_OP").unwrap();
        let journal = QuiesceJournal::open(Path::new(&home)).unwrap();
        let mut intent = journal.begin(spec(&operation, &data)).unwrap();
        match phase.as_str() {
            "recorded" => {}
            "acquired" => intent.acquired(Some("held".into())).unwrap(),
            "releasing" => {
                intent.acquired(None).unwrap();
                intent.releasing().unwrap();
            }
            "released-record" => {
                intent.acquired(None).unwrap();
                intent.releasing().unwrap();
                let path = journal
                    .root()
                    .join(format!("{}.json", intent.record().intent_id));
                let mut record = intent.record().clone();
                record.phase = IntentPhase::Released;
                fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
            }
            other => panic!("unknown crash phase {other}"),
        }
        std::process::exit(0);
    }

    #[test]
    fn intent_is_durable_before_the_fence_and_removed_after_release() {
        let (_home, journal, data) = fixture();
        let mut intent = journal.begin(spec("op-1", &data)).unwrap();
        assert_eq!(intent.record().phase, IntentPhase::Recorded);
        assert_eq!(journal.list().unwrap().len(), 1);
        intent.acquired(Some("gtid:1-5".into())).unwrap();
        assert_eq!(journal.list().unwrap()[0].phase, IntentPhase::Acquired);
        let id = intent.record().intent_id.clone();
        intent.releasing().unwrap();
        intent.released().unwrap();
        assert!(journal.list().unwrap().is_empty());
        assert!(!journal.root().join(format!("{id}.json")).exists());
        assert!(!journal
            .root()
            .join(format!(
                "{}.owner.lock",
                hex::encode(&Sha256::digest(b"app\0op-1")[..16])
            ))
            .exists());
        // A confirmed release is not a recovery event, so no receipt is written.
        assert!(!journal.root().join(format!("{id}.recovery.json")).exists());
    }

    #[test]
    fn released_record_left_by_a_crash_is_cleaned_up() {
        let (home, journal, data) = fixture();
        crash_in_child(home.path(), &data, "released-record", "op-1");
        let findings = journal.recover().unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].outcome, RecoveryOutcome::ReleasedConfirmed);
        assert!(journal.list().unwrap().is_empty());
        assert!(journal
            .root()
            .join(format!("{}.recovery.json", findings[0].intent_id))
            .exists());
        assert!(journal.attention_required().unwrap().is_empty());
    }

    #[test]
    fn orphaned_held_fence_is_retained_and_never_released() {
        let (home, journal, data) = fixture();
        crash_in_child(home.path(), &data, "acquired", "op-1");
        let record = journal.list().unwrap().into_iter().next().unwrap();
        let path = journal.root().join(format!("{}.json", record.intent_id));
        let before = fs::read(&path).unwrap();
        let findings = journal.recover().unwrap();
        assert_eq!(findings[0].outcome, RecoveryOutcome::OrphanedHeld);
        assert_eq!(
            findings[0].last_record.as_ref().unwrap().phase,
            IntentPhase::Acquired
        );
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(journal.attention_required().unwrap().len(), 1);
    }

    #[test]
    fn a_fence_that_the_engine_cannot_confirm_keeps_blocking() {
        let (home, journal, data) = fixture();
        crash_in_child(home.path(), &data, "acquired", "op-1");
        // No MariaDB server listens on the recorded port in this fixture, so the
        // native probe must report unknown instead of assuming a release.
        let findings = journal.recover().unwrap();
        assert_eq!(findings[0].outcome, RecoveryOutcome::OrphanedHeld);
        assert!(findings[0].detail.contains("cannot be verified"));
        assert_eq!(findings[0].outcome.label(), "orphaned_held");
        assert!(journal
            .root()
            .join(format!("{}.json", findings[0].intent_id))
            .exists());
        assert_eq!(journal.attention_required().unwrap().len(), 1);
    }

    #[test]
    fn instance_scoped_recovery_leaves_another_instances_intent_untouched() {
        let (home, journal, data) = fixture();
        crash_in_child(home.path(), &data, "acquired", "op-1");
        let record = journal.list().unwrap().into_iter().next().unwrap();
        let path = journal.root().join(format!("{}.json", record.intent_id));
        let before = fs::read(&path).unwrap();
        let scoped = journal.recover_for_instance("other").unwrap();
        assert!(scoped.is_empty());
        assert_eq!(fs::read(&path).unwrap(), before);
        assert!(!journal
            .root()
            .join(format!("{}.recovery.json", record.intent_id))
            .exists());
        assert_eq!(journal.recover_for_instance("app").unwrap().len(), 1);
        assert_eq!(
            journal
                .attention_required_for_instance("app")
                .unwrap()
                .len(),
            1
        );
        assert!(journal
            .attention_required_for_instance("other")
            .unwrap()
            .is_empty());
    }

    #[test]
    fn lost_release_acknowledgement_is_never_replayed() {
        let (home, journal, data) = fixture();
        crash_in_child(home.path(), &data, "releasing", "op-1");
        let findings = journal.recover().unwrap();
        assert_eq!(findings[0].outcome, RecoveryOutcome::AmbiguousRelease);
        assert!(journal
            .root()
            .join(format!("{}.json", findings[0].intent_id))
            .exists());
        let again = journal.recover().unwrap();
        assert_eq!(again[0].outcome, RecoveryOutcome::AmbiguousRelease);
        assert_eq!(again[0].intent_id, findings[0].intent_id);
    }

    #[test]
    fn crash_before_fence_confirmation_is_ambiguous_not_released() {
        let (home, journal, data) = fixture();
        crash_in_child(home.path(), &data, "recorded", "op-1");
        let findings = journal.recover().unwrap();
        assert_eq!(findings[0].outcome, RecoveryOutcome::AmbiguousAcquire);
        assert!(journal
            .root()
            .join(format!("{}.json", findings[0].intent_id))
            .exists());
        assert_eq!(journal.attention_required().unwrap().len(), 1);
    }

    #[test]
    fn live_owner_is_untouched_and_blocks_duplicate_operations() {
        let (_home, journal, data) = fixture();
        let _intent = journal.begin(spec("op-1", &data)).unwrap();
        let findings = journal.recover().unwrap();
        assert_eq!(findings[0].outcome, RecoveryOutcome::InFlight);
        assert!(findings[0].owner_alive);
        assert!(journal.attention_required().unwrap().is_empty());
        assert!(journal.begin(spec("op-1", &data)).is_err());
        // Another operation on the same instance is independent.
        assert!(journal.begin(spec("op-2", &data)).is_ok());
    }

    #[test]
    fn operator_resolution_requires_owner_death_and_preserves_the_record() {
        let (home, journal, data) = fixture();
        let _intent = journal.begin(spec("op-live", &data)).unwrap();
        let live = journal.list().unwrap()[0].intent_id.clone();
        assert!(journal
            .resolve(&live, OperatorResolution::ConfirmedReleased)
            .is_err());
        drop(_intent);
        crash_in_child(home.path(), &data, "acquired", "op-1");
        let id = journal
            .list()
            .unwrap()
            .into_iter()
            .find(|r| r.operation_id == "op-1")
            .unwrap()
            .intent_id;
        let receipt = journal
            .resolve(&id, OperatorResolution::ConfirmedReleased)
            .unwrap();
        assert_eq!(
            receipt.resolution.as_deref(),
            Some("operator_confirmed_released")
        );
        assert!(receipt.last_record.is_some());
        let stored: serde_json::Value = serde_json::from_slice(
            &fs::read(journal.root().join(format!("{id}.recovery.json"))).unwrap(),
        )
        .unwrap();
        assert_eq!(
            stored["last_record"]["intent_id"],
            serde_json::Value::String(id.clone())
        );
        assert!(journal
            .resolve(&id, OperatorResolution::ConfirmedReleased)
            .is_err());
    }

    #[test]
    fn abandoning_a_held_intent_retains_evidence_and_clears_attention() {
        let (home, journal, data) = fixture();
        crash_in_child(home.path(), &data, "acquired", "op-1");
        assert_eq!(journal.attention_required().unwrap().len(), 1);
        let id = journal.list().unwrap()[0].intent_id.clone();
        let receipt = journal
            .resolve(&id, OperatorResolution::AbandonedHeld)
            .unwrap();
        assert_eq!(
            receipt.resolution.as_deref(),
            Some("operator_abandoned_held")
        );
        assert!(journal.attention_required().unwrap().is_empty());
        let abandoned = journal
            .root()
            .join(ABANDONED_SUBDIR)
            .join(format!("{id}.json"));
        let record: QuiesceIntentRecord =
            serde_json::from_slice(&fs::read(&abandoned).unwrap()).unwrap();
        assert_eq!(record.phase, IntentPhase::Acquired);
        assert_eq!(record.operation_id, "op-1");
    }

    #[test]
    fn identity_mismatch_is_flagged_and_never_acted_on() {
        let (home, journal, data) = fixture();
        crash_in_child(home.path(), &data, "acquired", "op-1");
        let id = journal.list().unwrap()[0].intent_id.clone();
        let other = home.path().join("instances/other");
        fs::create_dir_all(&other).unwrap();
        let findings = journal
            .recover_verified(path_identity_check(other))
            .unwrap();
        assert_eq!(findings[0].outcome, RecoveryOutcome::IdentityMismatch);
        assert!(journal.root().join(format!("{id}.json")).exists());
        let matching = journal.recover_verified(path_identity_check(data)).unwrap();
        assert_eq!(matching[0].outcome, RecoveryOutcome::OrphanedHeld);
    }

    #[test]
    fn malformed_and_oversized_records_are_retained() {
        let (_home, journal, _data) = fixture();
        let cases = [
            b"not json".to_vec(),
            vec![b'x'; (MAX_RECORD_BYTES + 1) as usize],
        ];
        for bytes in cases {
            let path = journal
                .root()
                .join(format!("{}.json", uuid::Uuid::new_v4()));
            fs::write(&path, &bytes).unwrap();
            let findings = journal.recover().unwrap();
            assert!(findings
                .iter()
                .any(|f| f.outcome == RecoveryOutcome::Unreadable));
            assert_eq!(fs::read(&path).unwrap(), bytes);
        }
        assert!(!journal.attention_required().unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn journal_and_records_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let (_home, journal, data) = fixture();
        let intent = journal.begin(spec("op-1", &data)).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(journal.root()), 0o700);
        assert_eq!(
            mode(
                &journal
                    .root()
                    .join(format!("{}.json", intent.record().intent_id))
            ),
            0o600
        );
        assert_eq!(
            mode(&operation_lock_path(journal.root(), "app", "op-1")),
            0o600
        );
    }

    #[test]
    fn held_fences_cannot_be_discarded_through_the_failure_path() {
        let (_home, journal, data) = fixture();
        let mut intent = journal.begin(spec("op-1", &data)).unwrap();
        assert!(journal
            .begin(spec("op-2", &data))
            .unwrap()
            .abandon_before_fence()
            .is_ok());
        intent.acquired(None).unwrap();
        assert!(intent.releasing().is_ok());
        assert_eq!(journal.list().unwrap().len(), 1);
    }

    // ── Async recovery parity, runtime safety and failure paths ──

    use std::sync::{
        atomic::{AtomicBool, AtomicU32, Ordering},
        Arc,
    };

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("build a multi-thread runtime")
    }

    /// Finding fields to compare across the two paths. Identities and times are
    /// per-run values, so they are excluded.
    fn shape(findings: &[RecoveryFinding]) -> Vec<(String, String, String, bool, String)> {
        findings
            .iter()
            .map(|f| {
                (
                    f.outcome.label().to_string(),
                    f.engine.clone(),
                    f.method.clone(),
                    f.owner_alive,
                    f.detail.clone(),
                )
            })
            .collect()
    }

    #[test]
    fn sync_and_async_recovery_report_the_same_findings() {
        let runtime = runtime();
        for phase in ["acquired", "released-record"] {
            let (home_sync, sync_journal, sync_data) = fixture();
            crash_in_child(home_sync.path(), &sync_data, phase, "op-1");
            let sync_findings = sync_journal.recover_for_instance("app").unwrap();
            let sync_attention = sync_journal.attention_required_for_instance("app").unwrap();

            let (home_async, async_journal, async_data) = fixture();
            crash_in_child(home_async.path(), &async_data, phase, "op-1");
            let (async_findings, async_attention) = runtime.block_on(async {
                (
                    async_journal
                        .recover_for_instance_async("app")
                        .await
                        .unwrap(),
                    async_journal
                        .attention_required_for_instance_async("app")
                        .await
                        .unwrap(),
                )
            });

            assert_eq!(
                shape(&sync_findings),
                shape(&async_findings),
                "phase {phase}"
            );
            assert_eq!(
                shape(&sync_attention),
                shape(&async_attention),
                "phase {phase}"
            );

            let expected_blocking = async_findings
                .iter()
                .filter(|f| f.outcome.blocks_operations())
                .count();
            assert_eq!(async_attention.len(), expected_blocking, "phase {phase}");
            match phase {
                // A fence that outlived its owner still blocks.
                "acquired" => assert!(!async_attention.is_empty()),
                // A confirmed release is cleaned up and does not block.
                _ => assert!(async_attention.is_empty()),
            }
        }
    }

    #[test]
    fn async_recovery_keeps_the_instance_scope() {
        let runtime = runtime();
        let (home, journal, data) = fixture();
        crash_in_child(home.path(), &data, "acquired", "op-1");
        let other = runtime
            .block_on(journal.recover_for_instance_async("other"))
            .unwrap();
        assert!(other.is_empty());
        let own = runtime
            .block_on(journal.attention_required_for_instance_async("app"))
            .unwrap();
        assert_eq!(own.len(), 1);
    }

    #[test]
    fn a_failed_blocking_task_keeps_its_context() {
        let runtime = runtime();
        let error = runtime
            .block_on(run_on_blocking_pool::<(), _>(
                "probe engine on the blocking pool for instance 'app'".into(),
                || panic!("probe worker exploded"),
            ))
            .expect_err("a panicking blocking task must fail");
        let text = error.to_string();
        assert!(
            text.contains("probe engine on the blocking pool for instance 'app'"),
            "lost the blocking-pool context: {text}"
        );
        assert!(
            text.contains("probe worker exploded"),
            "lost the task failure: {text}"
        );
    }

    #[test]
    fn io_failures_reach_both_recovery_paths() {
        let runtime = runtime();
        let (_home, journal, _data) = fixture();
        fs::remove_dir_all(journal.root()).unwrap();
        fs::write(journal.root(), b"not a directory").unwrap();

        let sync_error = journal.recover_for_instance("app").unwrap_err();
        let async_error = runtime
            .block_on(journal.recover_for_instance_async("app"))
            .unwrap_err();
        for error in [sync_error, async_error] {
            let text = error.to_string();
            assert!(
                text.contains("read quiesce intent directory"),
                "unexpected error: {text}"
            );
        }
    }

    #[test]
    fn concurrent_recovery_runs_agree_and_keep_the_runtime_alive() {
        let runtime = runtime();
        let ticks = Arc::new(AtomicU32::new(0));
        let running = Arc::new(AtomicBool::new(true));
        let (home, journal, data) = fixture();
        crash_in_child(home.path(), &data, "acquired", "op-1");

        let observed = runtime.block_on(async {
            let stop = running.clone();
            let counter = ticks.clone();
            let ticker = tokio::spawn(async move {
                while stop.load(Ordering::Relaxed) {
                    counter.fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            });
            let mut tasks = Vec::new();
            for _ in 0..8 {
                let journal = journal.clone();
                tasks.push(tokio::spawn(async move {
                    journal.attention_required_for_instance_async("app").await
                }));
            }
            let mut shapes = Vec::new();
            for task in tasks {
                shapes.push(shape(&task.await.unwrap().unwrap()));
            }
            running.store(false, Ordering::Relaxed);
            ticker.await.unwrap();
            shapes
        });
        for seen in &observed {
            assert_eq!(seen, &observed[0]);
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].0, "orphaned_held");
        }
        assert!(
            ticks.load(Ordering::Relaxed) > 0,
            "the async worker pool stopped while recovery ran"
        );
    }

    #[test]
    fn a_sync_probe_inside_a_worker_does_not_starve_the_runtime() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("build a single-worker runtime");
        let ticks = Arc::new(AtomicU32::new(0));
        let running = Arc::new(AtomicBool::new(true));
        runtime.block_on(async {
            let stop = running.clone();
            let counter = ticks.clone();
            let ticker = tokio::spawn(async move {
                while stop.load(Ordering::Relaxed) {
                    counter.fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            });
            // The sync path runs on a worker, like the CLI dispatch does.
            let worker = tokio::spawn(async {
                without_starving_tokio(|| std::thread::sleep(Duration::from_millis(300)))
            });
            worker.await.unwrap();
            running.store(false, Ordering::Relaxed);
            ticker.await.unwrap();
        });
        assert!(
            ticks.load(Ordering::Relaxed) >= 10,
            "a sync probe starved the worker: {} ticks in 300 ms",
            ticks.load(Ordering::Relaxed)
        );
    }

    #[test]
    fn the_blocking_guard_is_safe_inside_the_blocking_pool() {
        let runtime = runtime();
        let value = runtime.block_on(async {
            tokio::task::spawn_blocking(|| without_starving_tokio(|| 7_u32))
                .await
                .unwrap()
        });
        assert_eq!(value, 7);
    }

    #[cfg(unix)]
    #[test]
    fn live_mysql_global_read_lock_is_held_then_released() {
        let (Ok(client), Ok(port)) = (
            std::env::var("BW_TEST_MYSQL_CLIENT"),
            std::env::var("BW_TEST_MYSQL_PORT"),
        ) else {
            return;
        };
        let port: u16 = port.parse().expect("numeric MySQL port");
        let client = Path::new(&client);
        let probe =
            || run_fence_query(client, port, MYSQL_GLOBAL_READ_LOCK_CHECK).unwrap_or_default();

        let mut seen = probe();
        for _ in 0..20 {
            if seen.contains("BW_FENCE_RELEASED") {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
            seen = probe();
        }
        assert!(
            seen.contains("BW_FENCE_RELEASED"),
            "expected a clear MySQL server, got {seen:?}"
        );

        let port_flag = port.to_string();
        let mut holder = std::process::Command::new(client)
            .args([
                "--no-defaults",
                "--protocol=TCP",
                "-h",
                "127.0.0.1",
                "-P",
                &port_flag,
                "-u",
                "root",
                "--batch",
                "--execute",
                "FLUSH TABLES WITH READ LOCK; SELECT SLEEP(60)",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn the FLUSH TABLES WITH READ LOCK holder");

        let mut held = String::new();
        for _ in 0..40 {
            held = probe();
            if held.contains("BW_FENCE_HELD") {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        assert!(
            held.contains("BW_FENCE_HELD"),
            "lock was not seen held: {held:?}"
        );

        // Ending the holder session releases the global read lock.
        let _ = holder.kill();
        let _ = holder.wait();
        let mut released = String::new();
        for _ in 0..40 {
            released = probe();
            if released.contains("BW_FENCE_RELEASED") {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        assert!(
            released.contains("BW_FENCE_RELEASED"),
            "lock was not seen released: {released:?}"
        );
    }
}
