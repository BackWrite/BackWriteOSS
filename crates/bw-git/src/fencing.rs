// SPDX-License-Identifier: Apache-2.0
//! SQLite mutation-side leases. Authority and validation live in the target database transaction.
use crate::error::{GitError, GitResult};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    path::Path,
};

const TABLE: &str = "_backwrite_mutation_fence";
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutationFence {
    pub epoch: i64,
    pub owner: String,
    pub expires_at_ms: i64,
    token: String,
}
impl std::fmt::Debug for MutationFence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MutationFence")
            .field("epoch", &self.epoch)
            .field("owner", &self.owner)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("token", &"<redacted>")
            .finish()
    }
}
fn conflict(reason: &str) -> GitError {
    GitError::StateConflict {
        action: "mutation_fence".into(),
        reason: reason.into(),
    }
}
fn open(path: &Path) -> GitResult<Connection> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .map_err(|e| GitError::storage("open existing mutation target", e))?;
    conn.busy_timeout(std::time::Duration::from_secs(5))
        .map_err(|e| GitError::storage("fence busy timeout", e))?;
    Ok(conn)
}
fn now(conn: &Connection) -> GitResult<i64> {
    conn.query_row(
        "SELECT CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)",
        [],
        |r| r.get(0),
    )
    .map_err(|e| GitError::storage("target clock", e))
}
fn duration(ttl: u64) -> GitResult<i64> {
    if !(1..=3600).contains(&ttl) {
        return Err(GitError::InvalidConfig(
            "fence TTL must be 1-3600 seconds".into(),
        ));
    }
    Ok(ttl as i64 * 1000)
}
fn token_hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

pub fn claim_sqlite_fence(path: &Path, owner: &str, ttl_sec: u64) -> GitResult<MutationFence> {
    let ttl = duration(ttl_sec)?;
    if owner.trim().is_empty() || owner.len() > 256 {
        return Err(GitError::InvalidConfig("invalid fence owner".into()));
    }
    let mut conn = open(path)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| GitError::storage("begin fence claim", e))?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS _backwrite_mutation_fence(
        id INTEGER PRIMARY KEY CHECK(id=1),epoch INTEGER NOT NULL CHECK(epoch>0),
        owner TEXT NOT NULL,token_hash TEXT NOT NULL,expires_ms INTEGER NOT NULL);",
    )
    .map_err(|e| GitError::storage("init target mutation fence", e))?;
    let current: Option<(i64, i64)> = tx
        .query_row(
            "SELECT epoch,expires_ms FROM main._backwrite_mutation_fence WHERE id=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| GitError::storage("read target fence", e))?;
    let time = now(&tx)?;
    if current.is_some_and(|(_, expires)| expires > time) {
        return Err(conflict("target mutation lease is already held"));
    }
    let epoch = current
        .map(|(epoch, _)| epoch)
        .unwrap_or(0)
        .checked_add(1)
        .ok_or_else(|| conflict("fence epoch exhausted"))?;
    let claim = MutationFence {
        epoch,
        owner: owner.into(),
        expires_at_ms: time + ttl,
        token: uuid::Uuid::new_v4().simple().to_string(),
    };
    tx.execute("INSERT INTO main._backwrite_mutation_fence(id,epoch,owner,token_hash,expires_ms) VALUES(1,?1,?2,?3,?4)
        ON CONFLICT(id) DO UPDATE SET epoch=excluded.epoch,owner=excluded.owner,token_hash=excluded.token_hash,expires_ms=excluded.expires_ms",
        params![claim.epoch,claim.owner,token_hash(&claim.token),claim.expires_at_ms])
        .map_err(|e|GitError::storage("persist target mutation fence",e))?;
    tx.commit()
        .map_err(|e| GitError::storage("commit target mutation fence", e))?;
    Ok(claim)
}

pub fn renew_sqlite_fence(
    path: &Path,
    claim: &MutationFence,
    ttl_sec: u64,
) -> GitResult<MutationFence> {
    let ttl = duration(ttl_sec)?;
    let mut conn = open(path)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| GitError::storage("begin fence renewal", e))?;
    validate_mutation(&tx, Some(claim), &claim.owner)?;
    let mut renewed = claim.clone();
    renewed.expires_at_ms = now(&tx)? + ttl;
    tx.execute(
        "UPDATE main._backwrite_mutation_fence SET expires_ms=?1 WHERE id=1",
        [renewed.expires_at_ms],
    )
    .map_err(|e| GitError::storage("renew target fence", e))?;
    tx.commit()
        .map_err(|e| GitError::storage("commit fence renewal", e))?;
    Ok(renewed)
}

pub fn release_sqlite_fence(path: &Path, claim: &MutationFence) -> GitResult<()> {
    let conn = open(path)?;
    let changed = conn
        .execute(
            "UPDATE main._backwrite_mutation_fence SET expires_ms=0
        WHERE id=1 AND epoch=?1 AND owner=?2 AND token_hash=?3",
            params![claim.epoch, claim.owner, token_hash(&claim.token)],
        )
        .map_err(|e| GitError::storage("release target fence", e))?;
    if changed != 1 {
        return Err(conflict("stale lease cannot release current owner"));
    }
    Ok(())
}

pub(crate) fn validate_mutation(
    conn: &Connection,
    claim: Option<&MutationFence>,
    actor: &str,
) -> GitResult<()> {
    let exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM main.sqlite_master WHERE type='table' AND lower(name)=?1)",
            [TABLE],
            |r| r.get(0),
        )
        .map_err(|e| GitError::storage("inspect mutation fence", e))?;
    if !exists && claim.is_none() {
        return Ok(());
    }
    if !exists {
        return Err(conflict("fence credential does not belong to this target"));
    }
    let claim = claim.ok_or_else(|| conflict("this target requires a mutation fence"))?;
    if claim.owner != actor {
        return Err(conflict("mutation actor differs from lease owner"));
    }
    let valid: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM main._backwrite_mutation_fence
        WHERE id=1 AND epoch=?1 AND owner=?2 AND token_hash=?3 AND expires_ms>?4)",
            params![
                claim.epoch,
                claim.owner,
                token_hash(&claim.token),
                now(conn)?
            ],
            |r| r.get(0),
        )
        .map_err(|e| GitError::storage("validate target mutation fence", e))?;
    if !valid {
        return Err(conflict("mutation lease is stale, expired or replaced"));
    }
    Ok(())
}

pub fn read_fence_file(path: &Path) -> GitResult<MutationFence> {
    let metadata = std::fs::metadata(path)
        .map_err(|e| GitError::InvalidConfig(format!("cannot inspect fence file: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(GitError::InvalidConfig("fence file must be private".into()));
        }
    }
    if !metadata.is_file() {
        return Err(GitError::InvalidConfig(
            "fence credential must be a regular file".into(),
        ));
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(4097).read_to_end(&mut bytes))
        .map_err(|e| GitError::InvalidConfig(format!("cannot read fence credential: {e}")))?;
    if bytes.len() > 4096 {
        return Err(GitError::InvalidConfig("fence credential too large".into()));
    }
    serde_json::from_slice(&bytes)
        .map_err(|_| GitError::InvalidConfig("invalid fence credential".into()))
}
pub fn write_fence_file(path: &Path, claim: &MutationFence) -> GitResult<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|e| GitError::InvalidConfig(e.to_string()))?;
    let mut file = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| GitError::InvalidConfig(e.to_string()))?;
    file.write_all(&serde_json::to_vec(claim).map_err(|e| GitError::InvalidConfig(e.to_string()))?)
        .map_err(|e| GitError::InvalidConfig(e.to_string()))?;
    file.as_file()
        .sync_all()
        .map_err(|e| GitError::InvalidConfig(e.to_string()))?;
    file.persist_noclobber(path).map_err(|_| {
        GitError::InvalidConfig("fence output already exists or cannot be created".into())
    })?;
    Ok(())
}
pub(crate) fn fence_from_environment() -> GitResult<Option<MutationFence>> {
    std::env::var_os("BW_MUTATION_FENCE_FILE")
        .map(|path| read_fence_file(Path::new(&path)))
        .transpose()
}

pub(crate) fn authorize_migration(
    context: rusqlite::hooks::AuthContext<'_>,
) -> rusqlite::hooks::Authorization {
    use rusqlite::hooks::{AuthAction as A, Authorization as R};
    let protected = |name: &str| {
        name.eq_ignore_ascii_case(TABLE) || name.eq_ignore_ascii_case("_backwrite_migrations")
    };
    match context.action {
        A::Transaction { .. } | A::Savepoint { .. } | A::Attach { .. } | A::Detach { .. } => {
            R::Deny
        }
        A::Pragma {
            pragma_value: Some(_),
            ..
        } => R::Deny,
        A::Function { function_name }
            if ["load_extension", "writefile", "readfile"]
                .iter()
                .any(|n| function_name.eq_ignore_ascii_case(n)) =>
        {
            R::Deny
        }
        A::CreateTable { table_name }
        | A::CreateTempTable { table_name }
        | A::DropTable { table_name }
        | A::DropTempTable { table_name }
        | A::Insert { table_name }
        | A::Delete { table_name }
        | A::Update { table_name, .. }
        | A::AlterTable { table_name, .. }
        | A::CreateIndex { table_name, .. }
        | A::CreateTempIndex { table_name, .. }
        | A::DropIndex { table_name, .. }
        | A::DropTempIndex { table_name, .. }
        | A::CreateTrigger { table_name, .. }
        | A::CreateTempTrigger { table_name, .. }
        | A::DropTrigger { table_name, .. }
        | A::DropTempTrigger { table_name, .. }
        | A::CreateVtable { table_name, .. }
        | A::DropVtable { table_name, .. }
            if protected(table_name) =>
        {
            R::Deny
        }
        A::Unknown { .. } => R::Deny,
        _ => R::Allow,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        diff::{compute_schema_hash, introspect_sqlite_conn},
        promote::LocalSqlitePromoter,
        traits::VendorPromoter,
    };
    fn database(path: &Path) {
        Connection::open(path)
            .unwrap()
            .execute_batch("CREATE TABLE records(value TEXT);")
            .unwrap();
    }
    fn count(path: &Path) -> i64 {
        Connection::open(path)
            .unwrap()
            .query_row("SELECT count(*) FROM records", [], |r| r.get(0))
            .unwrap()
    }

    #[tokio::test]
    async fn stale_unfenced_and_wrong_actor_writes_never_commit() {
        let root = tempfile::tempdir().unwrap();
        let db = root.path().join("target.sqlite");
        database(&db);
        let initial =
            compute_schema_hash(&introspect_sqlite_conn(&Connection::open(&db).unwrap()).unwrap());
        let a = claim_sqlite_fence(&db, "agent-a", 60).unwrap();
        assert_eq!(
            initial,
            compute_schema_hash(&introspect_sqlite_conn(&Connection::open(&db).unwrap()).unwrap())
        );
        assert!(claim_sqlite_fence(&db, "agent-b", 60).is_err());
        Connection::open(&db)
            .unwrap()
            .execute("UPDATE _backwrite_mutation_fence SET expires_ms=0", [])
            .unwrap();
        let b = claim_sqlite_fence(&db, "agent-b", 60).unwrap();
        assert!(b.epoch > a.epoch);
        assert!(renew_sqlite_fence(&db, &a, 60).is_err());
        assert!(release_sqlite_fence(&db, &a).is_err());
        let sql = "INSERT INTO records VALUES('must-not-commit');";
        assert!(LocalSqlitePromoter::new(&db, "target", 1000)
            .with_fence(a)
            .promote("stale", "c", "", sql, "agent-a")
            .await
            .is_err());
        assert!(LocalSqlitePromoter::new(&db, "target", 1000)
            .promote("unfenced", "c", "", sql, "agent-b")
            .await
            .is_err());
        assert!(LocalSqlitePromoter::new(&db, "target", 1000)
            .with_fence(b.clone())
            .promote("wrong-actor", "c", "", sql, "agent-a")
            .await
            .is_err());
        assert_eq!(count(&db), 0);
        LocalSqlitePromoter::new(&db, "target", 1000)
            .with_fence(b.clone())
            .promote("valid", "c", "", sql, "agent-b")
            .await
            .unwrap();
        assert_eq!(count(&db), 1);
        release_sqlite_fence(&db, &b).unwrap();
        assert!(LocalSqlitePromoter::new(&db, "target", 1000)
            .with_fence(b)
            .rollback("valid", "c", "DELETE FROM records;", "agent-b")
            .await
            .is_err());
        assert_eq!(count(&db), 1);
    }

    #[tokio::test]
    async fn transaction_escape_and_fence_ledger_tampering_roll_back_all_user_sql() {
        let root = tempfile::tempdir().unwrap();
        let db = root.path().join("target.sqlite");
        database(&db);
        let claim = claim_sqlite_fence(&db, "writer", 60).unwrap();
        let promoter = LocalSqlitePromoter::new(&db, "target", 1000).with_fence(claim);
        for (index, attack) in [
            "COMMIT;",
            "DROP TABLE _backwrite_mutation_fence;",
            "DELETE FROM _backwrite_migrations;",
            "UPDATE _backwrite_mutation_fence SET expires_ms=9999999999999;",
            "PRAGMA writable_schema=ON;",
            "ATTACH DATABASE ':memory:' AS escape;",
        ]
        .iter()
        .enumerate()
        {
            let sql = format!("INSERT INTO records VALUES('rollback');{attack}");
            assert!(
                promoter
                    .promote(&format!("attack-{index}"), "c", "", &sql, "writer")
                    .await
                    .is_err(),
                "{attack}"
            );
            assert_eq!(count(&db), 0);
        }
    }

    #[test]
    fn credential_files_are_private_non_overwriting_and_debug_redacted() {
        let root = tempfile::tempdir().unwrap();
        let db = root.path().join("target.sqlite");
        database(&db);
        let claim = claim_sqlite_fence(&db, "writer", 60).unwrap();
        assert!(!format!("{claim:?}").contains(&claim.token));
        let file = root.path().join("claim.json");
        write_fence_file(&file, &claim).unwrap();
        assert_eq!(read_fence_file(&file).unwrap().epoch, claim.epoch);
        assert!(write_fence_file(&file, &claim).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(read_fence_file(&file).is_err());
        }
    }

    #[tokio::test]
    async fn cross_process_replacement_is_rejected_at_mutation() {
        if let Some(db) = std::env::var_os("BW_FENCE_TEST_DB") {
            let claim = claim_sqlite_fence(Path::new(&db), "new-process", 60).unwrap();
            write_fence_file(
                Path::new(&std::env::var_os("BW_FENCE_TEST_OUT").unwrap()),
                &claim,
            )
            .unwrap();
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let db = root.path().join("target.sqlite");
        database(&db);
        let old = claim_sqlite_fence(&db, "old-process", 60).unwrap();
        Connection::open(&db)
            .unwrap()
            .execute("UPDATE _backwrite_mutation_fence SET expires_ms=0", [])
            .unwrap();
        let output = root.path().join("new-claim.json");
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "fencing::tests::cross_process_replacement_is_rejected_at_mutation",
            ])
            .env("BW_FENCE_TEST_DB", &db)
            .env("BW_FENCE_TEST_OUT", &output)
            .output()
            .unwrap();
        assert!(child.status.success(), "child claim failed");
        let replacement = read_fence_file(&output).unwrap();
        assert!(replacement.epoch > old.epoch);
        assert!(LocalSqlitePromoter::new(&db, "target", 1000)
            .with_fence(old)
            .promote(
                "stale-process",
                "c",
                "",
                "INSERT INTO records VALUES('stale');",
                "old-process"
            )
            .await
            .is_err());
        assert_eq!(count(&db), 0);
    }
}
