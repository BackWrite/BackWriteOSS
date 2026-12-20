// SPDX-License-Identifier: Apache-2.0

//! Per-engine point-in-time recovery targets.
//!
//! A [`PitrTarget`] holds the coordinate a recovery must stop at, validates it
//! against the engine's real capabilities, and renders the exact settings that
//! engine consumes:
//!
//! - PostgreSQL: `recovery_target_time` / `recovery_target_lsn` and
//!   `recovery_target_action = 'promote'` for `postgresql.conf`.
//! - MySQL and MariaDB: `--stop-datetime` / `--stop-position` for
//!   `mysqlbinlog`, plus the GTID set for a GTID replay.
//! - MongoDB: the oplog `ts` document used with `oplogReplay`.
//! - SQLite and DuckDB: a file-modification time; the copy keeps files written
//!   at or before the target.

use crate::error::{CowError, CowResult};
use bw_engine::catalog::EngineKind;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Outcome of a file-engine point-in-time materialisation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FilePitrCopies {
    /// Files copied because they existed at the target time.
    pub copied: Vec<String>,
    /// Files skipped because they were written after the target time.
    pub skipped: Vec<String>,
}

/// A point-in-time recovery target for one engine.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PitrTarget {
    /// Engine the target applies to.
    pub engine: EngineKind,
    /// Wall-clock stop point.
    pub to_time: Option<DateTime<Utc>>,
    /// PostgreSQL WAL location, for example `0/16B3748`.
    pub to_lsn: Option<String>,
    /// MySQL or MariaDB GTID set, for example `3E11FA47-71CA-11E1-9E33-C80AA9429562:1-5`.
    pub to_gtid: Option<String>,
    /// MongoDB oplog timestamp, for example `1700000000:1`.
    pub to_oplog: Option<String>,
    /// Recovery runtime for live server-engine execution.
    #[serde(default)]
    pub runtime: Option<crate::pitr_exec::PitrRuntime>,
}

impl PitrTarget {
    /// Parse one explicit coordinate kind; engine mismatches are rejected by `new`.
    pub fn parse(engine: EngineKind, kind: &str, value: &str) -> CowResult<Self> {
        let value = value.trim();
        if value.is_empty() {
            return Err(CowError::InvalidConfig(
                "PITR coordinate is required".into(),
            ));
        }
        match kind {
            "time" => Self::new(
                engine,
                Some(Self::to_time_from_rfc3339(value)?),
                None,
                None,
                None,
            ),
            "lsn" => Self::new(engine, None, Some(value.into()), None, None),
            "gtid" => Self::new(engine, None, None, Some(value.into()), None),
            "oplog" => Self::new(engine, None, None, None, Some(value.into())),
            _ => Err(CowError::InvalidConfig(
                "unknown PITR coordinate kind".into(),
            )),
        }
    }

    /// Builds and validates a target for `engine`.
    ///
    /// Exactly one coordinate must be set, and the engine must support it.
    ///
    /// # Errors
    /// Returns [`CowError::InvalidConfig`] when no coordinate is given, when two
    /// are given, or when the engine cannot honour the coordinate.
    pub fn new(
        engine: EngineKind,
        to_time: Option<DateTime<Utc>>,
        to_lsn: Option<String>,
        to_gtid: Option<String>,
        to_oplog: Option<String>,
    ) -> CowResult<Self> {
        let given = usize::from(to_time.is_some())
            + usize::from(to_lsn.is_some())
            + usize::from(to_gtid.is_some())
            + usize::from(to_oplog.is_some());
        if given != 1 {
            return Err(CowError::InvalidConfig(
                "give exactly one PITR coordinate: time, lsn, gtid or oplog".into(),
            ));
        }
        let unsupported = |what: &str| {
            CowError::InvalidConfig(format!(
                "{} does not support a {what} recovery target",
                engine.as_str()
            ))
        };
        match engine {
            EngineKind::Postgres => {
                if to_gtid.is_some() {
                    return Err(unsupported("GTID"));
                }
                if to_oplog.is_some() {
                    return Err(unsupported("oplog"));
                }
                if let Some(lsn) = &to_lsn {
                    validate_lsn(lsn)?;
                }
            }
            EngineKind::Mysql | EngineKind::Mariadb => {
                if to_lsn.is_some() {
                    return Err(unsupported("LSN"));
                }
                if to_oplog.is_some() {
                    return Err(unsupported("oplog"));
                }
                if let Some(gtid) = &to_gtid {
                    validate_gtid(gtid)?;
                }
            }
            EngineKind::Mongodb => {
                if to_lsn.is_some() || to_gtid.is_some() {
                    return Err(unsupported("LSN or GTID"));
                }
                if let Some(oplog) = &to_oplog {
                    validate_oplog(oplog)?;
                }
            }
            EngineKind::Sqlite | EngineKind::Duckdb => {
                if to_lsn.is_some() || to_gtid.is_some() || to_oplog.is_some() {
                    return Err(unsupported("log-coordinate"));
                }
            }
            EngineKind::Valkey | EngineKind::Clickhouse => {
                return Err(unsupported("point-in-time"));
            }
            _ => return Err(unsupported("point-in-time")),
        }
        Ok(Self {
            engine,
            to_time,
            to_lsn,
            to_gtid,
            to_oplog,
            runtime: None,
        })
    }

    /// Parses an RFC 3339 wall-clock coordinate.
    ///
    /// # Errors
    /// Returns [`CowError::InvalidConfig`] when the text is not RFC 3339.
    pub fn to_time_from_rfc3339(text: &str) -> CowResult<DateTime<Utc>> {
        DateTime::parse_from_rfc3339(text)
            .map(|t| t.with_timezone(&Utc))
            .map_err(|e| CowError::InvalidConfig(format!("bad --to-time '{text}': {e}")))
    }

    /// Renders the `postgresql.conf` lines and `recovery.signal` content.
    ///
    /// # Errors
    /// Returns [`CowError::InvalidConfig`] for a non-PostgreSQL target or a
    /// target that carries no coordinate.
    pub fn postgres_recovery_conf(&self) -> CowResult<String> {
        self.postgres_recovery_conf_from(Path::new("/var/lib/postgresql/wal"))
    }

    /// Renders the `postgresql.conf` lines with an explicit WAL archive directory.
    ///
    /// # Errors
    /// Returns [`CowError::InvalidConfig`] for a non-PostgreSQL target or a
    /// target that carries no coordinate.
    pub fn postgres_recovery_conf_from(&self, archive: &Path) -> CowResult<String> {
        if self.engine != EngineKind::Postgres {
            return Err(CowError::InvalidConfig(
                "postgres_recovery_conf needs a PostgreSQL target".into(),
            ));
        }
        let mut out = format!(
            "restore_command = 'cp {}/%f %p'\n",
            archive.display().to_string().replace('\'', "'\\''")
        );
        if let Some(lsn) = &self.to_lsn {
            out.push_str(&format!("recovery_target_lsn = '{lsn}'\n"));
        } else if let Some(time) = self.to_time {
            out.push_str(&format!(
                "recovery_target_time = '{}'\n",
                time.format("%Y-%m-%d %H:%M:%S+00")
            ));
        } else {
            return Err(CowError::InvalidConfig(
                "postgres target has no coordinate".into(),
            ));
        }
        out.push_str("recovery_target_action = 'promote'\nrecovery_target_inclusive = on\n");
        Ok(out)
    }

    /// Renders the `mysqlbinlog` stop flags for MySQL or MariaDB.
    ///
    /// # Errors
    /// Returns [`CowError::InvalidConfig`] for a non-MySQL/MariaDB target.
    pub fn mysqlbinlog_flags(&self) -> CowResult<Vec<String>> {
        if !matches!(self.engine, EngineKind::Mysql | EngineKind::Mariadb) {
            return Err(CowError::InvalidConfig(
                "mysqlbinlog_flags needs a MySQL or MariaDB target".into(),
            ));
        }
        let mut flags = Vec::new();
        if let Some(gtid) = &self.to_gtid {
            flags.push(format!("--include-gtids={gtid}"));
            flags.push("--exclude-gtids=".to_string());
        } else if let Some(time) = self.to_time {
            flags.push(format!(
                "--stop-datetime={}",
                time.format("%Y-%m-%d %H:%M:%S")
            ));
        } else {
            return Err(CowError::InvalidConfig(
                "mysql target has no coordinate".into(),
            ));
        }
        Ok(flags)
    }

    /// Returns the `oplogReplay` stop document for MongoDB.
    ///
    /// # Errors
    /// Returns [`CowError::InvalidConfig`] for a non-MongoDB target.
    pub fn mongo_stop_document(&self) -> CowResult<String> {
        if self.engine != EngineKind::Mongodb {
            return Err(CowError::InvalidConfig(
                "mongo_stop_document needs a MongoDB target".into(),
            ));
        }
        if let Some(ts) = &self.to_oplog {
            let (secs, inc) = parse_oplog(ts)?;
            return Ok(format!("{{ ts: Timestamp({secs}, {inc}) }}"));
        }
        if let Some(time) = self.to_time {
            return Ok(format!("{{ ts: Timestamp({}, 1) }}", time.timestamp()));
        }
        Err(CowError::InvalidConfig(
            "mongo target has no coordinate".into(),
        ))
    }

    /// Copies the files of `source` that existed at the target time into `dest`.
    ///
    /// Files written after the target are skipped. This is the SQLite and DuckDB
    /// recovery path: the copy is a real database directory.
    ///
    /// # Errors
    /// Returns [`CowError::InvalidConfig`] when the target has no time, and
    /// [`CowError::Io`] when the copy fails.
    pub fn copy_files_at(&self, source: &Path, dest: &Path) -> CowResult<FilePitrCopies> {
        let target = self
            .to_time
            .ok_or_else(|| CowError::InvalidConfig("file recovery needs --to-time".into()))?;
        if !source.is_dir() {
            return Err(CowError::InvalidConfig(format!(
                "{} is not a directory",
                source.display()
            )));
        }
        std::fs::create_dir_all(dest).map_err(|e| CowError::io("create pitr dest", e))?;
        let mut copied = Vec::new();
        let mut skipped = Vec::new();
        let entries = std::fs::read_dir(source).map_err(|e| CowError::io("read pitr source", e))?;
        for entry in entries {
            let entry = entry.map_err(|e| CowError::io("read pitr entry", e))?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let meta = entry
                .metadata()
                .map_err(|e| CowError::io("stat pitr file", e))?;
            let written = meta
                .modified()
                .map_err(|e| CowError::io("read pitr mtime", e))?;
            let written: DateTime<Utc> = written.into();
            if written <= target {
                std::fs::copy(&path, dest.join(&name))
                    .map_err(|e| CowError::io("copy pitr file", e))?;
                copied.push(name);
            } else {
                skipped.push(name);
            }
        }
        copied.sort();
        skipped.sort();
        Ok(FilePitrCopies { copied, skipped })
    }

    /// Files in `dir` that a recovery would keep, for preflight output.
    ///
    /// # Errors
    /// Returns [`CowError::Io`] when the directory cannot be read.
    pub fn files_kept(&self, dir: &Path) -> CowResult<Vec<PathBuf>> {
        let target = self
            .to_time
            .ok_or_else(|| CowError::InvalidConfig("file recovery needs --to-time".into()))?;
        let mut kept = Vec::new();
        for entry in std::fs::read_dir(dir).map_err(|e| CowError::io("read pitr dir", e))? {
            let entry = entry.map_err(|e| CowError::io("read pitr entry", e))?;
            if !entry.path().is_file() {
                continue;
            }
            let meta = entry
                .metadata()
                .map_err(|e| CowError::io("stat pitr file", e))?;
            let written: DateTime<Utc> = meta
                .modified()
                .map_err(|e| CowError::io("read pitr mtime", e))?
                .into();
            if written <= target {
                kept.push(entry.path());
            }
        }
        kept.sort();
        Ok(kept)
    }
}

fn validate_lsn(lsn: &str) -> CowResult<()> {
    let (hi, lo) = lsn.split_once('/').ok_or_else(|| {
        CowError::InvalidConfig(format!("bad --to-lsn '{lsn}': expected H/L hex pairs"))
    })?;
    let ok = !hi.is_empty()
        && !lo.is_empty()
        && u64::from_str_radix(hi, 16).is_ok()
        && u64::from_str_radix(lo, 16).is_ok();
    if !ok {
        return Err(CowError::InvalidConfig(format!(
            "bad --to-lsn '{lsn}': expected hex like 0/16B3748"
        )));
    }
    Ok(())
}

fn validate_gtid(gtid: &str) -> CowResult<()> {
    let valid = gtid.split(',').all(|part| {
        let part = part.trim();
        let Some((uuid, ranges)) = part.split_once(':') else {
            return false;
        };
        uuid.len() == 36
            && uuid.chars().filter(|c| *c == '-').count() == 4
            && ranges
                .split(&['-', ':'][..])
                .all(|n| n.parse::<u64>().is_ok())
    });
    if !valid {
        return Err(CowError::InvalidConfig(format!(
            "bad --to-gtid '{gtid}': expected UUID:1-5[,UUID:7]"
        )));
    }
    Ok(())
}

fn parse_oplog(oplog: &str) -> CowResult<(i64, u32)> {
    let (secs, inc) = oplog.split_once(':').ok_or_else(|| {
        CowError::InvalidConfig(format!("bad --to-oplog '{oplog}': expected secs:inc"))
    })?;
    let secs = secs
        .parse::<i64>()
        .map_err(|_| CowError::InvalidConfig(format!("bad --to-oplog '{oplog}': seconds")))?;
    let inc = inc
        .parse::<u32>()
        .map_err(|_| CowError::InvalidConfig(format!("bad --to-oplog '{oplog}': increment")))?;
    Ok((secs, inc))
}

fn validate_oplog(oplog: &str) -> CowResult<()> {
    parse_oplog(oplog).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use std::fs;

    fn time() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 14, 10, 30, 0).unwrap()
    }

    #[test]
    fn postgres_renders_lsn_and_time_targets() {
        let lsn = PitrTarget::new(
            EngineKind::Postgres,
            None,
            Some("0/16B3748".into()),
            None,
            None,
        )
        .expect("lsn target");
        let conf = lsn.postgres_recovery_conf().expect("render lsn");
        assert!(conf.contains("recovery_target_lsn = '0/16B3748'"));
        assert!(conf.contains("recovery_target_action = 'promote'"));

        let timed = PitrTarget::new(EngineKind::Postgres, Some(time()), None, None, None)
            .expect("time target");
        let conf = timed.postgres_recovery_conf().expect("render time");
        assert!(conf.contains("recovery_target_time = '2026-12-14 10:30:00+00'"));
    }

    #[test]
    fn mysql_and_mariadb_render_binlog_flags() {
        for engine in [EngineKind::Mysql, EngineKind::Mariadb] {
            let gtid = PitrTarget::new(
                engine,
                None,
                None,
                Some("3E11FA47-71CA-11E1-9E33-C80AA9429562:1-5".into()),
                None,
            )
            .expect("gtid target");
            let flags = gtid.mysqlbinlog_flags().expect("flags");
            assert!(flags[0].starts_with("--include-gtids="));
        }
        let timed =
            PitrTarget::new(EngineKind::Mariadb, Some(time()), None, None, None).expect("time");
        assert_eq!(
            timed.mysqlbinlog_flags().expect("time flags"),
            vec!["--stop-datetime=2026-12-14 10:30:00".to_string()]
        );
    }

    #[test]
    fn mongo_renders_an_oplog_stop_document() {
        let mongo = PitrTarget::new(
            EngineKind::Mongodb,
            None,
            None,
            None,
            Some("1700000000:7".into()),
        )
        .expect("oplog target");
        assert_eq!(
            mongo.mongo_stop_document().expect("doc"),
            "{ ts: Timestamp(1700000000, 7) }"
        );
    }

    #[test]
    fn unsupported_coordinates_are_rejected() {
        assert!(PitrTarget::new(EngineKind::Mysql, None, Some("0/1".into()), None, None).is_err());
        assert!(PitrTarget::new(EngineKind::Sqlite, None, Some("0/1".into()), None, None).is_err());
        assert!(PitrTarget::new(
            EngineKind::Postgres,
            Some(time()),
            Some("0/1".into()),
            None,
            None
        )
        .is_err());
        assert!(
            PitrTarget::new(EngineKind::Postgres, None, Some("zz".into()), None, None).is_err()
        );
        assert!(PitrTarget::new(EngineKind::Mongodb, None, None, None, Some("1".into())).is_err());
        assert!(PitrTarget::new(EngineKind::Valkey, Some(time()), None, None, None).is_err());
    }

    #[test]
    fn file_recovery_copies_only_files_written_before_the_target() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src = tmp.path().join("src");
        let dst = tmp.path().join("dst");
        fs::create_dir_all(&src).expect("src dir");
        let old = src.join("main.sqlite");
        let new = src.join("later.sqlite");
        fs::write(&old, b"old").expect("old file");
        // Take the target between the two writes so the ordering is unambiguous.
        let target = Utc::now();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        fs::write(&new, b"new").expect("new file");

        let pitr = PitrTarget::new(
            EngineKind::Sqlite,
            Some(target + chrono::Duration::seconds(1)),
            None,
            None,
            None,
        )
        .expect("sqlite target");
        let copies = pitr.copy_files_at(&src, &dst).expect("copy");
        assert_eq!(copies.copied, vec!["main.sqlite".to_string()]);
        assert_eq!(copies.skipped, vec!["later.sqlite".to_string()]);
        assert!(dst.join("main.sqlite").is_file());
        assert!(!dst.join("later.sqlite").exists());

        let early = PitrTarget::new(
            EngineKind::Duckdb,
            Some(target - chrono::Duration::seconds(60)),
            None,
            None,
            None,
        )
        .expect("duckdb target");
        let none = early
            .copy_files_at(&src, &tmp.path().join("dst2"))
            .expect("copy");
        assert!(none.copied.is_empty(), "{none:?}");
        assert_eq!(none.skipped.len(), 2);
    }
}
