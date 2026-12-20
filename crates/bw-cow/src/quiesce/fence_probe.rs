// SPDX-License-Identifier: Apache-2.0
//! Native fence probes for the non-SQL quiesce methods.
//!
//! Each probe asks the engine itself and answers only from what the engine
//! returns. No probe changes engine state, and an unclear answer is `Unknown`
//! so recovery keeps the fence blocking.
//!
//! The ClickHouse probe was measured against a real 24.8.14.39 server:
//! `system.parts.is_frozen` reads `1` after `ALTER TABLE ... FREEZE`, and it
//! still reads `1` after `ALTER TABLE ... UNFREEZE` removed the snapshot. The
//! flag is per part and clears only when that part is replaced, so it cannot
//! prove that a freeze snapshot is held. The probe therefore answers `Unknown`
//! with that measured reason.

use super::CLICKHOUSE_SNAPSHOT_PREFIX;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

/// What the engine said about a recorded fence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Answer {
    /// The engine reports a matching fence.
    Held,
    /// The engine reports no matching fence.
    Absent,
    /// The engine could not be asked, or its answer is not clear.
    Unknown(String),
}

fn unreachable(port: u16) -> Option<Answer> {
    let Ok(address) = format!("127.0.0.1:{port}").parse::<SocketAddr>() else {
        return Some(Answer::Unknown("invalid fence port".into()));
    };
    TcpStream::connect_timeout(&address, Duration::from_millis(250))
        .is_err()
        .then(|| Answer::Unknown("the recorded TCP endpoint does not answer".into()))
}

// ── ClickHouse ───────────────────────────────────────────────────────────────

/// A live `FREEZE` keeps hard links under `<data>/shadow/<name>/...`.
///
/// `UNFREEZE` removes the links but leaves the empty directories, so an empty
/// directory is not a snapshot. `system.parts.is_frozen` is not used: on a real
/// 24.8.14.39 server it stays `1` after the links are gone. Only Backwrite's own
/// snapshot names count, so a manual `FREEZE` of another name does not keep a
/// record blocking.
///
/// The data directory must exist: a missing mount would otherwise look like a
/// released fence and clear a record that is still held.
pub(crate) fn clickhouse(data_dir: &Path) -> Answer {
    if !data_dir.is_dir() {
        return Answer::Unknown(format!(
            "the recorded ClickHouse data directory {} is not readable",
            data_dir.display()
        ));
    }
    let shadow = data_dir.join("shadow");
    let entries = match std::fs::read_dir(&shadow) {
        Ok(entries) => entries,
        // No freeze has ever been taken on this data directory.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Answer::Absent,
        Err(e) => {
            return Answer::Unknown(format!(
                "cannot read the ClickHouse shadow directory {}: {e}",
                shadow.display()
            ))
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                return Answer::Unknown(format!("cannot read a ClickHouse shadow entry: {e}"))
            }
        };
        let name = entry.file_name();
        if !name
            .to_string_lossy()
            .starts_with(CLICKHOUSE_SNAPSHOT_PREFIX)
            || !entry.path().is_dir()
        {
            continue;
        }
        match has_linked_files(&entry.path(), 0) {
            Ok(true) => return Answer::Held,
            Ok(false) => {}
            Err(e) => {
                return Answer::Unknown(format!(
                    "cannot inspect the ClickHouse snapshot {}: {e}",
                    entry.path().display()
                ))
            }
        }
    }
    Answer::Absent
}

/// `true` when the directory tree holds at least one file, which is a linked
/// part of the snapshot. The depth bound keeps a strange tree from recursing.
fn has_linked_files(path: &Path, depth: u8) -> std::io::Result<bool> {
    if depth > 8 {
        return Ok(false);
    }
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            if has_linked_files(&entry.path(), depth + 1)? {
                return Ok(true);
            }
        } else if file_type.is_file() {
            return Ok(true);
        }
    }
    Ok(false)
}

// ── MongoDB ──────────────────────────────────────────────────────────────────

/// MongoDB answers from `currentOp`: one entry per `fsyncLock` holder.
///
/// This function waits for the cached `mongosh` client, so it blocks the calling
/// thread for up to five seconds. Async callers use the journal's
/// `recover_for_instance_async`, which runs on the blocking pool.
pub(crate) fn mongodb(binary: &Path, port: u16) -> Answer {
    if let Some(answer) = unreachable(port) {
        return answer;
    }
    let uri = format!("mongodb://127.0.0.1:{port}/admin?directConnection=true");
    // MongoDB 7 reports the holder in the `$currentOp` aggregate as a
    // `fsyncLockWorker`; older servers set `fsyncLock` on the operation.
    let script = "const ops = db.aggregate([{$currentOp:{allUsers:true,\
idleConnections:true,idleSessions:true}}]).toArray();\
print(ops.filter(o => o.fsyncLock === true || o.desc === 'fsyncLockWorker').length)";
    let mut child = match std::process::Command::new(binary)
        .args(["--quiet", &uri, "--eval", script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => return Answer::Unknown(format!("cannot run the cached mongosh client: {e}")),
    };
    let started = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() < Duration::from_secs(5) => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Answer::Unknown("mongosh did not answer in time".into());
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Answer::Unknown(format!("cannot wait for the mongosh client: {e}"));
            }
        }
    };
    let mut out = String::new();
    if let Some(mut pipe) = child.stdout.take() {
        let _ = pipe.read_to_string(&mut out);
    }
    if !status.success() {
        return Answer::Unknown("the mongosh fence query failed".into());
    }
    match out.trim().parse::<u64>() {
        Ok(0) => Answer::Absent,
        Ok(_) => Answer::Held,
        Err(_) => Answer::Unknown("mongodb returned an unexpected fence answer".into()),
    }
}

// ── Valkey ───────────────────────────────────────────────────────────────────

/// Reads one RESP bulk-string answer.
///
/// Valkey keeps the connection open, so reading until EOF would wait for the
/// read timeout and turn a good answer into a false `Unknown`.
fn resp_info(port: u16) -> Result<String, String> {
    use std::io::{BufRead, BufReader};

    let mut stream = TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_secs(2),
    )
    .map_err(|e| format!("valkey is not reachable: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    stream
        .write_all(b"*2\r\n$4\r\nINFO\r\n$11\r\npersistence\r\n")
        .map_err(|e| format!("valkey request failed: {e}"))?;
    let mut reader = BufReader::new(stream);
    let mut header = String::new();
    reader
        .read_line(&mut header)
        .map_err(|e| format!("valkey answer failed: {e}"))?;
    let Some(length) = header.strip_prefix('$') else {
        return Err("valkey returned an unexpected answer".into());
    };
    let length = length
        .trim()
        .parse::<usize>()
        .map_err(|_| "valkey returned an unexpected length".to_string())?;
    let mut body = vec![0u8; length];
    reader
        .read_exact(&mut body)
        .map_err(|e| format!("valkey answer failed: {e}"))?;
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// Valkey reports a running background save in `INFO persistence`.
pub(crate) fn valkey(port: u16) -> Answer {
    if let Some(answer) = unreachable(port) {
        return answer;
    }
    let info = match resp_info(port) {
        Ok(info) => info,
        Err(detail) => return Answer::Unknown(detail),
    };
    let mut in_progress = None;
    let mut last_status = None;
    for line in info.lines() {
        if let Some(value) = line.strip_prefix("rdb_bgsave_in_progress:") {
            in_progress = Some(value.trim());
        }
        if let Some(value) = line.strip_prefix("rdb_last_bgsave_status:") {
            last_status = Some(value.trim());
        }
    }
    match (in_progress, last_status) {
        (Some("1"), _) => Answer::Held,
        (Some("0"), Some("ok")) => Answer::Absent,
        (Some("0"), Some(_)) => {
            Answer::Unknown("the last Valkey snapshot did not finish cleanly".into())
        }
        _ => Answer::Unknown("Valkey did not report its snapshot state".into()),
    }
}

// ── PostgreSQL ───────────────────────────────────────────────────────────────

/// PostgreSQL keeps `pg_backup_start` state inside the owner session and does
/// not publish it to other sessions. A probe cannot answer without ending the
/// fence, so this is always `Unknown`.
pub(crate) fn postgres(_port: u16) -> Answer {
    Answer::Unknown(
        "PostgreSQL does not expose a read-only pg_backup_start state; only its owner session can end it"
            .into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::path::PathBuf;

    fn serve_resp(payload: String) -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(2) {
                let mut stream = match stream {
                    Ok(stream) => stream,
                    Err(_) => continue,
                };
                let mut buf = [0u8; 128];
                let _ = stream.read(&mut buf);
                let body = format!("${}\r\n{payload}\r\n", payload.len());
                let _ = stream.write_all(body.as_bytes());
            }
        });
        port
    }

    #[test]
    fn clickhouse_snapshot_is_held_only_while_linked_files_exist() {
        let data = tempfile::tempdir().unwrap();
        // A missing data directory is not proof that the fence is gone.
        assert!(matches!(
            clickhouse(&data.path().join("missing")),
            Answer::Unknown(detail) if detail.contains("not readable")
        ));
        // A data directory with no shadow directory has no snapshot.
        assert_eq!(clickhouse(data.path()), Answer::Absent);
        // UNFREEZE leaves empty directories; they are not a snapshot.
        let frozen = data
            .path()
            .join("shadow")
            .join(format!("{CLICKHOUSE_SNAPSHOT_PREFIX}1/default.t"));
        std::fs::create_dir_all(&frozen).unwrap();
        assert_eq!(clickhouse(data.path()), Answer::Absent);
        // A linked part file is a live snapshot.
        std::fs::write(frozen.join("data.bin"), b"part").unwrap();
        assert_eq!(clickhouse(data.path()), Answer::Held);
        // A manual FREEZE of another name is not a Backwrite snapshot.
        std::fs::remove_dir_all(data.path().join("shadow")).unwrap();
        let manual = data.path().join("shadow/manual_backup/default.t");
        std::fs::create_dir_all(&manual).unwrap();
        std::fs::write(manual.join("data.bin"), b"part").unwrap();
        assert_eq!(clickhouse(data.path()), Answer::Absent);
    }

    #[test]
    fn valkey_persistence_state_decides_held_absent_and_unknown() {
        assert_eq!(
            valkey(serve_resp(
                "# Persistence\r\nrdb_bgsave_in_progress:1\r\nrdb_last_bgsave_status:ok\r\n".into()
            )),
            Answer::Held
        );
        assert_eq!(
            valkey(serve_resp(
                "rdb_bgsave_in_progress:0\r\nrdb_last_bgsave_status:ok\r\n".into()
            )),
            Answer::Absent
        );
        assert!(matches!(
            valkey(serve_resp(
                "rdb_bgsave_in_progress:0\r\nrdb_last_bgsave_status:err\r\n".into()
            )),
            Answer::Unknown(_)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn mongodb_answers_from_currentop_with_a_cached_client() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let client = dir.path().join("mongosh");
        std::fs::write(&client, "#!/bin/sh\necho 1\n").unwrap();
        std::fs::set_permissions(&client, std::fs::Permissions::from_mode(0o700)).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        assert_eq!(mongodb(&client, port), Answer::Held);

        std::fs::write(&client, "#!/bin/sh\necho 0\n").unwrap();
        assert_eq!(mongodb(&client, port), Answer::Absent);

        std::fs::write(&client, "#!/bin/sh\nexit 1\n").unwrap();
        assert!(matches!(mongodb(&client, port), Answer::Unknown(_)));
    }

    #[test]
    fn postgres_fence_is_always_unknown_without_changing_engine_state() {
        assert!(
            matches!(postgres(5432), Answer::Unknown(reason) if reason.contains("pg_backup_start"))
        );
    }

    // ── Real-server proofs. Run with scripts/verify_fence_probes.py. ──

    fn live_port(name: &str) -> Option<u16> {
        std::env::var(name).ok()?.parse::<u16>().ok()
    }

    /// Decodes an HTTP chunked body. A malformed frame keeps what was decoded,
    /// so a test reports a clear failure instead of a wrong value.
    fn decode_chunked(body: &str) -> String {
        let mut out = String::new();
        let mut rest = body;
        while let Some((size_line, tail)) = rest.split_once("\r\n") {
            let Ok(size) = usize::from_str_radix(size_line.trim(), 16) else {
                break;
            };
            if size == 0 {
                break;
            }
            let Some(chunk) = tail.get(..size) else {
                break;
            };
            out.push_str(chunk);
            rest = tail
                .get(size..)
                .and_then(|after| after.strip_prefix("\r\n"))
                .unwrap_or_default();
        }
        out
    }

    /// Runs a ClickHouse query over HTTP. `GET` is read-only on a real server,
    /// so changing statements use `POST` with the SQL in the body.
    fn ch_http(port: u16, sql: &str, post: bool) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect clickhouse");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let request = if post {
            format!(
                "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sql}",
                sql.len()
            )
        } else {
            format!(
                "GET /?query={} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
                sql.replace(' ', "+")
            )
        };
        stream.write_all(request.as_bytes()).unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).unwrap();
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").expect("http answer");
        let body = if head
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
        {
            decode_chunked(body)
        } else {
            body.to_string()
        };
        assert!(head.starts_with("HTTP/1.1 200"), "{sql}: {body}");
        body.trim().to_string()
    }

    fn ch_exec(port: u16, sql: &str) {
        ch_http(port, sql, true);
    }

    fn wait_for(mut ready: impl FnMut() -> bool, what: &str) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !ready() {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for {what}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    #[test]
    fn clickhouse_probe_uses_the_driver_snapshot_prefix() {
        // The driver names its snapshots and the probe looks for that name. A
        // rename in one place must not make the probe miss a live snapshot.
        let session = super::super::QuiesceSession::cold(
            bw_engine::catalog::EngineKind::Clickhouse,
            super::super::QuiesceMethod::ClickhouseFreezeParts,
        );
        let name = session.clickhouse_snapshot_name.clone();
        assert!(
            name.starts_with(CLICKHOUSE_SNAPSHOT_PREFIX),
            "driver name {name} does not use the shared prefix"
        );
        let data = tempfile::tempdir().unwrap();
        let snapshot = data.path().join("shadow").join(&name);
        std::fs::create_dir_all(snapshot.join("store/631/part")).unwrap();
        std::fs::write(snapshot.join("store/631/part/data.bin"), b"part").unwrap();
        assert_eq!(
            clickhouse(data.path()),
            Answer::Held,
            "the probe must find the driver's own snapshot name"
        );
    }

    #[test]
    fn live_clickhouse_shadow_snapshot_is_held_then_absent() {
        let Some(port) = live_port("BW_TEST_CLICKHOUSE_PORT") else {
            return;
        };
        let Some(data) = std::env::var_os("BW_TEST_CLICKHOUSE_DATA").map(PathBuf::from) else {
            return;
        };
        ch_exec(port, "DROP TABLE IF EXISTS bw_probe");
        ch_exec(
            port,
            "CREATE TABLE bw_probe ENGINE = MergeTree ORDER BY k AS SELECT 1 AS k",
        );
        assert_eq!(clickhouse(&data), Answer::Absent, "no snapshot yet");

        let snapshot = format!("{CLICKHOUSE_SNAPSHOT_PREFIX}live");
        ch_exec(
            port,
            &format!("ALTER TABLE bw_probe FREEZE WITH NAME '{snapshot}'"),
        );
        wait_for(|| clickhouse(&data) == Answer::Held, "the snapshot links");
        assert_eq!(clickhouse(&data), Answer::Held, "a live snapshot exists");

        ch_exec(
            port,
            &format!("ALTER TABLE bw_probe UNFREEZE WITH NAME '{snapshot}'"),
        );
        wait_for(
            || clickhouse(&data) == Answer::Absent,
            "the snapshot cleanup",
        );
        assert_eq!(
            clickhouse(&data),
            Answer::Absent,
            "the snapshot is released"
        );
        ch_exec(port, "DROP TABLE bw_probe");
    }

    #[test]
    fn live_postgres_stays_unknown_on_a_real_server() {
        let Some(port) = live_port("BW_TEST_POSTGRES_PORT") else {
            return;
        };
        assert!(matches!(
            postgres(port),
            Answer::Unknown(detail) if detail.contains("pg_backup_start")
        ));
    }

    #[test]
    fn live_valkey_idle_server_reports_absent() {
        let Some(port) = live_port("BW_TEST_VALKEY_PORT") else {
            return;
        };
        assert_eq!(valkey(port), Answer::Absent);
    }

    #[cfg(unix)]
    #[test]
    fn live_mongodb_fsync_lock_is_held_then_absent() {
        let Some(port) = live_port("BW_TEST_MONGODB_PORT") else {
            return;
        };
        let Ok(client) = std::env::var("BW_TEST_MONGOSH") else {
            return;
        };
        let client = Path::new(&client);
        let uri = format!("mongodb://127.0.0.1:{port}/admin?directConnection=true");
        let unlock = |uri: &str| {
            let _ = std::process::Command::new(client)
                .args(["--quiet", uri, "--eval", "db.fsyncUnlock()"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        };
        // A lock left by an earlier run keeps the server read-only; clear it so
        // the first assertion measures this test's own state.
        for _ in 0..10 {
            if mongodb(client, port) == Answer::Absent {
                break;
            }
            unlock(&uri);
            std::thread::sleep(Duration::from_millis(250));
        }
        assert_eq!(
            mongodb(client, port),
            Answer::Absent,
            "no fsyncLock before the test"
        );

        let mut holder = std::process::Command::new(client)
            .args(["--quiet", &uri, "--eval", "db.fsyncLock(); sleep(60000)"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let started = std::time::Instant::now();
        while started.elapsed() < Duration::from_secs(15) {
            if mongodb(client, port) == Answer::Held {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        assert_eq!(mongodb(client, port), Answer::Held, "fsyncLock is held");
        let _ = holder.kill();
        let _ = holder.wait();
        // The server keeps the lock after the holder exits; only `fsyncUnlock`
        // clears it, and the count may be above one from an earlier run.
        let started = std::time::Instant::now();
        while started.elapsed() < Duration::from_secs(15) && mongodb(client, port) != Answer::Absent
        {
            unlock(&uri);
            std::thread::sleep(Duration::from_millis(250));
        }
        assert_eq!(
            mongodb(client, port),
            Answer::Absent,
            "fsyncLock is released"
        );
    }
}
