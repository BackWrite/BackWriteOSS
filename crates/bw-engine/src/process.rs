// SPDX-License-Identifier: Apache-2.0
//! Persistent daemon identity and PID-reuse-safe termination.
//!
//! Numeric PID files remain compatible with native engine configuration. The
//! private sidecar binds that PID to an OS process incarnation and managed paths.
//! Linux signals use a pinned pidfd, never a second numeric PID lookup.
use crate::drivers::InstancePaths;
use crate::error::{EngineError, EngineResult};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Read, Write},
    path::PathBuf,
};

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Identity {
    schema: u32,
    pid: u32,
    boot_id: String,
    start_ticks: u64,
    data_dir: PathBuf,
    run_dir: PathBuf,
}

fn failure(detail: impl Into<String>) -> EngineError {
    EngineError::ProcessFailure {
        context: "daemon process ownership".into(),
        detail: detail.into(),
    }
}
fn identity_path(paths: &InstancePaths) -> PathBuf {
    paths.pid_file.with_extension("pid.identity.json")
}
fn bounded_read(path: &std::path::Path, maximum: u64) -> EngineResult<Option<Vec<u8>>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(value) => value,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(EngineError::io("inspect daemon ownership record", e)),
    };
    if !metadata.file_type().is_file() {
        return Err(failure(
            "daemon ownership record is not a regular file; retained",
        ));
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|f| f.take(maximum + 1).read_to_end(&mut bytes))
        .map_err(|e| EngineError::io("read daemon ownership record", e))?;
    if bytes.len() as u64 > maximum {
        return Err(failure("daemon ownership record is oversized; retained"));
    }
    Ok(Some(bytes))
}

// Serializes publication and cleanup across independent CLI/daemon processes.
// The lock file is permanent: unlinking it would split contenders across inodes.
struct OwnershipLock {
    _file: fs::File,
}
impl Drop for OwnershipLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            // SAFETY: the guard still owns the descriptor. Explicit unlock ends
            // publication ownership even when a fork/dup inherited that open file
            // description before exec; unowned descriptors cannot prolong it.
            unsafe {
                libc::flock(self._file.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}
fn ownership_lock(paths: &InstancePaths) -> EngineResult<OwnershipLock> {
    #[cfg(unix)]
    {
        use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(paths.run_dir.join("ownership.lock"))
            .map_err(|e| EngineError::io("open daemon ownership lock", e))?;
        // SAFETY: the descriptor is owned and flock changes only its advisory lock.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(EngineError::io(
                "daemon ownership is being updated; retry after the active operation",
                std::io::Error::last_os_error(),
            ));
        }
        Ok(OwnershipLock { _file: file })
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .open(paths.run_dir.join("ownership.lock"))
            .map(|file| OwnershipLock { _file: file })
            .map_err(|e| {
                if e.raw_os_error() == Some(32) {
                    return EngineError::io(
                        "daemon ownership is being updated; retry after the active operation",
                        e,
                    );
                }
                EngineError::io("open daemon ownership lock", e)
            })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = paths;
        Err(failure(
            "safe ownership record locking is unavailable on this platform",
        ))
    }
}
fn atomic_record(
    path: &std::path::Path,
    parent: &std::path::Path,
    bytes: &[u8],
) -> EngineResult<()> {
    let mut file = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| EngineError::io("create daemon ownership record", e))?;
    file.write_all(bytes)
        .and_then(|_| file.as_file().sync_all())
        .map_err(|e| EngineError::io("sync daemon ownership record", e))?;
    file.persist(path)
        .map_err(|e| EngineError::io("publish daemon ownership record", e.error))?;
    #[cfg(unix)]
    fs::File::open(parent)
        .and_then(|f| f.sync_all())
        .map_err(|e| EngineError::io("sync daemon ownership directory", e))?;
    Ok(())
}

fn stored(paths: &InstancePaths) -> EngineResult<Option<Identity>> {
    bounded_read(&identity_path(paths), 8192)?
        .map(|bytes| {
            serde_json::from_slice(&bytes).map_err(|_| {
                failure("invalid daemon ownership record; retained for explicit recovery")
            })
        })
        .transpose()
}
fn native_pid(paths: &InstancePaths) -> EngineResult<Option<u32>> {
    bounded_read(&paths.pid_file, 64)?
        .map(|bytes| {
            let pid = std::str::from_utf8(&bytes)
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .filter(|p| *p > 1 && *p <= i32::MAX as u32)
                .ok_or_else(|| {
                    failure("invalid daemon PID; refusing process or group signaling")
                })?;
            Ok(pid)
        })
        .transpose()
}
impl Identity {
    fn check_paths(&self, paths: &InstancePaths) -> EngineResult<()> {
        if self.schema != 1
            || self.pid <= 1
            || self.pid > i32::MAX as u32
            || self.boot_id.is_empty()
            || self.start_ticks == 0
        {
            return Err(failure("invalid daemon process identity"));
        }
        let data_dir = fs::canonicalize(&paths.main_data_dir)
            .map_err(|e| EngineError::io("resolve managed data directory", e))?;
        let run_dir = fs::canonicalize(&paths.run_dir)
            .map_err(|e| EngineError::io("resolve managed run directory", e))?;
        if self.data_dir != data_dir || self.run_dir != run_dir {
            return Err(failure(
                "daemon ownership belongs to different managed paths; no signal sent",
            ));
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn incarnation(pid: u32) -> EngineResult<Option<(String, u64)>> {
    if pid <= 1 {
        return Err(failure("refusing reserved PID"));
    }
    let stat = match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(value) => value,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(EngineError::io("read daemon process incarnation", e)),
    };
    let fields = stat
        .rsplit_once(')')
        .ok_or_else(|| failure("invalid process stat record"))?
        .1;
    let mut fields = fields.split_whitespace();
    let state = fields
        .next()
        .ok_or_else(|| failure("missing process state"))?;
    // The suffix starts at field 3. starttime is field 22 (index 18 after state).
    let start_ticks = fields
        .nth(18)
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|v| *v > 0)
        .ok_or_else(|| failure("missing process start time"))?;
    if matches!(state, "Z" | "X" | "x") {
        return Ok(None);
    }
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|e| EngineError::io("read boot identity", e))?;
    Ok(Some((boot.trim().to_string(), start_ticks)))
}
#[cfg(target_os = "macos")]
fn incarnation(pid: u32) -> EngineResult<Option<(String, u64)>> {
    if pid <= 1 {
        return Err(failure("refusing reserved PID"));
    }
    // SAFETY: `proc_bsdinfo` is a plain C struct; zero-initialization is valid.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: `info` is a valid buffer of `size` bytes for `PROC_PIDTBSDINFO`.
    let rc = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast(),
            size,
        )
    };
    if rc <= 0 {
        return Ok(None);
    }
    // SZOMB (5) means zombie process — treat as exited.
    if info.pbi_status == 5 {
        return Ok(None);
    }
    let start_ticks = info
        .pbi_start_tvsec
        .saturating_mul(1_000_000)
        .saturating_add(info.pbi_start_tvusec)
        .max(1);

    let mut boot_mib = [libc::CTL_KERN, libc::KERN_BOOTTIME];
    // SAFETY: `timeval` is a plain C struct; zero-initialization is valid.
    let mut boottime: libc::timeval = unsafe { std::mem::zeroed() };
    let mut boot_size = std::mem::size_of::<libc::timeval>();
    // SAFETY: `boot_mib` requests KERN_BOOTTIME into a valid `timeval` struct.
    let brc = unsafe {
        libc::sysctl(
            boot_mib.as_mut_ptr(),
            boot_mib.len() as u32,
            (&mut boottime as *mut libc::timeval).cast(),
            &mut boot_size,
            std::ptr::null_mut(),
            0,
        )
    };
    let boot_id = if brc == 0 {
        format!("darwin-boot-{}.{}", boottime.tv_sec, boottime.tv_usec)
    } else {
        "darwin-boot-0".to_string()
    };
    Ok(Some((boot_id, start_ticks)))
}

#[cfg(windows)]
fn incarnation(pid: u32) -> EngineResult<Option<(String, u64)>> {
    if pid <= 4 {
        return Err(failure("refusing reserved PID"));
    }
    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
        fn GetExitCodeProcess(handle: isize, exit_code: *mut u32) -> i32;
        fn GetProcessTimes(
            handle: isize,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn CloseHandle(handle: isize) -> i32;
    }
    // SAFETY: Win32 handle is validated non-zero and closed before returning.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle == 0 {
            return Ok(None);
        }
        let mut exit_code: u32 = 0;
        let got_code = GetExitCodeProcess(handle, &mut exit_code);
        let mut creation = FileTime::default();
        let mut exit = FileTime::default();
        let mut kernel = FileTime::default();
        let mut user = FileTime::default();
        let got_times = GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user);
        CloseHandle(handle);
        if got_code == 0 || exit_code != STILL_ACTIVE {
            return Ok(None);
        }
        if got_times == 0 {
            return Err(failure("failed to query Windows process creation time"));
        }
        let start_ticks = ((u64::from(creation.high)) << 32) | u64::from(creation.low);
        if start_ticks == 0 {
            return Err(failure("missing Windows process creation timestamp"));
        }
        Ok(Some(("windows-filetime-v1".to_string(), start_ticks)))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn incarnation(_pid: u32) -> EngineResult<Option<(String, u64)>> {
    Err(failure("OS process-incarnation verification is not implemented on this platform; refusing unsafe PID ownership"))
}

/// Records the process incarnation returned by a direct daemon spawn.
/// Native numeric PID files are retained for engine compatibility.
pub(crate) fn register(paths: &InstancePaths, pid: u32) -> EngineResult<()> {
    fs::create_dir_all(&paths.run_dir)
        .map_err(|e| EngineError::io("create daemon run directory", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&paths.run_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| EngineError::io("protect daemon run directory", e))?;
    }
    let _ownership = ownership_lock(paths)?;
    let (boot_id, start_ticks) = incarnation(pid)?
        .ok_or_else(|| failure("daemon exited before ownership could be recorded"))?;
    let identity = Identity {
        schema: 1,
        pid,
        boot_id,
        start_ticks,
        data_dir: fs::canonicalize(&paths.main_data_dir)
            .map_err(|e| EngineError::io("resolve daemon data directory", e))?,
        run_dir: fs::canonicalize(&paths.run_dir)
            .map_err(|e| EngineError::io("resolve daemon run directory", e))?,
    };
    let bytes = serde_json::to_vec(&identity)
        .map_err(|e| EngineError::json("encode process identity", e))?;
    atomic_record(&identity_path(paths), &paths.run_dir, &bytes)?;
    atomic_record(
        &paths.pid_file,
        &paths.run_dir,
        format!("{pid}\n").as_bytes(),
    )?;
    Ok(())
}

/// Persists ownership before releasing the direct (unreaped) child handle.
/// A persistence failure kills and reaps that child, not an arbitrary numeric PID.
pub(crate) async fn record_child(
    paths: &InstancePaths,
    child: &mut tokio::process::Child,
) -> EngineResult<u32> {
    let pid = child
        .id()
        .ok_or_else(|| failure("daemon exited before PID capture"))?;
    if let Err(error) = crate::supervisor::write_pid(paths, pid) {
        child
            .kill()
            .await
            .map_err(|e| EngineError::io("stop unregistered child", e))?;
        return Err(error);
    }
    Ok(pid)
}

/// Returns only a verified live process. Missing, stale, or mismatched identities
/// never authorize a signal. Unverified live legacy PIDs require explicit recovery.
pub fn checked_live_pid(paths: &InstancePaths) -> EngineResult<Option<u32>> {
    let native = native_pid(paths)?;
    let identity = stored(paths)?;
    let pid = match (native, identity.as_ref()) {
        (Some(pid), Some(identity)) if pid != identity.pid => {
            return Err(failure(
                "native PID and process identity disagree; records retained",
            ))
        }
        (Some(pid), _) => pid,
        (None, Some(identity)) => identity.pid,
        (None, None) => return Ok(None),
    };
    let current = incarnation(pid)?;
    let Some((boot, start)) = current else {
        return Ok(None);
    };
    let identity = identity.ok_or_else(|| {
        failure("live legacy PID has no process-incarnation proof; no signal sent")
    })?;
    identity.check_paths(paths)?;
    if identity.boot_id != boot || identity.start_ticks != start {
        return Err(failure(
            "PID was reused or process identity changed; no signal sent",
        ));
    }
    Ok(Some(pid))
}

pub(crate) fn clear_stopped(paths: &InstancePaths) -> EngineResult<()> {
    if !paths.run_dir.exists() {
        return Ok(());
    }
    let _ownership = ownership_lock(paths)?;
    if checked_live_pid(paths)?.is_some() {
        return Err(failure("refusing to clear a live process ownership record"));
    }
    for path in [&paths.pid_file, &identity_path(paths)] {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(EngineError::io("clear stopped daemon identity", e)),
        }
    }
    Ok(())
}

/// Stops a daemon only through a pinned OS process handle, with confirmed exit.
pub(crate) async fn terminate(
    paths: &InstancePaths,
    pid: u32,
    timeout_ms: u64,
    fast_postgres: bool,
) -> EngineResult<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        let identity = stored(paths)?
            .ok_or_else(|| failure("missing daemon ownership proof; no signal sent"))?;
        identity.check_paths(paths)?;
        if identity.pid != pid || native_pid(paths)?.is_some_and(|p| p != pid) {
            return Err(failure(
                "requested PID differs from daemon ownership; no signal sent",
            ));
        }
        // SAFETY: pidfd_open returns a new descriptor or -1; pid > 1 was validated.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
        if raw < 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ESRCH) {
                return Ok(());
            }
            return Err(EngineError::io("pin daemon process (pidfd required)", e));
        }
        // SAFETY: successful pidfd_open transfers ownership of this new descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw as i32) };
        let exited = || -> EngineResult<bool> {
            let mut poll = libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: poll points to one initialized pollfd for the live owned fd.
            let result = unsafe { libc::poll(&mut poll, 1, 0) };
            if result < 0 {
                return Err(EngineError::io(
                    "observe daemon exit",
                    std::io::Error::last_os_error(),
                ));
            }
            if poll.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
                return Err(failure("invalid daemon process handle"));
            }
            Ok(poll.revents & libc::POLLIN != 0)
        };
        if exited()? {
            return Ok(());
        }
        // Revalidate after opening the handle: PID recycling before this open
        // cannot redirect the signal; recycling after this check cannot either.
        if checked_live_pid(paths)? != Some(pid) {
            return Err(failure("daemon identity disappeared before signaling"));
        }
        let send = |signal: i32| -> EngineResult<()> {
            // SAFETY: the owned pidfd pins exactly one process; null siginfo and flags=0 are valid.
            if unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd.as_raw_fd(),
                    signal,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            } < 0
            {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() != Some(libc::ESRCH) {
                    return Err(EngineError::io("signal owned daemon", e));
                }
            }
            Ok(())
        };
        send(if fast_postgres {
            libc::SIGINT
        } else {
            libc::SIGTERM
        })?;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
        while tokio::time::Instant::now() < deadline {
            if exited()? {
                return Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        if !exited()? {
            send(libc::SIGKILL)?;
        }
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if exited()? {
                return Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        Err(failure(
            "daemon exit was not confirmed; ownership records and data retained",
        ))
    }
    #[cfg(target_os = "macos")]
    {
        let identity = stored(paths)?
            .ok_or_else(|| failure("missing daemon ownership proof; no signal sent"))?;
        identity.check_paths(paths)?;
        if identity.pid != pid || native_pid(paths)?.is_some_and(|p| p != pid) {
            return Err(failure(
                "requested PID differs from daemon ownership; no signal sent",
            ));
        }
        if checked_live_pid(paths)? != Some(pid) {
            return Ok(());
        }
        let sig = if fast_postgres {
            libc::SIGINT
        } else {
            libc::SIGTERM
        };
        // SAFETY: `pid` was just verified against its macOS start timestamp + boot epoch.
        if unsafe { libc::kill(pid as libc::pid_t, sig) } != 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ESRCH) {
                return Ok(());
            }
            return Err(EngineError::io("signal owned daemon", e));
        }
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
        while tokio::time::Instant::now() < deadline {
            if checked_live_pid(paths)?.is_none() {
                return Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        if checked_live_pid(paths)? == Some(pid) {
            // SAFETY: incarnation still matches before escalation to SIGKILL.
            let _ = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
        }
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if checked_live_pid(paths)?.is_none() {
                return Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        Err(failure(
            "daemon exit was not confirmed; ownership records and data retained",
        ))
    }
    #[cfg(windows)]
    {
        let _ = fast_postgres;
        #[repr(C)]
        #[derive(Default)]
        struct FileTime {
            low: u32,
            high: u32,
        }
        const PROCESS_TERMINATE: u32 = 0x0001;
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const SYNCHRONIZE: u32 = 0x0010_0000;
        const WAIT_OBJECT_0: u32 = 0;
        extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
            fn GetProcessTimes(
                handle: isize,
                creation: *mut FileTime,
                exit: *mut FileTime,
                kernel: *mut FileTime,
                user: *mut FileTime,
            ) -> i32;
            fn TerminateProcess(handle: isize, exit_code: u32) -> i32;
            fn WaitForSingleObject(handle: isize, millis: u32) -> u32;
            fn CloseHandle(handle: isize) -> i32;
        }
        let identity = stored(paths)?
            .ok_or_else(|| failure("missing daemon ownership proof; no signal sent"))?;
        identity.check_paths(paths)?;
        if identity.pid != pid || native_pid(paths)?.is_some_and(|p| p != pid) {
            return Err(failure(
                "requested PID differs from daemon ownership; no signal sent",
            ));
        }
        // SAFETY: Pin Win32 process HANDLE, verify FILETIME creation ticks, terminate, wait, and close handle.
        unsafe {
            let handle = OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE,
                0,
                pid,
            );
            if handle == 0 {
                return Ok(());
            }
            let mut creation = FileTime::default();
            let mut exit = FileTime::default();
            let mut kernel = FileTime::default();
            let mut user = FileTime::default();
            let ok = GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user);
            let actual_ticks = ((u64::from(creation.high)) << 32) | u64::from(creation.low);
            if ok == 0 || actual_ticks != identity.start_ticks {
                CloseHandle(handle);
                return Ok(());
            }
            let _ = TerminateProcess(handle, 0);
            let wait_ms = u32::try_from(timeout_ms.clamp(250, 30_000)).unwrap_or(5_000);
            let wait_rc = WaitForSingleObject(handle, wait_ms);
            CloseHandle(handle);
            if wait_rc == WAIT_OBJECT_0 {
                Ok(())
            } else {
                Err(failure(
                    "daemon exit was not confirmed; ownership records and data retained",
                ))
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (paths, pid, timeout_ms, fast_postgres);
        Err(failure(
            "safe process-handle termination is unavailable on this platform; no signal sent",
        ))
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn ownership_lock_release_does_not_wait_for_inherited_descriptors() {
        let (_home, paths) = fixture();
        let guard = ownership_lock(&paths).unwrap();
        let inherited = guard._file.try_clone().unwrap();
        drop(guard);
        assert!(ownership_lock(&paths).is_ok());
        drop(inherited);
    }

    use std::time::Duration;
    use tokio::{
        io::AsyncReadExt,
        process::{Child, Command},
    };
    fn fixture() -> (tempfile::TempDir, InstancePaths) {
        let home = tempfile::tempdir().unwrap();
        let paths = InstancePaths::for_instance(home.path(), "owned");
        paths.ensure_dirs().unwrap();
        fs::create_dir_all(&paths.main_data_dir).unwrap();
        (home, paths)
    }
    fn child() -> Child {
        Command::new("/bin/sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap()
    }
    fn alter(paths: &InstancePaths, change: impl FnOnce(&mut Identity)) {
        let mut identity = stored(paths).unwrap().unwrap();
        change(&mut identity);
        fs::write(identity_path(paths), serde_json::to_vec(&identity).unwrap()).unwrap();
    }
    #[tokio::test]
    async fn registered_process_exits_before_stop_returns() {
        let (_home, paths) = fixture();
        let mut child = child();
        let pid = child.id().unwrap();
        crate::supervisor::write_pid(&paths, pid).unwrap();
        assert_eq!(checked_live_pid(&paths).unwrap(), Some(pid));
        terminate(&paths, pid, 200, false).await.unwrap();
        assert!(!child.wait().await.unwrap().success());
        assert_eq!(checked_live_pid(&paths).unwrap(), None);
        crate::supervisor::clear_pid(&paths);
        assert!(!paths.pid_file.exists());
        assert!(!identity_path(&paths).exists());
    }
    #[tokio::test]
    async fn legacy_live_pid_is_retained_and_never_signaled() {
        let (_home, paths) = fixture();
        let mut child = child();
        let pid = child.id().unwrap();
        fs::write(&paths.pid_file, format!("{pid}\n")).unwrap();
        assert!(checked_live_pid(&paths).is_err());
        assert!(terminate(&paths, pid, 1, false).await.is_err());
        assert!(child.try_wait().unwrap().is_none());
        assert!(paths.pid_file.exists());
    }
    #[tokio::test]
    async fn changed_incarnation_or_boot_never_signals_a_live_process() {
        let (_home, paths) = fixture();
        let mut child = child();
        let pid = child.id().unwrap();
        for boot in [false, true] {
            crate::supervisor::write_pid(&paths, pid).unwrap();
            alter(&paths, |identity| {
                if boot {
                    identity.boot_id = "different-boot".into()
                } else {
                    identity.start_ticks += 1
                }
            });
            let before = fs::read(identity_path(&paths)).unwrap();
            assert!(checked_live_pid(&paths).is_err());
            assert!(terminate(&paths, pid, 1, false).await.is_err());
            assert!(child.try_wait().unwrap().is_none());
            assert_eq!(before, fs::read(identity_path(&paths)).unwrap());
        }
    }
    #[tokio::test]
    async fn native_pid_disagreement_and_reserved_pids_do_not_signal() {
        let (_home, paths) = fixture();
        let mut child = child();
        let pid = child.id().unwrap();
        crate::supervisor::write_pid(&paths, pid).unwrap();
        for other in [0, 1, std::process::id(), u32::MAX] {
            fs::write(&paths.pid_file, format!("{other}\n")).unwrap();
            assert!(checked_live_pid(&paths).is_err());
            assert!(terminate(&paths, other, 1, false).await.is_err());
            assert!(child.try_wait().unwrap().is_none());
        }
    }
    #[tokio::test]
    async fn sidecar_is_bound_to_managed_paths_and_survives_missing_native_pid() {
        let (_home, paths) = fixture();
        let (other, other_paths) = fixture();
        let mut child = child();
        let pid = child.id().unwrap();
        crate::supervisor::write_pid(&paths, pid).unwrap();
        fs::copy(identity_path(&paths), identity_path(&other_paths)).unwrap();
        fs::write(&other_paths.pid_file, format!("{pid}\n")).unwrap();
        assert!(checked_live_pid(&other_paths).is_err());
        assert!(terminate(&other_paths, pid, 1, false).await.is_err());
        assert!(child.try_wait().unwrap().is_none());
        drop(other);
        fs::remove_file(&paths.pid_file).unwrap();
        assert_eq!(checked_live_pid(&paths).unwrap(), Some(pid));
        terminate(&paths, pid, 200, false).await.unwrap();
        child.wait().await.unwrap();
    }
    #[tokio::test]
    async fn canceled_stop_retains_ownership_and_retry_confirms_forced_exit() {
        use std::os::unix::process::ExitStatusExt;
        let (_home, paths) = fixture();
        let mut child = Command::new("/bin/sh")
            .args(["-c", "trap '' TERM; printf x; exec sleep 30"])
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut ready = [0];
        child
            .stdout
            .take()
            .unwrap()
            .read_exact(&mut ready)
            .await
            .unwrap();
        let pid = child.id().unwrap();
        crate::supervisor::write_pid(&paths, pid).unwrap();
        let copied = paths.clone();
        let mut stop = tokio::spawn(async move { terminate(&copied, pid, 30_000, false).await });
        assert!(tokio::time::timeout(Duration::from_millis(50), &mut stop)
            .await
            .is_err());
        stop.abort();
        assert!(stop.await.unwrap_err().is_cancelled());
        assert_eq!(checked_live_pid(&paths).unwrap(), Some(pid));
        assert!(paths.pid_file.exists());
        terminate(&paths, pid, 20, false).await.unwrap();
        assert_eq!(child.wait().await.unwrap().signal(), Some(libc::SIGKILL));
    }
    #[test]
    fn malformed_or_oversized_records_fail_closed() {
        let (_home, paths) = fixture();
        fs::write(&paths.pid_file, b"0\n").unwrap();
        assert!(checked_live_pid(&paths).is_err());
        fs::remove_file(&paths.pid_file).unwrap();
        for bytes in [b"not JSON".to_vec(), vec![b'x'; 8193]] {
            fs::write(identity_path(&paths), &bytes).unwrap();
            assert!(checked_live_pid(&paths).is_err());
            assert_eq!(fs::read(identity_path(&paths)).unwrap(), bytes);
        }
    }

    #[tokio::test]
    async fn persistence_failure_stops_the_direct_child() {
        let (_home, paths) = fixture();
        let mut child = child();
        fs::remove_dir_all(&paths.main_data_dir).unwrap();
        assert!(record_child(&paths, &mut child).await.is_err());
        assert!(!child.wait().await.unwrap().success());
        assert!(!paths.pid_file.exists());
    }
    #[tokio::test]
    async fn every_native_driver_uses_owned_stop_and_rejects_legacy_pid() {
        use crate::{catalog::EngineKind, drivers::driver_for};
        for engine in [
            EngineKind::Postgres,
            EngineKind::Mysql,
            EngineKind::Mariadb,
            EngineKind::Valkey,
            EngineKind::Mongodb,
            EngineKind::Clickhouse,
        ] {
            let (_home, paths) = fixture();
            let mut child = child();
            let pid = child.id().unwrap();
            fs::write(&paths.pid_file, format!("{pid}\n")).unwrap();
            let driver = driver_for(engine);
            assert!(
                driver.stop(None, Some(pid), &paths).await.is_err(),
                "{engine}"
            );
            assert!(child.try_wait().unwrap().is_none(), "{engine}");
            record_child(&paths, &mut child).await.unwrap();
            driver.stop(None, Some(pid), &paths).await.unwrap();
            assert!(!child.wait().await.unwrap().success(), "{engine}");
        }
    }
    #[tokio::test]
    async fn postgres_native_pid_file_does_not_authorize_legacy_stop() {
        let (_home, paths) = fixture();
        let mut child = child();
        let pid = child.id().unwrap();
        fs::write(
            paths.main_data_dir.join("postmaster.pid"),
            format!("{pid}\n"),
        )
        .unwrap();
        let driver = crate::drivers::driver_for(crate::catalog::EngineKind::Postgres);
        assert!(driver.stop(None, None, &paths).await.is_err());
        assert!(child.try_wait().unwrap().is_none());
    }

    #[tokio::test]
    async fn ownership_publication_and_cleanup_respect_the_record_lock() {
        let (_home, paths) = fixture();
        let mut child = child();
        let pid = child.id().unwrap();
        crate::supervisor::write_pid(&paths, pid).unwrap();
        let before = fs::read(identity_path(&paths)).unwrap();
        let guard = ownership_lock(&paths).unwrap();
        assert!(register(&paths, pid).is_err());
        assert!(clear_stopped(&paths).is_err());
        assert_eq!(before, fs::read(identity_path(&paths)).unwrap());
        drop(guard);
        assert!(clear_stopped(&paths).is_err());
        assert_eq!(checked_live_pid(&paths).unwrap(), Some(pid));
        terminate(&paths, pid, 200, false).await.unwrap();
        child.wait().await.unwrap();
        clear_stopped(&paths).unwrap();
        assert!(!identity_path(&paths).exists());
    }
    #[tokio::test]
    async fn delayed_cleanup_does_not_erase_a_new_live_registration() {
        let (_home, paths) = fixture();
        let mut old = child();
        let old_pid = old.id().unwrap();
        record_child(&paths, &mut old).await.unwrap();
        terminate(&paths, old_pid, 200, false).await.unwrap();
        old.wait().await.unwrap();
        let mut new = child();
        let new_pid = new.id().unwrap();
        record_child(&paths, &mut new).await.unwrap();
        assert!(clear_stopped(&paths).is_err());
        assert_eq!(checked_live_pid(&paths).unwrap(), Some(new_pid));
        assert!(new.try_wait().unwrap().is_none());
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(identity_path(&paths))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}
