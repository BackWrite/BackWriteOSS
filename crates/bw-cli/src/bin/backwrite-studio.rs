// SPDX-License-Identifier: Apache-2.0

//! Native Backwrite Studio desktop launcher executable (`backwrite-studio` / `backwrite-studio.exe`).
//!
//! Ensures the local `bw` control-plane daemon is running on `127.0.0.1:7432`
//! without flashing a console window, then opens Backwrite Studio in an
//! application window.

#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use std::env;
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

const STUDIO_URL: &str = "http://127.0.0.1:7432/studio/overview";

fn daemon_running() -> bool {
    TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], 7432)),
        Duration::from_millis(200),
    )
    .is_ok()
}

fn find_bw_binary() -> PathBuf {
    let exe_name = if cfg!(windows) { "bw.exe" } else { "bw" };
    if let Ok(current) = env::current_exe() {
        if let Some(dir) = current.parent() {
            let sibling = dir.join(exe_name);
            if sibling.is_file() {
                return sibling;
            }
            let mac_res = dir.join("../Resources").join(exe_name);
            if mac_res.is_file() {
                return mac_res;
            }
        }
    }
    PathBuf::from(exe_name)
}

fn start_daemon_background() {
    let bw = find_bw_binary();
    let mut cmd = Command::new(bw);
    cmd.args(["daemon", "start", "--port", "7432"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let _ = cmd.spawn();
    for _ in 0..40 {
        if daemon_running() {
            return;
        }
        thread::sleep(Duration::from_millis(200));
    }
}

fn open_studio_window() {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let app_arg = format!("--app={STUDIO_URL}");
        for browser in ["msedge", "chrome"] {
            if Command::new(browser)
                .arg(&app_arg)
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .is_ok()
            {
                return;
            }
        }
        let _ = Command::new("cmd")
            .args(["/C", "start", "", STUDIO_URL])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(STUDIO_URL).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = Command::new("xdg-open").arg(STUDIO_URL).spawn();
    }
}

fn main() {
    if !daemon_running() {
        start_daemon_background();
    }
    open_studio_window();
}
