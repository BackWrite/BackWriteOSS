// SPDX-License-Identifier: Apache-2.0

//! Backwrite Studio — native desktop application.
//!
//! One self-contained window: it starts the local `bw` control-plane daemon
//! (hidden), then hosts Backwrite Studio inside an embedded system web view
//! (WebView2 on Windows, WKWebView on macOS, WebKitGTK on Linux). No external
//! browser is ever opened. Closing the window stops the daemon if this app
//! started it.
//!
//! `--self-test[=<result-file>]` opens the real window, waits for Studio to
//! render, writes the verdict to the file and exits `0` (ok), `1`/`2` (failed).

#![cfg_attr(windows, windows_subsystem = "windows")]

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Cursor, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::window::{Icon, ResizeDirection, Window, WindowBuilder};
use wry::{WebContext, WebViewBuilder};

const PORT: u16 = 7432;
const STUDIO_URL: &str = "http://127.0.0.1:7432/studio/overview";
const BRIDGE_JS: &str = include_str!("bridge.js");
const SPLASH_HTML: &str = include_str!("splash.html");
const ICON_PNG: &[u8] = include_bytes!("../assets/icon-192.png");
const PROBE_JS: &str = "(function(){var t=document.body?document.body.innerText.trim():'';return (location.href.indexOf('127.0.0.1')>=0&&t.length>20&&document.documentElement.classList.contains('bw-desktop-shell'))?'ready':'wait';})()";

#[cfg(windows)]
const BW_NAME: &str = "bw.exe";
#[cfg(not(windows))]
const BW_NAME: &str = "bw";

#[cfg(feature = "embed-bw")]
static EMBEDDED_BW: &[u8] = include_bytes!(env!("BW_EMBED_BW"));

enum UserEvent {
    DaemonReady,
    DaemonFailed(String),
    Ipc(String),
    Probe,
    ProbeResult(String),
    SelfTestTimeout,
}

fn home_dir() -> PathBuf {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn app_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(home_dir)
            .join("Backwrite")
    }
    #[cfg(target_os = "macos")]
    {
        home_dir().join("Library/Application Support/Backwrite")
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home_dir().join(".local/share"))
            .join("backwrite")
    }
}

fn daemon_healthy() -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], PORT));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(400)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
    let request = b"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    if stream.write_all(request).is_err() {
        return false;
    }
    let mut buf = [0u8; 16];
    let n = stream.read(&mut buf).unwrap_or(0);
    buf[..n].starts_with(b"HTTP/1.1 200")
}

#[cfg(feature = "embed-bw")]
fn resolve_bw() -> Result<PathBuf, String> {
    let dir = app_data_dir().join("bin");
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let path = dir.join(BW_NAME);
    let current = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    if current != EMBEDDED_BW.len() as u64 {
        let tmp = dir.join(format!("{BW_NAME}.new"));
        fs::write(&tmp, EMBEDDED_BW).map_err(|e| format!("cannot unpack engine: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755));
        }
        if let Err(e) = fs::rename(&tmp, &path) {
            let _ = fs::remove_file(&tmp);
            if !path.is_file() {
                return Err(format!("cannot install engine: {e}"));
            }
        }
    }
    Ok(path)
}

#[cfg(not(feature = "embed-bw"))]
fn resolve_bw() -> Result<PathBuf, String> {
    if let Some(p) = env::var_os("BACKWRITE_BW_BIN").map(PathBuf::from) {
        if p.is_file() {
            return Ok(p);
        }
    }
    let mut candidates = Vec::new();
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join(BW_NAME));
            candidates.push(dir.join("../Resources").join(BW_NAME));
            candidates.push(dir.join("../libexec/backwrite").join(BW_NAME));
        }
    }
    candidates.push(home_dir().join(".local/libexec/backwrite").join(BW_NAME));
    candidates.push(PathBuf::from("/usr/libexec/backwrite").join(BW_NAME));
    candidates.push(home_dir().join(".local/bin").join(BW_NAME));
    candidates
        .into_iter()
        .find(|p| p.is_file())
        .ok_or_else(|| "the `bw` engine binary was not found next to this app".to_string())
}

fn log_path() -> PathBuf {
    home_dir().join(".backwrite").join("desktop.log")
}

fn start_daemon() -> Result<Option<Child>, String> {
    if daemon_healthy() {
        return Ok(None);
    }
    let bw = resolve_bw()?;
    let log = log_path();
    if let Some(parent) = log.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let out = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log)
        .map_err(|e| format!("cannot open {}: {e}", log.display()))?;
    let err = out.try_clone().map_err(|e| e.to_string())?;
    let mut cmd = Command::new(&bw);
    cmd.args(["daemon", "start", "--port", &PORT.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let child = cmd
        .spawn()
        .map_err(|e| format!("cannot start {}: {e}", bw.display()))?;
    for _ in 0..160 {
        if daemon_healthy() {
            return Ok(Some(child));
        }
        thread::sleep(Duration::from_millis(250));
    }
    let mut child = child;
    let _ = child.kill();
    Err(format!(
        "the local engine did not become ready in 40s. See {}",
        log.display()
    ))
}

fn stop_daemon(slot: &Arc<Mutex<Option<Child>>>) {
    if let Ok(mut guard) = slot.lock() {
        if let Some(mut child) = guard.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn load_icon() -> Option<Icon> {
    let mut reader = png::Decoder::new(Cursor::new(ICON_PNG)).read_info().ok()?;
    let mut buf = vec![0; reader.output_buffer_size()];
    let info = reader.next_frame(&mut buf).ok()?;
    if info.color_type != png::ColorType::Rgba || info.bit_depth != png::BitDepth::Eight {
        return None;
    }
    buf.truncate(info.buffer_size());
    Icon::from_rgba(buf, info.width, info.height).ok()
}

fn error_html(message: &str) -> String {
    let safe = message
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    format!(
        "<!doctype html><meta charset=utf-8><body data-window-drag=true style=\"margin:0;height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:12px;background:#0b1220;color:#e2e8f0;font-family:system-ui,sans-serif;padding:0 40px;text-align:center\"><h2 style=\"margin:0\">Backwrite could not start</h2><p style=\"max-width:560px;color:#94a3b8\">{safe}</p><p style=\"color:#64748b;font-size:13px\">Contact support@backwrite.dev if this keeps happening.</p></body>"
    )
}

fn resize_direction(code: &str) -> Option<ResizeDirection> {
    Some(match code {
        "n" => ResizeDirection::North,
        "s" => ResizeDirection::South,
        "e" => ResizeDirection::East,
        "w" => ResizeDirection::West,
        "ne" => ResizeDirection::NorthEast,
        "nw" => ResizeDirection::NorthWest,
        "se" => ResizeDirection::SouthEast,
        "sw" => ResizeDirection::SouthWest,
        _ => return None,
    })
}

#[cfg(windows)]
fn start_native_drag(window: &Window) {
    use tao::platform::windows::WindowExtWindows;
    const WM_NCLBUTTONDOWN: u32 = 0x00A1;
    const HTCAPTION: usize = 2;
    extern "system" {
        fn ReleaseCapture() -> i32;
        fn PostMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> i32;
    }
    let hwnd = window.hwnd();
    // SAFETY: `hwnd` is the live top-level Win32 window owned by `tao`.
    // Releasing WebView2 child capture and posting WM_NCLBUTTONDOWN(HTCAPTION)
    // asynchronously lets the IPC callback return so Windows DWM enters native
    // window drag + Aero Snap immediately.
    unsafe {
        ReleaseCapture();
        PostMessageW(hwnd, WM_NCLBUTTONDOWN, HTCAPTION, 0);
    }
}

#[cfg(not(windows))]
fn start_native_drag(window: &Window) {
    let _ = window.drag_window();
}

fn handle_window_action(window: &Window, action: &str) -> bool {
    match action {
        "close" => return true,
        "minimize" => window.set_minimized(true),
        "maximize" => window.set_maximized(!window.is_maximized()),
        "fullscreen" => {
            let next = if window.fullscreen().is_some() {
                None
            } else {
                Some(tao::window::Fullscreen::Borderless(None))
            };
            window.set_fullscreen(next);
        }
        "drag" => {
            start_native_drag(window);
        }
        other => {
            if let Some(dir) = other.strip_prefix("resize:").and_then(resize_direction) {
                let _ = window.drag_resize_window(dir);
            }
        }
    }
    false
}

fn finish_self_test(result_file: &Option<PathBuf>, code: i32, message: &str) -> ! {
    if let Some(path) = result_file {
        let _ = fs::write(path, format!("{message}\n"));
    }
    std::process::exit(code);
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let self_test = args.iter().any(|a| a.starts_with("--self-test"));
    let result_file: Option<PathBuf> = args
        .iter()
        .find_map(|a| a.strip_prefix("--self-test="))
        .map(PathBuf::from)
        .or_else(|| self_test.then(|| env::temp_dir().join("backwrite-selftest.txt")));

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let mut window_builder = WindowBuilder::new()
        .with_title("Backwrite Studio")
        .with_inner_size(LogicalSize::new(1360.0, 860.0))
        .with_min_inner_size(LogicalSize::new(960.0, 600.0))
        .with_window_icon(load_icon());
    // Windows/Linux: frameless, Studio draws its own controls. macOS keeps the native title bar.
    #[cfg(not(target_os = "macos"))]
    {
        window_builder = window_builder.with_decorations(false);
    }
    let window = match window_builder.build(&event_loop) {
        Ok(w) => w,
        Err(e) => finish_self_test(&result_file, 1, &format!("window creation failed: {e}")),
    };

    let mut context = WebContext::new(Some(app_data_dir().join("webview")));
    let ipc_proxy = proxy.clone();
    let builder = WebViewBuilder::new_with_web_context(&mut context)
        .with_html(SPLASH_HTML)
        .with_initialization_script(BRIDGE_JS)
        .with_ipc_handler(move |request| {
            let _ = ipc_proxy.send_event(UserEvent::Ipc(request.body().to_string()));
        });

    #[cfg(not(target_os = "linux"))]
    let webview = builder.build(&window);
    #[cfg(target_os = "linux")]
    let webview = {
        use tao::platform::unix::WindowExtUnix;
        use wry::WebViewBuilderExtUnix;
        match window.default_vbox() {
            Some(vbox) => builder.build_gtk(vbox),
            None => Err(wry::Error::MessageSender),
        }
    };
    let webview = match webview {
        Ok(v) => v,
        Err(e) => finish_self_test(
            &result_file,
            1,
            &format!("web view creation failed (is WebView2 / WebKitGTK installed?): {e}"),
        ),
    };

    let daemon: Arc<Mutex<Option<Child>>> = Arc::new(Mutex::new(None));
    {
        let slot = daemon.clone();
        let p = proxy.clone();
        thread::spawn(move || match start_daemon() {
            Ok(child) => {
                if let Ok(mut guard) = slot.lock() {
                    *guard = child;
                }
                let _ = p.send_event(UserEvent::DaemonReady);
            }
            Err(e) => {
                let _ = p.send_event(UserEvent::DaemonFailed(e));
            }
        });
    }

    event_loop.run(move |event, _, flow| {
        *flow = ControlFlow::Wait;
        match event {
            Event::UserEvent(UserEvent::DaemonReady) => {
                let _ = webview.load_url(STUDIO_URL);
                if self_test {
                    let p = proxy.clone();
                    thread::spawn(move || {
                        for _ in 0..90 {
                            thread::sleep(Duration::from_secs(1));
                            let _ = p.send_event(UserEvent::Probe);
                        }
                        let _ = p.send_event(UserEvent::SelfTestTimeout);
                    });
                }
            }
            Event::UserEvent(UserEvent::DaemonFailed(message)) => {
                if self_test {
                    stop_daemon(&daemon);
                    finish_self_test(&result_file, 1, &format!("daemon failed: {message}"));
                }
                webview.load_html(&error_html(&message)).ok();
            }
            Event::UserEvent(UserEvent::Ipc(action)) => {
                if handle_window_action(&window, &action) {
                    stop_daemon(&daemon);
                    *flow = ControlFlow::Exit;
                }
            }
            Event::UserEvent(UserEvent::Probe) => {
                let p = proxy.clone();
                let _ = webview.evaluate_script_with_callback(PROBE_JS, move |result| {
                    let _ = p.send_event(UserEvent::ProbeResult(result));
                });
            }
            Event::UserEvent(UserEvent::ProbeResult(result)) => {
                if self_test && result.contains("ready") {
                    stop_daemon(&daemon);
                    finish_self_test(&result_file, 0, "OK: Backwrite Studio rendered inside the native window");
                }
            }
            Event::UserEvent(UserEvent::SelfTestTimeout) => {
                stop_daemon(&daemon);
                finish_self_test(&result_file, 2, "TIMEOUT: Studio did not render within 90s");
            }
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                stop_daemon(&daemon);
                *flow = ControlFlow::Exit;
            }
            _ => {}
        }
    });
}
