#!/usr/bin/python3
# SPDX-License-Identifier: Apache-2.0
"""Frameless Backwrite Studio desktop shell.

Starts the local Backwrite daemon when needed and opens the Studio in a
WebKitGTK window without native title-bar controls. Resizing is handled
synchronously in GTK from the outer 6px window border (preserving valid
Wayland input serials), and dragging is triggered explicitly from
[data-window-drag] regions in the web UI.
"""
import math
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
import cairo

# Make desktop session variables available even when started from a service.
xdg_runtime = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
os.environ.setdefault("XDG_RUNTIME_DIR", xdg_runtime)
bus = Path(xdg_runtime) / "bus"
if not os.environ.get("DBUS_SESSION_BUS_ADDRESS") and bus.exists():
    os.environ["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={bus}"
if not os.environ.get("WAYLAND_DISPLAY") and (Path(xdg_runtime) / "wayland-1").exists():
    os.environ["WAYLAND_DISPLAY"] = "wayland-1"
if not os.environ.get("DISPLAY"):
    for display in (":0", ":1"):
        if (Path("/tmp/.X11-unix") / f"X{display[1:]}").exists():
            os.environ["DISPLAY"] = display
            break
if not os.environ.get("XAUTHORITY"):
    for candidate in Path(xdg_runtime).glob("xauth_*"):
        if os.access(candidate, os.R_OK):
            os.environ["XAUTHORITY"] = str(candidate)
            break

# Prevent Mesa/EGL/GBM WebKitWebProcess SIGABRT crashes, KWin Wayland IM aborts
# on input focus, and GTK3 Wayland CSD geometry-collapse bugs by using XWayland
# (GDK_BACKEND=x11) whenever DISPLAY is available, simple GTK IM context, and
# WebKit software rendering.
if os.environ.get("DISPLAY"):
    os.environ["GDK_BACKEND"] = "x11"
os.environ["GTK_IM_MODULE"] = "gtk-im-context-simple"
os.environ.setdefault("WEBKIT_DISABLE_DMABUF_RENDERER", "1")
# Keep glibc/GLib memory arenas tight so the desktop shell stays lightweight.
os.environ.setdefault("MALLOC_ARENA_MAX", "2")
os.environ.setdefault("G_SLICE", "always-malloc")

import gi  # noqa: E402

gi.require_version("Gdk", "3.0")
gi.require_version("GdkPixbuf", "2.0")
gi.require_version("Gtk", "3.0")
gi.require_version("WebKit2", "4.1")
from gi.repository import Gdk, GdkPixbuf, GLib, Gtk, WebKit2  # noqa: E402

BORDER_PX = 10
CORNER_PX = 18
RADIUS_PX = 8
CONTROLS_SAFE_W = 148
CONTROLS_SAFE_H = 44

PORT = os.environ.get("BW_PORT", "7432")
URL = os.environ.get("BW_DESKTOP_URL", f"http://127.0.0.1:{PORT}/studio/overview")
BW_HOME = Path(os.environ.get("BACKWRITE_HOME", str(Path.home() / ".backwrite")))
DATA_HOME = Path(os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local" / "share"))) / "backwrite"
PROFILE = Path(os.environ.get("BACKWRITE_WEBKIT_PROFILE", str(DATA_HOME / "webkit-profile")))


def resolve_bw_bin() -> str:
    env_bin = os.environ.get("BACKWRITE_BW_BIN")
    if env_bin and Path(env_bin).is_file():
        return env_bin
    repo_root = Path(__file__).resolve().parent.parent
    for candidate in (
        repo_root / "target" / "release" / "bw",
        repo_root / "target" / "debug" / "bw",
        Path.home() / ".local" / "libexec" / "backwrite" / "bw",
        Path("/usr/libexec/backwrite/bw"),
    ):
        if candidate.is_file():
            return str(candidate)
    return "/usr/libexec/backwrite/bw"


BW_BIN = resolve_bw_bin()


def healthy() -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{PORT}/v1/health", timeout=1) as response:
            return response.status == 200
    except Exception:
        return False


def ensure_daemon() -> bool:
    if healthy():
        return True
    DATA_HOME.mkdir(parents=True, exist_ok=True)
    BW_HOME.mkdir(parents=True, exist_ok=True)
    with open(BW_HOME / "daemon.log", "a", encoding="utf-8") as log:
        subprocess.Popen(
            [BW_BIN, "daemon", "start", "--port", PORT],
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            close_fds=True,
        )
    for _ in range(80):
        if healthy():
            return True
        time.sleep(0.25)
    return False


def fail_dialog(message: str) -> None:
    dialog = Gtk.MessageDialog(
        message_type=Gtk.MessageType.ERROR,
        buttons=Gtk.ButtonsType.CLOSE,
        text="Backwrite could not start",
    )
    dialog.format_secondary_text(message)
    dialog.run()
    dialog.destroy()


def compute_initial_size() -> tuple[int, int]:
    width, height = 1280, 820
    try:
        display = Gdk.Display.get_default()
        monitor = display.get_primary_monitor() if display is not None else None
        if monitor is None and display is not None and display.get_n_monitors() > 0:
            monitor = display.get_monitor(0)
        if monitor is not None:
            work = monitor.get_workarea()
            if work.width > 0 and work.height > 0:
                width = min(1360, max(900, work.width - 80))
                height = min(860, max(600, work.height - 80))
    except Exception:
        pass
    return width, height


def log_event(message: str) -> None:
    try:
        BW_HOME.mkdir(parents=True, exist_ok=True)
        with open(BW_HOME / "studio.log", "a", encoding="utf-8") as fh:
            fh.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {message}\n")
    except Exception:
        pass


class BackwriteWindow(Gtk.Window):
    def __init__(self) -> None:
        super().__init__(title="Backwrite Studio")
        self.set_decorated(False)
        self.set_resizable(True)
        self.set_size_request(900, 600)
        init_w, init_h = compute_initial_size()
        self.set_default_size(init_w, init_h)
        self.set_position(Gtk.WindowPosition.CENTER)

        screen = self.get_screen()
        if screen is not None:
            visual = screen.get_rgba_visual()
            if visual is not None and screen.is_composited():
                self.set_visual(visual)
                self.set_app_paintable(True)
                self.get_style_context().add_class("bw-rounded-window")
                provider = Gtk.CssProvider()
                provider.load_from_data(
                    b"window.bw-rounded-window { background-color: transparent; border-radius: 8px; }"
                )
                Gtk.StyleContext.add_provider_for_screen(
                    screen,
                    provider,
                    Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION,
                )

        self._apply_app_icon()

        self.last_press_time = 0
        self.last_press_pos = (0, 0)
        self.last_press_mono = 0.0
        self._last_edge = None
        self._last_shape = (0, 0, False)
        self.crash_reloads = 0
        log_event(f"startup pid={os.getpid()} backend={os.environ.get('GDK_BACKEND')} im={os.environ.get('GTK_IM_MODULE')} size={init_w}x{init_h}")

        settings = Gtk.Settings.get_default()
        if settings is not None:
            settings.set_property("gtk-application-prefer-dark-theme", False)

        PROFILE.mkdir(parents=True, exist_ok=True)
        data_manager = WebKit2.WebsiteDataManager(
            base_data_directory=str(PROFILE / "data"),
            base_cache_directory=str(PROFILE / "cache"),
        )
        context = WebKit2.WebContext(website_data_manager=data_manager)
        context.set_cache_model(WebKit2.CacheModel.DOCUMENT_VIEWER)
        self.manager = WebKit2.UserContentManager()
        self.manager.register_script_message_handler("backwrite")
        self.manager.connect("script-message-received::backwrite", self._on_message)

        bridge = WebKit2.UserScript.new(
            """
            (function() {
              function markShell() {
                if (document.documentElement) {
                  document.documentElement.classList.add('bw-desktop-shell');
                }
              }
              window.bwDesktopControl = function(action) {
                try {
                  window.webkit.messageHandlers.backwrite.postMessage(String(action));
                  return true;
                } catch (error) {
                  return false;
                }
              };
              // Disable CSS resize overlays so GTK handles border resize synchronously
              // without overlapping close buttons or scrollbars.
              var style = document.createElement('style');
              style.textContent = '.bw-resize-handle { display: none !important; pointer-events: none !important; }';
              (document.head || document.documentElement).appendChild(style);

              function isExcluded(target) {
                return !!(target && target.closest && target.closest('input,textarea,select,.bw-select,[data-no-drag],.window-controls'));
              }
              function isControl(target) {
                return !!(target && target.closest && target.closest('button,input,textarea,select,a,[role="button"],.bw-select,[data-no-drag],.window-controls'));
              }
              var pendingDrag = null;
              var suppressClick = false;
              var suppressTimer = 0;
              window.addEventListener('keydown', function(event) {
                if (event.key === 'F11') window.bwDesktopControl('maximize');
              });
              document.addEventListener('mousedown', function(event) {
                if (event.button !== 0) return;
                var target = event.target;
                if (!target || !target.closest) return;
                var drag = target.closest('[data-window-drag]');
                if (!drag || isExcluded(target)) return;
                if (isControl(target)) {
                  pendingDrag = { x: event.clientX, y: event.clientY, active: false };
                  return;
                }
                pendingDrag = { x: event.clientX, y: event.clientY, active: false, immediate: true };
              }, true);
              document.addEventListener('mousemove', function(event) {
                if (!pendingDrag || pendingDrag.active) return;
                var dx = event.clientX - pendingDrag.x;
                var dy = event.clientY - pendingDrag.y;
                var thresh = pendingDrag.immediate ? 9 : 36;
                if (dx * dx + dy * dy < thresh) return;
                pendingDrag.active = true;
                suppressClick = true;
                if (suppressTimer) clearTimeout(suppressTimer);
                suppressTimer = setTimeout(function() { suppressClick = false; }, 450);
                window.bwDesktopControl('drag');
              }, true);
              document.addEventListener('mouseup', function() { pendingDrag = null; }, true);
              window.addEventListener('blur', function() { pendingDrag = null; });
              document.addEventListener('click', function(event) {
                if (!suppressClick) return;
                suppressClick = false;
                if (suppressTimer) clearTimeout(suppressTimer);
                event.preventDefault();
                event.stopPropagation();
                if (event.stopImmediatePropagation) event.stopImmediatePropagation();
              }, true);
              document.addEventListener('dblclick', function(event) {
                var target = event.target;
                if (!target || !target.closest) return;
                var drag = target.closest('[data-window-drag]');
                if (drag && !isControl(target)) {
                  event.preventDefault();
                  window.bwDesktopControl('maximize');
                }
              }, true);
              markShell();
              document.addEventListener('DOMContentLoaded', markShell);
              window.addEventListener('load', markShell);
            })();
            """,
            WebKit2.UserContentInjectedFrames.TOP_FRAME,
            WebKit2.UserScriptInjectionTime.START,
            None,
            None,
        )
        self.manager.add_script(bridge)

        self.view = WebKit2.WebView(
            web_context=context,
            user_content_manager=self.manager,
        )
        # Keep the WebView surface opaque (#f8fafc) so WebKit2GTK software
        # rendering never crashes on input-caret or move repaints; the outer
        # GtkWindow RGBA visual + CSS border-radius clips the 8px corners.
        self.view.set_background_color(Gdk.RGBA(248.0 / 255.0, 250.0 / 255.0, 252.0 / 255.0, 1.0))
        self.view.add_events(
            Gdk.EventMask.BUTTON_PRESS_MASK
            | Gdk.EventMask.BUTTON_RELEASE_MASK
            | Gdk.EventMask.POINTER_MOTION_MASK
        )
        self.view.connect("button-press-event", self._on_view_button_press)
        self.view.connect("button-release-event", self._on_view_button_release)
        self.view.connect("motion-notify-event", self._on_view_motion)
        self.view.connect("web-process-terminated", self._on_web_process_terminated)
        self.view.connect("load-failed", self._on_load_failed)

        view_settings = self.view.get_settings()
        view_settings.set_enable_javascript(True)
        view_settings.set_enable_webgl(False)
        view_settings.set_hardware_acceleration_policy(WebKit2.HardwareAccelerationPolicy.ON_DEMAND)
        view_settings.set_enable_developer_extras(False)
        view_settings.set_javascript_can_access_clipboard(True)
        view_settings.set_javascript_can_open_windows_automatically(False)
        view_settings.set_enable_site_specific_quirks(False)
        view_settings.set_enable_page_cache(False)
        view_settings.set_enable_smooth_scrolling(False)
        view_settings.set_enable_media_stream(False)
        view_settings.set_enable_webaudio(False)
        view_settings.set_enable_mediasource(False)

        self.view.set_size_request(900, 600)
        self.add(self.view)
        self.connect("delete-event", self._on_delete_event)
        self.connect("size-allocate", self._on_size_allocate)
        self.connect("window-state-event", self._on_window_state)
        self.show_all()
        self.resize(init_w, init_h)
        GLib.idle_add(self._refresh_rounded_shape)
        self.view.load_uri(URL)

    def _refresh_rounded_shape(self) -> bool:
        alloc = self.get_allocation()
        self._apply_rounded_shape(alloc.width, alloc.height)
        return False

    def _on_size_allocate(self, _widget, alloc) -> None:
        self._apply_rounded_shape(alloc.width, alloc.height)

    def _on_window_state(self, _widget, _event) -> bool:
        alloc = self.get_allocation()
        self._apply_rounded_shape(alloc.width, alloc.height)
        return False

    def _apply_rounded_shape(self, w: int, h: int) -> None:
        if w <= 0 or h <= 0:
            return
        maximized = bool(self.is_maximized())
        key = (w, h, maximized)
        if key == self._last_shape:
            return
        gdk_win = self.get_window()
        if gdk_win is None:
            return
        self._last_shape = key
        if maximized:
            gdk_win.shape_combine_region(None, 0, 0)
            return
        r = float(RADIUS_PX)
        surf = cairo.ImageSurface(cairo.FORMAT_A1, w, h)
        ctx = cairo.Context(surf)
        ctx.set_operator(cairo.OPERATOR_SOURCE)
        ctx.set_source_rgba(0, 0, 0, 0)
        ctx.paint()
        ctx.set_source_rgba(1, 1, 1, 1)
        ctx.new_sub_path()
        ctx.arc(w - r, r, r, -math.pi / 2.0, 0.0)
        ctx.arc(w - r, h - r, r, 0.0, math.pi / 2.0)
        ctx.arc(r, h - r, r, math.pi / 2.0, math.pi)
        ctx.arc(r, r, r, math.pi, 1.5 * math.pi)
        ctx.close_path()
        ctx.fill()
        surf.flush()
        region = Gdk.cairo_region_create_from_surface(surf)
        gdk_win.shape_combine_region(region, 0, 0)

    def _apply_app_icon(self) -> None:
        script_dir = Path(__file__).resolve().parent
        candidates = [
            script_dir / "backwrite.svg",
            script_dir.parent / "crates" / "bw-ui" / "favicon_512.png",
            Path.home() / ".local" / "share" / "icons" / "hicolor" / "scalable" / "apps" / "backwrite.svg",
            Path.home() / ".local" / "share" / "icons" / "hicolor" / "512x512" / "apps" / "backwrite.png",
            Path("/usr/share/icons/hicolor/scalable/apps/backwrite.svg"),
        ]
        pixbufs = []
        for candidate in candidates:
            if not candidate.exists():
                continue
            try:
                for size in (256, 128, 64, 48, 32):
                    pixbufs.append(GdkPixbuf.Pixbuf.new_from_file_at_scale(str(candidate), size, size, True))
                break
            except Exception:
                continue
        if pixbufs:
            Gtk.Window.set_default_icon_list(pixbufs)
            self.set_icon_list(pixbufs)
        else:
            Gtk.Window.set_default_icon_name("backwrite")
            self.set_icon_name("backwrite")

    def _detect_resize_edge(self, x: float, y: float) -> Gdk.WindowEdge | None:
        if self.is_maximized():
            return None
        alloc = self.get_allocation()
        w, h = alloc.width, alloc.height
        if w <= 0 or h <= 0:
            return None
        # Never hijack clicks over the top-right window controls (min/max/close).
        if y < CONTROLS_SAFE_H and x > (w - CONTROLS_SAFE_W):
            return None

        left = x < BORDER_PX
        right = x >= (w - BORDER_PX)
        top = y < BORDER_PX
        bottom = y >= (h - BORDER_PX)

        if top and x < CORNER_PX or left and y < CORNER_PX:
            return Gdk.WindowEdge.NORTH_WEST
        if bottom and x < CORNER_PX or left and y >= (h - CORNER_PX):
            return Gdk.WindowEdge.SOUTH_WEST
        if bottom and x >= (w - CORNER_PX) or right and y >= (h - CORNER_PX):
            return Gdk.WindowEdge.SOUTH_EAST
        if top:
            return Gdk.WindowEdge.NORTH
        if bottom:
            return Gdk.WindowEdge.SOUTH
        if left:
            return Gdk.WindowEdge.WEST
        if right:
            return Gdk.WindowEdge.EAST
        return None

    def _on_view_motion(self, widget, event) -> bool:
        edge = self._detect_resize_edge(event.x, event.y)
        if edge == self._last_edge:
            return False
        self._last_edge = edge
        gdk_win = widget.get_window()
        if gdk_win is None:
            return False
        cursor_map = {
            Gdk.WindowEdge.NORTH: "n-resize",
            Gdk.WindowEdge.SOUTH: "s-resize",
            Gdk.WindowEdge.EAST: "e-resize",
            Gdk.WindowEdge.WEST: "w-resize",
            Gdk.WindowEdge.NORTH_WEST: "nw-resize",
            Gdk.WindowEdge.SOUTH_WEST: "sw-resize",
            Gdk.WindowEdge.SOUTH_EAST: "se-resize",
        }
        name = cursor_map.get(edge)
        if name:
            cursor = Gdk.Cursor.new_from_name(widget.get_display(), name)
            gdk_win.set_cursor(cursor)
        else:
            gdk_win.set_cursor(None)
        return False

    def _on_view_button_press(self, _widget, event) -> bool:
        if getattr(event, "button", 0) != 1:
            return False
        self.last_press_time = int(getattr(event, "time", 0) or 0)
        self.last_press_pos = (
            int(getattr(event, "x_root", 0) or 0),
            int(getattr(event, "y_root", 0) or 0),
        )
        self.last_press_mono = time.monotonic()

        edge = self._detect_resize_edge(event.x, event.y)
        if edge is not None:
            self.begin_resize_drag(
                edge,
                int(event.button),
                int(event.x_root),
                int(event.y_root),
                int(event.time),
            )
            return True
        return False

    def _on_view_button_release(self, _widget, _event) -> bool:
        self.last_press_time = 0
        self.last_press_mono = 0.0
        return False

    def _on_delete_event(self, *_args) -> bool:
        log_event("delete-event received; quitting Gtk main loop")
        Gtk.main_quit()
        return False

    def _on_load_failed(self, _view, _event, uri, error) -> bool:
        log_event(f"load-failed uri={uri} error={error}")
        return False

    def _on_web_process_terminated(self, _view, reason) -> None:
        log_event(f"web-process-terminated reason={reason} reload_count={self.crash_reloads}")
        if self.crash_reloads < 3:
            self.crash_reloads += 1
            GLib.timeout_add(300, lambda: (self.view.load_uri(URL), False)[1])
        else:
            fail_dialog(f"Web view stopped unexpectedly ({reason}). Restart Backwrite Studio.")

    def _on_message(self, _manager, result) -> None:
        try:
            action = result.get_js_value().to_string().strip()
        except Exception:
            return
        log_event(f"bridge action={action}")
        if action == "minimize":
            self.iconify()
        elif action == "maximize":
            if self.is_maximized():
                self.unmaximize()
            else:
                self.maximize()
        elif action == "close":
            self.close()
        elif action == "drag":
            if self.last_press_time > 0 and (time.monotonic() - self.last_press_mono) < 1.5:
                x, y = self.last_press_pos
                press_time = self.last_press_time
                self.last_press_time = 0
                self.last_press_mono = 0.0
                self.begin_move_drag(1, x, y, press_time)


def main() -> int:
    GLib.set_prgname("backwrite")
    GLib.set_application_name("Backwrite")
    if not ensure_daemon():
        fail_dialog(f"The local Backwrite service did not answer on port {PORT}.")
        return 1
    Gtk.init([])
    BackwriteWindow()
    Gtk.main()
    return 0


if __name__ == "__main__":
    sys.exit(main())
