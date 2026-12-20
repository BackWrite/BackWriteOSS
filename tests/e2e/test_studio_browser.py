# SPDX-License-Identifier: Apache-2.0
"""Permanent Playwright browser regression tests for Wire & AST Fence and Agents (ComfyUI).

The suite starts its own daemon on a free localhost port with a temporary
BACKWRITE_HOME, creates a seeded SQLite instance, an owner account, and a
fresh browser session per test. Chrome is used when available; otherwise
Playwright's bundled Chromium is used.

Run with:
    bash tests/e2e/run_studio_browser_tests.sh
or:
    BW_BIN=target/debug/bw python3 -m unittest discover -s tests/e2e -p 'test_*.py' -v
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
BW_BIN = Path(os.environ.get("BW_BIN", ROOT / "target" / "debug" / "bw"))
if not BW_BIN.is_absolute():
    BW_BIN = (ROOT / BW_BIN).resolve()
OWNER_USERNAME = "owner"
OWNER_PASSWORD = "OwnerPass123!"
BRANCH_NAME = "agent/demo"

CLIPBOARD_INIT_SCRIPT = """
window.__copied = "";
(function () {
  const nc = navigator.clipboard;
  if (nc) {
    const orig = nc.writeText ? nc.writeText.bind(nc) : null;
    nc.writeText = async (text) => {
      window.__copied = String(text);
      if (orig) { try { await orig(text); } catch (e) {} }
    };
  } else {
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText: async (text) => { window.__copied = String(text); } },
      configurable: true,
    });
  }
})();
"""


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def find_chrome() -> str | None:
    explicit = os.environ.get("CHROME_BIN")
    if explicit:
        return explicit
    for candidate in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser"):
        found = shutil.which(candidate)
        if found:
            return found
    return None


class StudioBrowserE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not BW_BIN.exists():
            raise RuntimeError(f"Missing daemon binary {BW_BIN}; run with BW_E2E_BUILD=1 or build it first")
        cls.home = Path(tempfile.mkdtemp(prefix="bw-e2e-"))
        cls.env = os.environ.copy()
        cls.env["BACKWRITE_HOME"] = str(cls.home)
        cls.daemon = None
        cls.playwright = None
        cls.browser = None
        cls._start_daemon()
        cls.playwright = sync_playwright().start()
        launch_kwargs = {"headless": True, "args": ["--no-sandbox"]}
        chrome = find_chrome()
        if chrome:
            launch_kwargs["executable_path"] = chrome
        cls.browser = cls.playwright.chromium.launch(**launch_kwargs)

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.browser is not None:
            cls.browser.close()
        if cls.playwright is not None:
            cls.playwright.stop()
        if cls.daemon is not None:
            cls.daemon.terminate()
            try:
                cls.daemon.wait(timeout=10)
            except subprocess.TimeoutExpired:
                cls.daemon.kill()
                cls.daemon.wait(timeout=5)
        if os.environ.get("BW_E2E_KEEP") != "1":
            shutil.rmtree(cls.home, ignore_errors=True)

    @classmethod
    def _start_daemon(cls) -> None:
        engine = subprocess.run(
            [str(BW_BIN), "engine", "up", "--name", "app-db", "--engine", "sqlite@3.55"],
            cwd=ROOT,
            env=cls.env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        if engine.returncode != 0:
            raise RuntimeError(f"engine up failed: {engine.stdout}\n{engine.stderr}")
        db_path = cls.home / "instances" / "app-db" / "branches" / "main" / "main.sqlite"
        if not db_path.exists():
            raise RuntimeError(f"SQLite main database was not created at {db_path}")
        conn = sqlite3.connect(db_path)
        try:
            conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, email TEXT)")
            rows = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            if rows == 0:
                conn.executemany(
                    "INSERT INTO users (id, email) VALUES (?, ?)",
                    [(1, "alice@example.com"), (2, "bob@example.com")],
                )
            conn.commit()
        finally:
            conn.close()

        cls.port = free_port()
        cls.base = f"http://127.0.0.1:{cls.port}"
        log_path = cls.home / "daemon-e2e.log"
        cls._log_handle = open(log_path, "w", encoding="utf-8")
        cls.daemon = subprocess.Popen(
            [str(BW_BIN), "daemon", "start", "--port", str(cls.port)],
            cwd=ROOT,
            env=cls.env,
            stdout=cls._log_handle,
            stderr=subprocess.STDOUT,
            text=True,
        )
        deadline = time.time() + 25
        while time.time() < deadline:
            if cls.daemon.poll() is not None:
                log_text = log_path.read_text(encoding="utf-8", errors="replace")[-2000:]
                raise RuntimeError(f"daemon exited early ({cls.daemon.returncode}):\n{log_text}")
            try:
                with urllib.request.urlopen(f"{cls.base}/v1/health", timeout=2) as response:
                    if response.status == 200:
                        break
            except (urllib.error.URLError, TimeoutError):
                time.sleep(0.25)
        else:
            log_text = log_path.read_text(encoding="utf-8", errors="replace")[-2000:]
            raise RuntimeError(f"daemon did not become healthy:\n{log_text}")

        setup = subprocess.run(
            [
                str(BW_BIN),
                "account",
                "setup",
                "--daemon",
                cls.base,
                "--username",
                OWNER_USERNAME,
                "--password",
                OWNER_PASSWORD,
                "--device-name",
                "E2E owner CLI",
            ],
            cwd=ROOT,
            env=cls.env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if setup.returncode != 0:
            log_text = log_path.read_text(encoding="utf-8", errors="replace")[-2000:]
            raise RuntimeError(f"account setup failed: {setup.stdout}\n{setup.stderr}\n{log_text}")

    def new_page(self):
        context = self.browser.new_context(
            viewport={"width": 1440, "height": 1000},
            permissions=["clipboard-read", "clipboard-write"],
        )
        self.addCleanup(context.close)
        context.add_init_script(CLIPBOARD_INIT_SCRIPT)
        page = context.new_page()
        state = {
            "console": [],
            "pageerrors": [],
            "bad_http": [],
            "requests": [],
            "audit_count": 0,
        }

        def on_console(message):
            if message.type in ("error", "warning"):
                state["console"].append(f"{message.type}: {message.text}")

        def on_pageerror(error):
            state["pageerrors"].append(str(error))

        def on_response(response):
            url = response.url.replace(self.base, "")
            if response.status >= 400:
                state["bad_http"].append((response.status, url))
            if response.status == 200 and "/v1/gateway/audit" in url and "limit=500" in url:
                state["audit_count"] += 1

        def on_request(request):
            state["requests"].append((request.method, request.url.replace(self.base, "")))

        page.on("console", on_console)
        page.on("pageerror", on_pageerror)
        page.on("response", on_response)
        page.on("request", on_request)
        return page, state

    def login(self, page) -> None:
        page.goto(self.base + "/studio/wire", wait_until="networkidle", timeout=30000)
        if page.locator(".auth-submit").count() > 0:
            page.fill("#accountUsername", OWNER_USERNAME)
            page.fill("#accountPassword", OWNER_PASSWORD)
            page.click(".auth-submit")
            page.wait_for_selector(".topbar", timeout=20000)
            time.sleep(0.8)

    def ensure_branch(self, page, name: str = BRANCH_NAME, from_branch: str = "main") -> None:
        exists = page.evaluate(
            """async (name) => {
              const response = await fetch('/v1/branches?instance=app-db');
              if (!response.ok) return false;
              const items = await response.json();
              return items.some((item) => item.name === name);
            }""",
            name,
        )
        if exists:
            return
        result = page.evaluate(
            """async ({ name, from }) => {
              const csrf = localStorage.getItem('bw_csrf_token') || '';
              const response = await fetch('/v1/branches', {
                method: 'POST',
                headers: {'content-type': 'application/json', 'X-Backwrite-CSRF': csrf},
                body: JSON.stringify({instance: 'app-db', name, from}),
              });
              return {status: response.status, text: await response.text()};
            }""",
            {"name": name, "from": from_branch},
        )
        self.assertIn(result["status"], (200, 201), result)

    def login_mcp(self, page) -> None:
        self.login(page)
        self.ensure_branch(page)
        page.goto(self.base + "/studio/mcp", wait_until="networkidle", timeout=30000)
        page.wait_for_selector(".comfy-node", timeout=15000)
        page.wait_for_function(
            """() => {
              const detail = document.querySelector('#node-n1 .comfy-node-detail');
              return detail && /Device approved|Live call/.test(detail.textContent || '');
            }""",
            timeout=15000,
        )
        time.sleep(0.5)

    def wait_idle(self, page, timeout: int = 30) -> None:
        time.sleep(0.6)
        page.wait_for_function(
            "() => { const button = document.querySelector('#comfy-queue-open'); return button && !button.disabled; }",
            timeout=timeout * 1000,
        )
        time.sleep(0.5)

    def choose(self, page, selector: str, label: str) -> None:
        page.locator(f"{selector} .bw-select-trigger").click()
        page.locator(f"{selector} .bw-select-option", has_text=label).first.click()
        time.sleep(0.2)

    def select_labels(self, page, selector: str) -> list[str]:
        page.locator(f"{selector} .bw-select-trigger").click()
        labels = [item.inner_text().strip() for item in page.locator(f"{selector} .bw-select-option").all()]
        page.locator(f"{selector} .bw-select-trigger").click()
        return labels

    def open_prompt(self, page, sql: str, role: str = "branch_dev", env: str = "cow_branch",
                    branch: str = BRANCH_NAME, dry: bool = False) -> None:
        page.click("#comfy-queue-open")
        page.wait_for_selector("#comfy-prompt-submit", timeout=8000)
        self.choose(page, "#comfy-prompt-tool", "query_execute")
        self.choose(page, "#comfy-prompt-role", role)
        self.choose(page, "#comfy-prompt-env", env)
        self.choose(page, "#comfy-prompt-branch", branch)
        page.fill("#comfy-prompt-agent", "claude-code")
        page.fill("#comfy-prompt-sql", sql)
        for selector, want in (("#comfy-prompt-dryrun", dry), ("#comfy-prompt-allow-primary", False)):
            box = page.locator(selector)
            if box.is_checked() != want:
                box.click()
                time.sleep(0.15)
        page.click("#comfy-prompt-submit")

    def node_detail(self, page, node_id: str) -> str:
        return page.locator(f"#node-{node_id} .comfy-node-detail").inner_text().strip()

    def dock_text(self, page) -> str:
        return page.locator(".comfy-dock").text_content() or ""

    def first_record(self, page) -> str:
        locator = page.locator(".comfy-run-history").first
        return locator.text_content() if locator.count() else ""

    def goto_queue(self, page) -> None:
        page.click("#comfy-tab-queue")
        time.sleep(0.5)

    def wait_next_audit_poll(self, page, state, timeout: float = 8.0) -> None:
        baseline = state["audit_count"]
        deadline = time.time() + timeout
        while time.time() < deadline:
            if state["audit_count"] > baseline:
                time.sleep(0.2)
                return
            page.wait_for_timeout(100)
        self.fail("No background audit poll was observed")

    def node_geom(self, page, node_id: str) -> dict:
        return page.evaluate(
            """(id) => {
              const el = document.getElementById('node-' + id);
              if (!el) return null;
              return {
                x: parseFloat(el.style.left),
                y: parseFloat(el.style.top),
                w: parseFloat(el.style.width),
                h: parseFloat(el.style.height),
              };
            }""",
            node_id,
        )

    def drag_resize_handle(self, page, node_id: str, direction: str, dx: float, dy: float) -> None:
        handle = page.locator(f"#node-{node_id} .comfy-resize-{direction}")
        self.assertEqual(handle.count(), 1)
        box = handle.bounding_box()
        self.assertIsNotNone(box, f"missing bounding box for {direction} resize handle")
        cx = box["x"] + box["width"] / 2
        cy = box["y"] + box["height"] / 2
        page.mouse.move(cx, cy)
        page.mouse.down()
        page.mouse.move(cx + dx, cy + dy, steps=6)
        page.mouse.up()
        time.sleep(0.35)

    def test_01_wire_ast_fence_env_chips_and_evaluation(self):
        page, state = self.new_page()
        self.login(page)
        page.goto(self.base + "/studio/wire", wait_until="networkidle", timeout=30000)
        page.wait_for_selector(".page", timeout=15000)
        time.sleep(0.6)

        env_field = page.locator(".field", has=page.locator("label", has_text="Environment")).first
        chips = [chip.inner_text().strip() for chip in env_field.locator("button.chip").all()]
        self.assertEqual(chips, ["cow_branch", "reconstruct_masked", "prod"])

        env_field.locator("button.chip", has_text="prod").click()
        time.sleep(0.2)
        self.assertEqual(env_field.locator("button.chip-active").inner_text().strip(), "prod")
        env_field.locator("button.chip", has_text="cow_branch").click()
        time.sleep(0.2)
        self.assertEqual(env_field.locator("button.chip-active").inner_text().strip(), "cow_branch")

        page.locator("button", has_text="Evaluate Against Fence").click()
        page.wait_for_selector(".result-meta", timeout=15000)
        wire_text = page.locator(".page").inner_text()
        self.assertIn("Fence Decision", wire_text)
        outcomes = ("ALLOW", "DENY", "REQUIRE_APPROVAL", "REWRITE", "DRY_RUN", "ALLOW_MASKED")
        self.assertTrue(any(outcome in wire_text for outcome in outcomes), wire_text[:500])
        self.assertIn("Raw decision payload", wire_text)
        self.assertIn('"decision"', wire_text)
        self.assertEqual(state["pageerrors"], [])
        self.assertEqual(state["bad_http"], [])

    def test_02_window_chrome_icons_scope_filters_and_resize_handles(self):
        page, state = self.new_page()
        self.login(page)
        page.goto(self.base + "/studio/databases", wait_until="networkidle", timeout=30000)
        page.wait_for_selector(".page", timeout=15000)
        page.wait_for_selector(".scope-bar-hint", timeout=15000)
        time.sleep(3.0)

        self.assertIn("1 database(s)", page.locator(".scope-bar-hint").inner_text())
        self.assertEqual(page.locator(".scope-bar-title").count(), 0)
        body_text = page.locator("body").inner_text()
        self.assertNotIn("Agents (ComfyUI)", body_text)
        self.assertNotIn("Agents & ComfyUI", body_text)

        controls = page.locator(".window-controls svg")
        self.assertEqual(controls.count(), 3)
        paths = page.locator(".window-controls svg path").evaluate_all(
            "els => els.map(el => ({d: el.getAttribute('d'), fill: el.getAttribute('fill'), stroke: el.getAttribute('stroke')}))"
        )
        self.assertEqual(
            paths,
            [
                {
                    "d": "M9 9H3V7h4V3h2zm0 6H3v2h4v4h2zm12 0h-6v6h2v-4h4zm-6-6h6V7h-4V3h-2z",
                    "fill": "currentColor",
                    "stroke": None,
                },
                {
                    "d": "M7 4H4v3m13-3h3v3M7 20H4v-3m13 3h3v-3",
                    "fill": "none",
                    "stroke": "currentColor",
                },
                {
                    "d": "M19 3H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V5a2 2 0 0 0-2-2m-3.4 14L12 13.4L8.4 17L7 15.6l3.6-3.6L7 8.4L8.4 7l3.6 3.6L15.6 7L17 8.4L13.4 12l3.6 3.6z",
                    "fill": "currentColor",
                    "stroke": None,
                },
            ],
        )
        self.assertEqual(page.locator(".topbar").get_attribute("data-window-drag"), "true")
        self.assertGreaterEqual(page.locator("[data-window-drag]").count(), 1)
        expected_edges = ["n", "s", "e", "w", "ne", "nw", "se", "sw"]
        handle_edges = page.locator(".bw-resize-handle").evaluate_all(
            "els => els.map(el => el.getAttribute('data-bw-resize'))"
        )
        self.assertEqual(handle_edges, expected_edges)
        radius = page.locator(".app-root").evaluate("el => getComputedStyle(el).borderRadius")
        self.assertEqual(radius, "8px")

        page.evaluate("document.documentElement.classList.add('bw-desktop-shell')")
        for edge in expected_edges:
            handle = page.locator(f".bw-resize-{edge}")
            self.assertTrue(handle.is_visible(), f"{edge} handle is not visible in desktop shell")

        self.assertEqual(state["pageerrors"], [])
        self.assertEqual(state["console"], [])
        self.assertEqual(state["bad_http"], [])

    def test_03_window_controls_drive_frameless_bridge(self):
        page, state = self.new_page()
        self.login(page)
        page.wait_for_selector(".topbar", timeout=15000)
        page.evaluate(
            """() => {
              window.__bwCalls = [];
              window.bwDesktopControl = (action) => { window.__bwCalls.push(String(action)); return true; };
            }"""
        )
        page.click("#app-minimize")
        page.click("#app-maximize")
        page.click("#app-close")
        self.assertEqual(page.evaluate("window.__bwCalls"), ["minimize", "maximize", "close"])
        self.assertEqual(state["pageerrors"], [])
        self.assertEqual(state["bad_http"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
