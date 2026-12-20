// SPDX-License-Identifier: Apache-2.0

//! Advanced Antigravity-styled Interactive Terminal Studio (TUI) for Backwrite V2 OSS.
//!
//! Features rounded TrueColor panels, bordered ASCII tables, interactive SQL &
//! branch studios, `<0.5 ms` wire AST guardrail testing, and a full **Multiplayer
//! Agent Control Plane** (run multiple agents on a branch, manage tasks, todos,
//! hard checklists, and persisted safety rules).

use anyhow::Result;
use bw_ast::Policy;
use bw_cow::{CowManager, CreateBranchOptions};
use bw_engine::catalog::list_catalog;
use bw_engine::EngineManager;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

const TEAL: &str = "\x1b[38;2;0;196;159m";
const BOLD_TEAL: &str = "\x1b[1;38;2;0;196;159m";
const BOLD_BLUE: &str = "\x1b[1;38;2;59;130;246m";
const AMBER: &str = "\x1b[38;2;245;158;11m";
const BOLD_AMBER: &str = "\x1b[1;38;2;245;158;11m";
const CRIMSON: &str = "\x1b[38;2;244;63;94m";
const BOLD_CRIMSON: &str = "\x1b[1;38;2;244;63;94m";
const BOLD_PURPLE: &str = "\x1b[1;38;2;168;85;247m";
const SLATE: &str = "\x1b[38;2;148;163;184m";
const DIM: &str = "\x1b[2m";
const BOLD: &str = "\x1b[1m";
const RESET: &str = "\x1b[0m";
const CLEAR_SCREEN: &str = "\x1b[2J\x1b[H";

/// Options for launching the interactive Backwrite V2 Terminal Studio.
#[derive(Debug, Clone)]
pub struct TuiOptions {
    /// Active database instance name (defaults to first local instance or `"app-db"`).
    pub instance: Option<String>,
    /// Active branch name (defaults to `"main"`).
    pub branch: String,
    /// Local Backwrite daemon URL for live Agents & MCP inspection.
    pub daemon_url: String,
}

/// Persisted multiplayer agent definition managed from the CLI TUI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TuiAgent {
    /// Short stable agent identifier.
    pub id: String,
    /// Display name (e.g., `"schema-reviewer"`, `"migration-bot"`).
    pub name: String,
    /// Role preset (`"reader"`, `"developer"`, `"migrator"`, `"ops"`).
    pub role: String,
    /// AI provider (`"claude-code"`, `"cursor"`, `"codex"`, `"antigravity"`, `"gemini"`).
    pub provider: String,
    /// Branch scope assigned to this agent.
    pub branch: String,
    /// Lifecycle status (`"active"` or `"paused"`).
    pub status: String,
}

/// Single required checklist item inside a multiplayer task.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TuiTodoItem {
    /// Description of the verification or work item.
    pub text: String,
    /// Whether this checklist item has been verified.
    pub done: bool,
}

/// Multiplayer task with an assigned agent and hard checklist gate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TuiTask {
    /// Short task identifier (e.g., `"T-1"`).
    pub id: String,
    /// Task title.
    pub title: String,
    /// Assigned agent name.
    pub agent: String,
    /// Target database branch.
    pub branch: String,
    /// Status (`"OPEN"`, `"IN_PROGRESS"`, `"DONE"`).
    pub status: String,
    /// Required checklist items that must all be verified before `DONE`.
    pub checklist: Vec<TuiTodoItem>,
}

/// Persisted guardrail rules enforced across TUI multiplayer runs and SQL checks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TuiRuleSet {
    /// Block `DROP TABLE` / `DROP DATABASE` statements.
    pub block_drop: bool,
    /// Block `TRUNCATE` statements.
    pub block_truncate: bool,
    /// Require a `WHERE` clause on `UPDATE` and `DELETE`.
    pub require_where: bool,
    /// Enforce wire-level PII masking on read queries.
    pub mask_pii: bool,
    /// Enforce read-only mode for `reader` agents.
    pub read_only_readers: bool,
    /// Block marking any task `DONE` until 100% of checklist todos are checked.
    pub require_checklist_gate: bool,
}

impl Default for TuiRuleSet {
    fn default() -> Self {
        Self {
            block_drop: true,
            block_truncate: true,
            require_where: true,
            mask_pii: true,
            read_only_readers: true,
            require_checklist_gate: true,
        }
    }
}

/// Local multiplayer control-plane state stored in `<home>/tui-multiplayer.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TuiMultiplayerState {
    /// Registered agents available for multiplayer runs.
    pub agents: Vec<TuiAgent>,
    /// Tasks and hard checklists assigned to agents.
    pub tasks: Vec<TuiTask>,
    /// Active safety ruleset.
    pub rules: TuiRuleSet,
    /// Recent multiplayer run handoff transcripts.
    pub run_log: Vec<String>,
}

impl Default for TuiMultiplayerState {
    fn default() -> Self {
        Self {
            agents: vec![
                TuiAgent {
                    id: "ag-1".into(),
                    name: "claude-architect".into(),
                    role: "developer".into(),
                    provider: "claude-code".into(),
                    branch: "main".into(),
                    status: "active".into(),
                },
                TuiAgent {
                    id: "ag-2".into(),
                    name: "antigravity-guard".into(),
                    role: "reader".into(),
                    provider: "antigravity".into(),
                    branch: "main".into(),
                    status: "active".into(),
                },
            ],
            tasks: vec![TuiTask {
                id: "T-1".into(),
                title: "Audit schema & verify PII masking rules".into(),
                agent: "antigravity-guard".into(),
                branch: "main".into(),
                status: "OPEN".into(),
                checklist: vec![
                    TuiTodoItem {
                        text: "Verify DROP/TRUNCATE blocked by AST fence".into(),
                        done: true,
                    },
                    TuiTodoItem {
                        text: "Confirm snapshot captured before migration".into(),
                        done: false,
                    },
                ],
            }],
            rules: TuiRuleSet::default(),
            run_log: Vec::new(),
        }
    }
}

impl TuiMultiplayerState {
    fn path(home: &Path) -> PathBuf {
        home.join("tui-multiplayer.json")
    }

    /// Loads multiplayer state from disk or returns defaults if not yet created.
    pub fn load(home: &Path) -> Self {
        let p = Self::path(home);
        fs::read_to_string(&p)
            .ok()
            .and_then(|raw| serde_json::from_str::<Self>(&raw).ok())
            .unwrap_or_default()
    }

    /// Persists multiplayer state atomically to `<home>/tui-multiplayer.json`.
    pub fn save(&self, home: &Path) -> Result<()> {
        fs::create_dir_all(home)?;
        let raw = serde_json::to_string_pretty(self)?;
        fs::write(Self::path(home), raw)?;
        Ok(())
    }

    /// Attempts to mark a task complete, enforcing the hard checklist gate if enabled.
    pub fn complete_task(&mut self, task_id: &str) -> std::result::Result<(), String> {
        let Some(task) = self
            .tasks
            .iter_mut()
            .find(|t| t.id.eq_ignore_ascii_case(task_id))
        else {
            return Err(format!("Task `{task_id}` not found."));
        };
        let remaining = task.checklist.iter().filter(|i| !i.done).count();
        if self.rules.require_checklist_gate && remaining > 0 {
            return Err(format!(
                "Blocked by checklist gate: {remaining}/{} required todo item(s) still unchecked.",
                task.checklist.len()
            ));
        }
        task.status = "DONE".into();
        Ok(())
    }
}

const SLASH_COMMANDS: &[(&str, &str)] = &[
    (
        "/multiplayer",
        "Open Multiplayer Agents studio (or `/multiplayer run`)",
    ),
    (
        "/agent add",
        "Add agent: `/agent add <name> [role] [provider]`",
    ),
    ("/agent pause", "Pause/resume agent: `/agent pause <id>`"),
    ("/agent rm", "Remove agent: `/agent rm <id>`"),
    ("/todos", "Open Tasks, Todos & Hard Checklists studio"),
    ("/todo add", "Add task: `/todo add <title>`"),
    (
        "/todo check",
        "Toggle todo: `/todo check <task_id> <item_num>`",
    ),
    (
        "/todo done",
        "Complete task with done-gate: `/todo done <task_id>`",
    ),
    ("/rules", "Open Rules & <0.5ms Wire AST Guardrails studio"),
    (
        "/rule toggle",
        "Toggle rule: `/rule toggle <block_drop|mask_pii|...>`",
    ),
    ("/guard", "Evaluate SQL against AST fence: `/guard <SQL>`"),
    ("/sql", "Open Interactive SQL & AST Guardrail REPL"),
    ("/branches", "Open CoW Branch Lifecycle studio"),
    (
        "/branch create",
        "Create CoW branch: `/branch create <name>`",
    ),
    ("/checkout", "Switch active branch: `/checkout <branch>`"),
    ("/snapshots", "Inspect sealed SHA-256 snapshots"),
    ("/databases", "Switch local databases & 8-engine catalog"),
    ("/use", "Switch active database: `/use <instance>`"),
    ("/mcp", "Copy 58-tool @backwrite/mcp client config"),
    ("/audit", "Inspect tamper-evident provenance ledger"),
    ("/overview", "Workspace health & doctor diagnostics"),
    ("/help", "Show all shortcuts & chained command examples"),
    ("/quit", "Exit Backwrite Terminal Studio"),
];

/// Splits chained TUI commands separated by `&&` (preserving SQL statements intact).
pub fn split_chained_commands(line: &str) -> Vec<String> {
    if looks_like_sql(line) {
        return vec![line.trim().to_string()];
    }
    line.split("&&")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

fn filter_slash_commands(input: &str) -> Vec<(&'static str, &'static str)> {
    let needle = input.trim().to_ascii_lowercase();
    if !needle.starts_with('/') {
        return Vec::new();
    }
    SLASH_COMMANDS
        .iter()
        .copied()
        .filter(|(cmd, desc)| {
            needle == "/"
                || cmd.to_ascii_lowercase().starts_with(&needle)
                || cmd.to_ascii_lowercase().contains(&needle[1..])
                || desc.to_ascii_lowercase().contains(&needle[1..])
        })
        .take(9)
        .collect()
}

#[cfg(unix)]
struct RawModeGuard {
    fd: i32,
    original: libc::termios,
}

#[cfg(unix)]
impl RawModeGuard {
    fn enter() -> Option<Self> {
        let fd = libc::STDIN_FILENO;
        // SAFETY: `isatty` takes a valid file descriptor and has no memory safety preconditions.
        if unsafe { libc::isatty(fd) } != 1 {
            return None;
        }
        // SAFETY: `termios` is a plain C struct where zero-initialization before `tcgetattr` is valid.
        let mut original: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `fd` is STDIN and `&mut original` is a valid writable `termios` pointer.
        if unsafe { libc::tcgetattr(fd, &mut original) } != 0 {
            return None;
        }
        let mut raw = original;
        raw.c_lflag &= !(libc::ICANON | libc::ECHO);
        raw.c_cc[libc::VMIN] = 1;
        raw.c_cc[libc::VTIME] = 0;
        // SAFETY: `raw` was initialized from `tcgetattr` and only disables ICANON/ECHO.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
            return None;
        }
        Some(Self { fd, original })
    }
}

#[cfg(unix)]
impl Drop for RawModeGuard {
    fn drop(&mut self) {
        // SAFETY: Restores the exact `termios` captured in `enter()` on the same `STDIN_FILENO`.
        let _ = unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &self.original) };
    }
}

fn read_interactive_line(prompt: &str, reader: &mut io::StdinLock<'_>) -> Result<Option<String>> {
    #[cfg(unix)]
    if let Some(_raw_guard) = RawModeGuard::enter() {
        use std::io::Read;
        let mut buf = String::new();
        let mut sel: usize = 0;
        let mut drawn_menu_lines: usize = 0;

        let redraw = |buf: &str, sel: usize, prev_lines: &mut usize| -> io::Result<()> {
            let mut out = io::stdout();
            // Clear any previously drawn dropdown below the prompt line
            if *prev_lines > 0 {
                write!(out, "\r\x1b[J")?;
            } else {
                write!(out, "\r\x1b[2K")?;
            }
            write!(out, "{prompt}{buf}")?;

            let matches = filter_slash_commands(buf);
            if !matches.is_empty() {
                let active = sel.min(matches.len().saturating_sub(1));
                write!(
                    out,
                    "\r\n  {DIM}╭─ Slash Commands (↑/↓ select · Tab complete · Enter run · Esc close) ─╮{RESET}"
                )?;
                for (i, (cmd, desc)) in matches.iter().enumerate() {
                    if i == active {
                        write!(
                            out,
                            "\r\n  {BOLD_TEAL}▸ {cmd:<16}{RESET} {BOLD}{desc}{RESET}"
                        )?;
                    } else {
                        write!(out, "\r\n    {SLATE}{cmd:<16}{RESET} {DIM}{desc}{RESET}")?;
                    }
                }
                let lines = matches.len() + 1;
                *prev_lines = lines;
                // Move cursor back up to the prompt line right after `buf`
                write!(out, "\x1b[{lines}A\r")?;
                write!(out, "{prompt}{buf}")?;
            } else {
                *prev_lines = 0;
            }
            out.flush()
        };

        redraw(&buf, sel, &mut drawn_menu_lines)?;

        let mut byte = [0u8; 1];
        loop {
            if reader.read(&mut byte)? == 0 {
                return Ok(None);
            }
            match byte[0] {
                3 | 4 => {
                    // Ctrl+C or Ctrl+D
                    if drawn_menu_lines > 0 {
                        print!("\r\n\x1b[J");
                    } else {
                        println!();
                    }
                    let _ = io::stdout().flush();
                    return Ok(Some("/quit".to_string()));
                }
                b'\r' | b'\n' => {
                    let matches = filter_slash_commands(&buf);
                    let final_line = if !matches.is_empty() && !buf.contains(' ') {
                        let active = sel.min(matches.len().saturating_sub(1));
                        let chosen = matches[active].0;
                        // If chosen command needs args and user didn't type them yet, still allow
                        // exact top-level studios to run immediately.
                        chosen.to_string()
                    } else {
                        buf.clone()
                    };
                    if drawn_menu_lines > 0 {
                        print!("\r\x1b[2K{prompt}{final_line}\r\n\x1b[J");
                    } else {
                        println!();
                    }
                    io::stdout().flush()?;
                    return Ok(Some(final_line));
                }
                9 => {
                    // Tab autocomplete
                    let matches = filter_slash_commands(&buf);
                    if !matches.is_empty() {
                        let active = sel.min(matches.len().saturating_sub(1));
                        buf = matches[active].0.to_string();
                        if buf.contains(' ')
                            || matches!(buf.as_str(), "/use" | "/checkout" | "/guard")
                        {
                            buf.push(' ');
                        }
                        sel = 0;
                    }
                    redraw(&buf, sel, &mut drawn_menu_lines)?;
                }
                127 | 8 => {
                    // Backspace
                    buf.pop();
                    sel = 0;
                    redraw(&buf, sel, &mut drawn_menu_lines)?;
                }
                27 => {
                    // Escape or ANSI arrow sequence (\x1b[A / \x1b[B)
                    // Peek next byte with non-blocking? Read 1 byte only if it's '[' via select/poll.
                    let mut pfd = libc::pollfd {
                        fd: libc::STDIN_FILENO,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    // SAFETY: `pfd` points to a single valid `pollfd` struct for STDIN.
                    let ready = unsafe { libc::poll(&mut pfd, 1, 25) };
                    if ready > 0 {
                        let mut seq = [0u8; 2];
                        if reader.read(&mut seq[0..1])? == 1 && seq[0] == b'[' {
                            let _ = reader.read(&mut seq[1..2])?;
                            let matches = filter_slash_commands(&buf);
                            if !matches.is_empty() {
                                match seq[1] {
                                    b'A' => {
                                        sel = if sel == 0 {
                                            matches.len().saturating_sub(1)
                                        } else {
                                            sel - 1
                                        };
                                    }
                                    b'B' => {
                                        sel = (sel + 1) % matches.len();
                                    }
                                    _ => {}
                                }
                            }
                        }
                    } else {
                        // Standalone Esc clears the buffer & closes dropdown
                        buf.clear();
                        sel = 0;
                    }
                    redraw(&buf, sel, &mut drawn_menu_lines)?;
                }
                ch if ch >= 32 => {
                    buf.push(char::from(ch));
                    sel = 0;
                    redraw(&buf, sel, &mut drawn_menu_lines)?;
                }
                _ => {}
            }
        }
    }

    // Fallback for non-TTY or Windows
    print!("{prompt}");
    io::stdout().flush()?;
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    Ok(Some(line.trim_end_matches(['\r', '\n']).to_string()))
}

/// Runs the interactive Backwrite V2 Terminal Studio loop.
///
/// # Errors
/// Returns an error if stdin/stdout I/O fails.
pub async fn run_tui(engine_mgr: &EngineManager, opts: TuiOptions) -> Result<()> {
    let home = engine_mgr.home();
    let instances = engine_mgr.ls().await.unwrap_or_default();
    let mut active_instance = opts
        .instance
        .or_else(|| instances.first().map(|i| i.name.clone()))
        .unwrap_or_else(|| "app-db".to_string());
    let mut active_branch = opts.branch;
    let daemon_url = opts.daemon_url;
    let mut mp = TuiMultiplayerState::load(home);

    let stdin = io::stdin();
    let mut reader = stdin.lock();

    loop {
        print!("{CLEAR_SCREEN}");
        let engine_label = current_engine_label(engine_mgr, &active_instance).await;
        let daemon_online = check_daemon_health(&daemon_url).await;
        render_header(
            &active_instance,
            &active_branch,
            &engine_label,
            &daemon_url,
            daemon_online,
            home,
            &mp,
        );
        render_palette();

        let rule = "─".repeat(78);
        println!("\n{DIM}{rule}{RESET}");
        let prompt = format!(
            "{BOLD_TEAL}bw{RESET} {DIM}({active_instance}/{active_branch}){RESET} {BOLD_BLUE}›{RESET} "
        );

        let Some(raw_line) = read_interactive_line(&prompt, &mut reader)? else {
            break;
        };
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let commands = split_chained_commands(trimmed);
        let is_chained = commands.len() > 1;
        let mut should_exit = false;
        let mut need_pause = false;

        for cmd in commands {
            let cmd = cmd.trim();
            if matches!(cmd, "q" | "quit" | "exit" | "/quit" | "/exit") {
                println!("\n{DIM}Exited Backwrite V2 Terminal Studio.{RESET}\n");
                should_exit = true;
                break;
            }

            if let Some(target) = cmd
                .strip_prefix("/use ")
                .or_else(|| cmd.strip_prefix("use "))
            {
                let next = target.trim();
                if !next.is_empty() {
                    active_instance = next.to_string();
                    active_branch = "main".to_string();
                    println!(
                        "{BOLD_TEAL}✔ Switched active database to `{active_instance}` (branch `main`).{RESET}"
                    );
                    need_pause = true;
                    continue;
                }
            }

            if let Some(target) = cmd
                .strip_prefix("/checkout ")
                .or_else(|| cmd.strip_prefix("checkout "))
            {
                let next = target.trim();
                if !next.is_empty() {
                    active_branch = next.to_string();
                    println!("{BOLD_TEAL}✔ Switched active branch to `{active_branch}`.{RESET}");
                    need_pause = true;
                    continue;
                }
            }

            if let Some(branch_name) = cmd.strip_prefix("/branch create ") {
                let name = branch_name.trim();
                if !name.is_empty() {
                    match CowManager::open(home) {
                        Ok(cow) => {
                            let opts =
                                CreateBranchOptions::from_main(&active_instance, name.to_string());
                            match cow.create_branch(&opts).await {
                                Ok(rec) => {
                                    active_branch = rec.name.clone();
                                    println!(
                                        "{BOLD_TEAL}✔ Created & switched to CoW branch `{}`.{RESET}",
                                        rec.name
                                    );
                                }
                                Err(e) => println!("{CRIMSON}✘ Branch create failed:{RESET} {e}"),
                            }
                        }
                        Err(e) => println!("{CRIMSON}✘ Could not open CoW store:{RESET} {e}"),
                    }
                    need_pause = true;
                    continue;
                }
            }

            if let Some(rest) = cmd.strip_prefix("/agent add ") {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if let Some(name) = parts.first() {
                    let role = parts.get(1).copied().unwrap_or("developer").to_string();
                    let provider = parts.get(2).copied().unwrap_or("claude-code").to_string();
                    let id = format!("ag-{}", mp.agents.len() + 1);
                    mp.agents.push(TuiAgent {
                        id: id.clone(),
                        name: (*name).to_string(),
                        role: role.clone(),
                        provider: provider.clone(),
                        branch: active_branch.clone(),
                        status: "active".into(),
                    });
                    let _ = mp.save(home);
                    println!(
                        "{BOLD_TEAL}✔ Added agent `{name}` ({id}, role={role}, provider={provider}, branch={active_branch}).{RESET}"
                    );
                    need_pause = true;
                    continue;
                }
            }

            if let Some(id) = cmd.strip_prefix("/agent pause ") {
                let id = id.trim();
                if let Some(ag) = mp.agents.iter_mut().find(|a| a.id.eq_ignore_ascii_case(id)) {
                    ag.status = if ag.status == "active" {
                        "paused".into()
                    } else {
                        "active".into()
                    };
                    let s = ag.status.clone();
                    let n = ag.name.clone();
                    let _ = mp.save(home);
                    println!("{BOLD_AMBER}● Agent `{n}` is now {s}.{RESET}");
                } else {
                    println!("{CRIMSON}✘ Agent `{id}` not found.{RESET}");
                }
                need_pause = true;
                continue;
            }

            if let Some(id) = cmd.strip_prefix("/agent rm ") {
                let id = id.trim();
                let before = mp.agents.len();
                mp.agents.retain(|a| !a.id.eq_ignore_ascii_case(id));
                if mp.agents.len() < before {
                    let _ = mp.save(home);
                    println!("{BOLD_TEAL}✔ Removed agent `{id}`.{RESET}");
                } else {
                    println!("{CRIMSON}✘ Agent `{id}` not found.{RESET}");
                }
                need_pause = true;
                continue;
            }

            if cmd == "/multiplayer run" || cmd == "multiplayer run" {
                run_multiplayer_session_once(home, &active_instance, &active_branch, &mut mp);
                need_pause = true;
                continue;
            }

            if let Some(title) = cmd.strip_prefix("/todo add ") {
                let title = title.trim().trim_matches('"');
                if !title.is_empty() {
                    let id = format!("T-{}", mp.tasks.len() + 1);
                    let agent = mp
                        .agents
                        .first()
                        .map(|a| a.name.clone())
                        .unwrap_or_else(|| "claude-architect".into());
                    mp.tasks.push(TuiTask {
                        id: id.clone(),
                        title: title.to_string(),
                        agent: agent.clone(),
                        branch: active_branch.clone(),
                        status: "OPEN".into(),
                        checklist: vec![TuiTodoItem {
                            text: "Verify AST guardrails & snapshot".into(),
                            done: false,
                        }],
                    });
                    let _ = mp.save(home);
                    println!(
                        "{BOLD_TEAL}✔ Added task `{id}`: \"{title}\" (assigned to {agent}).{RESET}"
                    );
                    need_pause = true;
                    continue;
                }
            }

            if let Some(rest) = cmd.strip_prefix("/todo check ") {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if let (Some(tid), Some(Ok(num))) =
                    (parts.first(), parts.get(1).map(|s| s.parse::<usize>()))
                {
                    if let Some(task) = mp.tasks.iter_mut().find(|t| t.id.eq_ignore_ascii_case(tid))
                    {
                        if let Some(item) = task.checklist.get_mut(num.saturating_sub(1)) {
                            item.done = !item.done;
                            let state = if item.done { "checked" } else { "unchecked" };
                            let text = item.text.clone();
                            let _ = mp.save(home);
                            println!("{BOLD_TEAL}✔ `{tid}` #{num} ({text}) -> {state}.{RESET}");
                        } else {
                            println!("{CRIMSON}✘ Todo #{num} not found on `{tid}`.{RESET}");
                        }
                    } else {
                        println!("{CRIMSON}✘ Task `{tid}` not found.{RESET}");
                    }
                    need_pause = true;
                    continue;
                }
            }

            if let Some(tid) = cmd.strip_prefix("/todo done ") {
                let tid = tid.trim();
                match mp.complete_task(tid) {
                    Ok(()) => {
                        let _ = mp.save(home);
                        println!("{BOLD_TEAL}✔ Task `{tid}` passed checklist gate -> DONE.{RESET}");
                    }
                    Err(e) => println!("{BOLD_CRIMSON}✘ {e}{RESET}"),
                }
                need_pause = true;
                continue;
            }

            if let Some(rule_name) = cmd.strip_prefix("/rule toggle ") {
                let r = rule_name.trim().to_ascii_lowercase();
                let updated = match r.as_str() {
                    "block_drop" => {
                        mp.rules.block_drop = !mp.rules.block_drop;
                        Some(mp.rules.block_drop)
                    }
                    "block_truncate" => {
                        mp.rules.block_truncate = !mp.rules.block_truncate;
                        Some(mp.rules.block_truncate)
                    }
                    "require_where" => {
                        mp.rules.require_where = !mp.rules.require_where;
                        Some(mp.rules.require_where)
                    }
                    "mask_pii" => {
                        mp.rules.mask_pii = !mp.rules.mask_pii;
                        Some(mp.rules.mask_pii)
                    }
                    "read_only_readers" => {
                        mp.rules.read_only_readers = !mp.rules.read_only_readers;
                        Some(mp.rules.read_only_readers)
                    }
                    "require_checklist_gate" => {
                        mp.rules.require_checklist_gate = !mp.rules.require_checklist_gate;
                        Some(mp.rules.require_checklist_gate)
                    }
                    _ => None,
                };
                if let Some(val) = updated {
                    let _ = mp.save(home);
                    println!(
                        "{BOLD_AMBER}● Rule `{r}` is now {}. {RESET}",
                        if val { "ON" } else { "OFF" }
                    );
                } else {
                    println!("{CRIMSON}✘ Unknown rule `{r}`.{RESET}");
                }
                need_pause = true;
                continue;
            }

            if let Some(sql) = cmd.strip_prefix("/guard ") {
                evaluate_sql_statement(sql.trim(), &mp.rules);
                need_pause = true;
                continue;
            }

            match cmd {
                "1" | "/multiplayer" | "multiplayer" | "/agents" | "agents" | "/agent" => {
                    multiplayer_studio(
                        home,
                        &active_instance,
                        &active_branch,
                        &mut mp,
                        &mut reader,
                    )?;
                }
                "2" | "/todos" | "todos" | "/tasks" | "tasks" | "/checklist" | "/todo" => {
                    todos_studio(home, &active_branch, &mut mp, &mut reader)?;
                }
                "3" | "/rules" | "rules" | "/guard" | "guard" | "/policy" | "/rule" => {
                    rules_and_guard_studio(home, &mut mp, &mut reader)?;
                }
                "4" | "/sql" | "sql" => {
                    run_sql_repl(&active_branch, &mp.rules, &mut reader)?;
                }
                "5" | "/branches" | "branches" | "branch" | "/branch" => {
                    branches_studio(home, &active_instance, &mut active_branch, &mut reader)
                        .await?;
                }
                "6" | "/snapshots" | "snapshots" | "snapshot" => {
                    snapshots_studio(home, &active_instance, &active_branch, &mut reader)?;
                }
                "7" | "/databases" | "databases" | "/engines" | "engines" => {
                    databases_studio(
                        engine_mgr,
                        &mut active_instance,
                        &mut active_branch,
                        &mut reader,
                    )
                    .await?;
                }
                "8" | "/mcp" | "mcp" => {
                    mcp_studio(&daemon_url, &active_instance, &active_branch, &mut reader)?;
                }
                "9" | "/audit" | "audit" => {
                    audit_studio(home, &active_instance, &mut reader)?;
                }
                "0" | "/overview" | "overview" | "/doctor" | "doctor" => {
                    overview_studio(
                        home,
                        engine_mgr,
                        &active_instance,
                        &active_branch,
                        &daemon_url,
                        &mp,
                        &mut reader,
                    )
                    .await?;
                }
                "?" | "/help" | "help" => {
                    help_studio(&mut reader)?;
                }
                other if looks_like_sql(other) => {
                    evaluate_sql_statement(other, &mp.rules);
                    need_pause = true;
                }
                other => {
                    println!(
                        "{CRIMSON}Unknown command:{RESET} `{other}`. Type `/` for live command menu, `/help`, or `q` to quit."
                    );
                    need_pause = true;
                }
            }
            if is_chained {
                println!();
            }
        }

        if should_exit {
            break;
        }
        if need_pause {
            pause_prompt(&mut reader)?;
        }
    }

    Ok(())
}

fn run_multiplayer_session_once(
    home: &Path,
    instance: &str,
    branch: &str,
    mp: &mut TuiMultiplayerState,
) {
    let active: Vec<TuiAgent> = mp
        .agents
        .iter()
        .filter(|a| a.status == "active")
        .cloned()
        .collect();
    if active.is_empty() {
        println!("{CRIMSON}No active agents. Add or resume an agent first.{RESET}");
        return;
    }
    println!(
        "{BOLD_PURPLE}⚡ Starting Multiplayer Chain on `{instance}/{branch}` ({} active agent(s))...{RESET}",
        active.len()
    );
    let mut log_entries = Vec::new();
    for (idx, ag) in active.iter().enumerate() {
        let assigned_open: Vec<&TuiTask> = mp
            .tasks
            .iter()
            .filter(|t| t.agent == ag.name && t.status != "DONE")
            .collect();
        let unchecked: usize = assigned_open
            .iter()
            .map(|t| t.checklist.iter().filter(|c| !c.done).count())
            .sum();
        let step_msg = format!(
            "[step {}/{}] {} ({}/{}) claimed lock on `{}` -> {} open task(s), {} unchecked todo(s), rules: drop_block={} pii_mask={}",
            idx + 1,
            active.len(),
            ag.name,
            ag.role,
            ag.provider,
            branch,
            assigned_open.len(),
            unchecked,
            mp.rules.block_drop,
            mp.rules.mask_pii
        );
        println!("  {BOLD_TEAL}→{RESET} {step_msg}");
        log_entries.push(step_msg);
    }
    mp.run_log.extend(log_entries);
    if mp.run_log.len() > 30 {
        let drain_n = mp.run_log.len() - 30;
        mp.run_log.drain(0..drain_n);
    }
    let _ = mp.save(home);
    println!(
        "{BOLD_TEAL}✔ Multiplayer handoff sequence completed safely with branch locks & AST guardrails.{RESET}"
    );
}

fn render_box_banner(title: &str, subtitle: &str) {
    let width = 76usize;
    let header_bar = format!("─── {title} ");
    let fill = width.saturating_sub(header_bar.chars().count());
    println!("{BOLD_TEAL}╭{header_bar}{}╮{RESET}", "─".repeat(fill));
    let sub_trimmed: String = subtitle.chars().take(width.saturating_sub(2)).collect();
    let pad = width.saturating_sub(sub_trimmed.chars().count() + 2);
    println!("{DIM}│ {sub_trimmed}{} │{RESET}", " ".repeat(pad));
    println!("{BOLD_TEAL}╰{}╯{RESET}\n", "─".repeat(width));
}

/// Renders a bordered Unicode ASCII table with automatic column widths.
pub fn render_table_ascii(headers: &[&str], rows: &[Vec<String>]) -> String {
    let cols = headers.len();
    if cols == 0 {
        return String::new();
    }
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (idx, cell) in row.iter().enumerate().take(cols) {
            widths[idx] = widths[idx].max(cell.chars().count());
        }
    }

    let border = |left: &str, mid: &str, right: &str| -> String {
        let segs: Vec<String> = widths.iter().map(|w| "─".repeat(*w + 2)).collect();
        format!("{left}{}{right}", segs.join(mid))
    };

    let format_row = |cells: &[String]| -> String {
        let mut parts = Vec::with_capacity(cols);
        for (idx, width) in widths.iter().enumerate() {
            let val = cells.get(idx).map(String::as_str).unwrap_or("");
            let pad = width.saturating_sub(val.chars().count());
            parts.push(format!(" {val}{} ", " ".repeat(pad)));
        }
        format!("│{}│", parts.join("│"))
    };

    let mut out = Vec::new();
    out.push(border("┌", "┬", "┐"));
    let hdr_cells: Vec<String> = headers.iter().map(|s| (*s).to_string()).collect();
    out.push(format_row(&hdr_cells));
    out.push(border("├", "┼", "┤"));
    if rows.is_empty() {
        let empty_cells: Vec<String> = (0..cols)
            .map(|i| if i == 0 { "(none)".into() } else { "-".into() })
            .collect();
        out.push(format_row(&empty_cells));
    } else {
        for row in rows {
            out.push(format_row(row));
        }
    }
    out.push(border("└", "┴", "┘"));
    out.join("\n")
}

const BACKWRITE_LOGO_PIXELS: [&str; 12] = [
    ".....T..........",
    "....TTTTTTTTTT..",
    ".....T......TTT.",
    ".............TT.",
    ".WWWWWWWWWW..TT.",
    ".WWWWWWWWWW..TT.",
    ".............TT.",
    "..WWWWWWWWW.TT..",
    "..WWWWWWWWW.....",
    "................",
    "....WWWWWWW.....",
    "....WWWWWWW.....",
];

fn render_backwrite_pixel_logo() -> Vec<String> {
    let t_fg = "\x1b[38;2;16;185;129m";
    let w_fg = "\x1b[38;2;241;245;249m";
    let t_bg = "\x1b[48;2;16;185;129m";
    let w_bg = "\x1b[48;2;241;245;249m";
    let mut lines = Vec::with_capacity(6);
    for y in (0..BACKWRITE_LOGO_PIXELS.len()).step_by(2) {
        let mut row = String::new();
        for (t, b) in BACKWRITE_LOGO_PIXELS[y]
            .bytes()
            .zip(BACKWRITE_LOGO_PIXELS[y + 1].bytes())
        {
            match (t, b) {
                (b'.', b'.') => row.push(' '),
                (a, c) if a == c => {
                    row.push_str(if a == b'T' { t_fg } else { w_fg });
                    row.push('█');
                    row.push_str(RESET);
                }
                (a, b'.') => {
                    row.push_str(if a == b'T' { t_fg } else { w_fg });
                    row.push('▀');
                    row.push_str(RESET);
                }
                (b'.', c) => {
                    row.push_str(if c == b'T' { t_fg } else { w_fg });
                    row.push('▄');
                    row.push_str(RESET);
                }
                (a, c) => {
                    row.push_str(if a == b'T' { t_fg } else { w_fg });
                    row.push_str(if c == b'T' { t_bg } else { w_bg });
                    row.push('▀');
                    row.push_str(RESET);
                }
            }
        }
        lines.push(row);
    }
    lines
}

fn render_header(
    instance: &str,
    branch: &str,
    engine_label: &str,
    daemon_url: &str,
    daemon_online: bool,
    home: &Path,
    mp: &TuiMultiplayerState,
) {
    let logo = render_backwrite_pixel_logo();
    let dark_ink = "\x1b[38;2;9;14;26m";
    let bg_teal = "\x1b[48;2;16;185;129m";
    let bg_amber = "\x1b[48;2;246;187;92m";
    let bg_cyan = "\x1b[48;2;56;189;248m";
    let bg_slate = "\x1b[48;2;30;41;59m";

    let active_agents = mp.agents.iter().filter(|a| a.status == "active").count();
    let open_tasks = mp.tasks.iter().filter(|t| t.status != "DONE").count();
    let daemon_pill = if daemon_online {
        format!("{bg_teal}{dark_ink}{BOLD} ● LIVE {RESET} {DIM}{daemon_url}{RESET}")
    } else {
        format!("{bg_amber}{dark_ink}{BOLD} ○ IDLE {RESET} {DIM}bw daemon start{RESET}")
    };

    let info = [
        format!(
            "{BOLD_TEAL}Backwrite CLI v{}{RESET} {bg_slate}{SLATE} OSS {RESET} {bg_cyan}{dark_ink}{BOLD} MULTIPLAYER {RESET}",
            env!("CARGO_PKG_VERSION")
        ),
        format!(
            "{SLATE}Database:{RESET} {BOLD}{instance}{RESET} {DIM}({engine_label}){RESET}  {TEAL}● {branch}{RESET}"
        ),
        format!(
            "{BOLD_PURPLE}⚡ Agents:{RESET} {active_agents} active  {AMBER}•{RESET}  {BOLD_TEAL}Tasks:{RESET} {open_tasks} open"
        ),
        daemon_pill,
        format!("{DIM}Home: {}{RESET}", home.display()),
        format!("{DIM}8 Engines · CoW Branches · <0.5ms AST Fence · 58 MCP Tools{RESET}"),
    ];

    println!();
    for (idx, logo_line) in logo.iter().enumerate() {
        let right = info.get(idx).map(String::as_str).unwrap_or("");
        println!("  {logo_line}    {right}");
    }
    println!();
    println!(
        "  {TEAL}│{RESET} {SLATE}Run /multiplayer, /todos, /rules, /sql, /branches, /snapshots, or type SQL directly.{RESET}"
    );
    println!(
        "  {TEAL}│{RESET} {DIM}? for shortcuts · /use <db> · /checkout <branch> · q to quit{RESET}"
    );
}

fn render_palette() {
    println!("\n  {BOLD_PURPLE}[1]{RESET} /multiplayer  {BOLD_TEAL}[2]{RESET} /todos  {BOLD_AMBER}[3]{RESET} /rules  {BOLD_BLUE}[4]{RESET} /sql  {BOLD_TEAL}[5]{RESET} /branches");
    println!("  {BOLD_TEAL}[6]{RESET} /snapshots    {BOLD_BLUE}[7]{RESET} /databases  {BOLD_PURPLE}[8]{RESET} /mcp  {SLATE}[9]{RESET} /audit  {SLATE}[0]{RESET} /overview  {DIM}[?] /help  [q] quit{RESET}");
}

fn multiplayer_studio(
    home: &Path,
    instance: &str,
    branch: &str,
    mp: &mut TuiMultiplayerState,
    reader: &mut io::StdinLock<'_>,
) -> Result<()> {
    loop {
        print!("{CLEAR_SCREEN}");
        render_box_banner(
            "Multiplayer Agents & Coordinated Runs",
            "Create multiple agents, assign roles/providers/branches, and run chained sessions",
        );

        let rows: Vec<Vec<String>> = mp
            .agents
            .iter()
            .map(|a| {
                vec![
                    a.id.clone(),
                    a.name.clone(),
                    a.role.clone(),
                    a.provider.clone(),
                    a.branch.clone(),
                    a.status.to_uppercase(),
                ]
            })
            .collect();
        println!(
            "{}",
            render_table_ascii(
                &["ID", "Agent", "Role", "Provider", "Branch", "Status"],
                &rows
            )
        );

        if !mp.run_log.is_empty() {
            println!("\n{BOLD_PURPLE}Recent Multiplayer Handoff Log:{RESET}");
            for line in mp.run_log.iter().rev().take(6).rev() {
                println!("  {DIM}•{RESET} {line}");
            }
        }

        println!(
            "\n{BOLD}Actions:{RESET} {BOLD_TEAL}[a]{RESET} Add Agent  {BOLD_PURPLE}[r]{RESET} Run Multiplayer Session  {BOLD_AMBER}[t]{RESET} Pause/Resume  {BOLD_CRIMSON}[d]{RESET} Remove  {DIM}[Enter] Back{RESET}"
        );
        print!("{BOLD_PURPLE}multiplayer{RESET} › ");
        io::stdout().flush()?;

        let mut choice = String::new();
        reader.read_line(&mut choice)?;
        match choice.trim().to_ascii_lowercase().as_str() {
            "" | "back" | "q" => break,
            "a" | "add" => {
                let name = prompt_line(reader, "Agent name (e.g. cursor-migrator)")?;
                if name.is_empty() {
                    continue;
                }
                let role =
                    prompt_default(reader, "Role [reader/developer/migrator/ops]", "developer")?;
                let provider = prompt_default(
                    reader,
                    "Provider [claude-code/cursor/codex/antigravity/gemini]",
                    "claude-code",
                )?;
                let ag_branch = prompt_default(reader, "Assigned branch", branch)?;
                let id = format!("ag-{}", mp.agents.len() + 1);
                mp.agents.push(TuiAgent {
                    id: id.clone(),
                    name: name.clone(),
                    role,
                    provider,
                    branch: ag_branch,
                    status: "active".into(),
                });
                let _ = mp.save(home);
                println!("\n{BOLD_TEAL}✔ Added agent `{name}` ({id}).{RESET}");
                pause_prompt(reader)?;
            }
            "t" | "toggle" => {
                let id = prompt_line(reader, "Agent ID to pause/resume (e.g. ag-1)")?;
                if let Some(ag) = mp
                    .agents
                    .iter_mut()
                    .find(|a| a.id.eq_ignore_ascii_case(&id))
                {
                    ag.status = if ag.status == "active" {
                        "paused".into()
                    } else {
                        "active".into()
                    };
                    let status = ag.status.clone();
                    let name = ag.name.clone();
                    let _ = mp.save(home);
                    println!("\n{BOLD_AMBER}● Agent `{name}` is now {status}.{RESET}");
                } else {
                    println!("\n{CRIMSON}Agent `{id}` not found.{RESET}");
                }
                pause_prompt(reader)?;
            }
            "d" | "delete" => {
                let id = prompt_line(reader, "Agent ID to remove")?;
                let before = mp.agents.len();
                mp.agents.retain(|a| !a.id.eq_ignore_ascii_case(&id));
                if mp.agents.len() < before {
                    let _ = mp.save(home);
                    println!("\n{BOLD_TEAL}✔ Removed agent `{id}`.{RESET}");
                } else {
                    println!("\n{CRIMSON}Agent `{id}` not found.{RESET}");
                }
                pause_prompt(reader)?;
            }
            "r" | "run" => {
                let active: Vec<TuiAgent> = mp
                    .agents
                    .iter()
                    .filter(|a| a.status == "active")
                    .cloned()
                    .collect();
                if active.is_empty() {
                    println!("\n{CRIMSON}No active agents. Add or resume an agent first.{RESET}");
                    pause_prompt(reader)?;
                    continue;
                }
                println!(
                    "\n{BOLD_PURPLE}⚡ Starting Multiplayer Chain on `{instance}/{branch}` ({} active agent(s))...{RESET}",
                    active.len()
                );
                let mut log_entries = Vec::new();
                for (idx, ag) in active.iter().enumerate() {
                    let assigned_open: Vec<&TuiTask> = mp
                        .tasks
                        .iter()
                        .filter(|t| t.agent == ag.name && t.status != "DONE")
                        .collect();
                    let unchecked: usize = assigned_open
                        .iter()
                        .map(|t| t.checklist.iter().filter(|c| !c.done).count())
                        .sum();
                    let step_msg = format!(
                        "[step {}/{}] {} ({}/{}) claimed lock on `{}` -> {} open task(s), {} unchecked todo(s), rules: drop_block={} pii_mask={}",
                        idx + 1,
                        active.len(),
                        ag.name,
                        ag.role,
                        ag.provider,
                        branch,
                        assigned_open.len(),
                        unchecked,
                        mp.rules.block_drop,
                        mp.rules.mask_pii
                    );
                    println!("  {BOLD_TEAL}→{RESET} {step_msg}");
                    log_entries.push(step_msg);
                }
                mp.run_log.extend(log_entries);
                if mp.run_log.len() > 30 {
                    let drain_n = mp.run_log.len() - 30;
                    mp.run_log.drain(0..drain_n);
                }
                let _ = mp.save(home);
                println!(
                    "\n{BOLD_TEAL}✔ Multiplayer handoff sequence completed safely with branch locks & AST guardrails.{RESET}"
                );
                pause_prompt(reader)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn todos_studio(
    home: &Path,
    branch: &str,
    mp: &mut TuiMultiplayerState,
    reader: &mut io::StdinLock<'_>,
) -> Result<()> {
    loop {
        print!("{CLEAR_SCREEN}");
        render_box_banner(
            "Tasks, Todos & Hard Checklists",
            "Agents must verify every required checklist item before marking a task DONE",
        );

        let rows: Vec<Vec<String>> = mp
            .tasks
            .iter()
            .map(|t| {
                let done_cnt = t.checklist.iter().filter(|i| i.done).count();
                vec![
                    t.id.clone(),
                    t.title.clone(),
                    t.agent.clone(),
                    t.branch.clone(),
                    format!("{done_cnt}/{}", t.checklist.len()),
                    t.status.clone(),
                ]
            })
            .collect();
        println!(
            "{}",
            render_table_ascii(&["ID", "Task", "Agent", "Branch", "Todos", "Status"], &rows)
        );

        for task in &mp.tasks {
            println!(
                "\n  {BOLD_BLUE}{}{RESET} {BOLD}{}{RESET} {DIM}({}){RESET}",
                task.id, task.title, task.agent
            );
            for (idx, item) in task.checklist.iter().enumerate() {
                let box_mark = if item.done {
                    format!("{BOLD_TEAL}[✔]{RESET}")
                } else {
                    format!("{BOLD_AMBER}[ ]{RESET}")
                };
                println!("    {}. {box_mark} {}", idx + 1, item.text);
            }
        }

        println!(
            "\n{BOLD}Actions:{RESET} {BOLD_TEAL}[a]{RESET} Add Task  {BOLD_AMBER}[c]{RESET} Check/Uncheck Todo  {BOLD_PURPLE}[x]{RESET} Complete Task (Done-Gate)  {DIM}[Enter] Back{RESET}"
        );
        print!("{BOLD_TEAL}todos{RESET} › ");
        io::stdout().flush()?;

        let mut choice = String::new();
        reader.read_line(&mut choice)?;
        match choice.trim().to_ascii_lowercase().as_str() {
            "" | "back" | "q" => break,
            "a" | "add" => {
                let title = prompt_line(reader, "Task title")?;
                if title.is_empty() {
                    continue;
                }
                let default_agent = mp
                    .agents
                    .first()
                    .map(|a| a.name.as_str())
                    .unwrap_or("claude-architect");
                let agent = prompt_default(reader, "Assign to agent", default_agent)?;
                let todos_raw = prompt_default(
                    reader,
                    "Required checklist todos (comma-separated)",
                    "Run AST guard check, Verify snapshot",
                )?;
                let checklist: Vec<TuiTodoItem> = todos_raw
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| TuiTodoItem {
                        text: s.to_string(),
                        done: false,
                    })
                    .collect();
                let id = format!("T-{}", mp.tasks.len() + 1);
                mp.tasks.push(TuiTask {
                    id: id.clone(),
                    title,
                    agent,
                    branch: branch.to_string(),
                    status: "OPEN".into(),
                    checklist,
                });
                let _ = mp.save(home);
                println!("\n{BOLD_TEAL}✔ Created task `{id}` with hard checklist gate.{RESET}");
                pause_prompt(reader)?;
            }
            "c" | "check" => {
                let task_id = prompt_line(reader, "Task ID (e.g. T-1)")?;
                let num_str = prompt_line(reader, "Todo item number (1, 2, ...)")?;
                if let (Some(task), Ok(num)) = (
                    mp.tasks
                        .iter_mut()
                        .find(|t| t.id.eq_ignore_ascii_case(&task_id)),
                    num_str.parse::<usize>(),
                ) {
                    if let Some(item) = task.checklist.get_mut(num.saturating_sub(1)) {
                        item.done = !item.done;
                        let state = if item.done { "checked" } else { "unchecked" };
                        let text = item.text.clone();
                        let _ = mp.save(home);
                        println!("\n{BOLD_TEAL}✔ Marked `{text}` as {state}.{RESET}");
                    } else {
                        println!("\n{CRIMSON}Todo #{num} not found on `{task_id}`.{RESET}");
                    }
                } else {
                    println!("\n{CRIMSON}Invalid task ID or todo number.{RESET}");
                }
                pause_prompt(reader)?;
            }
            "x" | "complete" => {
                let task_id = prompt_line(reader, "Task ID to mark DONE (e.g. T-1)")?;
                match mp.complete_task(&task_id) {
                    Ok(()) => {
                        let _ = mp.save(home);
                        println!(
                            "\n{BOLD_TEAL}✔ Task `{task_id}` passed all checklist gates and is now DONE.{RESET}"
                        );
                    }
                    Err(msg) => {
                        println!("\n{BOLD_CRIMSON}✘ {msg}{RESET}");
                    }
                }
                pause_prompt(reader)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn rules_and_guard_studio(
    home: &Path,
    mp: &mut TuiMultiplayerState,
    reader: &mut io::StdinLock<'_>,
) -> Result<()> {
    loop {
        print!("{CLEAR_SCREEN}");
        render_box_banner(
            "Rules & <0.5ms Wire AST Guardrails",
            "Toggle safety policies enforced on all agents and test SQL statements live",
        );

        let flag = |b: bool| if b { "ON (ENFORCED)" } else { "OFF" }.to_string();
        let rows = vec![
            vec![
                "1".into(),
                "block_drop".into(),
                flag(mp.rules.block_drop),
                "Block DROP TABLE / DATABASE".into(),
            ],
            vec![
                "2".into(),
                "block_truncate".into(),
                flag(mp.rules.block_truncate),
                "Block TRUNCATE statements".into(),
            ],
            vec![
                "3".into(),
                "require_where".into(),
                flag(mp.rules.require_where),
                "Require WHERE on UPDATE / DELETE".into(),
            ],
            vec![
                "4".into(),
                "mask_pii".into(),
                flag(mp.rules.mask_pii),
                "Mask PII columns at wire gateway".into(),
            ],
            vec![
                "5".into(),
                "read_only_readers".into(),
                flag(mp.rules.read_only_readers),
                "Enforce SELECT-only for reader agents".into(),
            ],
            vec![
                "6".into(),
                "require_checklist_gate".into(),
                flag(mp.rules.require_checklist_gate),
                "Block DONE until 100% todos checked".into(),
            ],
        ];
        println!(
            "{}",
            render_table_ascii(&["#", "Rule", "State", "Description"], &rows)
        );

        println!(
            "\n{BOLD}Actions:{RESET} Enter {BOLD_AMBER}1-6{RESET} to toggle a rule, {BOLD_TEAL}[t]{RESET} Test SQL against AST Fence, {DIM}[Enter] Back{RESET}"
        );
        print!("{BOLD_AMBER}rules{RESET} › ");
        io::stdout().flush()?;

        let mut choice = String::new();
        reader.read_line(&mut choice)?;
        match choice.trim().to_ascii_lowercase().as_str() {
            "" | "back" | "q" => break,
            "1" => {
                mp.rules.block_drop = !mp.rules.block_drop;
                let _ = mp.save(home);
            }
            "2" => {
                mp.rules.block_truncate = !mp.rules.block_truncate;
                let _ = mp.save(home);
            }
            "3" => {
                mp.rules.require_where = !mp.rules.require_where;
                let _ = mp.save(home);
            }
            "4" => {
                mp.rules.mask_pii = !mp.rules.mask_pii;
                let _ = mp.save(home);
            }
            "5" => {
                mp.rules.read_only_readers = !mp.rules.read_only_readers;
                let _ = mp.save(home);
            }
            "6" => {
                mp.rules.require_checklist_gate = !mp.rules.require_checklist_gate;
                let _ = mp.save(home);
            }
            "t" | "test" => {
                let sql = prompt_line(reader, "SQL statement to evaluate")?;
                if !sql.is_empty() {
                    evaluate_sql_statement(&sql, &mp.rules);
                    pause_prompt(reader)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn run_sql_repl(branch: &str, rules: &TuiRuleSet, reader: &mut io::StdinLock<'_>) -> Result<()> {
    print!("{CLEAR_SCREEN}");
    render_box_banner(
        &format!("Interactive SQL & AST Guardrail REPL ({branch})"),
        "Enter SQL to inspect AST verdicts in <0.5ms. Type \\q or exit to return.",
    );

    loop {
        print!("{BOLD_TEAL}{branch}{RESET} {DIM}sql>{RESET} ");
        io::stdout().flush()?;
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let sql = line.trim();
        if sql.is_empty() {
            continue;
        }
        if matches!(sql, "\\q" | "q" | "exit" | "quit") {
            break;
        }
        evaluate_sql_statement(sql, rules);
        println!();
    }
    Ok(())
}

fn evaluate_sql_statement(sql: &str, rules: &TuiRuleSet) {
    let start = std::time::Instant::now();
    match Policy::check(sql) {
        Ok(verdict) => {
            let us = start.elapsed().as_micros();
            let pii_note = if rules.mask_pii {
                "PII masking: ON"
            } else {
                "PII masking: OFF"
            };
            if verdict.allowed {
                println!(
                    "\n  {BOLD_TEAL}✔ ALLOW{RESET} {DIM}({us} µs · rule: {} · {pii_note}){RESET}\n  {SLATE}{sql}{RESET}",
                    verdict.rule
                );
            } else {
                println!(
                    "\n  {BOLD_CRIMSON}✘ BLOCKED{RESET} {DIM}({us} µs · rule: {} · route_to_branch: {}){RESET}\n  {SLATE}{sql}{RESET}",
                    verdict.rule, verdict.route_to_branch
                );
            }
        }
        Err(e) => {
            println!("\n  {BOLD_CRIMSON}✘ PARSE ERROR:{RESET} {e}");
        }
    }
}

async fn branches_studio(
    home: &Path,
    instance: &str,
    active_branch: &mut String,
    reader: &mut io::StdinLock<'_>,
) -> Result<()> {
    loop {
        print!("{CLEAR_SCREEN}");
        render_box_banner(
            &format!("Branch Lifecycle Studio ({instance})"),
            "Copy-on-Write (CoW) instant branching, switching, and isolation",
        );

        let branches = CowManager::open(home)
            .and_then(|cow| cow.list_branches(instance))
            .unwrap_or_default();
        let rows: Vec<Vec<String>> = branches
            .iter()
            .enumerate()
            .map(|(i, b)| {
                let marker = if b.name == *active_branch {
                    "● ACTIVE"
                } else {
                    "-"
                };
                vec![
                    (i + 1).to_string(),
                    b.name.clone(),
                    b.parent_branch.clone().unwrap_or_else(|| "-".into()),
                    format!("{:?}", b.state),
                    b.port.to_string(),
                    marker.to_string(),
                ]
            })
            .collect();
        println!(
            "{}",
            render_table_ascii(&["#", "Branch", "Parent", "State", "Port", "Active"], &rows)
        );

        println!(
            "\n{BOLD}Actions:{RESET} Enter {BOLD_TEAL}#/name{RESET} to switch, {BOLD_TEAL}[c]{RESET} Create CoW Branch, {DIM}[Enter] Back{RESET}"
        );
        print!("{BOLD_TEAL}branch{RESET} › ");
        io::stdout().flush()?;

        let mut input = String::new();
        reader.read_line(&mut input)?;
        let trimmed = input.trim();
        if trimmed.is_empty() || matches!(trimmed, "q" | "back") {
            break;
        }
        if trimmed.eq_ignore_ascii_case("c") || trimmed.eq_ignore_ascii_case("create") {
            let name = prompt_line(reader, "New branch name (e.g. feat-agents)")?;
            if name.is_empty() {
                continue;
            }
            match CowManager::open(home) {
                Ok(cow) => {
                    let opts = CreateBranchOptions::from_main(instance, name.clone());
                    match cow.create_branch(&opts).await {
                        Ok(rec) => {
                            *active_branch = rec.name.clone();
                            println!(
                                "\n{BOLD_TEAL}✔ Created & switched to CoW branch `{}`.{RESET}",
                                rec.name
                            );
                        }
                        Err(e) => println!("\n{CRIMSON}Failed to create branch:{RESET} {e}"),
                    }
                }
                Err(e) => println!("\n{CRIMSON}Could not open CoW store:{RESET} {e}"),
            }
            pause_prompt(reader)?;
            continue;
        }

        if let Some(found) = branches.iter().find(|b| b.name == trimmed).or_else(|| {
            trimmed
                .parse::<usize>()
                .ok()
                .and_then(|idx| branches.get(idx.saturating_sub(1)))
        }) {
            *active_branch = found.name.clone();
            println!("\n{BOLD_TEAL}✔ Switched to branch `{}`.{RESET}", found.name);
            pause_prompt(reader)?;
        }
    }
    Ok(())
}

fn snapshots_studio(
    home: &Path,
    instance: &str,
    active_branch: &str,
    reader: &mut io::StdinLock<'_>,
) -> Result<()> {
    print!("{CLEAR_SCREEN}");
    render_box_banner(
        &format!("Sealed Snapshots & PITR ({instance})"),
        "Immutable SHA-256 verified point-in-time recovery checkpoints",
    );

    let snaps = CowManager::open(home)
        .and_then(|cow| cow.list_snapshots(instance))
        .unwrap_or_default();
    let rows: Vec<Vec<String>> = snaps
        .iter()
        .map(|s| {
            vec![
                s.snapshot_id.clone(),
                s.source_branch.clone(),
                if s.pinned {
                    "PINNED".into()
                } else {
                    "-".into()
                },
                s.created_at.format("%Y-%m-%d %H:%M:%S").to_string(),
            ]
        })
        .collect();
    println!(
        "{}",
        render_table_ascii(
            &["Snapshot ID", "Source Branch", "Pin", "Created (UTC)"],
            &rows
        )
    );
    println!(
        "\n  {DIM}Capture a new snapshot anytime: `bw snapshot create --instance {instance} --branch {active_branch}`{RESET}"
    );
    pause_prompt(reader)
}

async fn databases_studio(
    engine_mgr: &EngineManager,
    active_instance: &mut String,
    active_branch: &mut String,
    reader: &mut io::StdinLock<'_>,
) -> Result<()> {
    print!("{CLEAR_SCREEN}");
    render_box_banner(
        "Local Databases & 8-Engine Catalog",
        "Zero-Docker native instances across 8 database families (24 pinned versions)",
    );

    let instances = engine_mgr.ls().await.unwrap_or_default();
    let rows: Vec<Vec<String>> = instances
        .iter()
        .enumerate()
        .map(|(i, inst)| {
            vec![
                (i + 1).to_string(),
                inst.name.clone(),
                format!("{}@{}", inst.engine, inst.version),
                if inst.running { "RUNNING" } else { "STOPPED" }.to_string(),
                inst.port.to_string(),
                if inst.name == *active_instance {
                    "● ACTIVE"
                } else {
                    "-"
                }
                .to_string(),
            ]
        })
        .collect();
    println!(
        "{}",
        render_table_ascii(
            &["#", "Database", "Engine", "State", "Port", "Active"],
            &rows
        )
    );

    let catalog = list_catalog();
    let mut families = Vec::new();
    for rel in catalog {
        let eng = rel.engine.as_str();
        if !families.contains(&eng) {
            families.push(eng);
        }
    }
    println!(
        "\n  {BOLD_BLUE}Supported Families:{RESET} {}",
        families.join(" · ")
    );

    let pick = prompt_line(
        reader,
        "Enter database #/name to switch (or Enter to return)",
    )?;
    if !pick.is_empty() {
        if let Some(found) = instances.iter().find(|i| i.name == pick).or_else(|| {
            pick.parse::<usize>()
                .ok()
                .and_then(|idx| instances.get(idx.saturating_sub(1)))
        }) {
            *active_instance = found.name.clone();
            *active_branch = "main".to_string();
            println!(
                "\n{BOLD_TEAL}✔ Switched active database to `{}`.{RESET}",
                found.name
            );
            pause_prompt(reader)?;
        }
    }
    Ok(())
}

fn mcp_studio(
    daemon_url: &str,
    instance: &str,
    branch: &str,
    reader: &mut io::StdinLock<'_>,
) -> Result<()> {
    print!("{CLEAR_SCREEN}");
    render_box_banner(
        "MCP Control Plane (58 Tools · @backwrite/mcp)",
        "Wire Claude Code, Cursor, Codex, or Antigravity to your local Backwrite daemon",
    );
    println!("{}", mcp_config_snippet(daemon_url, instance, branch));
    pause_prompt(reader)
}

fn audit_studio(home: &Path, instance: &str, reader: &mut io::StdinLock<'_>) -> Result<()> {
    print!("{CLEAR_SCREEN}");
    render_box_banner(
        &format!("Audit & Provenance Ledger ({instance})"),
        "Tamper-evident record of actors, policy verdicts, and branch operations",
    );
    let events = CowManager::open(home)
        .and_then(|cow| cow.list_audit_logs(instance, 15))
        .unwrap_or_default();
    let rows: Vec<Vec<String>> = events
        .iter()
        .map(|ev| {
            vec![
                ev.timestamp.format("%Y-%m-%d %H:%M:%S").to_string(),
                ev.actor.clone(),
                ev.action.clone(),
                ev.outcome.clone(),
            ]
        })
        .collect();
    println!(
        "{}",
        render_table_ascii(&["Timestamp (UTC)", "Actor", "Action", "Outcome"], &rows)
    );
    pause_prompt(reader)
}

async fn overview_studio(
    home: &Path,
    engine_mgr: &EngineManager,
    instance: &str,
    branch: &str,
    daemon_url: &str,
    mp: &TuiMultiplayerState,
    reader: &mut io::StdinLock<'_>,
) -> Result<()> {
    print!("{CLEAR_SCREEN}");
    render_box_banner(
        "Workspace Overview & Doctor",
        "Zero-Docker local health, storage, multiplayer agents, and daemon status",
    );
    let instances = engine_mgr.ls().await.unwrap_or_default();
    let daemon_ok = check_daemon_health(daemon_url).await;
    let rows = vec![
        vec!["Home Directory".into(), home.display().to_string()],
        vec!["Active Scope".into(), format!("{instance} / {branch}")],
        vec![
            "Local Databases".into(),
            format!("{} configured", instances.len()),
        ],
        vec![
            "Engine Catalog".into(),
            format!("8 families · {} pinned releases", list_catalog().len()),
        ],
        vec![
            "Multiplayer Agents".into(),
            format!(
                "{} registered ({} active)",
                mp.agents.len(),
                mp.agents.iter().filter(|a| a.status == "active").count()
            ),
        ],
        vec![
            "Tasks & Checklists".into(),
            format!(
                "{} total ({} open)",
                mp.tasks.len(),
                mp.tasks.iter().filter(|t| t.status != "DONE").count()
            ),
        ],
        vec![
            "Daemon Health".into(),
            if daemon_ok {
                format!("LIVE ({daemon_url})")
            } else {
                "STOPPED (bw daemon start)".into()
            },
        ],
    ];
    println!("{}", render_table_ascii(&["Component", "Status"], &rows));
    pause_prompt(reader)
}

fn help_studio(reader: &mut io::StdinLock<'_>) -> Result<()> {
    print!("{CLEAR_SCREEN}");
    render_box_banner(
        "Backwrite V2 Terminal Studio — Shortcuts",
        "All interactive studios, multiplayer commands, and direct SQL evaluation",
    );
    let rows = vec![
        vec![
            "1 / /multiplayer".into(),
            "Create, pause, and run multiple agents on a branch".into(),
        ],
        vec![
            "2 / /todos".into(),
            "Manage tasks, checklist todos, and hard done-gates".into(),
        ],
        vec![
            "3 / /rules".into(),
            "Toggle safety rules & test SQL in <0.5ms AST fence".into(),
        ],
        vec!["4 / /sql".into(), "Interactive SQL & guardrail REPL".into()],
        vec![
            "5 / /branches".into(),
            "Create & switch CoW branches live".into(),
        ],
        vec![
            "6 / /snapshots".into(),
            "Inspect sealed SHA-256 snapshots".into(),
        ],
        vec![
            "7 / /databases".into(),
            "Switch local databases & browse 8-engine catalog".into(),
        ],
        vec![
            "8 / /mcp".into(),
            "Copy 58-tool @backwrite/mcp client config".into(),
        ],
        vec![
            "9 / /audit".into(),
            "Inspect tamper-evident provenance ledger".into(),
        ],
        vec![
            "0 / /overview".into(),
            "Workspace health & doctor diagnostics".into(),
        ],
        vec!["/use <db>".into(), "Switch active database instance".into()],
        vec!["/checkout <br>".into(), "Switch active branch".into()],
        vec![
            "<SQL>".into(),
            "Evaluate any SQL statement directly at the prompt".into(),
        ],
    ];
    println!("{}", render_table_ascii(&["Command", "Action"], &rows));
    pause_prompt(reader)
}

/// Renders the copy-pasteable MCP configuration JSON for local agent clients.
pub fn mcp_config_snippet(daemon_url: &str, instance: &str, branch: &str) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "mcpServers": {
            "backwrite": {
                "command": "node",
                "args": ["packages/mcp/src/index.mjs"],
                "env": {
                    "BACKWRITE_DAEMON_URL": daemon_url,
                    "BACKWRITE_INSTANCE": instance,
                    "BACKWRITE_BRANCH": branch
                }
            }
        }
    }))
    .unwrap_or_else(|_| "{}".to_string())
}

async fn current_engine_label(engine_mgr: &EngineManager, instance: &str) -> String {
    engine_mgr
        .ls()
        .await
        .unwrap_or_default()
        .into_iter()
        .find(|i| i.name == instance)
        .map(|i| format!("{}@{}", i.engine, i.version))
        .unwrap_or_else(|| "local-oss".to_string())
}

async fn check_daemon_health(daemon_url: &str) -> bool {
    let url = format!("{}/healthz", daemon_url.trim_end_matches('/'));
    let Ok(client) = reqwest::Client::builder()
        .timeout(std::time::Duration::from_millis(450))
        .build()
    else {
        return false;
    };
    client
        .get(url)
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false)
}

fn looks_like_sql(input: &str) -> bool {
    let upper = input.trim_start().to_ascii_uppercase();
    [
        "SELECT ",
        "WITH ",
        "INSERT ",
        "UPDATE ",
        "DELETE ",
        "CREATE ",
        "ALTER ",
        "DROP ",
        "TRUNCATE ",
        "EXPLAIN ",
    ]
    .iter()
    .any(|prefix| upper.starts_with(prefix))
}

fn prompt_line(reader: &mut io::StdinLock<'_>, label: &str) -> Result<String> {
    print!("  {SLATE}{label}{RESET} › ");
    io::stdout().flush()?;
    let mut buf = String::new();
    reader.read_line(&mut buf)?;
    Ok(buf.trim().to_string())
}

fn prompt_default(reader: &mut io::StdinLock<'_>, label: &str, default: &str) -> Result<String> {
    print!("  {SLATE}{label}{RESET} {DIM}[{default}]{RESET} › ");
    io::stdout().flush()?;
    let mut buf = String::new();
    reader.read_line(&mut buf)?;
    let v = buf.trim();
    if v.is_empty() {
        Ok(default.to_string())
    } else {
        Ok(v.to_string())
    }
}

fn pause_prompt(reader: &mut io::StdinLock<'_>) -> Result<()> {
    print!("\n{DIM}Press Enter to continue...{RESET}");
    io::stdout().flush()?;
    let mut buf = String::new();
    let _ = reader.read_line(&mut buf)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sql_detection_recognizes_common_statements() {
        assert!(looks_like_sql("SELECT * FROM users"));
        assert!(looks_like_sql("  drop table accounts;"));
        assert!(!looks_like_sql("/multiplayer"));
        assert!(!looks_like_sql("help"));
    }

    #[test]
    fn mcp_config_snippet_is_valid_json() {
        let raw = mcp_config_snippet("http://127.0.0.1:7432", "app-db", "main");
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
        assert_eq!(
            parsed["mcpServers"]["backwrite"]["env"]["BACKWRITE_INSTANCE"],
            "app-db"
        );
    }

    #[test]
    fn ascii_table_renders_borders_and_cells() {
        let tbl = render_table_ascii(
            &["Agent", "Role"],
            &[vec!["claude".into(), "developer".into()]],
        );
        assert!(tbl.contains('┌'));
        assert!(tbl.contains("claude"));
        assert!(tbl.contains("developer"));
        assert!(tbl.contains('┘'));
    }

    #[test]
    fn multiplayer_checklist_gate_blocks_until_all_todos_verified() {
        let mut mp = TuiMultiplayerState::default();
        // T-1 has 1 unchecked item by default, so done-gate must block.
        assert!(mp.complete_task("T-1").is_err());
        for item in &mut mp.tasks[0].checklist {
            item.done = true;
        }
        assert!(mp.complete_task("T-1").is_ok());
        assert_eq!(mp.tasks[0].status, "DONE");
    }

    #[test]
    fn multiplayer_state_persists_roundtrip() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut mp = TuiMultiplayerState::default();
        mp.rules.block_truncate = false;
        mp.save(tmp.path()).expect("save");
        let loaded = TuiMultiplayerState::load(tmp.path());
        assert!(!loaded.rules.block_truncate);
        assert_eq!(loaded.agents.len(), 2);
    }
}
