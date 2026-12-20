// SPDX-License-Identifier: Apache-2.0

//! Graph model, node catalog, presets and persistence for the ComfyUI page.

use crate::api;
use serde_json::{json, Value};

pub const STORAGE_KEY: &str = "bw_comfy_state_v1";
pub const PRESETS: [&str; 3] = [
    "Safe Read-Only Agent",
    "Branch + Migrate + Test",
    "PII-Masked Analytics",
];

pub const ENGINES: [(&str, &str); 8] = [
    ("postgres", "PostgreSQL"),
    ("mysql", "MySQL"),
    ("mariadb", "MariaDB"),
    ("sqlite", "SQLite"),
    ("duckdb", "DuckDB"),
    ("clickhouse", "ClickHouse"),
    ("mongodb", "MongoDB"),
    ("valkey", "Valkey"),
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Sock {
    AgentSession,
    McpCall,
    BranchCtx,
    QueryAst,
    PolicyVerdict,
    MaskedResult,
    AuditEvent,
}

impl Sock {
    pub fn label(self) -> &'static str {
        match self {
            Sock::AgentSession => "AGENT_SESSION",
            Sock::McpCall => "MCP_CALL",
            Sock::BranchCtx => "BRANCH_CTX",
            Sock::QueryAst => "QUERY_AST",
            Sock::PolicyVerdict => "POLICY_VERDICT",
            Sock::MaskedResult => "MASKED_RESULT",
            Sock::AuditEvent => "AUDIT_EVENT",
        }
    }

    pub fn color(self) -> &'static str {
        match self {
            Sock::AgentSession => "#60a5fa",
            Sock::McpCall => "#818cf8",
            Sock::BranchCtx => "#10b981",
            Sock::QueryAst => "#f59e0b",
            Sock::PolicyVerdict => "#f87171",
            Sock::MaskedResult => "#14b8a6",
            Sock::AuditEvent => "#94a3b8",
        }
    }

    pub fn carries(self) -> &'static str {
        match self {
            Sock::AgentSession => "Caller identity, MCP client, Ed25519 device key",
            Sock::McpCall => "Tool name + raw arguments",
            Sock::BranchCtx => "Target engine + branch ID",
            Sock::QueryAst => "Parsed SQL/NoSQL AST + risk class",
            Sock::PolicyVerdict => "ALLOW, BLOCK, REWRITE or REQUIRE_APPROVAL",
            Sock::MaskedResult => "Rows after bw-mask (AES-256-GCM / HMAC)",
            Sock::AuditEvent => "Signed provenance event",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Source,
    Isolation,
    Guardrail,
    Privacy,
    Execution,
    Sink,
}

impl Family {
    pub fn label(self) -> &'static str {
        match self {
            Family::Source => "Source / Agent Entry",
            Family::Isolation => "Isolation & Context",
            Family::Guardrail => "Inspection & Guardrail",
            Family::Privacy => "Privacy & Wire",
            Family::Execution => "Execution (MCP Tools)",
            Family::Sink => "Sink & Observability",
        }
    }

    pub fn short(self) -> &'static str {
        match self {
            Family::Source => "Source",
            Family::Isolation => "Isolation",
            Family::Guardrail => "Guardrail",
            Family::Privacy => "Privacy",
            Family::Execution => "Execution",
            Family::Sink => "Sink",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Family::Source => "source",
            Family::Isolation => "isolation",
            Family::Guardrail => "guardrail",
            Family::Privacy => "privacy",
            Family::Execution => "execution",
            Family::Sink => "sink",
        }
    }

    pub fn color(self) -> &'static str {
        match self {
            Family::Source => "#60a5fa",
            Family::Isolation => "#10b981",
            Family::Guardrail => "#f59e0b",
            Family::Privacy => "#14b8a6",
            Family::Execution => "#818cf8",
            Family::Sink => "#94a3b8",
        }
    }
}

pub const FAMILIES: [Family; 6] = [
    Family::Source,
    Family::Isolation,
    Family::Guardrail,
    Family::Privacy,
    Family::Execution,
    Family::Sink,
];

pub const EXEC_GROUPS: [&str; 5] = [
    "Introspect & Schema",
    "Query & Explain",
    "Branch & Snapshot",
    "Migrate & Dry-Run",
    "Admin / Safety",
];

pub const MCP_TOOLS: [(&str, &str); 42] = [
    ("schema_reflect_safe", "Introspect & Schema"),
    ("query_execute", "Query & Explain"),
    ("query_explain", "Query & Explain"),
    ("branch_create", "Branch & Snapshot"),
    ("branch_list", "Branch & Snapshot"),
    ("branch_inspect", "Branch & Snapshot"),
    ("branch_diff", "Branch & Snapshot"),
    ("branch_reset", "Branch & Snapshot"),
    ("branch_snapshot", "Branch & Snapshot"),
    ("branch_delete", "Branch & Snapshot"),
    ("agent_claim_branch", "Branch & Snapshot"),
    ("agent_renew_lock", "Branch & Snapshot"),
    ("agent_release_lock", "Branch & Snapshot"),
    ("agent_list_locks", "Branch & Snapshot"),
    ("agent_broadcast_event", "Branch & Snapshot"),
    ("agent_handoff_branch", "Branch & Snapshot"),
    ("import_run", "Branch & Snapshot"),
    ("reconstruct_start", "Branch & Snapshot"),
    ("reconstruct_status", "Branch & Snapshot"),
    ("change_capture", "Migrate & Dry-Run"),
    ("change_pending", "Migrate & Dry-Run"),
    ("changeset_save", "Migrate & Dry-Run"),
    ("changeset_history", "Migrate & Dry-Run"),
    ("release_create", "Migrate & Dry-Run"),
    ("release_diff", "Migrate & Dry-Run"),
    ("release_checks_run", "Migrate & Dry-Run"),
    ("release_promote", "Migrate & Dry-Run"),
    ("release_rollback", "Migrate & Dry-Run"),
    ("policy_check_action", "Admin / Safety"),
    ("approval_request", "Admin / Safety"),
    ("audit_trace_tail", "Admin / Safety"),
    ("pii_encrypt_preview", "Admin / Safety"),
    ("pii_blind_index_lookup", "Admin / Safety"),
    ("jwt_mint_test_token", "Admin / Safety"),
    ("publish_agent_note", "Admin / Safety"),
    ("search_agent_notes", "Admin / Safety"),
    ("cdc_ingest", "Admin / Safety"),
    ("cdc_events_tail", "Admin / Safety"),
    ("harness_mail_list", "Admin / Safety"),
    ("harness_webhook_list", "Admin / Safety"),
    ("harness_sms_otp", "Admin / Safety"),
    ("harness_seed_pii", "Admin / Safety"),
];

#[derive(Clone)]
pub struct NodeSpec {
    pub key: String,
    pub family: Family,
    pub group: String,
    pub label: String,
    pub summary: String,
    pub inputs: Vec<Sock>,
    pub outputs: Vec<Sock>,
}

fn build_catalog() -> Vec<NodeSpec> {
    let mut out = Vec::new();
    out.push(NodeSpec {
        key: "mcp_trigger".into(),
        family: Family::Source,
        group: "Entry".into(),
        label: "MCP Client Trigger".into(),
        summary: "Connected agent session, Ed25519 device and tool allow-list".into(),
        inputs: vec![],
        outputs: vec![Sock::AgentSession, Sock::McpCall],
    });
    out.push(NodeSpec {
        key: "prompt_injector".into(),
        family: Family::Source,
        group: "Entry".into(),
        label: "Prompt / Test Injector".into(),
        summary: "Fire a synthetic tool call from the UI to test guardrails".into(),
        inputs: vec![],
        outputs: vec![Sock::McpCall],
    });
    out.push(NodeSpec {
        key: "engine_pin".into(),
        family: Family::Isolation,
        group: "Isolation".into(),
        label: "Database / Engine Pin".into(),
        summary: "Lock the pipeline to one of 8 engines and a branch".into(),
        inputs: vec![Sock::AgentSession],
        outputs: vec![Sock::BranchCtx],
    });
    out.push(NodeSpec {
        key: "cow_branch_gate".into(),
        family: Family::Isolation,
        group: "Isolation".into(),
        label: "CoW Branch Gate".into(),
        summary:
            "Pins the agent to a 5-15s CoW branch; blocks primary unless explicitly overridden"
                .into(),
        inputs: vec![Sock::AgentSession, Sock::McpCall],
        outputs: vec![Sock::BranchCtx, Sock::McpCall],
    });
    out.push(NodeSpec {
        key: "snapshot_checkpoint".into(),
        family: Family::Isolation,
        group: "Isolation".into(),
        label: "Snapshot Checkpoint".into(),
        summary: "Creates a pre-mutation snapshot before write-capable calls".into(),
        inputs: vec![Sock::BranchCtx, Sock::McpCall],
        outputs: vec![Sock::BranchCtx, Sock::McpCall],
    });
    out.push(NodeSpec {
        key: "ast_parser".into(),
        family: Family::Guardrail,
        group: "Guardrail".into(),
        label: "AST Parser & Risk Classifier".into(),
        summary:
            "Parses SQL, classifies read/write/DDL/destructive risk and flags risky statements"
                .into(),
        inputs: vec![Sock::McpCall, Sock::BranchCtx],
        outputs: vec![Sock::QueryAst, Sock::AuditEvent],
    });
    out.push(NodeSpec {
        key: "policy_gate".into(),
        family: Family::Guardrail,
        group: "Guardrail".into(),
        label: "Policy Gate".into(),
        summary: "Enforces Policy & Controls: environments, actions, row caps, WHERE guards".into(),
        inputs: vec![Sock::QueryAst, Sock::BranchCtx],
        outputs: vec![Sock::PolicyVerdict, Sock::AuditEvent],
    });
    out.push(NodeSpec {
        key: "approval_gate".into(),
        family: Family::Guardrail,
        group: "Guardrail".into(),
        label: "Human-in-the-Loop Approval Gate".into(),
        summary: "Pauses high-risk calls with Approve / Reject / Edit before execution".into(),
        inputs: vec![Sock::PolicyVerdict],
        outputs: vec![Sock::PolicyVerdict, Sock::AuditEvent],
    });
    out.push(NodeSpec {
        key: "pii_mask".into(),
        family: Family::Privacy,
        group: "Privacy".into(),
        label: "PII Masking Filter".into(),
        summary: "Applies bw-mask column rules (AES-256-GCM + HMAC blind index)".into(),
        inputs: vec![Sock::MaskedResult],
        outputs: vec![Sock::MaskedResult, Sock::AuditEvent],
    });
    out.push(NodeSpec {
        key: "result_redactor".into(),
        family: Family::Privacy,
        group: "Privacy".into(),
        label: "Secret / Result Redactor".into(),
        summary: "Strips credentials, tokens and oversized blobs before the LLM sees them".into(),
        inputs: vec![Sock::MaskedResult],
        outputs: vec![Sock::MaskedResult],
    });
    out.push(NodeSpec {
        key: "audit_sink".into(),
        family: Family::Sink,
        group: "Sink".into(),
        label: "Audit & Provenance Sink".into(),
        summary: "Writes decision, input hash, verdict and actor to Audit & Provenance".into(),
        inputs: vec![Sock::AuditEvent],
        outputs: vec![],
    });
    out.push(NodeSpec {
        key: "diff_viewer".into(),
        family: Family::Sink,
        group: "Sink".into(),
        label: "Diff & Output Viewer".into(),
        summary: "Inline preview of rows, affected count and outcome on the branch".into(),
        inputs: vec![Sock::MaskedResult],
        outputs: vec![],
    });
    out.push(NodeSpec {
        key: "webhook_sink".into(),
        family: Family::Sink,
        group: "Sink".into(),
        label: "Webhook / Alert Sink".into(),
        summary: "Fires an alert when a destructive query is blocked or policy violations repeat"
            .into(),
        inputs: vec![Sock::AuditEvent],
        outputs: vec![],
    });
    for (name, group) in MCP_TOOLS {
        out.push(NodeSpec {
            key: format!("tool:{name}"),
            family: Family::Execution,
            group: group.to_string(),
            label: name.to_string(),
            summary: format!("@backwrite/mcp tool · {group}"),
            inputs: vec![Sock::PolicyVerdict, Sock::BranchCtx],
            outputs: vec![Sock::MaskedResult, Sock::AuditEvent],
        });
    }
    out
}

pub fn catalog() -> &'static [NodeSpec] {
    static CATALOG: std::sync::OnceLock<Vec<NodeSpec>> = std::sync::OnceLock::new();
    CATALOG.get_or_init(build_catalog)
}

pub fn spec_for(key: &str) -> Option<NodeSpec> {
    catalog().iter().find(|item| item.key == key).cloned()
}

pub fn engine_label(engine: &str) -> &'static str {
    ENGINES
        .iter()
        .find(|(id, _)| *id == engine)
        .map(|(_, name)| *name)
        .unwrap_or("Engine")
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum NodeStatus {
    Idle,
    Running,
    Done,
    Blocked,
    Awaiting,
    Skipped,
    DryRun,
}

impl NodeStatus {
    pub fn short(self) -> &'static str {
        match self {
            NodeStatus::Idle => "",
            NodeStatus::Running => "RUN",
            NodeStatus::Done => "OK",
            NodeStatus::Blocked => "BLOCKED",
            NodeStatus::Awaiting => "APPROVAL",
            NodeStatus::Skipped => "SKIP",
            NodeStatus::DryRun => "DRY",
        }
    }

    pub fn tone(self) -> &'static str {
        match self {
            NodeStatus::Idle => "slate",
            NodeStatus::Running => "teal",
            NodeStatus::Done => "green",
            NodeStatus::Blocked => "red",
            NodeStatus::Awaiting | NodeStatus::DryRun => "amber",
            NodeStatus::Skipped => "slate",
        }
    }
}

#[derive(Clone, PartialEq)]
pub struct GNode {
    pub id: String,
    pub key: String,
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
    pub engine: String,
    pub branch: String,
    pub status: NodeStatus,
    pub duration_ms: f64,
    pub detail: String,
    pub input_json: String,
    pub output_json: String,
}

#[derive(Clone, PartialEq)]
pub struct GEdge {
    pub id: String,
    pub from: String,
    pub from_port: usize,
    pub to: String,
    pub to_port: usize,
}

#[derive(Clone, PartialEq)]
pub struct Graph {
    pub nodes: Vec<GNode>,
    pub edges: Vec<GEdge>,
}

#[derive(Clone, PartialEq)]
pub struct PromptConfig {
    pub tool: String,
    pub agent: String,
    pub role: String,
    pub env: String,
    pub engine: String,
    pub branch: String,
    pub sql: String,
    pub dry_run: bool,
    pub allow_primary: bool,
}

#[derive(Clone, PartialEq)]
pub struct RunStep {
    pub node_id: String,
    pub label: String,
    pub status: NodeStatus,
    pub duration_ms: f64,
    pub detail: String,
    pub input_json: String,
    pub output_json: String,
}

#[derive(Clone, PartialEq)]
pub struct RunRecord {
    pub id: String,
    pub timestamp: String,
    pub agent: String,
    pub role: String,
    pub env: String,
    pub tool: String,
    pub sql: String,
    pub outcome: String,
    pub branch: String,
    pub engine: String,
    pub duration_ms: f64,
    pub trace_id: String,
    pub source: String,
    pub steps: Vec<RunStep>,
}

#[derive(Clone, PartialEq)]
pub struct PendingApproval {
    pub run_id: u64,
    pub node_id: String,
    pub sql: String,
    pub agent: String,
    pub role: String,
    pub env: String,
    pub branch: String,
    pub reason: String,
}

#[derive(Clone, PartialEq)]
pub struct DragState {
    pub kind: String,
    pub node_id: String,
    pub dir: String,
    pub start_x: f64,
    pub start_y: f64,
    pub origin_x: f64,
    pub origin_y: f64,
    pub origin_w: f64,
    pub origin_h: f64,
}

#[derive(Clone, PartialEq)]
pub struct ComfyUi {
    pub workflow: String,
    pub custom_workflows: Vec<(String, Graph)>,
    pub branches: Vec<String>,
    pub graph: Graph,
    pub zoom: f64,
    pub pan_x: f64,
    pub pan_y: f64,
    pub snap: bool,
    pub minimap: bool,
    pub pan_lock: bool,
    pub selected: String,
    pub inspected_step: Option<(String, usize)>,
    pub dock_open: bool,
    pub dock_tab: String,
    pub palette_family: String,
    pub palette_search: String,
    pub palette_open: bool,
    pub linking: Option<(String, usize)>,
    pub mouse_world: (f64, f64),
    pub drag: Option<DragState>,
    pub drag_palette_key: String,
    pub drop_hover: bool,
    pub palette_width: f64,
    pub dock_width: f64,
    pub context_menu: Option<(f64, f64, f64, f64)>,
    pub context_query: String,
    pub feedback: String,
    pub feedback_ok: bool,
    pub flash_node: String,
    pub modal: String,
    pub save_name: String,
    pub import_text: String,
    pub modal_error: String,
    pub toast: String,
    pub prompt: PromptConfig,
    pub running: bool,
    pub paused: bool,
    pub run_id: u64,
    pub pending_approval: Option<PendingApproval>,
    pub approval_action: String,
    pub approve_sql: String,
    pub queue: Vec<RunRecord>,
    pub devices: Vec<Value>,
    pub devices_error: String,
    pub devices_busy: bool,
    pub clients_note: String,
    pub session_expired: bool,
    pub trigger_device_id: String,
    pub invalidated_devices: Vec<String>,
    pub audit: Vec<Value>,
    pub seen_traces: Vec<String>,
    pub last_parsed: Value,
    pub last_decision: Value,
    pub last_result: Value,
}

impl ComfyUi {
    pub fn new(engine: &str, branch: &str) -> Self {
        let engine = if engine.trim().is_empty() {
            "sqlite"
        } else {
            engine
        };
        let branch = if branch.trim().is_empty() {
            "main"
        } else {
            branch
        };
        let workflow = PRESETS[0].to_string();
        let graph = preset_graph(&workflow, engine, branch);
        ComfyUi {
            workflow,
            custom_workflows: Vec::new(),
            branches: Vec::new(),
            graph,
            zoom: 0.7,
            pan_x: 8.0,
            pan_y: 96.0,
            snap: true,
            minimap: true,
            pan_lock: false,
            selected: String::new(),
            inspected_step: None,
            dock_open: true,
            dock_tab: "inspector".to_string(),
            palette_family: "all".to_string(),
            palette_search: String::new(),
            palette_open: true,
            linking: None,
            mouse_world: (0.0, 0.0),
            drag: None,
            drag_palette_key: String::new(),
            drop_hover: false,
            palette_width: 220.0,
            dock_width: 292.0,
            context_menu: None,
            context_query: String::new(),
            feedback: String::new(),
            feedback_ok: true,
            flash_node: String::new(),
            modal: String::new(),
            save_name: String::new(),
            import_text: String::new(),
            modal_error: String::new(),
            toast: String::new(),
            prompt: PromptConfig {
                tool: "query_execute".to_string(),
                agent: "local-user".to_string(),
                role: "branch_dev".to_string(),
                env: "cow_branch".to_string(),
                engine: engine.to_string(),
                branch: branch.to_string(),
                sql: String::new(),
                dry_run: false,
                allow_primary: false,
            },
            running: false,
            paused: false,
            run_id: 0,
            pending_approval: None,
            approval_action: String::new(),
            approve_sql: String::new(),
            queue: Vec::new(),
            devices: Vec::new(),
            devices_error: String::new(),
            devices_busy: false,
            clients_note: String::new(),
            session_expired: false,
            trigger_device_id: String::new(),
            invalidated_devices: Vec::new(),
            audit: Vec::new(),
            seen_traces: Vec::new(),
            last_parsed: Value::Null,
            last_decision: Value::Null,
            last_result: Value::Null,
        }
    }
}

pub fn is_preset_name(name: &str) -> bool {
    PRESETS.contains(&name)
}

pub fn load_ui(engine: &str, branch: &str) -> ComfyUi {
    let mut ui = ComfyUi::new(engine, branch);
    let Some(raw) = api::storage_get(STORAGE_KEY) else {
        return ui;
    };
    let Ok(value) = serde_json::from_str::<Value>(&raw) else {
        return ui;
    };
    let fallback_engine = ui.prompt.engine.clone();
    let fallback_branch = ui.prompt.branch.clone();
    if let Some(saved) = value.get("workflow").and_then(Value::as_str) {
        if is_preset_name(saved) || saved.starts_with("saved:") {
            ui.workflow = saved.to_string();
        }
    }
    if let Some(items) = value.get("custom_workflows").and_then(Value::as_array) {
        for item in items {
            let name = item.get("name").and_then(Value::as_str).unwrap_or("");
            if name.is_empty() {
                continue;
            }
            if let Some(graph) = item
                .get("graph")
                .and_then(|g| parse_graph(g, &fallback_engine, &fallback_branch))
            {
                if let Some(existing) = ui.custom_workflows.iter_mut().find(|(n, _)| n == name) {
                    existing.1 = graph;
                } else {
                    ui.custom_workflows.push((name.to_string(), graph));
                }
            }
        }
    }
    if let Some(graph_value) = value.get("graph") {
        if let Some(graph) = parse_graph(graph_value, &fallback_engine, &fallback_branch) {
            ui.graph = graph;
        }
    }
    if let Some(prompt) = value.get("prompt") {
        if let Some(text) = prompt.get("tool").and_then(Value::as_str) {
            if !text.is_empty() {
                ui.prompt.tool = text.to_string();
            }
        }
        if let Some(text) = prompt.get("agent").and_then(Value::as_str) {
            if !text.is_empty() {
                ui.prompt.agent = text.to_string();
            }
        }
        if let Some(text) = prompt.get("role").and_then(Value::as_str) {
            if !text.is_empty() {
                ui.prompt.role = text.to_string();
            }
        }
        if let Some(text) = prompt.get("env").and_then(Value::as_str) {
            if !text.is_empty() {
                ui.prompt.env = text.to_string();
            }
        }
        if let Some(text) = prompt.get("engine").and_then(Value::as_str) {
            if !text.is_empty() {
                ui.prompt.engine = text.to_string();
            }
        }
        if let Some(text) = prompt.get("branch").and_then(Value::as_str) {
            if !text.is_empty() {
                ui.prompt.branch = text.to_string();
            }
        }
        if let Some(text) = prompt.get("sql").and_then(Value::as_str) {
            ui.prompt.sql = text.to_string();
        }
        if let Some(flag) = prompt.get("dry_run").and_then(Value::as_bool) {
            ui.prompt.dry_run = flag;
        }
        if let Some(flag) = prompt.get("allow_primary").and_then(Value::as_bool) {
            ui.prompt.allow_primary = flag;
        }
    }
    if let Some(n) = value.get("zoom").and_then(Value::as_f64) {
        ui.zoom = n.clamp(0.3, 1.8);
    }
    if let Some(n) = value.get("pan_x").and_then(Value::as_f64) {
        ui.pan_x = n;
    }
    if let Some(n) = value.get("pan_y").and_then(Value::as_f64) {
        ui.pan_y = n;
    }
    if let Some(n) = value.get("palette_width").and_then(Value::as_f64) {
        ui.palette_width = n.clamp(170.0, 360.0);
    }
    if let Some(n) = value.get("dock_width").and_then(Value::as_f64) {
        ui.dock_width = n.clamp(240.0, 540.0);
    }
    if let Some(flag) = value.get("snap").and_then(Value::as_bool) {
        ui.snap = flag;
    }
    if let Some(flag) = value.get("minimap").and_then(Value::as_bool) {
        ui.minimap = flag;
    }
    if let Some(flag) = value.get("pan_lock").and_then(Value::as_bool) {
        ui.pan_lock = flag;
    }
    if let Some(name) = ui.workflow.strip_prefix("saved:") {
        if !ui.custom_workflows.iter().any(|(n, _)| n == name) {
            ui.custom_workflows
                .push((name.to_string(), ui.graph.clone()));
        }
    }
    for node in ui.graph.nodes.iter_mut() {
        node.status = NodeStatus::Idle;
        node.duration_ms = 0.0;
        node.detail.clear();
        node.input_json.clear();
        node.output_json.clear();
    }
    ui
}

pub fn persist_ui(ui: &ComfyUi) {
    let payload = json!({
        "workflow": ui.workflow,
        "custom_workflows": ui.custom_workflows.iter().map(|(name, graph)| json!({"name": name, "graph": graph_json(graph)})).collect::<Vec<_>>(),
        "graph": graph_json(&ui.graph),
        "zoom": ui.zoom,
        "pan_x": ui.pan_x,
        "pan_y": ui.pan_y,
        "palette_width": ui.palette_width,
        "dock_width": ui.dock_width,
        "snap": ui.snap,
        "minimap": ui.minimap,
        "pan_lock": ui.pan_lock,
        "prompt": prompt_json(&ui.prompt),
    });
    if let Ok(text) = serde_json::to_string(&payload) {
        api::storage_set(STORAGE_KEY, &text);
    }
}

pub fn graph_json(graph: &Graph) -> Value {
    json!({
        "nodes": graph.nodes.iter().map(|n| json!({"id": n.id, "key": n.key, "x": n.x, "y": n.y, "w": n.w, "h": n.h, "engine": n.engine, "branch": n.branch})).collect::<Vec<_>>(),
        "edges": graph.edges.iter().map(|e| json!({"id": e.id, "from": e.from, "from_port": e.from_port, "to": e.to, "to_port": e.to_port})).collect::<Vec<_>>(),
    })
}

pub fn prompt_json(prompt: &PromptConfig) -> Value {
    json!({
        "tool": prompt.tool,
        "agent": prompt.agent,
        "role": prompt.role,
        "env": prompt.env,
        "engine": prompt.engine,
        "branch": prompt.branch,
        "sql": prompt.sql,
        "dry_run": prompt.dry_run,
        "allow_primary": prompt.allow_primary,
    })
}

pub fn parse_graph(value: &Value, engine: &str, branch: &str) -> Option<Graph> {
    let mut nodes: Vec<GNode> = Vec::new();
    for item in value.get("nodes")?.as_array()? {
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let key = item
            .get("key")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if id.is_empty() || spec_for(&key).is_none() || nodes.iter().any(|n| n.id == id) {
            continue;
        }
        let default_h = spec_for(&key)
            .map(|spec| node_height(&spec))
            .unwrap_or(120.0);
        let w = item
            .get("w")
            .and_then(Value::as_f64)
            .unwrap_or(NODE_W)
            .clamp(MIN_NODE_W, 900.0);
        let h = item
            .get("h")
            .and_then(Value::as_f64)
            .unwrap_or(default_h)
            .clamp(default_h.max(MIN_NODE_H), 900.0);
        nodes.push(GNode {
            id,
            key,
            x: item.get("x").and_then(Value::as_f64).unwrap_or(40.0),
            y: item.get("y").and_then(Value::as_f64).unwrap_or(40.0),
            w,
            h,
            engine: item
                .get("engine")
                .and_then(Value::as_str)
                .unwrap_or(engine)
                .to_string(),
            branch: item
                .get("branch")
                .and_then(Value::as_str)
                .unwrap_or(branch)
                .to_string(),
            status: NodeStatus::Idle,
            duration_ms: 0.0,
            detail: String::new(),
            input_json: String::new(),
            output_json: String::new(),
        });
    }
    if nodes.is_empty() {
        return None;
    }
    let mut edges: Vec<GEdge> = Vec::new();
    if let Some(items) = value.get("edges").and_then(Value::as_array) {
        for (index, item) in items.iter().enumerate() {
            let from = item.get("from").and_then(Value::as_str).unwrap_or("");
            let to = item.get("to").and_then(Value::as_str).unwrap_or("");
            let from_port = item.get("from_port").and_then(Value::as_u64).unwrap_or(999) as usize;
            let to_port = item.get("to_port").and_then(Value::as_u64).unwrap_or(999) as usize;
            let Some(from_node) = nodes.iter().find(|n| n.id == from) else {
                continue;
            };
            let Some(to_node) = nodes.iter().find(|n| n.id == to) else {
                continue;
            };
            let Some(from_spec) = spec_for(&from_node.key) else {
                continue;
            };
            let Some(to_spec) = spec_for(&to_node.key) else {
                continue;
            };
            let (Some(out_sock), Some(in_sock)) = (
                from_spec.outputs.get(from_port),
                to_spec.inputs.get(to_port),
            ) else {
                continue;
            };
            if out_sock != in_sock || from == to {
                continue;
            }
            let id = item
                .get("id")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("e-{index}-{from}-{to}"));
            if edges.iter().any(|e| e.to == to && e.to_port == to_port) {
                continue;
            }
            edges.push(GEdge {
                id,
                from: from.to_string(),
                from_port,
                to: to.to_string(),
                to_port,
            });
        }
    }
    Some(Graph { nodes, edges })
}

pub fn fresh_node_id(graph: &Graph) -> String {
    for n in 1..9999u32 {
        let candidate = format!("n{n}");
        if !graph.nodes.iter().any(|node| node.id == candidate) {
            return candidate;
        }
    }
    format!("n{}", date_ms() as u64)
}

fn mk_node(id: &str, key: &str, x: f64, y: f64, engine: &str, branch: &str) -> GNode {
    let h = spec_for(key)
        .map(|spec| node_height(&spec))
        .unwrap_or(120.0);
    GNode {
        id: id.to_string(),
        key: key.to_string(),
        x,
        y,
        w: NODE_W,
        h,
        engine: engine.to_string(),
        branch: branch.to_string(),
        status: NodeStatus::Idle,
        duration_ms: 0.0,
        detail: String::new(),
        input_json: String::new(),
        output_json: String::new(),
    }
}

fn mk_edge(id: &str, from: &str, from_port: usize, to: &str, to_port: usize) -> GEdge {
    GEdge {
        id: id.to_string(),
        from: from.to_string(),
        from_port,
        to: to.to_string(),
        to_port,
    }
}

pub fn preset_graph(name: &str, engine: &str, branch: &str) -> Graph {
    match name {
        "Branch + Migrate + Test" => Graph {
            nodes: vec![
                mk_node("n1", "prompt_injector", 30.0, 40.0, engine, branch),
                mk_node("n2", "cow_branch_gate", 300.0, 40.0, engine, branch),
                mk_node("n3", "snapshot_checkpoint", 570.0, 40.0, engine, branch),
                mk_node("n4", "ast_parser", 840.0, 40.0, engine, branch),
                mk_node("n5", "policy_gate", 1110.0, 40.0, engine, branch),
                mk_node("n6", "approval_gate", 1380.0, 40.0, engine, branch),
                mk_node("n7", "tool:query_execute", 1650.0, 40.0, engine, branch),
                mk_node("n8", "pii_mask", 1920.0, 40.0, engine, branch),
                mk_node("n9", "audit_sink", 2190.0, 20.0, engine, branch),
                mk_node("n10", "diff_viewer", 2190.0, 170.0, engine, branch),
                mk_node("n11", "webhook_sink", 2460.0, 20.0, engine, branch),
            ],
            edges: vec![
                mk_edge("e1", "n1", 0, "n2", 1),
                mk_edge("e2", "n2", 0, "n3", 0),
                mk_edge("e3", "n2", 1, "n3", 1),
                mk_edge("e4", "n3", 0, "n4", 1),
                mk_edge("e5", "n3", 1, "n4", 0),
                mk_edge("e6", "n4", 0, "n5", 0),
                mk_edge("e7", "n3", 0, "n5", 1),
                mk_edge("e8", "n5", 0, "n6", 0),
                mk_edge("e9", "n6", 0, "n7", 0),
                mk_edge("e10", "n3", 0, "n7", 1),
                mk_edge("e11", "n7", 0, "n8", 0),
                mk_edge("e12", "n7", 1, "n9", 0),
                mk_edge("e13", "n6", 1, "n9", 0),
                mk_edge("e14", "n8", 1, "n9", 0),
                mk_edge("e15", "n8", 0, "n10", 0),
                mk_edge("e16", "n5", 1, "n11", 0),
            ],
        },
        "PII-Masked Analytics" => Graph {
            nodes: vec![
                mk_node("n1", "prompt_injector", 30.0, 40.0, engine, branch),
                mk_node("n2", "cow_branch_gate", 300.0, 40.0, engine, branch),
                mk_node("n3", "ast_parser", 570.0, 40.0, engine, branch),
                mk_node("n4", "policy_gate", 840.0, 40.0, engine, branch),
                mk_node("n5", "tool:query_execute", 1110.0, 40.0, engine, branch),
                mk_node("n6", "pii_mask", 1380.0, 40.0, engine, branch),
                mk_node("n7", "result_redactor", 1650.0, 40.0, engine, branch),
                mk_node("n8", "audit_sink", 1920.0, 20.0, engine, branch),
                mk_node("n9", "diff_viewer", 1920.0, 170.0, engine, branch),
            ],
            edges: vec![
                mk_edge("e1", "n1", 0, "n2", 1),
                mk_edge("e2", "n2", 0, "n3", 1),
                mk_edge("e3", "n2", 1, "n3", 0),
                mk_edge("e4", "n3", 0, "n4", 0),
                mk_edge("e5", "n2", 0, "n4", 1),
                mk_edge("e6", "n4", 0, "n5", 0),
                mk_edge("e7", "n2", 0, "n5", 1),
                mk_edge("e8", "n5", 0, "n6", 0),
                mk_edge("e9", "n6", 0, "n7", 0),
                mk_edge("e10", "n7", 0, "n9", 0),
                mk_edge("e11", "n3", 1, "n8", 0),
                mk_edge("e12", "n4", 1, "n8", 0),
                mk_edge("e13", "n5", 1, "n8", 0),
                mk_edge("e14", "n6", 1, "n8", 0),
            ],
        },
        _ => Graph {
            nodes: vec![
                mk_node("n1", "mcp_trigger", 30.0, 40.0, engine, branch),
                mk_node("n2", "cow_branch_gate", 300.0, 40.0, engine, branch),
                mk_node("n3", "ast_parser", 570.0, 40.0, engine, branch),
                mk_node("n4", "policy_gate", 840.0, 40.0, engine, branch),
                mk_node("n5", "tool:query_execute", 1110.0, 40.0, engine, branch),
                mk_node("n6", "pii_mask", 1380.0, 40.0, engine, branch),
                mk_node("n7", "audit_sink", 1650.0, 20.0, engine, branch),
                mk_node("n8", "diff_viewer", 1650.0, 170.0, engine, branch),
            ],
            edges: vec![
                mk_edge("e1", "n1", 0, "n2", 0),
                mk_edge("e2", "n1", 1, "n2", 1),
                mk_edge("e3", "n2", 0, "n3", 1),
                mk_edge("e4", "n2", 1, "n3", 0),
                mk_edge("e5", "n3", 0, "n4", 0),
                mk_edge("e6", "n2", 0, "n4", 1),
                mk_edge("e7", "n4", 0, "n5", 0),
                mk_edge("e8", "n2", 0, "n5", 1),
                mk_edge("e9", "n5", 0, "n6", 0),
                mk_edge("e10", "n5", 1, "n7", 0),
                mk_edge("e11", "n3", 1, "n7", 0),
                mk_edge("e12", "n4", 1, "n7", 0),
                mk_edge("e13", "n6", 0, "n8", 0),
                mk_edge("e14", "n6", 1, "n7", 0),
            ],
        },
    }
}

pub const NODE_W: f64 = 224.0;
pub const MIN_NODE_W: f64 = 196.0;
pub const MIN_NODE_H: f64 = 112.0;
pub const MIN_NODE_X: f64 = 20.0;
pub const MIN_NODE_Y: f64 = 20.0;
pub const NODE_HEAD_H: f64 = 30.0;
pub const NODE_META_H: f64 = 22.0;
pub const NODE_DETAIL_H: f64 = 22.0;
pub const PORT_ROW_H: f64 = 18.0;
pub const NODE_PAD_BOTTOM: f64 = 4.0;

pub fn node_height(spec: &NodeSpec) -> f64 {
    let rows = spec.inputs.len().max(spec.outputs.len()).max(1) as f64;
    NODE_HEAD_H + NODE_META_H + rows * PORT_ROW_H + NODE_DETAIL_H + NODE_PAD_BOTTOM
}

pub fn port_y(node: &GNode, index: usize) -> f64 {
    node.y + NODE_HEAD_H + NODE_META_H + index as f64 * PORT_ROW_H + PORT_ROW_H / 2.0
}

pub fn node_min_height(spec: &NodeSpec) -> f64 {
    node_height(spec).max(MIN_NODE_H)
}

pub fn node_visual_width(node: &GNode) -> f64 {
    node.w.max(MIN_NODE_W)
}

pub fn node_visual_height(node: &GNode, spec: &NodeSpec) -> f64 {
    node.h.max(node_min_height(spec))
}

pub fn run_order(graph: &Graph) -> Vec<String> {
    use std::collections::{HashMap, HashSet};
    let mut adjacency: HashMap<String, Vec<String>> = HashMap::new();
    let mut indeg: HashMap<String, usize> = graph.nodes.iter().map(|n| (n.id.clone(), 0)).collect();
    for edge in graph.edges.iter() {
        if !indeg.contains_key(&edge.from) || !indeg.contains_key(&edge.to) {
            continue;
        }
        adjacency
            .entry(edge.from.clone())
            .or_default()
            .push(edge.to.clone());
        *indeg.entry(edge.to.clone()).or_insert(0) += 1;
    }
    let mut reachable: HashSet<String> = HashSet::new();
    let mut stack: Vec<String> = graph
        .nodes
        .iter()
        .filter(|n| {
            n.key == "mcp_trigger"
                || n.key == "prompt_injector"
                || indeg.get(&n.id).copied().unwrap_or(0) == 0
        })
        .map(|n| n.id.clone())
        .collect();
    if stack.is_empty() && !graph.nodes.is_empty() {
        stack.push(graph.nodes[0].id.clone());
    }
    while let Some(current) = stack.pop() {
        if !reachable.insert(current.clone()) {
            continue;
        }
        if let Some(nexts) = adjacency.get(&current) {
            for next in nexts {
                stack.push(next.clone());
            }
        }
    }
    if reachable.is_empty() {
        reachable = graph.nodes.iter().map(|n| n.id.clone()).collect();
    }
    let mut remaining: Vec<GNode> = graph
        .nodes
        .iter()
        .filter(|n| reachable.contains(&n.id))
        .cloned()
        .collect();
    remaining.sort_by(|a, b| {
        a.x.partial_cmp(&b.x)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.y.partial_cmp(&b.y).unwrap_or(std::cmp::Ordering::Equal))
    });
    let mut order: Vec<String> = Vec::new();
    let mut placed: HashSet<String> = HashSet::new();
    while !remaining.is_empty() {
        let mut picked: Option<usize> = None;
        for (index, node) in remaining.iter().enumerate() {
            let ready = graph
                .edges
                .iter()
                .filter(|e| e.to == node.id && reachable.contains(&e.from))
                .all(|e| placed.contains(&e.from));
            if ready {
                picked = Some(index);
                break;
            }
        }
        let index = picked.unwrap_or(0);
        let node = remaining.remove(index);
        placed.insert(node.id.clone());
        order.push(node.id);
    }
    order
}

pub fn auto_layout(graph: &Graph) -> Vec<(String, f64, f64)> {
    use std::collections::HashMap;
    let mut level: HashMap<String, usize> = graph.nodes.iter().map(|n| (n.id.clone(), 0)).collect();
    for _ in 0..graph.nodes.len() {
        let mut changed = false;
        for edge in graph.edges.iter() {
            if let (Some(&from_level), Some(&to_level)) =
                (level.get(&edge.from), level.get(&edge.to))
            {
                if to_level < from_level + 1 {
                    level.insert(edge.to.clone(), from_level + 1);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    let mut nodes: Vec<&GNode> = graph.nodes.iter().collect();
    nodes.sort_by(|a, b| {
        a.y.partial_cmp(&b.y)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.x.partial_cmp(&b.x).unwrap_or(std::cmp::Ordering::Equal))
    });
    let mut rows: HashMap<usize, usize> = HashMap::new();
    let mut out = Vec::new();
    for node in nodes {
        let lv = *level.get(&node.id).unwrap_or(&0);
        let row = *rows.get(&lv).unwrap_or(&0);
        rows.insert(lv, row + 1);
        out.push((
            node.id.clone(),
            40.0 + lv as f64 * 268.0,
            40.0 + row as f64 * 156.0,
        ));
    }
    out
}

pub fn date_ms() -> f64 {
    js_sys::Date::now()
}

pub fn now_iso() -> String {
    let text: String = js_sys::Date::new_0().to_iso_string().into();
    text
}

pub fn today_prefix() -> String {
    now_iso().chars().take(10).collect()
}

pub fn short_clock(iso: &str) -> String {
    if iso.len() >= 19 {
        iso.chars().skip(11).take(8).collect()
    } else {
        iso.chars().take(8).collect()
    }
}

pub fn fmt_ms(ms: f64) -> String {
    if ms <= 0.0 {
        "<1 ms".to_string()
    } else if ms < 1.0 {
        format!("{ms:.2} ms")
    } else if ms < 1000.0 {
        format!("{ms:.1} ms")
    } else {
        format!("{:.2} s", ms / 1000.0)
    }
}

pub fn pretty(value: &Value) -> String {
    api::pretty(value)
}

pub fn json_string_list(value: &Value, key: &str) -> Vec<String> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

pub fn short_text(text: &str, max: usize) -> String {
    let single = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if single.chars().count() <= max {
        single
    } else {
        format!(
            "{}...",
            single
                .chars()
                .take(max.saturating_sub(3))
                .collect::<String>()
        )
    }
}

pub fn sql_looks_write(sql: &str) -> bool {
    let upper = sql.trim_start().to_ascii_uppercase();
    [
        "INSERT", "UPDATE", "DELETE", "CREATE", "ALTER", "DROP", "TRUNCATE", "REPLACE", "MERGE",
        "UPSERT",
    ]
    .iter()
    .any(|prefix| upper.starts_with(prefix))
}

pub fn mcp_config_json(prompt: &PromptConfig) -> String {
    let value = json!({
        "mcpServers": {
            "backwrite": {
                "command": "npx",
                "args": ["-y", "@backwrite/mcp"],
                "env": {
                    "BACKWRITE_DAEMON_URL": api::current_origin(),
                    "BACKWRITE_AGENT_ID": prompt.agent,
                    "BACKWRITE_AGENT_ROLE": prompt.role,
                    "BACKWRITE_ENVIRONMENT": prompt.env,
                    "BACKWRITE_BRANCH": prompt.branch,
                }
            }
        }
    });
    serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".to_string())
}
