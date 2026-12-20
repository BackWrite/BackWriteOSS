// SPDX-License-Identifier: Apache-2.0
use crate::branch_model as m;
use crate::state::{auth_failed, navigate, spawn_load_schema, StudioState};
use crate::ui::{
    auth_banner, empty_state, icon_markup, page_title, pre_box, status_pill, StyledSelect,
};
use crate::{api, Page};
use dioxus::prelude::*;
use serde_json::{json, Value};

struct RefreshTimer {
    id: Option<i32>,
    _callback: wasm_bindgen::closure::Closure<dyn FnMut()>,
}
impl Drop for RefreshTimer {
    fn drop(&mut self) {
        if let (Some(window), Some(id)) = (web_sys::window(), self.id) {
            window.clear_interval_with_handle(id);
        }
    }
}

#[derive(Clone)]
struct BranchUi {
    database: String,
    data: Vec<Value>,
    locks: Vec<Value>,
    search: String,
    status: String,
    author: String,
    sort: String,
    view: String,
    loading: bool,
    busy: bool,
    error: String,
    result: String,
    revision: u64,
    generation: u64,
    modal: String,
    target: Value,
    name: String,
    parent: String,
    ttl: String,
    port: String,
    agent: String,
    idle: String,
    source: String,
    snapshot: String,
    scope_mode: String,
    scope_tables: Vec<Value>,
    scope_loading: bool,
    scope_generation: u64,
    selected_tables: Vec<String>,
    schema_only_tables: Vec<String>,
    table_search: String,
    auto_fk: bool,
    keep_unselected_empty: bool,
    row_limit: String,
    row_filter: String,
    pii_mode: String,
    ast_mode: String,
    assigned_role: String,
    agent_lock: bool,
    create_step: usize,
    pitr_kind: String,
    pitr_coordinate: String,
    pitr_preflight: Value,
    snapshots: Vec<Value>,
    pinned: bool,
    confirmation: String,
    reveal: bool,
}
impl Default for BranchUi {
    fn default() -> Self {
        Self {
            database: String::new(),
            data: vec![],
            locks: vec![],
            search: String::new(),
            status: "all".to_string(),
            author: "all".to_string(),
            sort: "active".to_string(),
            view: "cards".to_string(),
            loading: false,
            busy: false,
            error: String::new(),
            result: String::new(),
            revision: 0,
            generation: 0,
            modal: String::new(),
            target: Value::Null,
            name: String::new(),
            parent: "main".to_string(),
            ttl: "1440".to_string(),
            port: String::new(),
            agent: String::new(),
            idle: "15".to_string(),
            source: "branch".to_string(),
            snapshot: String::new(),
            scope_mode: "full-cow".to_string(),
            scope_tables: Vec::new(),
            scope_loading: false,
            scope_generation: 0,
            selected_tables: Vec::new(),
            schema_only_tables: Vec::new(),
            table_search: String::new(),
            auto_fk: true,
            keep_unselected_empty: false,
            row_limit: "1000".to_string(),
            row_filter: String::new(),
            pii_mode: "mask-wire".to_string(),
            ast_mode: "strict".to_string(),
            assigned_role: "masked_agent".to_string(),
            agent_lock: false,
            create_step: 1,
            pitr_kind: "time".to_string(),
            pitr_coordinate: String::new(),
            pitr_preflight: Value::Null,
            snapshots: Vec::new(),
            pinned: false,
            confirmation: String::new(),
            reveal: false,
        }
    }
}
fn endpoint(branch: &Value, suffix: &str) -> String {
    format!(
        "/v1/branches/{}{}?instance={}",
        api::encode_segment(m::text(branch, "name")),
        suffix,
        api::encode_segment(m::text(branch, "instance"))
    )
}
fn open(mut ui: Signal<BranchUi>, action: &str, branch: Value) {
    let mut s = ui.write();
    s.modal = action.to_string();
    s.parent = m::text(&branch, "name").to_string();
    s.target = branch;
    s.confirmation.clear();
    s.name.clear();
    s.create_step = 1;
    s.scope_mode = "full-cow".to_string();
    s.keep_unselected_empty = false;
    s.auto_fk = true;
    s.row_limit = "1000".to_string();
    s.row_filter.clear();
    s.pii_mode = "mask-wire".to_string();
    s.ast_mode = "strict".to_string();
    s.assigned_role = "masked_agent".to_string();
    s.source = "branch".to_string();
    s.snapshot.clear();
    s.scope_generation += 1;
    s.scope_tables.clear();
    s.scope_loading = false;
    s.selected_tables.clear();
    s.schema_only_tables.clear();
    s.table_search.clear();
    s.agent_lock = false;
    s.pitr_coordinate.clear();
    s.pitr_preflight = Value::Null;
    s.reveal = false;
    s.error.clear();
}
fn jump(mut studio: Signal<StudioState>, active: Signal<Page>, branch: Value, page: Page) {
    studio.write().sql_instance = m::text(&branch, "instance").to_string();
    studio.write().selected_branch = m::text(&branch, "name").to_string();
    studio.write().sql_environment = "cow_branch".to_string();
    studio.write().schema.clear();
    studio.write().studio_rows = Value::Null;
    spawn_load_schema(studio, m::text(&branch, "name").to_string());
    navigate(active, page);
}
fn run(mut ui: Signal<BranchUi>, mut studio: Signal<StudioState>, database: String) {
    if ui.peek().busy {
        return;
    }
    let form = ui.peek().clone();
    let action = form.modal.clone();
    let branch = form.target.clone();
    let name = m::text(&branch, "name").to_string();
    let token = studio.peek().token.clone();
    let mut payload = json!({"instance":database});
    let path = if action == "fork" {
        if form.name.trim().is_empty() {
            ui.write().error = "Enter a branch name".to_string();
            return;
        }
        let database_engine = studio
            .read()
            .instances
            .iter()
            .find(|instance| m::text(instance, "name") == database)
            .map(|instance| m::text(instance, "engine").to_string())
            .unwrap_or_else(|| m::text(&branch, "engine").to_string());
        if database_engine != "sqlite"
            && (form.scope_mode != "full-cow" || form.pii_mode == "scrub-clone")
        {
            ui.write().error = format!(
                "Non-full-cow scope and scrub-clone only execute on embedded SQLite branches; engine '{}' supports Full CoW Clone only",
                database_engine
            );
            return;
        }
        let Ok(ttl) = form.ttl.parse::<u32>() else {
            ui.write().error = "TTL must be a whole number of minutes".to_string();
            return;
        };
        let Ok(idle) = form.idle.parse::<u32>() else {
            ui.write().error = "Idle sleep must be a whole number of minutes".to_string();
            return;
        };
        payload["idle_sleep_minutes"] = json!(idle);
        payload["pinned"] = json!(form.pinned);
        let table_selected = matches!(
            form.scope_mode.as_str(),
            "selected-with-data" | "selected-without-data" | "subset"
        );
        if table_selected && form.selected_tables.is_empty() {
            ui.write().error = "Select at least one table for this data scope".to_string();
            return;
        }
        payload["scope_mode"] = json!(form.scope_mode);
        payload["pii_mode"] = json!(form.pii_mode);
        payload["ast_mode"] = json!(form.ast_mode);
        payload["assigned_role"] = json!(form.assigned_role);
        if table_selected {
            payload["selected_tables"] = json!(form.selected_tables);
            payload["schema_only_tables"] = json!(form.schema_only_tables);
            payload["keep_unselected_empty"] = json!(form.keep_unselected_empty);
            payload["auto_fk"] = json!(form.auto_fk);
        }
        match m::scope_row_limit(&form.scope_mode, &form.row_limit) {
            Ok(Some(limit)) => payload["row_limit"] = json!(limit),
            Ok(None) => {}
            Err(error) => {
                ui.write().error = error.to_string();
                return;
            }
        }
        if form.scope_mode == "subset" && !form.row_filter.trim().is_empty() {
            payload["row_filter"] = json!(form.row_filter.trim());
        }
        if form.source == "pitr" {
            if form.snapshot.is_empty() || form.pitr_coordinate.trim().is_empty() {
                ui.write().error =
                    "Choose a verified snapshot and enter the exact recovery coordinate"
                        .to_string();
                return;
            }
            let ready = !form.pitr_preflight.is_null()
                && form.pitr_preflight.get("ready").and_then(Value::as_bool) == Some(true);
            let pitr_payload = json!({"instance":database,"snapshot":form.snapshot,"branch":form.name.trim(),"mode":"fork","target_kind":form.pitr_kind,"coordinate":form.pitr_coordinate.trim(),"execute":ready});
            let path = "/v1/snapshots/restore".to_string();
            ui.write().busy = true;
            ui.write().error.clear();
            let token = token.clone();
            let generation = form.generation;
            spawn(async move {
                let response = api::post_json(&path, &token, &pitr_payload).await;
                if generation != ui.peek().generation {
                    return;
                }
                ui.write().busy = false;
                if auth_failed(studio, &response) {
                    return;
                }
                if !response.ok {
                    ui.write().error = api::error_message(&response);
                    return;
                }
                if ready {
                    ui.write().result = format!(
                        "Point-in-time branch created\\n{}",
                        api::pretty(&response.data)
                    );
                    ui.write().modal.clear();
                    ui.write().revision += 1;
                } else {
                    ui.write().pitr_preflight = response.data;
                }
            });
            return;
        }
        if form.source == "snapshot" {
            if form.snapshot.is_empty() {
                ui.write().error = "Select a snapshot from this database".to_string();
                return;
            }
            payload["from_snapshot"] = json!(form.snapshot);
        }
        payload["name"] = json!(form.name.trim());
        payload["from"] = json!(form.parent);
        payload["ttl_minutes"] = json!(ttl);
        if !form.agent.trim().is_empty() {
            payload["claim_agent"] = json!(form.agent.trim());
        } else if form.agent_lock {
            let claim = studio.peek().account_username.clone();
            payload["claim_agent"] = json!(if claim.is_empty() {
                "local-user".to_string()
            } else {
                claim
            });
        }
        if !form.port.trim().is_empty() {
            let Ok(port) = form.port.parse::<u16>() else {
                ui.write().error =
                    "Port must be between 1 and 65535, or blank for automatic allocation"
                        .to_string();
                return;
            };
            if port == 0 {
                ui.write().error =
                    "Leave port blank for embedded or automatic allocation".to_string();
                return;
            }
            payload["port"] = json!(port);
        }
        "/v1/branches".to_string()
    } else {
        match action.as_str() {
            "extend" => payload["extend_minutes"] = json!(1440),
            "pin" => payload["pinned"] = json!(!m::flag(&branch, "pinned")),
            "reset" => {
                if !form.name.trim().is_empty() {
                    payload["to"] = json!(form.name.trim());
                }
            }
            "snapshot" => {
                if !form.name.trim().is_empty() {
                    payload["tag"] = json!(form.name.trim());
                }
            }
            "release" => {
                payload["agent_id"] = json!(m::active_lock(&branch, &form.locks, m::now())
                    .map(|l| m::text(l, "agent_id"))
                    .unwrap_or(""))
            }
            "review" => {
                payload = json!({"source_branch":name,"target":"main","title":format!("Merge {name} into main"),"author":"human"})
            }
            _ => {}
        }
        match action.as_str() {
            "extend" | "pin" => endpoint(&branch, "/retention"),
            "review" => "/v1/releases".to_string(),
            "delete" => endpoint(&branch, ""),
            "release"
                if form.locks.iter().any(|l| {
                    m::text(l, "instance") == m::text(&branch, "instance")
                        && m::text(l, "branch") == name
                        && m::date(l, "expires_at").is_some_and(|t| t > m::now())
                }) =>
            {
                payload["branch"] = json!(name);
                "/v1/multiplayer/locks/release".to_string()
            }
            other => endpoint(&branch, &format!("/{other}")),
        }
    };
    ui.write().busy = true;
    ui.write().error.clear();
    spawn(async move {
        let response = if action == "delete" {
            api::delete_json(&path, &token).await
        } else {
            api::post_json(&path, &token, &payload).await
        };
        ui.write().busy = false;
        if auth_failed(studio, &response) {
            ui.write().error = "Reconnect to the daemon".to_string();
            return;
        }
        if !response.ok {
            ui.write().error = api::error_message(&response);
            return;
        }
        if action == "snapshot" {
            studio.write().snapshots.insert(0, response.data.clone());
        }
        ui.write().result = format!(
            "{} · {}\n{}",
            action,
            if name.is_empty() {
                form.name.as_str()
            } else {
                &name
            },
            api::pretty(&response.data)
        );
        if action == "review" {
            let id = m::text(&response.data, "release_id");
            if !id.is_empty() {
                let checks = api::post_json(
                    &format!("/v1/releases/{}/checks", api::encode_segment(id)),
                    &token,
                    &json!({}),
                )
                .await;
                if !checks.ok {
                    ui.write().error = format!(
                        "Review created; checks did not pass: {}",
                        api::error_message(&checks)
                    );
                }
                ui.write()
                    .result
                    .push_str(&format!("\nChecks:\n{}", api::pretty(&checks.data)));
            }
        }
        ui.write().modal.clear();
        ui.write().revision += 1;
    });
}
fn diff(mut ui: Signal<BranchUi>, mut studio: Signal<StudioState>, branch: Value) {
    let token = studio.peek().token.clone();
    let path = endpoint(&branch, "/diff");
    let instance = m::text(&branch, "instance").to_string();
    let name = m::text(&branch, "name").to_string();
    let generation = ui.peek().generation;
    ui.write().busy = true;
    ui.write().error.clear();
    spawn(async move {
        let response = api::get_json(&path, &token).await;
        if generation != ui.peek().generation {
            ui.write().busy = false;
            return;
        }
        if auth_failed(studio, &response) {
            ui.write().busy = false;
            return;
        }
        if !response.ok {
            ui.write().busy = false;
            ui.write().error = api::error_message(&response);
            return;
        }
        let base = api::post_json(
            "/v1/gateway/schema",
            &token,
            &json!({"instance":instance,"branch":"main","agent_id":"human","role":"branch_dev"}),
        )
        .await;
        let target = api::post_json(
            "/v1/gateway/schema",
            &token,
            &json!({"instance":instance,"branch":name,"agent_id":"human","role":"branch_dev"}),
        )
        .await;
        if generation != ui.peek().generation {
            ui.write().busy = false;
            return;
        }
        let data = json!({"instance":instance,"branch":name,"against":"main","summary":response.data,"base":if base.ok{base.data}else{Value::Null},"target":if target.ok{target.data}else{Value::Null}});
        studio.write().branch_diff = data.to_string();
        ui.write().busy = false;
        open(ui, "diff", branch);
    });
}
#[component]
fn EngineMark(engine: String) -> Element {
    if let Some(src) = crate::engine_logos::engine_logo_data_uri(&engine) {
        rsx! {img{class:"br-engine-logo",src,alt:"", "aria-hidden":"true"}}
    } else {
        icon_markup("database")
    }
}
#[component]
fn Actions(
    branch: Value,
    locked: bool,
    busy: bool,
    on_action: EventHandler<(String, Value)>,
    on_jump: EventHandler<(Page, Value)>,
) -> Element {
    let name = m::text(&branch, "name");
    let protected = name == "main" || m::text(&branch, "state") == "FROZEN";
    let sql = m::sql_engine(m::text(&branch, "engine"));
    let sleep = if m::text(&branch, "state") == "SLEEPING" {
        "wake"
    } else {
        "sleep"
    };
    rsx! {
        div{class:"br-jumps",
            for (label,page,icon) in [("SQL Pad",Page::Sql,"terminal"),("Table Studio",Page::TableStudio,"table")] {
                {let b=branch.clone();rsx!{button{class:"btn btn-secondary btn-sm",disabled:busy||!sql,title:if sql{"Open on this exact database and branch"}else{"This engine uses native commands, not SQL; use its connection URI"},onclick:move |_|on_jump.call((page,b.clone())),{icon_markup(icon)} "{label}"}}}
            }
            {let b=branch.clone();rsx!{button{class:"btn btn-secondary btn-sm",disabled:busy||name=="main",onclick:move |_|on_action.call(("diff".to_string(),b.clone())),{icon_markup("swap-vertical")} "Schema Diff"}}}
            {let b=branch.clone();rsx!{button{class:"btn btn-secondary btn-sm",disabled:busy||protected||locked,title:if locked{"Release the lock before changing runtime state"}else{"Stop or restart the isolated branch runtime"},onclick:move |_|on_action.call((sleep.to_string(),b.clone())),{icon_markup(if sleep=="wake"{"media-play"}else{"moon"})} if sleep=="wake"{"Wake"}else{"Sleep"}}}}
        }
        div{class:"br-lifecycle",
            for (action,label,icon) in [("snapshot","Snapshot / Commit","camera"),("fork","Fork","tree"),("reset","Reset","rotate-clockwise"),("review","PR / Merge","share"),("delete","Delete","bin")] {
                {let b=branch.clone();let no=busy||((action=="reset"||action=="delete")&&(protected||locked||m::flag(&branch,"pinned")))||(action=="review"&&(!m::flag(&branch,"review_supported")||protected));
                 rsx!{button{class:if action=="delete"{"br-action danger-text"}else{"br-action"},disabled:no,title:if action=="review"&&!m::flag(&branch,"review_supported"){"The release API is not instance-scoped; review is available only for PostgreSQL on the daemon default database"}else if no{"Protected, pinned, locked, or busy branch"}else{"Review this operation before execution"},onclick:move |_|on_action.call((action.to_string(),b.clone())),{icon_markup(icon)} "{label}"}}}
            }
        }
    }
}
#[component]
fn BranchCard(
    branch: Value,
    locks: Vec<Value>,
    busy: bool,
    on_action: EventHandler<(String, Value)>,
    on_jump: EventHandler<(Page, Value)>,
) -> Element {
    let name = m::text(&branch, "name").to_string();
    let main = name == "main";
    let engine = m::text(&branch, "engine").to_string();
    let state = m::text(&branch, "state");
    let lock = m::active_lock(&branch, &locks, m::now());
    let locked = lock.is_some();
    let owner = lock.map(|l| m::text(l, "agent_id")).unwrap_or("");
    let parent = m::text(&branch, "parent_branch");
    let port = branch.get("port").and_then(Value::as_u64);
    let endpoint = match port {
        Some(0) => "Embedded · no TCP port".to_string(),
        Some(n) => format!("127.0.0.1:{n}"),
        None => "Port not reported".to_string(),
    };
    let delta = branch
        .get("cow_delta_bytes")
        .and_then(Value::as_u64)
        .map(m::bytes)
        .unwrap_or("Not reported".to_string());
    let allocated = branch
        .pointer("/disk_usage/allocated_bytes")
        .and_then(Value::as_u64)
        .map(m::bytes)
        .unwrap_or("Not reported".to_string());
    let safety = branch.get("safety_policy").filter(|v| !v.is_null());
    let safety_scope = safety.map(|p| m::text(p, "scope_mode")).unwrap_or("");
    let safety_pii = safety.map(|p| m::text(p, "pii_mode")).unwrap_or("");
    let safety_ast = safety.map(|p| m::text(p, "ast_mode")).unwrap_or("");
    let safety_role = safety.map(|p| m::text(p, "assigned_role")).unwrap_or("");
    let forkpoint = [
        m::text(&branch, "parent_lsn"),
        m::text(&branch, "parent_gtid"),
        m::text(&branch, "base_snapshot_id"),
    ]
    .into_iter()
    .find(|s| !s.is_empty())
    .unwrap_or("not recorded");
    rsx! {
        article{class:if main{"br-card br-card-main"}else{"br-card"},
            div{class:"br-card-identity",
                EngineMark{engine:engine.clone()}
                div{class:"br-identity-text",h3{class:"mono", "{name}"} span{class:"br-sub", "{m::engine_label(&engine)} @ {m::text(&branch,\"version\")} · {m::text(&branch,\"instance\")}"}}
                {status_pill(state,if state=="RUNNING"{"green"}else if state=="ERROR"{"red"}else{"slate"})}
            crate::management::ManagementMenu {
                label:format!("Manage branch {name}"),
                items:vec![
                    ("connect".to_string(),"Connection URI".to_string(),"link".to_string()),
                    ("inspect".to_string(),"Inspect branch".to_string(),"eye".to_string()),
                    ("fork".to_string(),"Fork branch".to_string(),"tree".to_string()),
                    ("snapshot".to_string(),"Snapshot / Commit".to_string(),"camera".to_string()),
                    ("delete".to_string(),"Delete branch".to_string(),"bin".to_string())
                ],
                on_select:{let b=branch.clone();move |action:String| on_action.call((action,b.clone()))}
            }

            }
            div{class:"br-lineage-caption",{icon_markup("tree")} if main{span{"Protected base"}}else{span{"Forked from " strong{class:"mono","{parent}"}}} span{class:"br-role",if main{"Protected"}else if m::flag(&branch,"pinned"){"Pinned CoW"}else{"Ephemeral CoW"}}}
            div{class:"br-fork-point mono",title:"Recorded LSN, GTID, or base snapshot; commit distance is shown only when reported", "Fork point: {forkpoint}"}
            div{class:"br-binding",span{class:"mono",div{"Engine: {endpoint}"}small{class:"br-sub", "Gateway wire: not reported"}} {let b=branch.clone();rsx!{button{class:"br-icon-btn",title:"Connection URI — masked by default",disabled:m::text(&branch,"connection_uri").is_empty(),onclick:move |_|on_action.call(("connect".to_string(),b.clone())),{icon_markup("copy")}}}}}
            div{class:"br-resource-grid",
                div{span{"CoW delta"} strong{class:"mono","{delta}"}}
                div{title:"Allocated blocks are not CoW-exclusive delta; reflinked blocks may be counted in both branches",span{"Allocated disk"} strong{class:"mono","{allocated}"}}
                div{span{"Time to live"} strong{class:"mono","{m::ttl_label(&branch,m::now())}"}}
            }
            div{class:"br-retention",span{class:"br-sub","{m::author(&branch,&locks,m::now())} · current operator"}
                {let b=branch.clone();rsx!{button{class:"btn-link",disabled:busy||main||branch.get("ttl_minutes").and_then(Value::as_u64)==Some(0)||m::flag(&branch,"pinned"),onclick:move |_|on_action.call(("extend".to_string(),b.clone())),"+24h"}}}
                {let b=branch.clone();rsx!{button{class:"btn-link",disabled:busy||main,"aria-pressed":m::flag(&branch,"pinned").to_string(),onclick:move |_|on_action.call(("pin".to_string(),b.clone())),if m::flag(&branch,"pinned"){"Unpin"}else{"Pin"}}}}
            }
            div{class:if locked{"br-lock br-lock-held"}else{"br-lock"},
                {icon_markup(if locked{"padlock"}else{"tick"})}
                if locked{span{"Locked by {owner}"} {let b=branch.clone();rsx!{button{class:"btn-link",disabled:busy,onclick:move |_|on_action.call(("release".to_string(),b.clone())),"Release lock"}}}}else{span{"No reported active lock"}}
            }
            div{class:"br-safety",
                if safety.is_some() {
                    span{title:"Selected branch data scope","Scope: {safety_scope}"}
                    span{title:"Selected branch PII protection","PII: {safety_pii}"}
                    span{title:"Selected branch AST guardrail mode","AST: {safety_ast}"}
                    span{title:"Assigned branch role","Role: {safety_role}"}
                } else {
                    span{title:"No branch safety policy stored","AST: not reported"}
                    span{title:"No branch safety policy stored","PII mask: not reported"}
                }
            }
            if let Some(error)=branch.get("inspection_error").and_then(Value::as_str){div{class:"alert alert-error","{error}"}}
            Actions{branch:branch.clone(),locked,busy,on_action,on_jump}
        }
    }
}
#[component]
pub fn BranchDiffPanel(studio: Signal<StudioState>) -> Element {
    let s = studio.read();
    let data: Value = serde_json::from_str(&s.branch_diff).unwrap_or(Value::Null);
    if data.is_null() {
        return rsx! {};
    }
    let base = data.get("base").and_then(Value::as_array);
    let target = data.get("target").and_then(Value::as_array);
    let mut tables = std::collections::BTreeSet::new();
    for table in base
        .into_iter()
        .flatten()
        .chain(target.into_iter().flatten())
    {
        tables.insert(m::text(table, "table").to_string());
    }
    rsx! {section{class:"br-diff",h3{"Schema comparison"} p{class:"br-sub","{m::text(&data,\"instance\")} · main → {m::text(&data,\"branch\")}"}
        div{class:"br-diff-head",span{"main · base"} span{"{m::text(&data,\"branch\")} · branch"}}
        if base.is_none()||target.is_none(){div{class:"alert alert-error","Column introspection was not available for both branches. The live diff response below is authoritative; missing columns are not treated as removals."}}
        else if tables.is_empty(){p{class:"muted","Neither branch reported schema tables"}}
        else{for table in tables {
            {let a=base.and_then(|t|t.iter().find(|v|m::text(v,"table")==table));let b=target.and_then(|t|t.iter().find(|v|m::text(v,"table")==table));
             let a_cols=a.and_then(|x|x.get("columns")).and_then(Value::as_array);let b_cols=b.and_then(|x|x.get("columns")).and_then(Value::as_array);
             let mut names=std::collections::BTreeSet::new();for c in a_cols.into_iter().flatten().chain(b_cols.into_iter().flatten()){names.insert(m::text(c,"name").to_string());}
             rsx!{div{class:"br-diff-table",h4{class:"mono","{table}"} for name in names {
                 {let a=a_cols.and_then(|x|x.iter().find(|v|m::text(v,"name")==name));let b=b_cols.and_then(|x|x.iter().find(|v|m::text(v,"name")==name));let marker=match(a,b){(None,Some(_))=>"+",(Some(_),None)=>"−",(Some(a),Some(b)) if a!=b=>"~",_=>"="};
                 rsx!{div{class:format!("br-diff-row br-change-{}",if marker=="="{"same"}else{"changed"}),span{class:"mono", "{marker} {name} " {a.map(|v|m::text(v,"data_type")).unwrap_or("—")}}span{class:"mono", "{marker} {name} " {b.map(|v|m::text(v,"data_type")).unwrap_or("—")}}}}}
             }}}
            }
        }}
        p{class:"br-sub","~ changed columns may require table locks. Lock-risk, PII and dry-run verdicts are not inferred from a schema comparison."}
        details{summary{"Live storage / row-count diff"} {pre_box(&api::pretty(&data["summary"]))}}
    }}
}

#[component]
fn BranchesPage(mut studio: Signal<StudioState>, active: Signal<Page>) -> Element {
    let mut ui = use_signal(BranchUi::default);
    use_hook(move || {
        use wasm_bindgen::JsCast;
        let callback = wasm_bindgen::closure::Closure::wrap(Box::new(move || {
            if !ui.peek().busy && !ui.peek().loading && ui.peek().modal.is_empty() {
                ui.write().revision += 1;
            }
        }) as Box<dyn FnMut()>);
        let id = web_sys::window().and_then(|window| {
            window
                .set_interval_with_callback_and_timeout_and_arguments_0(
                    callback.as_ref().unchecked_ref(),
                    15_000,
                )
                .ok()
        });
        std::rc::Rc::new(RefreshTimer {
            id,
            _callback: callback,
        })
    });
    let token = use_memo(move || studio.read().token.clone());
    let default_db = use_memo(move || {
        let state = studio.read();
        if state.scope_instance != "all" {
            return state.scope_instance.clone();
        }
        if state.scope_engine != "all" {
            if let Some(instance) = state
                .instances
                .iter()
                .find(|item| m::text(item, "engine") == state.scope_engine)
            {
                return m::text(instance, "name").to_string();
            }
        }
        if state.sql_instance.is_empty() {
            state.instance.clone()
        } else {
            state.sql_instance.clone()
        }
    });
    let scope_instance = use_memo(move || studio.read().scope_instance.clone());
    use_effect(move || {
        let scope = scope_instance();
        if scope != "all" && ui.peek().database != scope {
            let mut s = ui.write();
            if !s.busy {
                s.database = scope;
                s.modal.clear();
                s.result.clear();
            }
        }
    });
    let refreshing = use_memo(move || studio.read().loading);
    let request = use_memo(move || {
        let s = ui.read();
        (
            if s.database.is_empty() {
                default_db()
            } else {
                s.database.clone()
            },
            s.revision,
            token(),
            refreshing(),
        )
    });
    use_effect(move || {
        let (database, _, token, global_loading) = request();
        if global_loading {
            return;
        }
        let generation = {
            let mut s = ui.write();
            s.generation += 1;
            if token.is_empty()
                || s.data
                    .first()
                    .is_some_and(|b| m::text(b, "instance") != database)
            {
                s.data.clear();
                s.locks.clear();
            }
            s.loading = !token.is_empty();
            s.error.clear();
            s.generation
        };
        if token.is_empty() {
            return;
        }
        spawn(async move {
            let response = api::get_json(
                &format!(
                    "/v1/branches/overview?instance={}",
                    api::encode_segment(&database)
                ),
                &token,
            )
            .await;
            let locks = api::get_json(
                &format!(
                    "/v1/multiplayer/locks?instance={}",
                    api::encode_segment(&database)
                ),
                &token,
            )
            .await;
            if generation != ui.peek().generation {
                return;
            }
            ui.write().loading = false;
            if auth_failed(studio, &response) {
                return;
            }
            if !response.ok {
                ui.write().error = api::error_message(&response);
                return;
            }
            let mut values = response.data.as_array().cloned().unwrap_or_default();
            for b in &mut values {
                b["review_supported"] =
                    json!(database == studio.peek().instance && m::text(b, "engine") == "postgres");
            }
            {
                let mut state = studio.write();
                state
                    .instance_branches
                    .retain(|v| m::text(v, "instance") != database);
                state
                    .instance_branches
                    .push(json!({"instance":database,"branches":values}));
            }
            let snapshots = api::get_json(
                &format!("/v1/snapshots?instance={}", api::encode_segment(&database)),
                &token,
            )
            .await;
            if generation != ui.peek().generation {
                return;
            }
            ui.write().snapshots = if snapshots.ok {
                snapshots.data.as_array().cloned().unwrap_or_default()
            } else {
                Vec::new()
            };
            ui.write().data = values;
            if locks.ok {
                ui.write().locks = locks.data.as_array().cloned().unwrap_or_default();
            } else {
                ui.write().error = format!(
                    "Branch data loaded; multiplayer locks unavailable: {}",
                    api::error_message(&locks)
                );
            }
        });
    });
    let scope_request = use_memo(move || {
        let s = ui.read();
        (s.modal == "fork", s.parent.clone(), request().0, token())
    });
    use_effect(move || {
        let (is_open, parent, database, token) = scope_request();
        let generation = {
            let mut state = ui.write();
            state.scope_generation += 1;
            state.scope_tables.clear();
            state.selected_tables.clear();
            state.schema_only_tables.clear();
            state.scope_loading = is_open && !token.is_empty();
            state.scope_generation
        };
        if !is_open || token.is_empty() {
            return;
        }
        spawn(async move {
            let response = api::post_json("/v1/gateway/schema", &token, &json!({"instance":database,"branch":parent,"agent_id":"human","role":"branch_dev"})).await;
            if generation != ui.peek().scope_generation
                || ui.peek().modal != "fork"
                || ui.peek().parent != parent
                || request().0 != database
                || studio.peek().token != token
            {
                return;
            }
            if auth_failed(studio, &response) {
                ui.write().scope_loading = false;
                return;
            }
            ui.write().scope_loading = false;
            if response.ok {
                let tables = response.data.as_array().cloned().unwrap_or_default();
                let names = tables
                    .iter()
                    .map(|t| m::text(t, "table").to_string())
                    .filter(|n| !n.is_empty())
                    .collect::<Vec<_>>();
                let mut state = ui.write();
                state.scope_tables = tables;
                state.selected_tables = names;
            } else {
                ui.write().error =
                    format!("Table list unavailable: {}", api::error_message(&response));
            }
        });
    });
    let s = ui.read().clone();
    let state = studio.read().clone();
    let database = request().0;
    let now = m::now();
    let branches: Vec<Value> = m::filtered(
        &s.data,
        &s.locks,
        &m::Filters {
            search: &s.search,
            status: &s.status,
            author: &s.author,
            sort: &s.sort,
        },
        now,
    )
    .into_iter()
    .filter(|branch| {
        (state.scope_engine == "all" || m::text(branch, "engine") == state.scope_engine)
            && (state.scope_branch == "all" || m::text(branch, "name") == state.scope_branch)
    })
    .collect();
    let mut author_names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for branch in s.data.iter() {
        let author = m::author(branch, &s.locks, now);
        if !author.is_empty() && author != "—" {
            author_names.insert(author);
        }
    }
    let mut author_options = vec![("all".to_string(), "Everyone".to_string())];
    for author in author_names.iter() {
        author_options.push((author.clone(), author.clone()));
    }
    let mut engine_names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for instance in state.instances.iter() {
        let engine = m::text(instance, "engine");
        if !engine.is_empty() && engine != "—" {
            engine_names.insert(engine.to_string());
        }
    }
    let mut engine_options = vec![("all".to_string(), "All engines".to_string())];
    for engine in engine_names.iter() {
        engine_options.push((
            engine.clone(),
            format!("{} · {engine}", m::engine_label(engine)),
        ));
    }
    let running = s
        .data
        .iter()
        .filter(|b| m::text(b, "state") == "RUNNING")
        .count();
    let sleeping = s
        .data
        .iter()
        .filter(|b| m::text(b, "state") == "SLEEPING")
        .count();
    let held = s
        .data
        .iter()
        .filter(|b| m::active_lock(b, &s.locks, now).is_some())
        .count();
    let primary = s.data.iter().find(|b| m::text(b, "name") == "main");
    let primary_engine = primary
        .map(|b| format!("{}@{}", m::text(b, "engine"), m::text(b, "version")))
        .unwrap_or_else(|| "No primary registered".to_string());
    let primary_port = primary
        .and_then(|b| b.get("port"))
        .and_then(Value::as_u64)
        .map(|p| {
            if p == 0 {
                "Embedded · no port".to_string()
            } else {
                format!(":{p}")
            }
        })
        .unwrap_or("—".to_string());
    let delta: Option<u64> = s
        .data
        .iter()
        .filter(|b| m::text(b, "name") != "main")
        .map(|b| b.get("cow_delta_bytes").and_then(Value::as_u64))
        .try_fold(0u64, |n, v| n.checked_add(v?));
    let allocated: u64 = s
        .data
        .iter()
        .filter_map(|b| {
            b.pointer("/disk_usage/allocated_bytes")
                .and_then(Value::as_u64)
        })
        .fold(0, u64::saturating_add);
    let database_engine = state
        .instances
        .iter()
        .find(|db| m::text(db, "name") == database)
        .map(|db| m::text(db, "engine"))
        .or_else(|| s.data.first().map(|b| m::text(b, "engine")))
        .unwrap_or("");
    let sqlite_branch = database_engine == "sqlite";
    let unsupported_sqlite_only_choice =
        !sqlite_branch && (s.scope_mode != "full-cow" || s.pii_mode == "scrub-clone");
    let pii_options = if sqlite_branch {
        vec![
            ("mask-wire".to_string(), "Mask PII at Wire".to_string()),
            (
                "scrub-clone".to_string(),
                "Scrub PII on Clone · SQLite only".to_string(),
            ),
            (
                "unmasked".to_string(),
                "Unmasked · ENT admin approval".to_string(),
            ),
        ]
    } else {
        vec![
            ("mask-wire".to_string(), "Mask PII at Wire".to_string()),
            (
                "unmasked".to_string(),
                "Unmasked · ENT admin approval".to_string(),
            ),
        ]
    };
    let mut db_options: Vec<(String, String)> = state
        .instances
        .iter()
        .filter(|db| state.scope_engine == "all" || m::text(db, "engine") == state.scope_engine)
        .map(|db| {
            let name = m::text(db, "name").to_string();
            (
                name.clone(),
                format!("{} · {}", name, m::engine_label(m::text(db, "engine"))),
            )
        })
        .collect();
    if db_options.is_empty() || !db_options.iter().any(|(value, _)| value == &database) {
        db_options.push((database.clone(), database.clone()));
    }
    let parent_options = s
        .data
        .iter()
        .map(|b| {
            let n = m::text(b, "name").to_string();
            (n.clone(), n)
        })
        .collect::<Vec<_>>();
    let on_action = move |(action, b): (String, Value)| {
        if action == "diff" {
            diff(ui, studio, b)
        } else {
            open(ui, &action, b)
        }
    };
    let on_jump = move |(page, b): (Page, Value)| jump(studio, active, b, page);
    let mut lineage_rows = branches.clone();
    lineage_rows.sort_by_key(|b| m::depth(b, &s.data).0);
    let graph_height = lineage_rows.len() * 88;
    let lineage_edges: Vec<String> = lineage_rows
        .iter()
        .enumerate()
        .filter_map(|(child, b)| {
            let parent = lineage_rows.iter().position(|p| {
                m::text(p, "instance") == m::text(b, "instance")
                    && m::text(p, "name") == m::text(b, "parent_branch")
            })?;
            if m::depth(b, &s.data).1 {
                return None;
            }
            let px = m::depth(&lineage_rows[parent], &s.data).0.min(12) * 36 + 16;
            let cx = m::depth(b, &s.data).0.min(12) * 36;
            Some(format!(
                "M {px} {} V {} H {cx}",
                parent * 88 + 72,
                child * 88 + 36
            ))
        })
        .collect();
    let db_create = database.clone();
    let db_run = database.clone();
    let db_pitr = db_run.clone();
    let db_footer = db_run.clone();
    let visible_scope_tables: Vec<Value> = s
        .scope_tables
        .iter()
        .filter(|table| {
            m::text(table, "table")
                .to_lowercase()
                .contains(&s.table_search.to_lowercase())
        })
        .cloned()
        .collect();
    let review_source = if s.source == "branch" {
        s.parent.clone()
    } else {
        let found = s
            .snapshots
            .iter()
            .find(|v| m::text(v, "snapshot_id") == s.snapshot)
            .map(|v| m::text(v, "snapshot_id"))
            .unwrap_or("(choose snapshot)");
        format!("snapshot {found}")
    };
    let review_name = if s.name.trim().is_empty() {
        "(name missing)".to_string()
    } else {
        s.name.trim().to_string()
    };
    let review_scope = match s.scope_mode.as_str() {
        "full-cow" => "Full CoW Clone · all rows".to_string(),
        "schema-only" => "Schema only · 0 rows".to_string(),
        "selected-with-data" => {
            format!("Selected tables ({}) · data kept", s.selected_tables.len())
        }
        "selected-without-data" => format!(
            "Selected tables ({}) · structure only, 0 rows",
            s.selected_tables.len()
        ),
        "subset" => format!(
            "Bounded subset · {} rows/table{}",
            if s.row_limit.trim().is_empty() {
                "1000"
            } else {
                s.row_limit.trim()
            },
            if s.row_filter.trim().is_empty() {
                String::new()
            } else {
                format!(" · where {}", s.row_filter.trim())
            }
        ),
        "synthetic-seed" => format!(
            "Synthetic seed · {} rows/table",
            if s.row_limit.trim().is_empty() {
                "1000"
            } else {
                s.row_limit.trim()
            }
        ),
        other => other.to_string(),
    };
    let review_masking = format!(
        "{} · AST {} · role {}",
        s.pii_mode, s.ast_mode, s.assigned_role
    );
    let review_ttl = if s.pinned {
        "Pinned".to_string()
    } else {
        format!("{} minutes", s.ttl)
    };
    let review_idle = if s.idle == "0" {
        "Off".to_string()
    } else {
        format!("{} minutes", s.idle)
    };
    let review_port = if s.port.trim().is_empty() {
        "Automatic / embedded".to_string()
    } else {
        s.port.clone()
    };
    let claim_label = if s.agent.trim().is_empty() {
        "local-user".to_string()
    } else {
        s.agent.trim().to_string()
    };
    let review_lock = if s.agent_lock || !s.agent.trim().is_empty() {
        format!("Claim for {claim_label}")
    } else {
        "None".to_string()
    };
    rsx! {
        div{class:"page branches-page",
            div{class:"page-head",{page_title("Branches","Isolated database environments. Shared foundations. Explicit control.")}
                div{class:"page-actions",button{class:"btn btn-secondary",disabled:s.busy||s.loading,onclick:move |_|ui.write().revision+=1,{icon_markup("refresh")} if s.loading{"Refreshing…"}else{"Refresh"}}
                    button{class:"btn btn-primary",disabled:s.loading||s.busy||s.data.is_empty()||state.auth_blocked,onclick:move |_|open(ui,"fork",json!({"name":"main","instance":db_create})),{icon_markup("plus")} "New branch"}
                }
            }
            {auth_banner(&state)}
            div{class:"br-workspace",div{class:"br-workspace-title",{icon_markup("tree")} span{"Branch control plane"} span{class:"br-sub","{database}"}}span{class:"br-live",if s.loading{"Loading"}else{"Auto-refresh · 15s"}}}
            div{class:"br-telemetry",
                div{class:"br-telemetry-cell",span{"Primary engine"}strong{class:"mono","{primary_engine}"}small{class:"mono","{primary_port}"}}
                div{class:"br-telemetry-cell",span{"Branch activity"}strong{"{running} active / {sleeping} sleeping"}small{"{s.data.len()} environments on this database"}}
                div{class:"br-telemetry-cell",title:"Exclusive CoW delta and physical shared-block savings are not exposed by this backend",span{"CoW delta / shared base saved"}strong{class:"mono",if s.data.is_empty(){"— / —"}else if let Some(delta)=delta{"{m::bytes(delta)} / —"}else{"Not reported / Not reported"}}small{"{m::bytes(allocated)} allocated · not exclusive delta"}}
                div{class:"br-telemetry-cell",span{"Multiplayer locks"}strong{"{held} held"}small{"Branch and multiplayer leases · expired leases excluded"}}
            }
            div{class:"br-filterbar",
                div{class:"br-search",{icon_markup("search")}input{class:"input",placeholder:"Search branches, ports, LSN / GTID, agents…","aria-label":"Search branches",value:s.search.clone(),oninput:move|e|ui.write().search=e.value()}}
                StyledSelect{id:Some("branch-filter-engine".to_string()),label:"Engine".to_string(),value:state.scope_engine.clone(),options:engine_options,searchable:true,compact:true,leading_icon:"server".to_string(),on_change:move|v|{let mut current=studio.write();current.scope_engine=v;current.scope_instance="all".to_string();current.scope_branch="all".to_string();current.selected_branch="main".to_string();}}
                StyledSelect{id:Some("branch-filter-database".to_string()),label:"Database".to_string(),value:database.clone(),options:db_options,searchable:true,compact:true,leading_icon:"database".to_string(),on_change:move|v: String|{let mut current=studio.write();current.scope_instance=v.clone();current.scope_branch="all".to_string();current.sql_instance=v.clone();drop(current);let mut s=ui.write();if !s.busy{s.database=v;s.modal.clear();s.result.clear();}}}
                StyledSelect{label:"Status".to_string(),value:s.status.clone(),options:vec![("all".to_string(),"All statuses".to_string()),("running".to_string(),"Running".to_string()),("sleeping".to_string(),"Sleeping".to_string()),("locked".to_string(),"Locked".to_string()),("conflicted".to_string(),"Conflicted".to_string()),("expiring".to_string(),"Expiring within 24h".to_string())],searchable:false,compact:true,leading_icon:"circle-warning".to_string(),on_change:move|v|ui.write().status=v}
                StyledSelect{label:"Author / operator".to_string(),value:s.author.clone(),options:author_options,searchable:false,compact:true,leading_icon:"padlock".to_string(),on_change:move|v|ui.write().author=v}
                StyledSelect{label:"Sort".to_string(),value:s.sort.clone(),options:vec![("active".to_string(),"Last active".to_string()),("delta".to_string(),"Largest CoW delta".to_string()),("ttl".to_string(),"TTL remaining".to_string())],searchable:false,compact:true,leading_icon:"swap-vertical".to_string(),on_change:move|v|ui.write().sort=v}
            }
            div{class:"br-viewbar",span{class:"br-sub","{branches.len()} of {s.data.len()} branches"} div{class:"br-view-switch",role:"group","aria-label":"Branch view",
                for (view,label,icon) in [("cards","Cards","cards"),("list","List","table"),("tree","Lineage Tree","tree")] {button{class:if s.view==view{"br-view active"}else{"br-view"},"aria-pressed":(s.view==view).to_string(),onclick:move |_|ui.write().view=view.to_string(),{icon_markup(icon)} "{label}"}}
            }}
            if !s.error.is_empty(){div{class:"alert alert-error",role:"alert","{s.error}"}}
            if s.loading{div{class:"br-empty","Loading branch metadata and runtime bindings…"}}
            else if branches.is_empty(){div{class:"br-empty",{icon_markup("tree")} {empty_state(if s.data.is_empty(){"No branches on this database"}else{"No matching branches"},if s.data.is_empty(){"Create or select a database first. Main is registered by the daemon when its instance is available."}else{"Try a different status, operator, database, or search."})}
                                                                button{class:"btn btn-secondary",onclick:move|_|{let mut s=ui.write();s.search.clear();s.status="all".to_string();s.author="all".to_string();let mut current=studio.write();current.scope_engine="all".to_string();current.scope_instance="all".to_string();current.scope_branch="all".to_string();},"Clear filters"}
            }}
            else if s.view=="cards"{div{class:"br-grid",for branch in branches.iter(){BranchCard{key:"{m::text(branch,\"branch_id\")}",branch:branch.clone(),locks:s.locks.clone(),busy:s.busy,on_action,on_jump}}}}
            else if s.view=="list"{div{class:"br-table-wrap",table{class:"data-table br-table",thead{tr{for title in ["Branch / Engine","Parent / Fork point","Engine / Wire port","CoW delta / Allocated","Lock","TTL","Actions"]{th{"{title}"}}}}tbody{for branch in branches.iter(){
                {let lock=m::active_lock(branch,&s.locks,now);rsx!{tr{
                    td{div{class:"br-table-name",EngineMark{engine:m::text(branch,"engine").to_string()}strong{class:"mono","{m::text(branch,\"name\")}"}}span{class:"br-sub","{m::engine_label(m::text(branch,\"engine\"))} · {m::text(branch,\"state\")}"}}
                    td{div{class:"mono","{m::text(branch,\"parent_branch\")}"}span{class:"br-sub mono",{[m::text(branch,"parent_lsn"),m::text(branch,"parent_gtid"),m::text(branch,"base_snapshot_id")].into_iter().find(|v|!v.is_empty()).unwrap_or("Not recorded")}}}
                    td{class:"mono",{branch.get("port").and_then(Value::as_u64).map(|p|if p==0{"Embedded".to_string()}else{format!(":{p}")}).unwrap_or("—".to_string())}}
                    td{class:"mono",div{title:"Exclusive CoW delta",{branch.get("cow_delta_bytes").and_then(Value::as_u64).map(m::bytes).unwrap_or("Not reported".to_string())}}span{class:"br-sub",{branch.pointer("/disk_usage/allocated_bytes").and_then(Value::as_u64).map(m::bytes).unwrap_or("—".to_string())} " allocated"}}
                    td{class:"mono",{lock.map(|l|m::text(l,"agent_id")).unwrap_or("No reported lock")}}
                    td{class:"mono","{m::ttl_label(branch,now)}"}
                    td{Actions{branch:branch.clone(),locked:lock.is_some(),busy:s.busy,on_action,on_jump}}
                }}}
            }}}}}
            else{div{class:"br-lineage",role:"tree","aria-label":"Database branch lineage",
                div{class:"br-lineage-key",{icon_markup("tree")}span{"Fork topology"}small{"Parent links are authoritative · commit distance and conflicts appear only when reported"}}
                div {class:"br-lineage-graph",
                svg {class:"br-lineage-edges",width:"100%",height:graph_height.to_string(),"aria-hidden":"true",for edge in lineage_edges {path{d:edge,fill:"none",stroke:"var(--teal-deep)",stroke_width:"1.5"}}}
                for branch in lineage_rows {
                    {let (depth,cycle)=m::depth(&branch,&s.data);let lock=m::active_lock(&branch,&s.locks,now);let b=branch.clone();rsx!{div{class:"br-lineage-node",role:"treeitem","aria-level":(depth+1).to_string(),style:format!("margin-left:{}px",depth.min(12)*36),
                        EngineMark{engine:m::text(&branch,"engine").to_string()}
                        div{class:"br-lineage-label",strong{class:"mono","{m::text(&branch,\"name\")}"}small{class:"mono",if cycle{"Cycle detected — inspect lineage"}else if m::text(&branch,"parent_branch").is_empty(){"Root environment"}else{"← {m::text(&branch,\"parent_branch\")}"}}}
                        {status_pill(m::text(&branch,"state"),if lock.is_some(){"amber"}else{"slate"})}
                        if let Some(ahead)=branch.get("ahead_commits").and_then(Value::as_u64){span{class:"mono","+{ahead}"}}
                        if let Some(behind)=branch.get("behind_commits").and_then(Value::as_u64){span{class:"mono","−{behind}"}}
                        if m::flag(&branch,"conflicted"){span{class:"danger-text","3-way conflict"}}
                        span{class:"br-sub mono","{m::ttl_label(&branch,now)}"}
                        button{class:"btn btn-secondary btn-sm",onclick:move |_|open(ui,"inspect",b.clone()),"Inspect"}
                    }}}
                }
            }}}
            if !s.result.is_empty(){details{class:"br-receipt",summary{"Last operation · server receipt"}{pre_box(&s.result)}}}
            p{class:"br-footnote","Branch metadata is scoped to this database. Unreported measurements stay unknown; a missing agent ID is never labelled Human."}
            if !s.modal.is_empty(){
                div{class:"br-modal-backdrop",onkeydown:move|e|{if e.key()==Key::Escape&&!ui.peek().busy{ui.write().modal.clear();}},
                    section{id:"branch-operation-dialog",tabindex:"-1",onmounted:move |event| async move {let _=event.set_focus(true).await;},class:if s.modal=="diff"||s.modal=="inspect"||s.modal=="fork"{"br-modal br-modal-wide"}else{"br-modal"},role:"dialog","aria-modal":"true","aria-labelledby":"branch-dialog-title",
                        header{class:"br-modal-head",div{span{class:"br-sub","{database}"}h2{id:"branch-dialog-title",{match s.modal.as_str(){"fork"=>"Fork an isolated branch","delete"=>"Delete branch","reset"=>"Reset branch","snapshot"=>"Snapshot / Commit","release"=>"Release agent lock","pin"=>"Change branch protection","extend"=>"Extend branch lifetime","connect"=>"Connection URI","diff"=>"Schema Diff","review"=>"Review merge to main","inspect"=>"Branch inspection",_=>"Change branch runtime"}}}}button{class:"br-icon-btn",disabled:s.busy,"aria-label":"Close branch dialog",onclick:move |_|ui.write().modal.clear(),{icon_markup("cross")}}}
                        div{class:"br-modal-body",
                            if s.modal=="fork"{
                                div{class:"br-stepper",role:"tablist","aria-label":"Create branch steps",
                                    for (step,label) in [(1usize,"Source"),(2usize,"Data & schema"),(3usize,"Safety & lifecycle"),(4usize,"Review")] {
                                        button{r#type:"button",role:"tab",class:if s.create_step==step{"br-step active"}else if s.create_step>step{"br-step done"}else{"br-step"},"aria-selected":(s.create_step==step).to_string(),disabled:s.busy,onclick:move |_|ui.write().create_step=step,span{class:"br-step-num","{step}"}span{"{label}"}}
                                    }
                                }
                                if s.create_step==1 {
                                    p{class:"br-sub","Pick the source of truth. The daemon records real lineage and returns the actual binding."}
                                    label{class:"field-label",r#for:"br-name","Branch name"}input{id:"br-name",class:"input",placeholder:"feat/billing-subset or agent/codex-fix",value:s.name.clone(),oninput:move|e|ui.write().name=e.value()}
                                    StyledSelect{label:"Source kind".to_string(),value:s.source.clone(),options:vec![("branch".to_string(),"Live branch · full CoW".to_string()),("snapshot".to_string(),"Verified historical snapshot".to_string()),("pitr".to_string(),"Point-in-time coordinate · Safe Fork".to_string())],searchable:false,compact:false,leading_icon:"tree",on_change:move |v|{let mut s=ui.write();s.source=v;s.pitr_preflight=Value::Null;}}
                                    if s.source=="branch" { StyledSelect{label:"Parent branch".to_string(),value:s.parent.clone(),options:parent_options,searchable:true,compact:false,leading_icon:"tree".to_string(),on_change:move|v|ui.write().parent=v} }
                                    if s.source=="snapshot"||s.source=="pitr" { StyledSelect{label:"Source snapshot".to_string(),value:s.snapshot.clone(),options:s.snapshots.iter().map(|v|(m::text(v,"snapshot_id").to_string(),format!("{} · {}",m::text(v,"tag"),m::text(v,"snapshot_id")))).collect(),searchable:true,compact:false,leading_icon:"floppy-disk",on_change:move |v|ui.write().snapshot=v} }
                                    if s.source=="pitr" {
                                        StyledSelect{label:"Recovery coordinate kind".to_string(),value:s.pitr_kind.clone(),options:vec![("time".into(),"Timestamp · RFC3339".into()),("lsn".into(),"PostgreSQL LSN".into()),("gtid".into(),"MySQL / MariaDB GTID".into()),("oplog".into(),"MongoDB oplog timestamp".into())],searchable:false,compact:false,leading_icon:"rotate-clockwise",on_change:move|v|{let mut s=ui.write();s.pitr_kind=v;s.pitr_preflight=Value::Null;}}
                                        label{class:"field-label",r#for:"br-pitr","Exact recovery coordinate"}input{id:"br-pitr",class:"input mono",placeholder:"RFC3339 / LSN / GTID / secs:inc",value:s.pitr_coordinate.clone(),oninput:move|e|{ui.write().pitr_coordinate=e.value();ui.write().pitr_preflight=Value::Null;}}
                                        p{class:"br-sub","Safe Fork validates replay coverage against retained logs/dumps. A timestamp alone is not replay coverage."}
                                    }
                                    div{class:"br-form-columns",div{label{class:"field-label",r#for:"br-port","Wire port · optional"}input{id:"br-port",class:"input",placeholder:"Automatic / embedded",value:s.port.clone(),oninput:move|e|ui.write().port=e.value()}}div{label{class:"field-label",r#for:"br-agent","Claim agent · optional"}input{id:"br-agent",class:"input",placeholder:"claude-code, codex, cursor or CI ID",value:s.agent.clone(),oninput:move|e|ui.write().agent=e.value()}}}
                                } else if s.create_step==2 {
                                    p{class:"br-sub","Choose what the new branch holds. The selected scope is applied to the new branch on creation."}
                                    div{class:"br-scope-grid",
                                        for (mode,title,desc) in [
                                            ("full-cow","Full CoW Clone","All schemas, tables, indexes, constraints and rows. Zero-copy CoW blocks."),
                                            ("schema-only","Schema Only","All tables, columns, foreign keys, views, triggers and RLS. 0 rows."),
                                            ("selected-with-data","Selected Tables · With Data","Checked tables keep full rows. Optional FK parents are checked for you."),
                                            ("selected-without-data","Selected Tables · Without Data","Checked tables keep structure only. 0 rows everywhere."),
                                            ("subset","Bounded Subset","Filtered rows with a row cap and SQL predicate for realistic test data."),
                                            ("synthetic-seed","Schema + Synthetic Seed","Full schema with generated fake rows. Zero real PII.")]
                                        {
                                            {let active=s.scope_mode==mode;let supported=mode == "full-cow" || sqlite_branch;rsx!{button{r#type:"button",class:if active{"br-scope-card active"}else{"br-scope-card"},"aria-pressed":active.to_string(),disabled:!supported,title:if supported{""}else{"Only executes on embedded SQLite branches"},onclick:move |_|ui.write().scope_mode=mode.to_string(),
                                                div{class:"br-scope-card-head",strong{"{title}"} span{class:"br-supported",{if supported { "Supported" } else { "SQLite only" }}}}
                                                p{class:"br-sub","{desc}"}
                                                if !supported { p{class:"br-sub strong","Not supported on {m::engine_label(&database_engine)} branches."} }
                                            }}
                                        }
                                    }
                                    if !sqlite_branch { div{class:"alert alert-info",role:"status","Only Full CoW Clone executes on {m::engine_label(&database_engine)} branches. Non-full-cow scope modes execute on embedded SQLite branches only."} }
                                    else if s.scope_mode!="full-cow" { div{class:"alert alert-info",role:"status","Data-scope transforms execute on embedded SQLite branches."} }
                                    if matches!(s.scope_mode.as_str(),"selected-with-data"|"selected-without-data"|"subset") {
                                        div{class:"br-table-picker",
                                            div{class:"br-table-picker-head",strong{"Tables on {s.parent}"}span{class:"br-sub","{s.selected_tables.len()} / {s.scope_tables.len()} checked"}}
                                            input{class:"input input-sm",placeholder:"Search tables","aria-label":"Search tables for branch scope",value:s.table_search.clone(),oninput:move|e|ui.write().table_search=e.value()}
                                            if s.scope_loading{div{class:"br-sub","Loading live schema and row counts…"}}
                                            else if visible_scope_tables.is_empty(){div{class:"br-sub","No tables reported for this branch. Schema may be empty or unavailable."}}
                                            else{div{class:"br-table-list",role:"group","aria-label":"Tables to include",
                                                for table in visible_scope_tables.clone() {
                                                    {let name=m::text(&table,"table").to_string();let rows=table.get("row_count").and_then(Value::as_u64).map(|n|format!("{n} rows")).unwrap_or("Rows not reported".to_string());let checked=s.selected_tables.contains(&name);let schema_only=s.schema_only_tables.contains(&name);let csr_locked=s.scope_mode=="selected-without-data";
                                                    let name_for_check=name.clone();let parents_for_check=table.get("foreign_keys").and_then(Value::as_array).cloned().unwrap_or_default();let auto_fk=s.auto_fk;
                                                    rsx!{
                                                        div{class:"br-table-row",
                                                            label{class:"br-table-check",
                                                                input{r#type:"checkbox",checked,onchange:move|e|{let on=e.checked();let mut st=ui.write();if on{if !st.selected_tables.contains(&name_for_check){st.selected_tables.push(name_for_check.clone());}if auto_fk{for fk in &parents_for_check{let parent=m::text(fk,"to_table").to_string();if !parent.is_empty()&&!st.selected_tables.contains(&parent){st.selected_tables.push(parent);}}}}else{st.selected_tables.retain(|t|t!=&name_for_check);}}}
                                                                strong{class:"mono","{name}"}
                                                                span{class:"br-sub","{rows} · disk size not reported"}
                                                            }
                                                            if checked && !csr_locked {
                                                                {let n=name.clone();rsx!{
                                                                    label{class:"br-table-mode",
                                                                        input{r#type:"checkbox",checked:schema_only,onchange:move|e|{let on=e.checked();let mut st=ui.write();if on{if !st.schema_only_tables.contains(&n){st.schema_only_tables.push(n.clone());}}else{st.schema_only_tables.retain(|t|t!=&n);}}}
                                                                        "Schema only (0 rows)"
                                                                    }
                                                                }}
                                                            }
                                                        }
                                                    }}
                                                }}
                                            }}
                                        }
                                        div{class:"br-inline-checks",
                                            label{class:"snapshot-check",input{r#type:"checkbox",checked:s.keep_unselected_empty,onchange:move|e|ui.write().keep_unselected_empty=e.checked()}"Keep unselected tables as empty structure (0 rows) instead of omitting them"}
                                            label{class:"snapshot-check",input{r#type:"checkbox",checked:s.auto_fk,onchange:move|e|ui.write().auto_fk=e.checked()}"Auto-include referenced FK parent tables"}
                                        }
                                    }
                                    if matches!(s.scope_mode.as_str(), "subset" | "synthetic-seed") {
                                        div{class:"br-form-columns",
                                            div{label{class:"field-label",r#for:"br-row-limit",if s.scope_mode=="synthetic-seed" {"Synthetic rows per table (1–1000)"} else {"Row cap per table (--limit)"}}
                                                input{id:"br-row-limit",class:"input",r#type:"number",min:"1",max:if s.scope_mode=="synthetic-seed" {Some("1000")} else {None},value:s.row_limit.clone(),oninput:move|e|ui.write().row_limit=e.value()}}
                                            if s.scope_mode=="subset" { div{label{class:"field-label",r#for:"br-row-where","Filter predicate (--where)"}input{id:"br-row-where",class:"input mono",placeholder:"tenant_id = 42",value:s.row_filter.clone(),oninput:move|e|ui.write().row_filter=e.value()}} }
                                        }
                                    }
                                    if s.scope_mode=="synthetic-seed" { p{class:"br-sub","Synthetic rows come from the Synthetic PII Seeder. No real rows are copied into the branch."} }
                                } else if s.create_step==3 {
                                    div{class:"br-form-columns",
                                        div{StyledSelect{label:"PII Protection".to_string(),value:s.pii_mode.clone(),options:pii_options,searchable:false,compact:false,leading_icon:"eye-slash",on_change:move|v|ui.write().pii_mode=v}}
                                        div{StyledSelect{label:"AST Guardrails".to_string(),value:s.ast_mode.clone(),options:vec![("strict".into(),"Strict · block DROP/TRUNCATE, require WHERE".into()),("permissive".into(),"Permissive · sandbox DDL allowed".into())],searchable:false,compact:false,leading_icon:"shield-check",on_change:move|v|ui.write().ast_mode=v}}
                                        div{StyledSelect{label:"Assigned Role".to_string(),value:s.assigned_role.clone(),options:vec![("masked_agent".into(),"masked_agent · default".into()),("read_write".into(),"read_write".into()),("read_only".into(),"read_only".into())],searchable:false,compact:false,leading_icon:"padlock",on_change:move|v|ui.write().assigned_role=v}}
                                        div{StyledSelect{label:"TTL Preset".to_string(),value:if s.pinned{"pinned".to_string()}else{s.ttl.clone()},options:vec![("120".to_string(),"2 hours · agent ephemeral".to_string()),("1440".to_string(),"24 hours".to_string()),("10080".to_string(),"7 days".to_string()),("pinned".to_string(),"Pinned · protected retention".to_string())],searchable:false,compact:false,leading_icon:"padlock",on_change:move |v:String|{let mut s=ui.write();s.pinned=v=="pinned";if !s.pinned{s.ttl=v;}}}}
                                        div{label{class:"field-label",r#for:"br-ttl","TTL · minutes (0 = no expiry)"}input{id:"br-ttl",class:"input",r#type:"number",min:"0",value:s.ttl.clone(),oninput:move|e|ui.write().ttl=e.value()}}
                                        div{StyledSelect{label:"Idle Auto-Sleep".to_string(),value:s.idle.clone(),options:vec![("15".to_string(),"15 minutes".to_string()),("60".to_string(),"1 hour".to_string()),("0".to_string(),"Off".to_string())],searchable:false,compact:false,leading_icon:"moon",on_change:move |v|ui.write().idle=v}}
                                    }
                                    div{class:"br-inline-checks",label{class:"snapshot-check",input{r#type:"checkbox",checked:s.agent_lock,onchange:move|e|ui.write().agent_lock=e.checked()}"Agent lock · claim the branch for the named agent (Valkey multiplayer lock)"}}
                                    if !sqlite_branch { div{class:"alert alert-info",role:"status","Scrub PII on Clone only executes on embedded SQLite branches. {m::engine_label(&database_engine)} branches use Mask PII at Wire or Unmasked."} }
                                    div{class:"alert alert-info",role:"status","PII mode, AST guardrails and assigned role are stored on the branch and enforced by the daemon gateway for queries and schema reads."}
                                    if s.agent_lock { label{class:"field-label",r#for:"br-lock-agent","Agent lock owner"}input{id:"br-lock-agent",class:"input",placeholder:"claude-code, cursor, codex",value:s.agent.clone(),oninput:move|e|ui.write().agent=e.value()} }
                                } else {
                                    p{class:"br-sub","Review the full request before execution."}
                                    div{class:"br-review-grid",
                                        div{span{"Branch"}strong{class:"mono","{review_name}"}}
                                        div{span{"Source"}strong{class:"mono","{review_source}"}}
                                        div{span{"Data scope"}strong{"{review_scope}"}}
                                        div{span{"Masking / AST / role"}strong{"{review_masking}"}}
                                        div{span{"TTL"}strong{"{review_ttl}"}}
                                        div{span{"Idle auto-sleep"}strong{"{review_idle}"}}
                                        div{span{"Port"}strong{class:"mono","{review_port}"}}
                                        div{span{"Agent lock"}strong{"{review_lock}"}}
                                    }
                                    if s.source=="pitr" { button{class:"btn btn-secondary",disabled:s.busy||s.name.trim().is_empty()||s.snapshot.is_empty()||s.pitr_coordinate.trim().is_empty(),onclick:move|_|run(ui,studio,db_pitr.clone()),if s.pitr_preflight.get("ready").and_then(Value::as_bool)==Some(true){"Execute validated point-in-time fork"}else{"Validate recovery coverage"}} }
                                    if !s.pitr_preflight.is_null() { pre{class:"pre-box","{api::pretty(&s.pitr_preflight)}"} }
                                }
                            }else if s.modal=="diff"{BranchDiffPanel{studio} {let b=s.target.clone();rsx!{button{class:"btn btn-secondary",onclick:move |_|{ui.write().modal.clear();jump(studio,active,b.clone(),Page::SchemaVisualizer);},"Open Schema Visualizer"}}}}
                            else if s.modal=="inspect"{BranchCard{branch:s.target.clone(),locks:s.locks.clone(),busy:s.busy,on_action,on_jump}}
                            else if s.modal=="connect"{
                                p{class:"br-sub","{m::text(&s.target,\"name\")} · {m::engine_label(m::text(&s.target,\"engine\"))}. The daemon-reported engine URI is separate from any gateway wire proxy. Credentials are masked by default."}
                                code{class:"br-uri",{if s.reveal{m::text(&s.target,"connection_uri").to_string()}else{m::masked_uri(m::text(&s.target,"connection_uri"))}}}
                                button{class:"btn btn-secondary","aria-pressed":s.reveal.to_string(),onclick:move |_|{let v=ui.peek().reveal;ui.write().reveal=!v;},{icon_markup(if s.reveal{"eye-slash"}else{"eye"})}if s.reveal{"Hide credentials"}else{"Reveal credentials"}}
                                button{class:"btn btn-secondary",onclick:move |_|{let s=ui.peek();let raw=m::text(&s.target,"connection_uri");let uri=if s.reveal{raw.to_string()}else{m::masked_uri(raw)};api::copy_to_clipboard(&uri);},{icon_markup("copy")}if s.reveal{"Copy full URI"}else{"Copy masked URI"}}
                            }else{
                                p{class:"mono strong","{m::text(&s.target,\"name\")}"}
                                p{class:"br-dialog-description",{match s.modal.as_str(){"delete"=>"Permanently removes this isolated branch and its CoW storage. Main, pinned branches, active locks and branches with children are protected. This cannot be undone.","reset"=>"Hard reset replaces this branch's current schema and data from its parent or a snapshot, using the backend's crash-recoverable reset. Soft reset is not supported by this API.","snapshot"=>"Seal a real immutable CoW snapshot and data-tree hash. This is not a Git changeset; rollback SQL is generated by the existing change-capture pipeline, not fabricated from this snapshot.","release"=>"Release the current reported owner's lease. This can interrupt an agent's exclusive access; verify the owner before continuing.","pin"=>"Pinning protects this branch from deletion and automatic reaping. Unpinning restores its original TTL, which may already be expired.","extend"=>"Add 24 hours to the current expiration, or 24 hours from now if already expired. This does not change branch data.","review"=>"Create a real release review against main and run the existing pre-merge checks. A recorded changeset HEAD is required. This does not promote data, bypass an approval gate, or silently resolve primary-key conflicts.","sleep"=>"Stop this branch's isolated runtime while retaining its data blocks. Main and locked branches cannot be slept here.","wake"=>"Start the isolated branch runtime using its own engine, version and port. Actual startup errors are reported.",_=>"Confirm this branch operation."}}}
                                if s.modal=="snapshot"||s.modal=="reset"{label{class:"field-label",r#for:"br-operation-name",if s.modal=="snapshot"{"Snapshot tag · optional"}else{"Snapshot ID / tag or parent · blank uses parent"}}input{id:"br-operation-name",class:"input",value:s.name.clone(),oninput:move|e|ui.write().name=e.value()}}
                                if s.modal=="reset"||s.modal=="delete"||s.modal=="release"{label{class:"field-label",r#for:"br-confirm","Type the exact branch name to confirm"}input{id:"br-confirm",class:"input",autocomplete:"off",value:s.confirmation.clone(),oninput:move|e|ui.write().confirmation=e.value()}}
                            }
                            if !s.error.is_empty(){div{class:"alert alert-error",role:"alert","{s.error}"}}
                        }
                        footer{class:"br-modal-footer",
                            button{class:"btn btn-secondary",disabled:s.busy,onclick:move |_|ui.write().modal.clear(),if matches!(s.modal.as_str(),"connect"|"diff"|"inspect"){"Close"}else{"Cancel"}}
                            if s.modal=="fork" {
                                if s.create_step>1 { button{class:"btn btn-secondary",disabled:s.busy,onclick:move|_|{let step=ui.peek().create_step.saturating_sub(1);ui.write().create_step=step;},"Back"} }
                                if s.create_step<4 { button{class:"btn btn-primary",disabled:s.busy||unsupported_sqlite_only_choice||(s.create_step==1&&s.name.trim().is_empty())||(s.source=="snapshot"&&s.snapshot.is_empty())||(s.source=="pitr"&&(s.snapshot.is_empty()||s.pitr_coordinate.trim().is_empty())),onclick:move|_|{let step=(ui.peek().create_step+1).min(4);ui.write().error.clear();ui.write().create_step=step;},"Continue"} }
                                else if s.source!="pitr" { button{class:"btn btn-primary",disabled:s.busy||s.name.trim().is_empty()||unsupported_sqlite_only_choice,onclick:move |_|run(ui,studio,db_run.clone()),if s.busy{"Working…"}else{"Create branch"}} }
                            } else if !matches!(s.modal.as_str(),"connect"|"diff"|"inspect") {button{class:if matches!(s.modal.as_str(),"delete"|"reset"){"btn btn-danger"}else{"btn btn-primary"},disabled:s.busy||((s.modal=="delete"||s.modal=="reset"||s.modal=="release")&&s.confirmation!=m::text(&s.target,"name")),onclick:move |_|run(ui,studio,db_footer.clone()),if s.busy{"Working…"}else{"Confirm operation"}}}
                        }
                    }
                }
            }
        }
    }
}
pub fn page(studio: Signal<StudioState>, active: Signal<Page>) -> Element {
    rsx! {BranchesPage{studio,active}}
}
