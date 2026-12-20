// SPDX-License-Identifier: Apache-2.0
use crate::state::{auth_failed, StudioState};
use crate::ui::{auth_banner, icon_markup, page_title, pre_box, StyledSelect};
use crate::{api, branch_model as m, snapshot_model as model};
use dioxus::prelude::*;
use serde_json::{json, Value};

#[derive(Clone)]
struct SnapshotUi {
    database: String,
    branch: String,
    engine: String,
    pin: String,
    trigger: String,
    search: String,
    after: String,
    before: String,
    view: String,
    values: Vec<Value>,
    branches: Vec<Value>,
    loading: bool,
    busy: bool,
    error: String,
    receipt: String,
    revision: u64,
    generation: u64,
    modal: String,
    target: Value,
    tag: String,
    note: String,
    author: String,
    create_trigger: String,
    create_step: usize,
    restore_step: usize,
    create_branch: String,
    create_pin: bool,
    verify: bool,
    new_branch: String,
    against: String,
    against_snapshot: bool,
    confirmation: String,
    target_kind: String,
    coordinate: String,
    restore_mode: String,
    preflight: Value,
    selected_id: String,
    loaded_database: String,
}
impl Default for SnapshotUi {
    fn default() -> Self {
        Self {
            database: String::new(),
            branch: "all".into(),
            engine: "all".into(),
            pin: "all".into(),
            trigger: "all".into(),
            search: String::new(),
            after: String::new(),
            before: String::new(),
            view: "table".into(),
            values: vec![],
            branches: vec![],
            loading: false,
            busy: false,
            error: String::new(),
            receipt: String::new(),
            revision: 0,
            generation: 0,
            modal: String::new(),
            target: Value::Null,
            tag: String::new(),
            note: String::new(),
            author: String::new(),
            create_trigger: "manual".into(),
            create_step: 1,
            restore_step: 1,
            create_branch: "main".into(),
            create_pin: false,
            verify: true,
            new_branch: String::new(),
            against: "main".into(),
            against_snapshot: false,
            confirmation: String::new(),
            target_kind: "snapshot".into(),
            coordinate: String::new(),
            restore_mode: "fork".into(),
            preflight: Value::Null,
            selected_id: String::new(),
            loaded_database: String::new(),
        }
    }
}
fn open(mut ui: Signal<SnapshotUi>, action: &str, snapshot: Value) {
    let mut s = ui.write();
    s.modal = action.to_string();
    if let Some(id) = snapshot.get("snapshot_id").and_then(Value::as_str) {
        s.selected_id = id.to_string();
    }
    s.target = snapshot;
    s.confirmation.clear();
    s.error.clear();
    s.preflight = Value::Null;
    s.new_branch = format!("restore/pitr-{}", m::now());
    s.restore_mode = "fork".into();
    s.target_kind = "snapshot".into();
    s.coordinate.clear();
    s.create_step = 1;
    s.restore_step = 1;
    if action == "create" {
        s.create_trigger = "manual".into();
        s.tag.clear();
        s.note.clear();
        s.author.clear();
        s.create_pin = false;
        s.verify = true;
    }
}
fn execute(
    mut ui: Signal<SnapshotUi>,
    studio: Signal<StudioState>,
    database: String,
    preflight: bool,
) {
    if ui.peek().busy {
        return;
    }
    let s = ui.peek().clone();
    let token = studio.peek().token.clone();
    let id = m::text(&s.target, "snapshot_id").to_string();
    let (path, body) = if s.modal == "create" {
        (
            "/v1/snapshots".to_string(),
            json!({"instance":database,"branch":s.create_branch,"tag":if s.tag.trim().is_empty(){None}else{Some(s.tag.trim())},"note":s.note,"author":if s.author.trim().is_empty(){None}else{Some(s.author.trim())},"trigger":s.create_trigger,"pinned":s.create_pin,"quiesce":true,"verify":s.verify}),
        )
    } else if s.modal == "restore" {
        (
            "/v1/snapshots/restore".to_string(),
            json!({"instance":database,"snapshot":id,"branch":s.new_branch,"mode":s.restore_mode,"target_kind":s.target_kind,"coordinate":if s.coordinate.trim().is_empty(){None}else{Some(s.coordinate.trim())},"confirmation":s.confirmation,"execute":!preflight}),
        )
    } else {
        (
            format!("/v1/snapshots/{}/actions", api::encode_segment(&id)),
            json!({"instance":database,"action":s.modal,"pinned":!m::flag(&s.target,"pinned"),"new_branch":s.new_branch,"against":s.against,"against_snapshot":s.against_snapshot,"confirmation":s.confirmation}),
        )
    };
    let generation = s.generation;
    ui.write().busy = true;
    ui.write().error.clear();
    spawn(async move {
        let response = api::post_json(&path, &token, &body).await;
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
        if preflight {
            ui.write().preflight = response.data;
        } else {
            ui.write().receipt = api::pretty(&m::masked_value(&response.data));
            if s.modal == "diff" || s.modal == "verify" {
                ui.write().preflight = response.data;
            } else {
                ui.write().modal.clear();
                ui.write().revision += 1;
            }
        }
    });
}
fn options(values: &[Value], field: &str, all: bool) -> Vec<(String, String)> {
    let mut labels = std::collections::BTreeSet::new();
    for v in values {
        let value = m::text(v, field);
        if !value.is_empty() {
            labels.insert(value.to_string());
        }
    }
    let mut items = if all {
        vec![("all".into(), "All".into())]
    } else {
        vec![]
    };
    items.extend(labels.into_iter().map(|v| (v.clone(), v)));
    items
}
#[component]
fn SnapshotsPage(mut studio: Signal<StudioState>) -> Element {
    let mut ui = use_signal(SnapshotUi::default);
    let token = use_memo(move || studio.read().token.clone());
    let context = use_memo(move || {
        let s = studio.read();
        if s.scope_instance != "all" {
            s.scope_instance.clone()
        } else if s.sql_instance.is_empty() {
            s.instance.clone()
        } else {
            s.sql_instance.clone()
        }
    });
    let refresh = use_memo(move || studio.read().loading);
    let request = use_memo(move || {
        let s = ui.read();
        (
            if s.database.is_empty() {
                context()
            } else {
                s.database.clone()
            },
            s.revision,
            token(),
            refresh(),
            s.busy,
        )
    });
    use_effect(move || {
        let (database, _, token, global_loading, busy) = request();
        if global_loading || busy {
            return;
        }
        let generation = {
            let mut s = ui.write();
            s.generation += 1;
            if s.loaded_database != database || token.is_empty() {
                s.values.clear();
                s.branches.clear();
                s.selected_id.clear();
                s.modal.clear();
                s.target = Value::Null;
                s.preflight = Value::Null;
                s.receipt.clear();
            }
            s.loaded_database = database.clone();
            s.loading = !token.is_empty();
            s.generation
        };
        if token.is_empty() {
            return;
        }
        spawn(async move {
            let snapshots = api::get_json(
                &format!("/v1/snapshots?instance={}", api::encode_segment(&database)),
                &token,
            )
            .await;
            let branches = api::get_json(
                &format!("/v1/branches?instance={}", api::encode_segment(&database)),
                &token,
            )
            .await;
            if generation != ui.peek().generation {
                return;
            }
            ui.write().loading = false;
            if auth_failed(studio, &snapshots) {
                return;
            }
            if !snapshots.ok {
                ui.write().error = api::error_message(&snapshots);
                return;
            }
            ui.write().values = snapshots.data.as_array().cloned().unwrap_or_default();
            if branches.ok {
                ui.write().branches = branches.data.as_array().cloned().unwrap_or_default();
            }
            ui.write().error.clear();
        });
    });
    let s = ui.read().clone();
    let state = studio.read().clone();
    let database = request().0;
    let filtered: Vec<Value> = model::filter(
        &s.values,
        &model::Filters {
            search: &s.search,
            branch: &s.branch,
            engine: &s.engine,
            pin: &s.pin,
            trigger: &s.trigger,
            after: &s.after,
            before: &s.before,
        },
    )
    .into_iter()
    .filter(|snapshot| {
        state.scope_branch == "all" || m::text(snapshot, "branch") == state.scope_branch
    })
    .collect();
    let pinned = s.values.iter().filter(|v| m::flag(v, "pinned")).count();
    let allocated = model::allocated_bytes(&s.values)
        .map(|value| format!("{} allocated", m::bytes(value)))
        .unwrap_or_else(|| "Not reported · incomplete measurements".into());
    let engine = state
        .instances
        .iter()
        .find(|v| m::text(v, "name") == database)
        .map(|v| format!("{}@{}", m::text(v, "engine"), m::text(v, "version")))
        .unwrap_or("Not reported".to_string());
    let scoped_instances: Vec<Value> = state
        .instances
        .iter()
        .filter(|item| {
            state.scope_engine == "all"
                || item.get("engine").and_then(Value::as_str) == Some(state.scope_engine.as_str())
        })
        .cloned()
        .collect();
    let mut db_options = options(&scoped_instances, "name", false);
    if !db_options.iter().any(|(v, _)| v == &database) {
        db_options.push((database.clone(), database.clone()));
    }
    let branch_options = options(&s.branches, "name", false);
    let snapshot_options = filtered
        .iter()
        .map(|v| {
            (
                m::text(v, "snapshot_id").to_string(),
                format!("{} · {}", m::text(v, "tag"), m::text(v, "snapshot_id")),
            )
        })
        .collect::<Vec<_>>();
    let mut timeline = filtered.clone();
    timeline.reverse();
    let start = timeline
        .first()
        .and_then(|v| m::date(v, "created_at"))
        .unwrap_or(0);
    let end = timeline
        .last()
        .and_then(|v| m::date(v, "created_at"))
        .unwrap_or(start + 1);
    let selected_index = model::selected_index(&timeline, &s.selected_id);
    let selected = selected_index
        .and_then(|index| timeline.get(index))
        .cloned();
    let scrubber_ids = timeline
        .iter()
        .map(|v| m::text(v, "snapshot_id").to_string())
        .collect::<Vec<_>>();
    let db_run = database.clone();
    let db_validate = database.clone();
    let target_id = m::text(&s.target, "snapshot_id").to_string();
    let coordinate_dirty = s.preflight.get("destination").and_then(Value::as_str)
        != Some(s.new_branch.as_str())
        || s.preflight.get("mode").and_then(Value::as_str) != Some(s.restore_mode.as_str());
    rsx! {div{class:"page snapshots-page",
        div{class:"page-head",{page_title("Snapshots & rollback","Verified recovery points. Explicit coordinates. Safe forks by default.")}div{class:"page-actions",button{class:"btn btn-secondary",disabled:s.busy||s.loading,onclick:move |_|ui.write().revision+=1,{icon_markup("refresh")} "Refresh"}button{class:"btn btn-primary",disabled:s.busy||s.branches.is_empty()||state.auth_blocked,onclick:move |_|open(ui,"create",Value::Null),{icon_markup("plus")} "Take snapshot"}}}
        {auth_banner(&state)}
        div{class:"br-telemetry",
            div{class:"br-telemetry-cell",span{"Database engine"}strong{class:"mono","{engine}"}small{"{database}"}}
            div{class:"br-telemetry-cell",span{"Recovery points"}strong{"{s.values.len()} snapshots"}small{"{pinned} pinned · {s.values.len()-pinned} unpinned"}}
            div{class:"br-telemetry-cell",span{"Snapshot storage"}strong{class:"mono","{allocated}"}small{"Exclusive CoW delta: not reported"}}
            div{class:"br-telemetry-cell",span{"WAL / binlog / oplog continuity"}strong{"Not verified"}small{"A timestamp alone does not prove replay coverage"}}
        }
        div{class:"snapshot-filters",
            input{class:"input",placeholder:"Search ID, label, branch, LSN / GTID, author…","aria-label":"Search snapshots",value:s.search.clone(),oninput:move|e|ui.write().search=e.value()}
            StyledSelect{label:"Database",value:database.clone(),options:db_options,searchable:true,compact:true,leading_icon:"database",on_change:move|v|{if !ui.peek().busy{let mut s=ui.write();s.database=v;s.branch="all".into();s.engine="all".into();s.selected_id.clear();s.modal.clear();s.error.clear();}}}
            StyledSelect{label:"Branch",value:s.branch.clone(),options:options(&s.values,"source_branch",true),searchable:true,compact:true,leading_icon:"tree",on_change:move|v|ui.write().branch=v}
            StyledSelect{label:"Engine",value:s.engine.clone(),options:options(&s.values,"engine",true),searchable:true,compact:true,leading_icon:String::new(),on_change:move|v|ui.write().engine=v}
            StyledSelect{label:"Pin status",value:s.pin.clone(),options:vec![("all".into(),"All snapshots".into()),("pinned".into(),"Pinned only".into()),("unpinned".into(),"Unpinned / GC eligible".into())],searchable:false,compact:true,leading_icon:"padlock",on_change:move|v|ui.write().pin=v}
            StyledSelect{label:"Trigger source",value:s.trigger.clone(),options:vec![("all".into(),"All triggers".into()),("manual".into(),"Manual".into()),("pre-migration".into(),"Pre-migration".into()),("pre-agent".into(),"Pre-agent run".into()),("scheduled".into(),"Scheduled".into()),("quiesce-fence".into(),"Quiesce fence".into())],searchable:false,compact:true,leading_icon:String::new(),on_change:move|v|ui.write().trigger=v}
        }
        div{class:"snapshot-window",label{"From (RFC3339)" input{class:"input input-sm",placeholder:"2026-12-16T00:00:00Z",value:s.after.clone(),oninput:move|e|ui.write().after=e.value()}}label{"To (RFC3339)" input{class:"input input-sm",placeholder:"2026-12-17T00:00:00Z",value:s.before.clone(),oninput:move|e|ui.write().before=e.value()}}button{class:"btn btn-secondary btn-sm",onclick:move |_|{let mut s=ui.write();s.search.clear();s.branch="all".into();s.engine="all".into();s.pin="all".into();s.trigger="all".into();s.after.clear();s.before.clear();},"Clear filters"}}
        if (!s.after.is_empty()&&chrono::DateTime::parse_from_rfc3339(&s.after).is_err())||(!s.before.is_empty()&&chrono::DateTime::parse_from_rfc3339(&s.before).is_err()){div{class:"alert alert-error","Enter a full timestamp with timezone. Invalid bounds are not applied."}}
        div{class:"br-viewbar",span{class:"br-sub","{filtered.len()} of {s.values.len()} snapshots"}div{class:"br-view-switch",for(view,label,icon)in[("table","Snapshot table","table"),("timeline","PITR timeline","tree")]{button{class:if s.view==view{"br-view active"}else{"br-view"},"aria-pressed":(s.view==view).to_string(),onclick:move |_|ui.write().view=view.to_string(),{icon_markup(icon)}"{label}"}}}}
        if !s.error.is_empty(){div{class:"alert alert-error",role:"alert","{s.error}"}}
        if s.loading&&s.values.is_empty(){div{class:"br-empty","Loading durable snapshot catalog…"}}
        else if filtered.is_empty(){div{class:"br-empty",{icon_markup("floppy-disk")}h3{"No matching recovery points"}p{class:"br-sub","Take a snapshot on the selected database or clear your filters. Existing snapshots are loaded from disk, not just this session."}}}
        else if s.view=="table"{div{class:"br-table-wrap",table{class:"data-table snapshot-table",thead{tr{for heading in["Snapshot / label","Branch / engine","Coordinate","Storage","Pin / author","Created","Actions"]{th{"{heading}"}}}}tbody{for snapshot in filtered.iter(){
            tr{key:"{m::text(snapshot,\"snapshot_id\")}",td{strong{class:"mono","{m::text(snapshot,\"snapshot_id\")}"}div{class:"br-sub","{m::text(snapshot,\"tag\")}"}}
                td{div{class:"mono","{m::text(snapshot,\"source_branch\")}"}span{class:"br-sub","{m::engine_label(m::text(snapshot,\"engine\"))}"}}
                td{class:"mono",{if m::text(snapshot,"wal_coordinate").is_empty(){"Not recorded"}else{m::text(snapshot,"wal_coordinate")}}}
                td{class:"mono",{snapshot.pointer("/disk_usage/allocated_bytes").and_then(Value::as_u64).map(m::bytes).unwrap_or("Not reported".into())}div{class:"br-sub","allocated · delta unknown"}}
                td{div{if m::flag(snapshot,"pinned"){"Pinned"}else{"Unpinned"}}span{class:"br-sub",{if model::provenance(snapshot,"author").is_empty(){"Unknown author"}else{model::provenance(snapshot,"author")}}}div{class:"br-sub","{model::provenance(snapshot,\"trigger\")}"}}
                td{class:"mono br-sub","{m::text(snapshot,\"created_at\")}"}
                td{div{class:"snapshot-row-actions",for(action,label)in[("inspect","Inspect"),("clone","Clone"),("diff","Diff"),("restore","Rollback"),("pin",if m::flag(snapshot,"pinned"){"Unpin"}else{"Pin"}),("verify","Verify"),("delete","Delete")]{
                    {let value=snapshot.clone();rsx!{button{class:if action=="delete"{"btn-link danger-text"}else{"btn-link"},disabled:s.busy||(action=="delete"&&m::flag(snapshot,"pinned")),title:if action=="delete"&&m::flag(snapshot,"pinned"){"Explicitly unpin before deletion"}else{"Open snapshot operation"},onclick:move |_|open(ui,action,value.clone()),"{label}"}}}
                }}}
            }
        }}}}}
        else{section{class:"snapshot-timeline",h3{"Recorded recovery timeline"}p{class:"br-sub","Select a sealed snapshot. The scrubber does not pretend unrecorded timestamps are recoverable."}
            div{class:"snapshot-timeline-track",for snapshot in timeline.iter(){
                {let point_id=m::text(snapshot,"snapshot_id").to_string();let percent=100.0*(m::date(snapshot,"created_at").unwrap_or(start)-start)as f64/(end-start).max(1)as f64;rsx!{button{class:"snapshot-point",style:format!("left:{percent:.2}%"),title:format!("{} · {} · {}",m::text(snapshot,"snapshot_id"),m::text(snapshot,"tag"),m::text(snapshot,"created_at")),"aria-label":format!("Select snapshot {}",m::text(snapshot,"snapshot_id")),onclick:move |_|ui.write().selected_id=point_id.clone()}}}
            }}
            input{class:"snapshot-scrubber",r#type:"range",min:"0",max:timeline.len().saturating_sub(1).to_string(),value:selected_index.unwrap_or(0).to_string(),"aria-label":"Scrub recorded snapshots",oninput:move|e|{if let Ok(index)=e.value().parse::<usize>(){if let Some(id)=scrubber_ids.get(index){ui.write().selected_id=id.clone();}}}}
            if let Some(snapshot)=selected{div{class:"snapshot-selection",strong{class:"mono","{m::text(&snapshot,\"snapshot_id\")}"}p{"{m::text(&snapshot,\"created_at\")} · {m::text(&snapshot,\"source_branch\")}"}{let value=snapshot.clone();rsx!{button{class:"btn btn-primary",onclick:move |_|open(ui,"restore",value.clone()),"Restore selected point"}}}}}
            p{class:"br-sub","Migration and AST events require database-scoped event provenance. Replay continuity and gaps are not inferred from snapshot spacing."}
        }}
        if !s.receipt.is_empty(){details{class:"br-receipt",summary{"Last operation · server receipt"}{pre_box(&s.receipt)}}}
        if !s.modal.is_empty(){div{class:"br-modal-backdrop",section{class:"br-modal br-modal-wide",role:"dialog","aria-modal":"true","aria-label":format!("{} snapshot",s.modal),
            header{class:"br-modal-head",div{span{class:"br-sub","{database}"}h2{{match s.modal.as_str(){"create"=>"Take a consistent snapshot","restore"=>"Point-in-time rollback","clone"=>"Clone snapshot to branch","diff"=>"Snapshot comparison","delete"=>"Delete recovery point","pin"=>"Change snapshot protection","verify"=>"Verify sealed snapshot",_=>"Snapshot inspection"}}}}button{class:"br-icon-btn",disabled:s.busy,"aria-label":"Close snapshot dialog",onclick:move |_|ui.write().modal.clear(),{icon_markup("cross")}}}
            div{class:"br-modal-body",
                if s.modal=="create"{
                    div{class:"br-stepper",role:"tablist","aria-label":"Take snapshot steps",
                        for (step,label) in [(1usize,"Source & label"),(2usize,"Trigger & protection"),(3usize,"Review")] {
                            button{r#type:"button",role:"tab",class:if s.create_step==step{"br-step active"}else if s.create_step>step{"br-step done"}else{"br-step"},"aria-selected":(s.create_step==step).to_string(),disabled:s.busy,onclick:move|_|ui.write().create_step=step,span{class:"br-step-num","{step}"}span{"{label}"}}
                        }
                    }
                    if s.create_step==1 {
                        StyledSelect{label:"Source branch",value:s.create_branch.clone(),options:branch_options.clone(),searchable:true,compact:false,leading_icon:"tree",on_change:move|v|ui.write().create_branch=v}
                        label{r#for:"snapshot-tag","Label / tag"}input{id:"snapshot-tag",class:"input",placeholder:"pre-agent-checkpoint or release-2026-12",value:s.tag.clone(),oninput:move|e|ui.write().tag=e.value()}
                        label{r#for:"snapshot-note","Note"}textarea{id:"snapshot-note",class:"input",placeholder:"Why this recovery point exists",value:s.note.clone(),oninput:move|e|ui.write().note=e.value()}
                    } else if s.create_step==2 {
                        StyledSelect{label:"Trigger source".to_string(),value:s.create_trigger.clone(),options:vec![("manual".into(),"Manual".into()),("pre-migration".into(),"Pre-migration".into()),("pre-agent".into(),"Pre-agent run".into()),("scheduled".into(),"Scheduled".into()),("quiesce-fence".into(),"Quiesce fence".into())],searchable:false,compact:false,leading_icon:"camera",on_change:move|v|ui.write().create_trigger=v}
                        label{r#for:"snapshot-author","Author / agent ID · optional"}input{id:"snapshot-author",class:"input",placeholder:"human, claude-code, codex or CI",value:s.author.clone(),oninput:move|e|ui.write().author=e.value()}
                        label{class:"snapshot-check",input{r#type:"checkbox",checked:s.create_pin,onchange:move|e|ui.write().create_pin=e.checked()}"Pin against deletion / GC"}
                        label{class:"snapshot-check",input{r#type:"checkbox",checked:true,disabled:true}"Engine-native quiesce & fence · required"}
                        label{class:"snapshot-check",input{r#type:"checkbox",checked:s.verify,onchange:move|e|ui.write().verify=e.checked()}"Verify SHA-256 tree and sealed runtime"}
                        p{class:"br-sub","Quiesce flushes dirty pages and briefly fences writes for a crash-consistent CoW snapshot. It cannot be disabled here."}
                    } else {
                        p{class:"br-sub","Review the snapshot request. The daemon performs engine-native quiesce and returns the real verification receipt."}
                        div{class:"br-review-grid",
                            div{span{"Source branch"}strong{class:"mono","{s.create_branch}"}}
                            div{span{"Label / tag"}strong{class:"mono",{if s.tag.trim().is_empty(){"Untagged".to_string()}else{s.tag.trim().to_string()}}}}
                            div{span{"Trigger"}strong{class:"mono","{s.create_trigger}"}}
                            div{span{"Author"}strong{class:"mono",{if s.author.trim().is_empty(){"Not recorded".to_string()}else{s.author.trim().to_string()}}}}
                            div{span{"Protection"}strong{if s.create_pin{"Pinned against deletion / GC"}else{"Unpinned"}}}
                            div{span{"Consistency"}strong{"Quiesce & fence · required"}}
                            div{span{"Verification"}strong{if s.verify{"SHA-256 tree + sealed runtime"}else{"Skipped"}}}
                        }
                        if !s.note.trim().is_empty(){div{class:"br-review-grid",div{span{"Note"}strong{"{s.note}"}}}}
                    }
                }else if s.modal=="inspect"{ {pre_box(&api::pretty(&s.target))} }
                else if s.modal=="restore"{
                    div{class:"br-stepper",role:"tablist","aria-label":"Restore steps",
                        for (step,label) in [(1usize,"Coordinate & mode"),(2usize,"Destination & confirm")] {
                            button{r#type:"button",role:"tab",class:if s.restore_step==step{"br-step active"}else if s.restore_step>step{"br-step done"}else{"br-step"},"aria-selected":(s.restore_step==step).to_string(),disabled:s.busy,onclick:move|_|ui.write().restore_step=step,span{class:"br-step-num","{step}"}span{"{label}"}}
                        }
                    }
                    p{class:"br-sub","Snapshot {target_id} · {m::engine_label(m::text(&s.target,\"engine\"))}. Safe Fork leaves main untouched. Arbitrary coordinates require verified replay coverage; no nearby-snapshot substitution."}
                    if s.restore_step==1 {
                        div{class:"br-view-switch",for(kind,label)in[("snapshot","Sealed snapshot"),("time","Timestamp"),("lsn","PostgreSQL LSN"),("gtid","MySQL/MariaDB GTID"),("oplog","MongoDB oplog")]{button{class:if s.target_kind==kind{"br-view active"}else{"br-view"},onclick:move |_|{let mut s=ui.write();s.target_kind=kind.into();s.preflight=Value::Null;},"{label}"}}}
                        if s.target_kind!="snapshot"{label{r#for:"pitr-coordinate","Exact recovery coordinate"}input{id:"pitr-coordinate",class:"input mono",value:s.coordinate.clone(),placeholder:"RFC3339 / LSN / GTID / secs:inc",oninput:move|e|{let mut s=ui.write();s.coordinate=e.value();s.preflight=Value::Null;}}}
                        StyledSelect{label:"Restore mode",value:s.restore_mode.clone(),options:vec![("fork".into(),"Safe Fork · new isolated branch".into()),("inplace".into(),"In-place · safety snapshot first".into())],searchable:false,compact:false,leading_icon:"tree",on_change:move|v|{let mut s=ui.write();s.restore_mode=v;s.preflight=Value::Null;}}
                        p{class:"br-sub","Safe Fork creates a new isolated branch and leaves main untouched. In-place restore creates a pinned safety snapshot before replacement."}
                    } else {
                        label{r#for:"restore-branch",if s.restore_mode=="fork"{"New branch name"}else{"Existing destination branch"}}input{id:"restore-branch",class:"input",value:s.new_branch.clone(),oninput:move|e|{let mut s=ui.write();s.new_branch=e.value();s.preflight=Value::Null;}}
                        if s.restore_mode=="inplace"{p{class:"danger-text","A pinned safety snapshot is created before replacement. Protected main requires its approval executor and cannot be overwritten here."}label{r#for:"restore-confirm","Type the destination branch name"}input{id:"restore-confirm",class:"input",value:s.confirmation.clone(),oninput:move|e|ui.write().confirmation=e.value()}}
                        button{class:"btn btn-secondary",disabled:s.busy,onclick:move |_|execute(ui,studio,db_validate.clone(),true),"Validate & preview replay steps"}
                    }
                }else if s.modal=="clone"{p{class:"br-sub","A verified snapshot is materialized with the sealed engine version and a real allocated branch binding. Credentials/roles are not inferred from the snapshot label."}label{r#for:"snapshot-branch","New branch name"}input{id:"snapshot-branch",class:"input",value:s.new_branch.clone(),oninput:move|e|ui.write().new_branch=e.value()}}
                else if s.modal=="diff"{
                    label{class:"snapshot-check",input{r#type:"checkbox",checked:s.against_snapshot,onchange:move|e|{let mut s=ui.write();s.against_snapshot=e.checked();s.against=String::new();s.preflight=Value::Null;}}"Compare against another snapshot"}
                    StyledSelect{label:"Comparison target",value:s.against.clone(),options:if s.against_snapshot{snapshot_options.clone()}else{branch_options.clone()},searchable:true,compact:false,leading_icon:"table",on_change:move|v|{let mut s=ui.write();s.against=v;s.preflight=Value::Null;}}
                    p{class:"br-sub","File additions/removals/modifications are hash-backed. Schema lock risk and row deltas are shown only when the executor reports them."}
                }else if s.modal=="delete"{p{class:"danger-text","Pinned snapshots or snapshots referenced by child branches cannot be deleted. Deletion is permanent; allocated bytes are not a guarantee of exclusive CoW bytes reclaimed."}label{r#for:"snapshot-confirm","Type the exact snapshot ID"}input{id:"snapshot-confirm",class:"input mono",value:s.confirmation.clone(),oninput:move|e|ui.write().confirmation=e.value()}}
                else if s.modal=="pin"{p{class:"br-sub",if m::flag(&s.target,"pinned"){ "Unpin this recovery point to allow eligible manual deletion or GC. This does not delete it." }else{"Pin this recovery point so deletion and retention cannot remove it."}}}
                else if s.modal=="verify"{p{class:"br-sub","Recompute the sealed content tree hash and validate engine/runtime identity. Corruption produces a real failure; stored expected evidence is not rewritten."}}
                if !s.preflight.is_null(){if s.modal=="diff"{SnapshotDiff{value:s.preflight.clone()}}else{pre{class:"pre-box","{api::pretty(&s.preflight)}"}}}
                if !s.error.is_empty(){div{class:"alert alert-error",role:"alert","{s.error}"}}
            }
            footer{class:"br-modal-footer",button{class:"btn btn-secondary",disabled:s.busy,onclick:move |_|ui.write().modal.clear(),"Close"}
                if s.modal=="create" {
                    if s.create_step>1 { button{class:"btn btn-secondary",disabled:s.busy,onclick:move|_|{let step=ui.peek().create_step.saturating_sub(1);ui.write().create_step=step;},"Back"} }
                    if s.create_step<3 { button{class:"btn btn-primary",disabled:s.busy,onclick:move|_|{let step=(ui.peek().create_step+1).min(3);ui.write().create_step=step;},"Continue"} }
                    else { button{class:"btn btn-primary",disabled:s.busy,onclick:move|_|execute(ui,studio,db_run.clone(),false),if s.busy{"Working…"}else{"Confirm snapshot"}} }
                } else if s.modal=="restore" {
                    if s.restore_step>1 { button{class:"btn btn-secondary",disabled:s.busy,onclick:move|_|{let step=ui.peek().restore_step.saturating_sub(1);ui.write().restore_step=step;},"Back"} }
                    if s.restore_step<2 { button{class:"btn btn-primary",disabled:s.busy||(s.target_kind!="snapshot"&&s.coordinate.trim().is_empty()),onclick:move|_|{let step=(ui.peek().restore_step+1).min(2);ui.write().restore_step=step;},"Continue"} }
                    else { button{class:if s.restore_mode=="inplace"{"btn btn-danger"}else{"btn btn-primary"},disabled:s.busy||coordinate_dirty||s.preflight.get("ready").and_then(Value::as_bool)!=Some(true)||(s.restore_mode=="inplace"&&s.confirmation!=s.new_branch),onclick:move |_|execute(ui,studio,db_run.clone(),false),if s.busy{"Working…"}else{"Execute validated restore"}} }
                } else if s.modal!="inspect" {
                    button{class:if s.modal=="delete"{"btn btn-danger"}else{"btn btn-primary"},disabled:s.busy||(s.modal=="delete"&&(s.confirmation!=target_id||m::flag(&s.target,"pinned"))),onclick:move |_|execute(ui,studio,db_run.clone(),false),if s.busy{"Working…"}else{"Confirm operation"}}
                }
            }
        }}}
    }}
}

#[component]
fn SnapshotDiff(value: Value) -> Element {
    let tables = value
        .pointer("/schema_diff/tables")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    rsx! {
        section { class:"snapshot-diff", "aria-label":"Verified snapshot differences",
            p { class:"br-sub", "Lock risk: {m::text(&value,\"lock_risk\")}. Row counts are measured totals, not row-content equality." }
            for kind in ["added","removed","modified"] {
                if let Some(paths)=value.pointer(&format!("/file_diff/{kind}")).and_then(Value::as_array) {
                    details { summary { "{kind}: {paths.len()} files" }
                        ul { for path in paths { li { class:"mono", "{path.as_str().unwrap_or(\"\")}" } } }
                    }
                }
            }
            if tables.is_empty() {
                p { class:"br-sub", "No schema/row comparison was reported for this engine." }
            }
            for table in tables {
                article { class:"snapshot-schema-diff",
                    h3 { "{m::text(&table,\"table\")} · {m::text(&table,\"change\")}" }
                    div { class:"snapshot-ddl-grid",
                        for side in ["before","after"] {
                            div { class:if side=="before" {"snapshot-ddl-before"}else{"snapshot-ddl-after"},
                                strong { "{side}" }
                                if let Some(schema)=table.get(side).filter(|v| !v.is_null()) {
                                    p { class:"br-sub", "Rows: {schema.get(\"rows\").map(Value::to_string).unwrap_or_else(||\"Unknown\".into())}" }
                                    pre { class:"pre-box", "{m::text(schema,\"ddl\")}" }
                                }else { p { class:"br-sub", "Table absent" } }
                            }
                        }
                    }
                }
            }
            details { summary { "Raw verification receipt" } pre { class:"pre-box", "{api::pretty(&value)}" } }
        }
    }
}

pub fn page(studio: Signal<StudioState>) -> Element {
    rsx! {SnapshotsPage{studio}}
}
