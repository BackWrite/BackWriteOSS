// SPDX-License-Identifier: Apache-2.0
use crate::branch_model as m;
use crate::state::{navigate, spawn_load_schema, spawn_refresh, StudioState};
use crate::ui::{icon_markup, pre_box};
use crate::{api, Page};
use dioxus::prelude::*;
use serde_json::{json, Value};

fn menu_focus(node: Option<std::rc::Rc<MountedData>>) {
    if let Some(node) = node {
        spawn(async move {
            let _ = node.set_focus(true).await;
        });
    }
}
#[component]
pub fn ManagementMenu(
    label: String,
    items: Vec<(String, String, String)>,
    on_select: EventHandler<String>,
) -> Element {
    let mut open = use_signal(|| false);
    let mut focused = use_signal(|| 0usize);
    let mut trigger = use_signal(|| None::<std::rc::Rc<MountedData>>);
    let mut nodes = use_signal(Vec::<Option<std::rc::Rc<MountedData>>>::new);
    let count = items.len();
    rsx! {
        div { class: "management-menu",
            onkeydown: move |e| {
                if e.key() == Key::Escape && open() {
                    e.prevent_default();
                    e.stop_propagation();
                    open.set(false);
                    menu_focus(trigger.peek().clone());
                }
            },
            button {
                class: "br-icon-btn",
                r#type: "button",
                "aria-label": label.clone(),
                "aria-haspopup": "menu",
                "aria-expanded": open().to_string(),
                onmounted: move |e| trigger.set(Some(e.data())),
                onkeydown: move |e| {
                    if matches!(e.key(), Key::ArrowDown | Key::ArrowUp) && count > 0 {
                        e.prevent_default();
                        let index = if e.key() == Key::ArrowUp { count - 1 } else { 0 };
                        focused.set(index);
                        if open() {
                            menu_focus(nodes.peek().get(index).cloned().flatten());
                        } else {
                            nodes.write().clear();
                            open.set(true);
                        }
                    }
                },
                onclick: move |_| {
                    focused.set(0);
                    nodes.write().clear();
                    open.set(!open());
                },
                {icon_markup("menu-kebab")}
            }
            if open() {
                button {
                    class: "management-menu-dismiss",
                    tabindex: "-1",
                    "aria-label": "Close management menu",
                    onclick: move |_| {
                        open.set(false);
                        menu_focus(trigger.peek().clone());
                    },
                }
                div {
                    class: "management-menu-popup",
                    role: "menu",
                    "aria-label": label.clone(),
                    onkeydown: move |e| {
                        let index = match e.key() {
                            Key::ArrowDown => Some((focused() + 1) % count.max(1)),
                            Key::ArrowUp => Some((focused() + count.saturating_sub(1)) % count.max(1)),
                            Key::Home => Some(0),
                            Key::End => Some(count.saturating_sub(1)),
                            Key::Tab => { open.set(false); None }
                            _ => None,
                        };
                        if let Some(index) = index {
                            e.prevent_default();
                            e.stop_propagation();
                            focused.set(index);
                            menu_focus(nodes.peek().get(index).cloned().flatten());
                        }
                    },
                    for (index, (action, item_label, icon)) in items.into_iter().enumerate() {
                        {
                            let item_class = if action == "delete" {
                                "management-menu-item danger-text"
                            } else {
                                "management-menu-item"
                            };
                            rsx! {
                                button {
                                    role: "menuitem",
                                    tabindex: if focused() == index { "0" } else { "-1" },
                                    class: "{item_class}",
                                    onmounted: move |e| {
                                        let node = e.data();
                                        {
                                            let mut refs = nodes.write();
                                            if refs.len() <= index {
                                                refs.resize_with(index + 1, || None);
                                            }
                                            refs[index] = Some(node.clone());
                                        }
                                        if focused() == index {
                                            menu_focus(Some(node));
                                        }
                                    },
                                    onclick: move |_| {
                                        open.set(false);
                                        on_select.call(action.clone());
                                    },
                                    {icon_markup(&icon)}
                                    span { "{item_label}" }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
#[component]
pub fn DatabaseManagement(
    instance: Value,
    mut studio: Signal<StudioState>,
    active: Signal<Page>,
) -> Element {
    let mut action = use_signal(String::new);
    let mut target = use_signal(|| Value::Null);
    let mut busy = use_signal(|| false);
    let mut error = use_signal(String::new);
    let mut result = use_signal(|| Value::Null);
    let mut confirmation = use_signal(String::new);
    let mut reveal = use_signal(|| false);
    let name = m::text(&instance, "name").to_string();
    let choice = instance.clone();
    let sql = m::sql_engine(m::text(&instance, "engine"));
    let readonly = matches!(action().as_str(), "inspect" | "logs" | "connection");
    let selected = target();
    let target_name = m::text(&selected, "name").to_string();
    let operation = action();
    let confirmed = confirmation() == target_name;
    let choose = use_callback(move |value: String| {
        if matches!(value.as_str(), "sql" | "studio" | "branches" | "snapshots") {
            if (value == "sql" || value == "studio") && !sql {
                error.set("This engine uses native commands rather than SQL".to_string());
                target.set(choice.clone());
                action.set("inspect".to_string());
                return;
            }
            studio.write().sql_instance = m::text(&choice, "name").to_string();
            studio.write().selected_branch = "main".to_string();
            if value == "sql" || value == "studio" {
                spawn_load_schema(studio, "main".to_string());
            }
            navigate(
                active,
                match value.as_str() {
                    "sql" => Page::Sql,
                    "studio" => Page::TableStudio,
                    "branches" => Page::Branches,
                    _ => Page::Snapshots,
                },
            );
            return;
        }
        target.set(choice.clone());
        action.set(value);
        error.set(String::new());
        result.set(Value::Null);
        confirmation.set(String::new());
        reveal.set(false);
    });
    let runtime_action = if m::flag(&instance, "running") {
        "stop"
    } else {
        "start"
    };
    let runtime_label = if runtime_action == "stop" {
        "Stop database"
    } else {
        "Start database"
    };
    rsx! {
        ManagementMenu{label:format!("Manage database {name}"),items:vec![
            ("inspect".to_string(),"Database details".to_string(),"database".to_string()),
            ("connection".to_string(),"Connection URI".to_string(),"link".to_string()),
            ("logs".to_string(),"Engine logs".to_string(),"file-code".to_string()),
            (runtime_action.to_string(),runtime_label.to_string(),if runtime_action == "stop" { "media-pause".to_string() } else { "media-play".to_string() }),
            ("restart".to_string(),"Restart database".to_string(),"rotate-clockwise".to_string()),
            ("delete".to_string(),"Delete database".to_string(),"bin".to_string())
        ],on_select:choose}
        if !operation.is_empty(){div{class:"br-modal-backdrop",section{class:"br-modal",role:"dialog","aria-modal":"true","aria-label":format!("{operation} database {target_name}"),
            header{class:"br-modal-head",h2{"{operation} · {target_name}"}button{class:"br-icon-btn","aria-label":"Close database dialog",disabled:busy(),onclick:move |_|action.set(String::new()),{icon_markup("cross")}}}
            div{class:"br-modal-body",
                if operation=="connection"{
                    p{class:"br-sub","Engine-native URI. Credentials stay masked until explicitly revealed; this is not a gateway proxy binding."}
                    code{class:"br-uri",{if reveal(){m::text(&selected,"connection_uri").to_string()}else{m::masked_uri(m::text(&selected,"connection_uri"))}}}
                    button{class:"btn btn-secondary",onclick:move |_|reveal.set(!reveal()),if reveal(){"Hide credentials"}else{"Reveal credentials"}}
                    {let uri=m::text(&selected,"connection_uri").to_string();rsx!{button{class:"btn btn-secondary",onclick:move |_|{let value=if reveal(){uri.clone()}else{m::masked_uri(&uri)};api::copy_to_clipboard(&value);},if reveal(){"Copy full URI"}else{"Copy masked URI"}}}}
                }else if operation=="inspect"{
                    {pre_box(&api::pretty(&m::masked_value(&selected)))}
                    details{class:"management-more-controls",summary{"More database controls"},
                        div{class:"br-jumps",
                            for (value,label) in [("sql","Open SQL Pad"),("studio","Open Table Studio"),("branches","Open branches"),("snapshots","Snapshots & rollback"),("switch","Switch active primary")] {
                                button{r#type:"button",class:"btn btn-secondary btn-sm",disabled:busy()||((value=="sql"||value=="studio")&&!sql),onclick:move |_|choose.call(value.to_string()),"{label}"}
                            }
                        }
                    }
                }
                else if operation=="delete"{p{class:"danger-text","Deletion permanently removes this stopped database. Dependent branches, snapshots and locks must be removed first. No force-delete is sent."}}
                else{p{class:"br-sub",if operation=="switch"{"Switching may stop the current primary. The server enforces edition licensing and validates the target engine before startup."}else if operation=="logs"{"Load the last 200 engine log lines from this exact database."}else{"The server executes this operation against the selected database and reports actual readiness or failure."}}}
                if operation=="delete"||operation=="switch"||operation=="restart"||operation=="stop"{label{r#for:"database-confirmation","Type the exact database name to confirm"}input{id:"database-confirmation",class:"input",value:confirmation(),oninput:move|e|confirmation.set(e.value())}}
                if !error().is_empty(){div{class:"alert alert-error",role:"alert","{error()}"}}
                if !result().is_null(){pre{class:"pre-box","{api::pretty(&result())}"}}
            }
            footer{class:"br-modal-footer",button{class:"btn btn-secondary",disabled:busy(),onclick:move |_|action.set(String::new()),"Close"}
                if operation!="inspect"&&operation!="connection"{
                    {let path=format!("/v1/engines/instances/{}/actions",api::encode_segment(&target_name));let operation=operation.clone();rsx!{button{class:if operation=="delete"{"btn btn-danger"}else{"btn btn-primary"},disabled:busy()||(!readonly&&matches!(operation.as_str(),"delete"|"switch"|"restart"|"stop")&&!confirmed),onclick:move |_|{
                        let token=studio.peek().token.clone();let path=path.clone();let payload=json!({"action":operation,"confirmation":confirmation()});busy.set(true);error.set(String::new());
                        spawn(async move{let response=api::post_json(&path,&token,&payload).await;busy.set(false);if response.ok{result.set(m::masked_value(&response.data));spawn_refresh(studio);}else{error.set(api::error_message(&response));}});
                    },if busy(){"Working…"}else if operation=="logs"{"Load logs"}else{"Confirm operation"}}}}
                }
            }
        }}}
    }
}
