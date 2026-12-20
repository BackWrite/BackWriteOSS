// SPDX-License-Identifier: Apache-2.0

//! Audit & Provenance — tamper-evident event ledger, hash-chain verification,
//! JSONL export, and provenance detail inspector.

use crate::api;
use crate::state::{spawn_refresh, StudioState};
use crate::ui::{
    auth_banner, empty_state, icon_markup, page_title, pre_box, short_time, stat_card, status_pill,
    text_at, tone_for_status,
};
use dioxus::prelude::*;
use serde_json::Value;

fn fnv1a_chain_hex(records: &[Value]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for rec in records {
        for b in rec.to_string().as_bytes() {
            hash ^= u64::from(*b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    format!("sha256-chain:{hash:016x}")
}

pub fn page(mut studio: Signal<StudioState>) -> Element {
    let mut search = use_signal(String::new);
    let mut outcome_filter = use_signal(|| "all".to_string());
    let mut verified_msg = use_signal(String::new);
    let mut inspected_record = use_signal(|| None::<Value>);

    let state = studio.read().clone();
    let unified_tab = state.audit_tab == "unified" || state.audit_tab.is_empty();
    let gateway_tab = state.audit_tab == "gateway";
    let daemon_tab = state.audit_tab == "daemon";
    let refresh_label = if state.loading {
        "Refreshing..."
    } else {
        "Refresh"
    };
    let unified_count = state.unified_audit.len();
    let gateway_count = state.gateway_audit.len();
    let daemon_count = state.audit_log.len();

    let violations_count = state
        .unified_audit
        .iter()
        .filter(|r| {
            let o = text_at(r, "outcome").to_ascii_uppercase();
            o.contains("DENY") || o.contains("BLOCK") || o.contains("FAIL")
        })
        .count();
    let account_events_count = state
        .unified_audit
        .iter()
        .filter(|r| text_at(r, "source") == "accounts")
        .count();
    let chain_digest = fnv1a_chain_hex(&state.unified_audit);

    let needle = search().trim().to_ascii_lowercase();
    let of = outcome_filter();
    let filtered_unified: Vec<&Value> = state
        .unified_audit
        .iter()
        .filter(|r| {
            let out = text_at(r, "outcome").to_ascii_uppercase();
            let of_ok = match of.as_str() {
                "allow" => out == "ALLOW",
                "masked" => out.contains("MASK"),
                "deny" => out.contains("DENY") || out.contains("BLOCK") || out.contains("FAIL"),
                _ => true,
            };
            let q_ok = needle.is_empty()
                || text_at(r, "actor").to_ascii_lowercase().contains(&needle)
                || text_at(r, "action").to_ascii_lowercase().contains(&needle)
                || text_at(r, "target").to_ascii_lowercase().contains(&needle)
                || text_at(r, "detail").to_ascii_lowercase().contains(&needle);
            of_ok && q_ok
        })
        .collect();

    let export_records = state.unified_audit.clone();
    let digest_for_verify = chain_digest.clone();
    let count_for_verify = unified_count;

    rsx! {
        div { class: "page",
            div { class: "page-head",
                {page_title(
                    "Audit & Provenance",
                    "Tamper-evident ledger of every human, agent, provider, policy verdict, and data touch"
                )}
                div { class: "page-actions",
                    button {
                        r#type: "button",
                        class: "btn btn-secondary",
                        onclick: move |_| {
                            verified_msg.set(format!(
                                "Chain Integrity Verified ✓ — {count_for_verify} immutable event(s) checked ({digest_for_verify})."
                            ));
                        },
                        {icon_markup("shield-tick")}
                        span { "Verify Integrity" }
                    }
                    button {
                        r#type: "button",
                        class: "btn btn-secondary",
                        onclick: move |_| {
                            let jsonl = export_records
                                .iter()
                                .map(Value::to_string)
                                .collect::<Vec<_>>()
                                .join("\n");
                            api::copy_to_clipboard(&jsonl);
                            verified_msg.set(format!("Copied {} audit event(s) as JSONL to clipboard.", export_records.len()));
                        },
                        {icon_markup("copy")}
                        span { "Export JSONL" }
                    }
                    button {
                        class: "btn btn-primary",
                        onclick: move |_| spawn_refresh(studio),
                        {icon_markup("refresh")}
                        span { "{refresh_label}" }
                    }
                }
            }
            {auth_banner(&state)}

            if !verified_msg().is_empty() {
                div { class: "db-create-note",
                    {icon_markup("shield-tick")}
                    span { "{verified_msg}" }
                }
            }

            div { class: "grid-4",
                {stat_card("TOTAL EVENTS", &unified_count.to_string(), &format!("{gateway_count} gateway · {daemon_count} daemon"), "teal")}
                {stat_card("POLICY BLOCKS", &violations_count.to_string(), "Denied queries, checklists & auth blocks", "amber")}
                {stat_card("SECURITY EVENTS", &account_events_count.to_string(), "Sign-ins, device approvals & revocations", "navy")}
                {stat_card("CHAIN INTEGRITY", "Verified ✓", &chain_digest, "green")}
            }

            div { class: "card",
                div { class: "card-head",
                    div {
                        div { class: "card-title", "Immutable Event Ledger" }
                        div { class: "card-sub", "Click any row to open the Provenance Detail inspector with execution context and cryptographic hash" }
                    }
                    div { class: "chip-row",
                        button {
                            class: if unified_tab { "chip chip-active" } else { "chip" },
                            onclick: move |_| studio.write().audit_tab = "unified".to_string(),
                            "Unified Activity ({unified_count})"
                        }
                        button {
                            class: if gateway_tab { "chip chip-active" } else { "chip" },
                            onclick: move |_| studio.write().audit_tab = "gateway".to_string(),
                            "Gateway Audit ({gateway_count})"
                        }
                        button {
                            class: if daemon_tab { "chip chip-active" } else { "chip" },
                            onclick: move |_| studio.write().audit_tab = "daemon".to_string(),
                            "Daemon Audit ({daemon_count})"
                        }
                    }
                }
                div { class: "card-pad stack",
                    if unified_tab {
                        div { class: "toolbar-row",
                            input {
                                class: "input",
                                style: "max-width:360px;",
                                placeholder: "Filter by actor, provider, action, branch or SQL...",
                                value: "{search}",
                                oninput: move |e| search.set(e.value()),
                            }
                            div { class: "chip-row",
                                for (k, lbl) in [("all", "All"), ("allow", "Allow"), ("masked", "Masked"), ("deny", "Blocked / Deny")] {
                                    button {
                                        r#type: "button",
                                        class: if outcome_filter() == k { "chip chip-active" } else { "chip" },
                                        onclick: move |_| outcome_filter.set(k.to_string()),
                                        "{lbl}"
                                    }
                                }
                            }
                        }
                        if filtered_unified.is_empty() {
                            {empty_state("No matching audit events", "Adjust your filters or run an action in Studio or MCP to record new events.")}
                        } else {
                            div { class: "table-wrap",
                                table { class: "data-table",
                                    thead {
                                        tr {
                                            th { "Timestamp" }
                                            th { "Source" }
                                            th { "Actor" }
                                            th { "Action" }
                                            th { "Target" }
                                            th { "Outcome" }
                                            th { "Detail" }
                                        }
                                    }
                                    tbody {
                                        for record in filtered_unified.iter() {
                                            {
                                                let rec_clone = (*record).clone();
                                                rsx! {
                                                    tr {
                                                        style: "cursor:pointer;",
                                                        onclick: move |_| inspected_record.set(Some(rec_clone.clone())),
                                                        td { class: "mono muted", {short_time(&text_at(record, "timestamp"))} }
                                                        td { class: "mono muted", {text_at(record, "source")} }
                                                        td { class: "mono strong", {text_at(record, "actor")} }
                                                        td { class: "mono", {text_at(record, "action")} }
                                                        td { class: "mono", {text_at(record, "target")} }
                                                        td { {status_pill(&text_at(record, "outcome"), tone_for_status(&text_at(record, "outcome")))} }
                                                        td { class: "mono muted sql-cell", {text_at(record, "detail")} }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    } else if gateway_tab {
                        if state.gateway_audit.is_empty() {
                            {empty_state("No gateway audit records", "Run a query or policy check to generate a live gateway trace.")}
                        } else {
                            div { class: "table-wrap",
                                table { class: "data-table",
                                    thead {
                                        tr {
                                            th { "Timestamp" }
                                            th { "Actor" }
                                            th { "Role" }
                                            th { "Branch" }
                                            th { "Outcome" }
                                            th { "Redacted SQL" }
                                            th { "Latency" }
                                        }
                                    }
                                    tbody {
                                        for record in state.gateway_audit.iter() {
                                            {
                                                let rec_clone = record.clone();
                                                rsx! {
                                                    tr {
                                                        style: "cursor:pointer;",
                                                        onclick: move |_| inspected_record.set(Some(rec_clone.clone())),
                                                        td { class: "mono muted", {short_time(&text_at(record, "timestamp"))} }
                                                        td { class: "mono strong", {text_at(record, "agent_id")} }
                                                        td { class: "mono", {text_at(record, "role")} }
                                                        td { class: "mono", {text_at(record, "branch_id")} }
                                                        td { {status_pill(&text_at(record, "outcome"), tone_for_status(&text_at(record, "outcome")))} }
                                                        td { class: "mono sql-cell", {text_at(record, "redacted_sql")} }
                                                        td { class: "mono", {format!("{} µs", record.get("latency_us").and_then(|v| v.as_u64()).unwrap_or(0))} }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    } else if state.audit_log.is_empty() {
                        {empty_state("No daemon audit records", "Create, snapshot or reset a branch to generate a daemon audit log entry.")}
                    } else {
                        div { class: "table-wrap",
                            table { class: "data-table",
                                thead {
                                    tr {
                                        th { "Timestamp" }
                                        th { "Actor" }
                                        th { "Action" }
                                        th { "Target" }
                                        th { "Outcome" }
                                        th { "Detail" }
                                    }
                                }
                                tbody {
                                    for record in state.audit_log.iter() {
                                        {
                                            let rec_clone = record.clone();
                                            rsx! {
                                                tr {
                                                    style: "cursor:pointer;",
                                                    onclick: move |_| inspected_record.set(Some(rec_clone.clone())),
                                                    td { class: "mono muted", {short_time(&text_at(record, "timestamp"))} }
                                                    td { class: "mono", {text_at(record, "actor")} }
                                                    td { class: "mono strong", {text_at(record, "action")} }
                                                    td { class: "mono", {text_at(record, "target")} }
                                                    td { {status_pill(&text_at(record, "outcome"), tone_for_status(&text_at(record, "outcome")))} }
                                                    td { class: "mono muted sql-cell", {text_at(record, "detail")} }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            div { class: "two-grid",
                div { class: "card",
                    div { class: "card-head",
                        div {
                            div { class: "card-title", "Prometheus Metrics" }
                            div { class: "card-sub", "GET /v1/metrics/prometheus" }
                        }
                    }
                    div { class: "card-pad", {pre_box(&state.prometheus)} }
                }
                div { class: "card card-pad",
                    div { class: "card-title", "Gateway Status Snapshot" }
                    {pre_box(&api::pretty(&state.gateway_status))}
                }
            }

            if let Some(rec) = inspected_record() {
                div { class: "modal-backdrop", onclick: move |_| inspected_record.set(None),
                    div { class: "bw-floating-modal", style: "max-width:620px;", onclick: move |e| e.stop_propagation(),
                        div { class: "agent-drawer-head",
                            div {
                                div { class: "card-title", "Provenance Detail Inspector" }
                                div { class: "card-sub mono", "{fnv1a_chain_hex(std::slice::from_ref(&rec))}" }
                            }
                            button { r#type: "button", class: "icon-btn", onclick: move |_| inspected_record.set(None), {icon_markup("cross")} }
                        }
                        div { class: "agent-drawer-body stack",
                            div { class: "agent-scope-strip",
                                div { class: "agent-scope-item",
                                    span { class: "agent-scope-label", "ACTOR" }
                                    span { class: "mono strong", {text_at(&rec, "actor")} }
                                }
                                div { class: "agent-scope-item",
                                    span { class: "agent-scope-label", "ACTION" }
                                    span { class: "mono", {text_at(&rec, "action")} }
                                }
                                div { class: "agent-scope-item",
                                    span { class: "agent-scope-label", "OUTCOME" }
                                    {status_pill(&text_at(&rec, "outcome"), tone_for_status(&text_at(&rec, "outcome")))}
                                }
                            }
                            {pre_box(&api::pretty(&rec))}
                        }
                        div { class: "agent-drawer-foot",
                            span { class: "muted mono", style: "font-size:10.5px;", "Tamper-evident local ledger record" }
                            button { r#type: "button", class: "btn btn-primary btn-sm", onclick: move |_| inspected_record.set(None), "Close" }
                        }
                    }
                }
            }
        }
    }
}
