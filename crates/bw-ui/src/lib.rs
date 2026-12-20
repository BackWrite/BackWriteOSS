// SPDX-License-Identifier: Apache-2.0

//! Lightweight pure-Rust Dioxus Studio UI for Backwrite OSS.
//!
//! The UI ports the legacy TypeScript console shell and pages to Rust and
//! compiles to WebAssembly. `bw-daemon` embeds the generated assets and serves
//! the complete self-hosted web app from one binary.

/// Route metadata generated from the legacy TypeScript console route tables.
pub mod console_routes;

pub mod branch_model;
pub mod engine_logos;
/// Unique sidebar icons sourced from OpenSVG (opensvg.dev).
pub mod icons;
pub mod provider_logos;
pub mod snapshot_model;
pub mod sql_quoting;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    Overview,
    Databases,
    SchemaVisualizer,
    TableStudio,
    Branches,
    Sql,
    Agents,
    Migrations,
    Snapshots,
    Wire,
    Controls,
    Audit,
    Access,
    RemoteAccess,
    Onboarding,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NavItem {
    pub page: Page,
    pub label: &'static str,
    pub slug: &'static str,
    pub summary: &'static str,
    pub code: &'static str,
    pub badge: &'static str,
}

pub const NAV_ITEMS: [NavItem; 15] = [
    NavItem {
        page: Page::Overview,
        label: "Overview",
        slug: "overview",
        summary: "System overview, engines, branches and live daemon counters",
        code: "OV",
        badge: "",
    },
    NavItem {
        page: Page::Databases,
        label: "Databases",
        slug: "databases",
        summary: "Engine catalog, local instances and connection endpoints",
        code: "DB",
        badge: "",
    },
    NavItem {
        page: Page::SchemaVisualizer,
        label: "Schema Visualizer",
        slug: "schema",
        summary: "Branch-scoped entity relationship map from the safe gateway",
        code: "ER",
        badge: "",
    },
    NavItem {
        page: Page::TableStudio,
        label: "Table Studio",
        slug: "studio",
        summary: "Live rows, columns and schema details for one table",
        code: "TS",
        badge: "",
    },
    NavItem {
        page: Page::Branches,
        label: "Branches",
        slug: "branches",
        summary: "Create, inspect, diff, snapshot and delete copy-on-write branches",
        code: "BR",
        badge: "",
    },
    NavItem {
        page: Page::Agents,
        label: "Agents & MCP",
        slug: "agents",
        summary: "Create scoped agents, mint provider MCP tokens, run multi-agent task chains and enforce checklists",
        code: "AGT",
        badge: "",
    },
    NavItem {
        page: Page::Sql,
        label: "SQL Scratchpad",
        slug: "sql",
        summary: "Run branch-scoped SQL through the guarded PII gateway",
        code: "SQL",
        badge: "",
    },
    NavItem {
        page: Page::Migrations,
        label: "Migrations",
        slug: "migrations",
        summary: "Branch SQL changes, changesets and release records",
        code: "MIG",
        badge: "",
    },
    NavItem {
        page: Page::Snapshots,
        label: "Snapshots & PITR",
        slug: "snapshots",
        summary: "Create snapshots with tags and WAL recovery coordinates",
        code: "SNP",
        badge: "",
    },
    NavItem {
        page: Page::Wire,
        label: "Wire & AST Fence",
        slug: "wire",
        summary: "Evaluate SQL against the policy fence and preview PII transforms",
        code: "WL",
        badge: "",
    },
    NavItem {
        page: Page::Controls,
        label: "Policy & Controls",
        slug: "controls",
        summary: "Live policy document, gateway status and daemon controls",
        code: "POL",
        badge: "",
    },
    NavItem {
        page: Page::Audit,
        label: "Audit & Provenance",
        slug: "audit",
        summary: "Daemon audit, gateway traces and Prometheus metrics",
        code: "AUD",
        badge: "",
    },
    NavItem {
        page: Page::Access,
        label: "Account & Devices",
        slug: "access",
        summary: "Sign-in account, registered devices, approvals and security events",
        code: "ACC",
        badge: "",
    },
    NavItem {
        page: Page::RemoteAccess,
        label: "Remote Access",
        slug: "remote-access",
        summary: "Authenticated HTTP proxy URLs for Studio without public tokens",
        code: "RA",
        badge: "",
    },
    NavItem {
        page: Page::Onboarding,
        label: "Onboarding",
        slug: "onboarding",
        summary: "First-run checklist: check engines, create a database, connect an agent and test backup and restore",
        code: "ONB",
        badge: "SETUP",
    },
];

pub const NAV_GROUPS: [(&str, &[Page]); 4] = [
    (
        "Workspace",
        &[
            Page::Overview,
            Page::Databases,
            Page::Branches,
            Page::Agents,
        ],
    ),
    (
        "Data & Schema",
        &[
            Page::SchemaVisualizer,
            Page::TableStudio,
            Page::Sql,
            Page::Migrations,
        ],
    ),
    (
        "Snapshots, Fence & Audit",
        &[Page::Snapshots, Page::Wire, Page::Controls, Page::Audit],
    ),
    ("Account & System", &[Page::Access]),
];

impl Page {
    pub fn meta(self) -> &'static NavItem {
        NAV_ITEMS
            .iter()
            .find(|item| item.page == self)
            .unwrap_or(&NAV_ITEMS[0])
    }

    pub fn slug(self) -> &'static str {
        self.meta().slug
    }

    pub fn label(self) -> &'static str {
        self.meta().label
    }

    pub fn path(self) -> String {
        let slug = self.slug();
        if slug.is_empty() {
            "/studio".to_string()
        } else {
            format!("/studio/{slug}")
        }
    }

    pub fn from_slug(slug: &str) -> Page {
        let clean = slug.trim().trim_matches('/');
        if clean.is_empty() || clean == "overview" {
            return Page::Overview;
        }
        for item in NAV_ITEMS {
            if item.slug == clean {
                return item.page;
            }
        }
        match clean {
            "databases" | "distributed" | "engines" | "engine" => Page::Databases,
            "schema-visualizer" | "schema/visualizer" | "visualizer" => Page::SchemaVisualizer,
            "table-studio" | "studio" => Page::TableStudio,
            "branch" => Page::Branches,
            "agent" | "agents" | "ai/mcp" | "mcp" => Page::Overview,
            "migration" => Page::Migrations,
            "snapshot" => Page::Snapshots,
            "wire" | "auth/policies" | "fence" | "policies" => Page::Wire,
            "policy" | "policy-controls" => Page::Controls,
            "audit-logs" | "audit-log" | "auth/audit" => Page::Audit,
            "access" | "devices" | "account" => Page::Access,
            "remote-access" | "remote" => Page::RemoteAccess,
            "onboarding" | "setup" | "first-run" => Page::Onboarding,
            _ => Page::Overview,
        }
    }

    pub fn from_path(path: &str) -> Page {
        let trimmed = path.trim_matches('/');
        let rest = trimmed
            .strip_prefix("studio/")
            .or_else(|| trimmed.strip_prefix("console/"))
            .or_else(|| trimmed.strip_prefix("studio"))
            .unwrap_or(trimmed);
        Page::from_slug(rest)
    }
}

#[cfg(target_arch = "wasm32")]
mod api;
#[cfg(target_arch = "wasm32")]
mod app;
#[cfg(target_arch = "wasm32")]
mod management;
#[cfg(target_arch = "wasm32")]
mod pages;
#[cfg(target_arch = "wasm32")]
mod sql_editor;
#[cfg(target_arch = "wasm32")]
mod sql_lsp;
#[cfg(target_arch = "wasm32")]
mod sql_templates;
#[cfg(target_arch = "wasm32")]
mod state;
#[cfg(target_arch = "wasm32")]
mod ui;

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen(start)]
pub fn start() {
    std::panic::set_hook(Box::new(|info| {
        let message = format!("BW UI panic: {info}");
        web_sys::console::error_1(&wasm_bindgen::JsValue::from_str(&message));
    }));
    dioxus::launch(app::App);
}
