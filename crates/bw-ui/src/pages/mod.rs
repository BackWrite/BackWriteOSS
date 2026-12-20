// SPDX-License-Identifier: Apache-2.0

pub mod access;
pub mod agents;
pub mod agents_control;
pub mod audit;
pub mod branches;
pub mod comfy_model;
pub mod comfy_runner;
pub mod comfy_view;
pub mod controls;
pub mod databases;
pub mod migrations;
pub mod onboarding;
pub mod overview;
pub mod remote_access;
pub mod schema_visualizer;
pub mod snapshots;
pub mod sql;
pub mod table_studio;
pub mod wire;

use crate::state::StudioState;
use crate::Page;
use dioxus::prelude::*;

#[component]
fn OverviewRoute(studio: Signal<StudioState>, active: Signal<Page>) -> Element {
    overview::page(studio, active)
}

#[component]
fn DatabasesRoute(studio: Signal<StudioState>, active: Signal<Page>) -> Element {
    databases::page(studio, active)
}

#[component]
fn SchemaVisualizerRoute(studio: Signal<StudioState>, active: Signal<Page>) -> Element {
    schema_visualizer::page(studio, active)
}

#[component]
fn TableStudioRoute(studio: Signal<StudioState>, active: Signal<Page>) -> Element {
    table_studio::page(studio, active)
}

#[component]
fn BranchesRoute(studio: Signal<StudioState>, active: Signal<Page>) -> Element {
    branches::page(studio, active)
}

#[component]
fn SqlRoute(studio: Signal<StudioState>) -> Element {
    sql::page(studio)
}

#[component]
fn AgentsRoute(studio: Signal<StudioState>) -> Element {
    agents_control::page(studio)
}

#[component]
fn MigrationsRoute(studio: Signal<StudioState>) -> Element {
    migrations::page(studio)
}

#[component]
fn SnapshotsRoute(studio: Signal<StudioState>) -> Element {
    snapshots::page(studio)
}

#[component]
fn WireRoute(studio: Signal<StudioState>) -> Element {
    wire::page(studio)
}

#[component]
fn ControlsRoute(studio: Signal<StudioState>, active: Signal<Page>) -> Element {
    controls::page(studio, active)
}

#[component]
fn AuditRoute(studio: Signal<StudioState>) -> Element {
    audit::page(studio)
}

#[component]
fn AccessRoute(studio: Signal<StudioState>) -> Element {
    access::page(studio)
}

#[component]
fn RemoteAccessRoute(studio: Signal<StudioState>) -> Element {
    remote_access::page(studio)
}

#[component]
fn OnboardingRoute(studio: Signal<StudioState>, active: Signal<Page>) -> Element {
    onboarding::page(studio, active)
}

pub fn render(page: Page, studio: Signal<StudioState>, active: Signal<Page>) -> Element {
    match page {
        Page::Overview => rsx! { OverviewRoute { studio, active } },
        Page::Databases => rsx! { DatabasesRoute { studio, active } },
        Page::SchemaVisualizer => rsx! { SchemaVisualizerRoute { studio, active } },
        Page::TableStudio => rsx! { TableStudioRoute { studio, active } },
        Page::Branches => rsx! { BranchesRoute { studio, active } },
        Page::Sql => rsx! { SqlRoute { studio } },
        Page::Agents => rsx! { AgentsRoute { studio } },
        Page::Migrations => rsx! { MigrationsRoute { studio } },
        Page::Snapshots => rsx! { SnapshotsRoute { studio } },
        Page::Wire => rsx! { WireRoute { studio } },
        Page::Controls => rsx! { ControlsRoute { studio, active } },
        Page::Audit => rsx! { AuditRoute { studio } },
        Page::Access => rsx! { AccessRoute { studio } },
        Page::RemoteAccess => rsx! { RemoteAccessRoute { studio } },
        Page::Onboarding => rsx! { OnboardingRoute { studio, active } },
    }
}
