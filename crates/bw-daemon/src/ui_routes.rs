// SPDX-License-Identifier: Apache-2.0

//! Embedded Dioxus Studio UI and Prometheus text-format metrics endpoint.

use crate::{ApiError, DaemonState};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use std::sync::atomic::Ordering;

const INDEX_HTML: &str = include_str!("../../../crates/bw-ui/index.html");
const STYLES_CSS: &str = include_str!("../../../crates/bw-ui/styles.css");
const APP_JS: &str = include_str!("../../../crates/bw-ui/dist/bw_ui.js");
const APP_WASM: &[u8] = include_bytes!("../../../crates/bw-ui/dist/bw_ui_bg.wasm");
const SNIPPET_INTERPRETER_INLINE: &str = include_str!(
    "../../../crates/bw-ui/dist/snippets/dioxus-interpreter-js-20451f6aefec841d/inline0.js"
);
const SNIPPET_SET_ATTRIBUTE: &str = include_str!(
    "../../../crates/bw-ui/dist/snippets/dioxus-interpreter-js-20451f6aefec841d/src/js/set_attribute.js"
);
const SNIPPET_WEB_SELECT: &str =
    include_str!("../../../crates/bw-ui/dist/snippets/dioxus-web-eae67878b22d6805/inline0.js");

const FAVICON_ICO: &[u8] = include_bytes!("../../../crates/bw-ui/favicon.ico");
const FAVICON_32: &[u8] = include_bytes!("../../../crates/bw-ui/favicon_32.png");
const FAVICON_192: &[u8] = include_bytes!("../../../crates/bw-ui/favicon_192.png");
const FAVICON_512: &[u8] = include_bytes!("../../../crates/bw-ui/favicon_512.png");
const BACKWRITE_ICON_SVG: &str = include_str!("../../../crates/bw-ui/backwrite_icon.svg");

pub(crate) async fn serve_favicon_ico() -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "image/x-icon")],
        FAVICON_ICO,
    )
        .into_response()
}

pub(crate) async fn serve_favicon_32() -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "image/png")],
        FAVICON_32,
    )
        .into_response()
}

pub(crate) async fn serve_favicon_192() -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "image/png")],
        FAVICON_192,
    )
        .into_response()
}

pub(crate) async fn serve_favicon_512() -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "image/png")],
        FAVICON_512,
    )
        .into_response()
}

pub(crate) async fn serve_brand_icon() -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "image/svg+xml; charset=utf-8")],
        BACKWRITE_ICON_SVG,
    )
        .into_response()
}

pub(crate) async fn serve_index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

pub(crate) async fn serve_styles() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        STYLES_CSS,
    )
        .into_response()
}

pub(crate) async fn serve_app_js() -> Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        APP_JS,
    )
        .into_response()
}

pub(crate) async fn serve_app_wasm() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/wasm"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        APP_WASM,
    )
        .into_response()
}

pub(crate) async fn serve_snippet(Path(path): Path<String>) -> Response {
    let body = match path.as_str() {
        "dioxus-interpreter-js-20451f6aefec841d/inline0.js" => Some(SNIPPET_INTERPRETER_INLINE),
        "dioxus-interpreter-js-20451f6aefec841d/src/js/set_attribute.js" => {
            Some(SNIPPET_SET_ATTRIBUTE)
        }
        "dioxus-web-eae67878b22d6805/inline0.js" => Some(SNIPPET_WEB_SELECT),
        _ => None,
    };
    match body {
        Some(body) => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            )],
            body,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

pub(crate) async fn prometheus_metrics(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    state.check_auth(&headers)?;
    let m = &state.metrics;
    let (
        branches_created,
        branches_deleted,
        imports_completed,
        policy_denials,
        daemon_rss_bytes,
        backwrite_storage_bytes,
    ) = crate::collect_persisted_counters(&state);
    let body = format!(
        "# HELP backwrite_branches_created_total Total CoW branches created\n\
         # TYPE backwrite_branches_created_total counter\n\
         backwrite_branches_created_total {}\n\
         # HELP backwrite_branches_deleted_total Total CoW branches deleted\n\
         # TYPE backwrite_branches_deleted_total counter\n\
         backwrite_branches_deleted_total {}\n\
         # HELP backwrite_imports_completed_total Total external DB imports completed\n\
         # TYPE backwrite_imports_completed_total counter\n\
         backwrite_imports_completed_total {}\n\
         # HELP backwrite_import_bytes_total Total bytes imported\n\
         # TYPE backwrite_import_bytes_total counter\n\
         backwrite_import_bytes_total {}\n\
         # HELP backwrite_reconstructs_started_total Total Prod Reconstruct pipelines started\n\
         # TYPE backwrite_reconstructs_started_total counter\n\
         backwrite_reconstructs_started_total {}\n\
         # HELP backwrite_lock_contentions_total Total multiplayer lock contentions\n\
         # TYPE backwrite_lock_contentions_total counter\n\
         backwrite_lock_contentions_total {}\n\
         # HELP backwrite_policy_denials_total Total policy denials\n\
         # TYPE backwrite_policy_denials_total counter\n\
         backwrite_policy_denials_total {}\n\
         # HELP backwrite_daemon_rss_bytes Resident memory of bw-daemon in bytes\n\
         # TYPE backwrite_daemon_rss_bytes gauge\n\
         backwrite_daemon_rss_bytes {}\n\
         # HELP backwrite_storage_bytes Total bytes used by BACKWRITE_HOME\n\
         # TYPE backwrite_storage_bytes gauge\n\
         backwrite_storage_bytes {}\n",
        branches_created,
        branches_deleted,
        imports_completed,
        m.import_bytes_total.load(Ordering::Relaxed),
        m.reconstructs_started.load(Ordering::Relaxed),
        m.lock_contentions.load(Ordering::Relaxed),
        policy_denials,
        daemon_rss_bytes,
        backwrite_storage_bytes,
    );
    Ok((
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response())
}
