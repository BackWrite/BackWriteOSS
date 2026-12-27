// SPDX-License-Identifier: Apache-2.0

use gloo_net::http::{Request, RequestBuilder};
use serde_json::Value;
use wasm_bindgen::{JsCast, JsValue};
use web_sys::RequestCredentials;

pub struct ApiResponse {
    pub ok: bool,
    pub status: u16,
    pub data: Value,
}

pub fn proxy_prefix() -> String {
    let path = browser_path();
    let trimmed = path.trim_start_matches('/');
    let mut parts = trimmed.split('/');
    if parts.next() == Some("proxy") {
        if let Some(id) = parts.next() {
            if !id.is_empty() {
                return format!("/proxy/{id}");
            }
        }
    }
    String::new()
}

fn api_path(path: &str) -> String {
    if path.starts_with("http://") || path.starts_with("https://") || path.starts_with("/proxy/") {
        return path.to_string();
    }
    let prefix = proxy_prefix();
    if prefix.is_empty() {
        path.to_string()
    } else {
        format!("{prefix}{path}")
    }
}

async fn read_response(response: Result<gloo_net::http::Response, gloo_net::Error>) -> ApiResponse {
    let response = match response {
        Ok(response) => response,
        Err(error) => {
            return ApiResponse {
                ok: false,
                status: 0,
                data: Value::String(error.to_string()),
            }
        }
    };
    let status = response.status();
    let ok = response.ok();
    let text = response.text().await.unwrap_or_default();
    let data = if text.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&text).unwrap_or(Value::String(text))
    };
    ApiResponse { ok, status, data }
}

fn prepare(mut builder: RequestBuilder, _token: &str, csrf: bool) -> RequestBuilder {
    builder = builder.credentials(RequestCredentials::Include);
    if csrf {
        let token = stored_csrf();
        if !token.is_empty() {
            builder = builder.header("X-Backwrite-CSRF", &token);
        }
    }
    builder
}

pub async fn get_json(path: &str, token: &str) -> ApiResponse {
    let request = prepare(Request::get(&api_path(path)), token, false);
    read_response(request.send().await).await
}

pub async fn post_json(path: &str, token: &str, body: &Value) -> ApiResponse {
    let request = prepare(Request::post(&api_path(path)), token, true);
    let request = match request.json(body) {
        Ok(request) => request,
        Err(error) => {
            return ApiResponse {
                ok: false,
                status: 0,
                data: Value::String(error.to_string()),
            }
        }
    };
    read_response(request.send().await).await
}

pub async fn put_json(path: &str, token: &str, body: &Value) -> ApiResponse {
    let request = prepare(Request::put(&api_path(path)), token, true);
    let request = match request.json(body) {
        Ok(request) => request,
        Err(error) => {
            return ApiResponse {
                ok: false,
                status: 0,
                data: Value::String(error.to_string()),
            }
        }
    };
    read_response(request.send().await).await
}

pub async fn patch_json(path: &str, token: &str, body: &Value) -> ApiResponse {
    let request = prepare(Request::patch(&api_path(path)), token, true);
    let request = match request.json(body) {
        Ok(request) => request,
        Err(error) => {
            return ApiResponse {
                ok: false,
                status: 0,
                data: Value::String(error.to_string()),
            }
        }
    };
    read_response(request.send().await).await
}

pub async fn delete_json(path: &str, token: &str) -> ApiResponse {
    let request = prepare(Request::delete(&api_path(path)), token, true);
    read_response(request.send().await).await
}

pub fn error_message(response: &ApiResponse) -> String {
    if response.status == 0 {
        return format!("Cannot reach the Backwrite daemon at {}. Check that the daemon is running, then retry. Your connection token was not rejected by a server.", current_origin());
    }
    if let Some(message) = response.data.get("message").and_then(Value::as_str) {
        if !message.trim().is_empty() {
            return message.to_string();
        }
    }
    if let Some(error) = response.data.get("error") {
        match error {
            Value::String(text) if !text.trim().is_empty() => return text.clone(),
            Value::Object(map) => {
                if let Some(message) = map.get("message").and_then(Value::as_str) {
                    if !message.trim().is_empty() {
                        return message.to_string();
                    }
                }
            }
            _ => {}
        }
    }
    if let Value::String(text) = &response.data {
        if !text.trim().is_empty() {
            return text.clone();
        }
    }
    format!("HTTP {}", response.status)
}

/// Waits for `ms` milliseconds without blocking the browser UI thread.
pub async fn sleep_ms(ms: i32) {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};

    struct SleepState {
        done: bool,
        waker: Option<Waker>,
    }
    struct Sleep {
        state: Arc<Mutex<SleepState>>,
    }
    impl Future for Sleep {
        type Output = ();
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.done {
                Poll::Ready(())
            } else {
                state.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    let state = Arc::new(Mutex::new(SleepState {
        done: false,
        waker: None,
    }));
    let callback_state = state.clone();
    let closure = wasm_bindgen::closure::Closure::once(move || {
        if let Ok(mut state) = callback_state.lock() {
            state.done = true;
            if let Some(waker) = state.waker.take() {
                waker.wake();
            }
        }
    });
    let Some(window) = web_sys::window() else {
        return;
    };
    let callback = closure.into_js_value();
    let _ = window
        .set_timeout_with_callback_and_timeout_and_arguments_0(callback.unchecked_ref(), ms.max(1));
    Sleep { state }.await;
}

pub fn pretty(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        other => serde_json::to_string_pretty(other).unwrap_or_else(|_| other.to_string()),
    }
}

fn storage() -> Option<web_sys::Storage> {
    web_sys::window().and_then(|window| window.local_storage().ok().flatten())
}

pub fn stored_csrf() -> String {
    let Some(storage) = storage() else {
        return String::new();
    };
    storage
        .get_item("bw_csrf_token")
        .ok()
        .flatten()
        .unwrap_or_default()
}

pub fn store_csrf(token: &str) {
    if let Some(storage) = storage() {
        let _ = storage.set_item("bw_csrf_token", token.trim());
    }
}

pub fn storage_get(key: &str) -> Option<String> {
    storage().and_then(|storage| storage.get_item(key).ok().flatten())
}

pub fn storage_set(key: &str, value: &str) {
    if let Some(storage) = storage() {
        let _ = storage.set_item(key, value);
    }
}

pub fn clear_csrf() {
    if let Some(storage) = storage() {
        let _ = storage.remove_item("bw_csrf_token");
        let _ = storage.remove_item("bw_token");
        let _ = storage.remove_item("backwrite.session_token");
    }
}

pub fn onboarding_pending() -> bool {
    storage()
        .and_then(|storage| storage.get_item("bw_onboarding_pending").ok().flatten())
        .is_some_and(|value| value == "1")
}

pub fn set_onboarding_pending(pending: bool) {
    if let Some(storage) = storage() {
        if pending {
            let _ = storage.set_item("bw_onboarding_pending", "1");
        } else {
            let _ = storage.remove_item("bw_onboarding_pending");
        }
    }
}

pub fn mark_onboarding_done(username: &str) {
    if let Some(storage) = storage() {
        let _ = storage.set_item("bw_onboarding_done", username.trim());
        let _ = storage.remove_item("bw_onboarding_pending");
    }
}

pub fn browser_path() -> String {
    web_sys::window()
        .and_then(|window| window.location().pathname().ok())
        .unwrap_or_else(|| "/studio".to_string())
}

pub fn current_origin() -> String {
    web_sys::window()
        .and_then(|window| window.location().origin().ok())
        .unwrap_or_else(|| "http://127.0.0.1".to_string())
}

pub fn push_route(path: &str) {
    let target = if path.starts_with("/proxy/") || path.starts_with("http") {
        path.to_string()
    } else {
        format!("{}{path}", proxy_prefix())
    };
    if let Some(window) = web_sys::window() {
        if let Ok(history) = window.history() {
            let _ = history.push_state_with_url(&JsValue::NULL, "", Some(&target));
        }
    }
}

/// Percent-encodes one URL path segment. Branch names may contain `/`.
pub fn encode_segment(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        let keep = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if keep {
            encoded.push(byte as char);
        } else {
            encoded.push('%');
            encoded.push_str(&format!("{byte:02X}"));
        }
    }
    encoded
}

pub fn copy_to_clipboard(text: &str) -> bool {
    if let Some(window) = web_sys::window() {
        let clipboard = window.navigator().clipboard();
        let _ = clipboard.write_text(text);
        true
    } else {
        false
    }
}

fn data_url_component(text: &str) -> String {
    let mut encoded = String::new();
    for byte in text.bytes() {
        let keep = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if keep {
            encoded.push(byte as char);
        } else {
            encoded.push('%');
            encoded.push_str(&format!("{byte:02X}"));
        }
    }
    encoded
}

pub fn download_text(filename: &str, content: &str, mime: &str) -> bool {
    let Some(window) = web_sys::window() else {
        return false;
    };
    let Some(document) = window.document() else {
        return false;
    };
    let href = format!("data:{mime};charset=utf-8,{}", data_url_component(content));
    let Ok(element) = document.create_element("a") else {
        return false;
    };
    let Ok(anchor) = element.dyn_into::<web_sys::HtmlAnchorElement>() else {
        return false;
    };
    anchor.set_href(&href);
    anchor.set_download(filename);
    anchor.click();
    true
}

pub fn viewport_is_narrow() -> bool {
    web_sys::window()
        .and_then(|window| window.inner_width().ok())
        .and_then(|width| width.as_f64())
        .map(|width| width <= 860.0)
        .unwrap_or(false)
}

pub async fn gateway_list_approvals(token: &str) -> ApiResponse {
    get_json("/v1/gateway/approvals", token).await
}

pub async fn gateway_approve_hitl(token: &str, approval_id: &str, note: Option<&str>) -> ApiResponse {
    let path = format!("/v1/gateway/approvals/{}/approve", encode_segment(approval_id));
    post_json(&path, token, &serde_json::json!({ "note": note })).await
}

pub async fn gateway_reject_hitl(token: &str, approval_id: &str, note: Option<&str>) -> ApiResponse {
    let path = format!("/v1/gateway/approvals/{}/reject", encode_segment(approval_id));
    post_json(&path, token, &serde_json::json!({ "note": note })).await
}

pub async fn gateway_revoke_agent(token: &str, agent_id: &str, reason: Option<&str>) -> ApiResponse {
    post_json(
        "/v1/gateway/revoke",
        token,
        &serde_json::json!({ "agent_id": agent_id, "reason": reason }),
    )
    .await
}

pub async fn gateway_audit_risk_report(token: &str) -> ApiResponse {
    get_json("/v1/gateway/audit/risk-report", token).await
}

pub async fn gateway_audit_verify(token: &str) -> ApiResponse {
    get_json("/v1/gateway/audit/verify", token).await
}

pub async fn gateway_dba_explain(token: &str, engine: &str, plan: &str) -> ApiResponse {
    post_json(
        "/v1/gateway/dba/explain",
        token,
        &serde_json::json!({ "engine": engine, "plan": plan }),
    )
    .await
}

pub async fn gateway_dba_lint_locks(token: &str, sql: &str, emit_down: bool) -> ApiResponse {
    post_json(
        "/v1/gateway/dba/lint-locks",
        token,
        &serde_json::json!({ "sql": sql, "emit_down": emit_down }),
    )
    .await
}

pub async fn gateway_list_engines(token: &str) -> ApiResponse {
    get_json("/v1/gateway/engines", token).await
}
