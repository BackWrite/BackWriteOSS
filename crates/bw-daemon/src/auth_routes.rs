// SPDX-License-Identifier: Apache-2.0

//! Account, registered-device, session, and authenticated remote-access HTTP
//! routes plus the request guard/rewrite layer for `/proxy/{route_id}/...`.

use crate::accounts::{CredentialSource, DeviceTokenOutcome, IssuedSession};
use crate::{ApiError, DaemonState};
use axum::extract::{ConnectInfo, Path, Query, Request, State};
use axum::http::header::{AUTHORIZATION, COOKIE, HOST, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::{IpAddr, SocketAddr};
use subtle::ConstantTimeEq;

#[derive(Debug, Deserialize)]
pub(crate) struct SetupPayload {
    setup_code: Option<String>,
    username: Option<String>,
    email: Option<String>,
    display_name: Option<String>,
    password: String,
    device_name: Option<String>,
    device_public_key: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct SessionProbe {
    #[serde(default)]
    probe: bool,
}

#[derive(Debug, Deserialize)]
pub(crate) struct LoginPayload {
    username: Option<String>,
    email: Option<String>,
    password: String,
    device_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChangePasswordPayload {
    current_password: String,
    new_password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecoveryEnrollPayload {
    current_password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecoveryPayload {
    username: String,
    recovery_code: String,
    new_password: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RegisterPayload {
    username: String,
    display_name: Option<String>,
    password: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateAccountPayload {
    username: String,
    display_name: Option<String>,
    password: String,
    role: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountStatusPayload {
    status: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct DeviceRequestBody {
    name: String,
    public_key: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct DeviceApproveBody {
    user_code: String,
    #[serde(default = "approve_default")]
    approve: bool,
}

fn approve_default() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub(crate) struct DeviceTokenBody {
    device_code: String,
    signature: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct DeviceRenameBody {
    name: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RemoteRouteBody {
    name: String,
    service: String,
    scope: Option<String>,
    instance: Option<String>,
    ttl_minutes: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RemoteRouteActionBody {
    action: String,
}

pub(crate) fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    for value in headers.get_all(COOKIE) {
        let Ok(text) = value.to_str() else { continue };
        for pair in text.split(';') {
            if let Some((key, val)) = pair.trim().split_once('=') {
                if key.trim() == name {
                    return Some(val.trim().to_string());
                }
            }
        }
    }
    None
}

pub(crate) fn origin_allowed(headers: &HeaderMap, public_base_url: Option<&str>) -> bool {
    let Some(origin) = headers
        .get(axum::http::header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return true;
    };
    let Some(authority) = origin_authority(origin) else {
        return false;
    };
    if let Some(host) = headers.get(HOST).and_then(|value| value.to_str().ok()) {
        if authority.eq_ignore_ascii_case(host.trim()) {
            return true;
        }
    }
    if let Some(public) = public_base_url {
        if let Some(public_authority) = origin_authority(public) {
            if authority.eq_ignore_ascii_case(&public_authority) {
                return true;
            }
        }
    }
    false
}

fn origin_authority(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let authority = rest.split('/').next()?.trim();
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    Some(authority.to_string())
}

fn public_url_is_loopback(public: &str) -> bool {
    let Ok(parsed) = url::Url::parse(public) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") || host.eq_ignore_ascii_case("localhost.") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .map(|address| address.is_loopback())
        .unwrap_or(false)
}

fn host_is_loopback(headers: &HeaderMap) -> bool {
    let Some(host) = headers
        .get(HOST)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return false;
    };
    let host_only = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        host.split(':').next().unwrap_or(host)
    };
    host_only.eq_ignore_ascii_case("localhost") || host_only == "127.0.0.1" || host_only == "::1"
}

fn peer_is_loopback(peer: SocketAddr) -> bool {
    match peer.ip() {
        IpAddr::V4(address) => address.is_loopback(),
        IpAddr::V6(address) => {
            address.is_loopback()
                || address
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| mapped.is_loopback())
        }
    }
}

fn has_forwarding_headers(headers: &HeaderMap) -> bool {
    headers.contains_key("forwarded")
        || headers.contains_key("x-forwarded-for")
        || headers.contains_key("x-forwarded-proto")
        || headers.contains_key("x-forwarded-host")
        || headers.contains_key("x-real-ip")
        || headers.contains_key("cf-connecting-ip")
        || headers.contains_key("true-client-ip")
}

/// Local setup proof uses the real TCP peer address, not a client-supplied
/// header. A reverse proxy on another machine cannot claim localhost access by
/// sending `Host: localhost` or forwarding headers.
fn local_setup_allowed(peer: SocketAddr, headers: &HeaderMap) -> bool {
    peer_is_loopback(peer) && !has_forwarding_headers(headers) && host_is_loopback(headers)
}

fn host_matches_public(headers: &HeaderMap, public_base_url: Option<&str>) -> bool {
    let Some(public) = public_base_url else {
        return false;
    };
    if public_url_is_loopback(public) {
        return false;
    }
    let Some(public_authority) = origin_authority(public) else {
        return false;
    };
    headers
        .get(HOST)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .is_some_and(|host| host.eq_ignore_ascii_case(&public_authority))
}

fn local_origin(headers: &HeaderMap) -> String {
    let scheme = headers
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| *value == "http" || *value == "https")
        .unwrap_or("http");
    let host = headers
        .get(HOST)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("127.0.0.1");
    format!("{scheme}://{host}")
}

fn secure_cookie(headers: &HeaderMap, state: &DaemonState) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("https"))
        || state
            .public_base_url
            .as_deref()
            .is_some_and(|value| value.to_ascii_lowercase().starts_with("https://"))
}

fn add_session_cookie(response: &mut Response, token: &str, max_age: i64, secure: bool) {
    let mut cookie =
        format!("bw_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}");
    if secure {
        cookie.push_str("; Secure");
    }
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(SET_COOKIE, value);
    }
}

fn clear_session_cookie(response: &mut Response) {
    if let Ok(value) = HeaderValue::from_str(
        "bw_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
    ) {
        response.headers_mut().append(SET_COOKIE, value);
    }
}

fn session_json(session: &IssuedSession) -> Value {
    json!({
        "kind": session.principal.session_kind,
        "scope": session.principal.scope,
        "csrf_token": session.csrf_token,
        "expires_at": session.expires_at,
        "idle_expires_at": session.idle_expires_at,
        "device_id": session.device.id,
        "device_name": session.device.name,
    })
}

fn with_session_response(
    status: StatusCode,
    body: Value,
    session: &IssuedSession,
    state: &DaemonState,
    headers: &HeaderMap,
) -> Response {
    let mut response = (status, Json(body)).into_response();
    add_session_cookie(
        &mut response,
        &session.token,
        session.max_age_seconds,
        secure_cookie(headers, state),
    );
    response
}

pub(crate) async fn auth_status(State(state): State<DaemonState>) -> Result<Json<Value>, ApiError> {
    let store = state.accounts_store()?;
    let setup_required = store.setup_required()?;
    Ok(Json(json!({
        "setup_required": setup_required,
        "accounts_exist": !setup_required,
        "legacy_token_enabled": state.auth_token.is_some(),
        "public_base_url_configured": state.public_base_url.is_some(),
        "local_only_default": state.public_base_url.is_none(),
        "local_account_registration": true,
        "protocols": {
            "http_studio_api": true,
            "native_database_tcp": false
        }
    })))
}

pub(crate) async fn auth_setup(
    State(state): State<DaemonState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<SetupPayload>,
) -> Result<Response, ApiError> {
    if payload.device_name.is_some() != payload.device_public_key.is_some() {
        return Err(ApiError::BadRequest(
            "device_name and device_public_key must be provided together".into(),
        ));
    }
    let cli_device = payload
        .device_name
        .as_deref()
        .zip(payload.device_public_key.as_deref());
    let mut store = state.accounts_store()?;
    let local_proof = local_setup_allowed(peer, &headers);
    let session = store.setup_owner(
        state.home(),
        payload.setup_code.as_deref(),
        payload.username.as_deref(),
        payload.email.as_deref(),
        payload.display_name.as_deref(),
        &payload.password,
        local_proof,
        cli_device,
    )?;
    let mut body = json!({
        "status": "ok",
        "account": session.account,
        "device": session.device,
        "session": session_json(&session),
    });
    if cli_device.is_some() {
        body["token"] = json!(session.token);
    }
    Ok(with_session_response(
        StatusCode::OK,
        body,
        &session,
        &state,
        &headers,
    ))
}

pub(crate) async fn auth_login(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<LoginPayload>,
) -> Result<Response, ApiError> {
    let identifier = payload
        .username
        .filter(|value| !value.trim().is_empty())
        .or_else(|| payload.email.filter(|value| !value.trim().is_empty()))
        .ok_or_else(|| ApiError::BadRequest("username is required".into()))?;
    let mut store = state.accounts_store()?;
    let session = store.login(
        &identifier,
        &payload.password,
        payload.device_name.as_deref(),
    )?;
    let body = json!({
        "status": "ok",
        "account": session.account,
        "device": session.device,
        "session": session_json(&session),
    });
    Ok(with_session_response(
        StatusCode::OK,
        body,
        &session,
        &state,
        &headers,
    ))
}

pub(crate) async fn auth_session(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(query): Query<SessionProbe>,
) -> Result<Json<Value>, ApiError> {
    let context = match state.auth_context(&headers) {
        Ok(context) => context,
        Err(ApiError::Unauthorized(_)) if query.probe => {
            return Ok(Json(json!({
                "authenticated": false,
                "account": null,
                "session": null
            })));
        }
        Err(error) => return Err(error),
    };
    if context.principal.session_kind == "legacy" {
        return Ok(Json(json!({
            "authenticated": true,
            "legacy_token": true,
            "account": {
                "id": context.principal.account_id,
                "username": context.principal.username,
                "email": context.principal.email,
                "display_name": context.principal.display_name,
                "role": context.principal.account_role,
                "status": "active"
            },
            "session": {
                "kind": "legacy",
                "scope": "legacy",
                "csrf_token": "",
            }
        })));
    }
    Ok(Json(json!({
        "authenticated": true,
        "account": {
            "id": context.principal.account_id,
            "username": context.principal.username,
            "email": context.principal.email,
            "display_name": context.principal.display_name,
            "role": context.principal.account_role,
        },
        "session": {
            "kind": context.principal.session_kind,
            "scope": context.principal.scope,
            "csrf_token": context.principal.csrf_token,
            "device_id": context.principal.device_id,
            "device_name": context.principal.device_name,
        }
    })))
}

pub(crate) async fn auth_register(
    State(state): State<DaemonState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<RegisterPayload>,
) -> Result<(StatusCode, Json<crate::accounts::AccountView>), ApiError> {
    if !local_setup_allowed(peer, &headers) {
        return Err(ApiError::Forbidden(
            "local account setup is allowed only on the local machine".into(),
        ));
    }
    let mut store = state.accounts_store()?;
    let account = store.register_local_account(
        &payload.username,
        payload.display_name.as_deref(),
        &payload.password,
    )?;
    Ok((StatusCode::CREATED, Json(account)))
}

pub(crate) async fn auth_list_accounts(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Json<Vec<crate::accounts::AccountView>>, ApiError> {
    let context = state.auth_context(&headers)?;
    Ok(Json(
        state.accounts_store()?.list_accounts(&context.principal)?,
    ))
}

pub(crate) async fn auth_create_account(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<CreateAccountPayload>,
) -> Result<(StatusCode, Json<crate::accounts::AccountView>), ApiError> {
    let context = state.auth_context(&headers)?;
    let mut store = state.accounts_store()?;
    let account = store.create_account(
        &context.principal,
        &payload.username,
        payload.display_name.as_deref(),
        &payload.password,
        payload.role.as_deref(),
    )?;
    Ok((StatusCode::CREATED, Json(account)))
}

pub(crate) async fn auth_account_status(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(payload): Json<AccountStatusPayload>,
) -> Result<Json<crate::accounts::AccountView>, ApiError> {
    let context = state.auth_context(&headers)?;
    if context.principal.session_kind == "legacy" {
        return Err(ApiError::Forbidden(
            "account owner or admin session required".into(),
        ));
    }
    Ok(Json(state.accounts_store()?.set_account_status(
        &context.principal,
        &id,
        &payload.status,
    )?))
}

pub(crate) async fn auth_delete_account(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<crate::accounts::AccountView>, ApiError> {
    let context = state.auth_context(&headers)?;
    let mut store = state.accounts_store()?;
    let account = store.delete_account(&context.principal, &id)?;
    Ok(Json(account))
}

pub(crate) async fn auth_change_password(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<ChangePasswordPayload>,
) -> Result<Response, ApiError> {
    let context = state.auth_context(&headers)?;
    state.accounts_store()?.change_password(
        &context.principal,
        &payload.current_password,
        &payload.new_password,
    )?;
    let mut response =
        Json(json!({ "status": "ok", "reauthentication_required": true })).into_response();
    clear_session_cookie(&mut response);
    Ok(response)
}

pub(crate) async fn auth_recovery_codes(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<RecoveryEnrollPayload>,
) -> Result<Response, ApiError> {
    let context = state.auth_context(&headers)?;
    let codes = state
        .accounts_store()?
        .generate_recovery_codes(&context.principal, &payload.current_password)?;
    let mut response =
        Json(json!({"codes":codes,"shown_once":true,"previous_codes_invalidated":true}))
            .into_response();
    response
        .headers_mut()
        .insert("cache-control", HeaderValue::from_static("no-store"));
    Ok(response)
}

pub(crate) async fn auth_recover(
    State(state): State<DaemonState>,
    Json(payload): Json<RecoveryPayload>,
) -> Result<Response, ApiError> {
    state.accounts_store()?.recover_password(
        &payload.username,
        &payload.recovery_code,
        &payload.new_password,
    )?;
    let mut response = Json(
        json!({"status":"ok","reauthentication_required":true,"recovery_codes_invalidated":true}),
    )
    .into_response();
    clear_session_cookie(&mut response);
    response
        .headers_mut()
        .insert("cache-control", HeaderValue::from_static("no-store"));
    Ok(response)
}

pub(crate) async fn auth_logout(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let context = state.auth_context(&headers)?;
    if context.principal.session_kind != "legacy" {
        state.accounts_store()?.logout(&context.principal)?;
    }
    let mut response = Json(json!({ "status": "ok" })).into_response();
    clear_session_cookie(&mut response);
    Ok(response)
}

pub(crate) async fn auth_logout_all(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let context = state.auth_context(&headers)?;
    let principal = &context.principal;
    if principal.session_kind == "legacy"
        || !(principal.can_manage_access() || principal.session_kind == "browser")
    {
        return Err(ApiError::Forbidden(
            "account browser or owner session required for logout-all".into(),
        ));
    }
    state.accounts_store()?.logout_all(principal)?;
    let mut response = Json(json!({ "status": "ok" })).into_response();
    clear_session_cookie(&mut response);
    Ok(response)
}

pub(crate) async fn auth_security_events(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Json<Vec<crate::accounts::SecurityEventView>>, ApiError> {
    let context = state.auth_context(&headers)?;
    let principal = &context.principal;
    if principal.session_kind != "browser" && !principal.can_manage_access() {
        return Err(ApiError::Forbidden(
            "account browser or owner session required".into(),
        ));
    }
    Ok(Json(state.accounts_store()?.security_events(principal)?))
}

pub(crate) async fn auth_list_devices(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Json<Vec<crate::accounts::DeviceView>>, ApiError> {
    let context = state.auth_context(&headers)?;
    Ok(Json(
        state.accounts_store()?.list_devices(&context.principal)?,
    ))
}

pub(crate) async fn auth_pending_devices(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Json<Vec<crate::accounts::PendingDeviceView>>, ApiError> {
    let context = state.auth_context(&headers)?;
    Ok(Json(
        state
            .accounts_store()?
            .pending_devices(&context.principal)?,
    ))
}

pub(crate) async fn auth_device_request(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<DeviceRequestBody>,
) -> Result<Json<Value>, ApiError> {
    let mut store = state.accounts_store()?;
    let auth = store.request_device(&payload.name, &payload.public_key)?;
    let base = state
        .public_base_url
        .clone()
        .unwrap_or_else(|| local_origin(&headers));
    let verification_uri = format!("{}/studio/access", base.trim_end_matches('/'));
    Ok(Json(json!({
        "device_code": auth.device_code,
        "user_code": auth.user_code,
        "verification_uri": verification_uri,
        "expires_at": auth.expires_at,
    })))
}

pub(crate) async fn auth_device_approve(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<DeviceApproveBody>,
) -> Result<Json<crate::accounts::DeviceView>, ApiError> {
    let context = state.auth_context(&headers)?;
    let mut store = state.accounts_store()?;
    let device = store.approve_device(&context.principal, &payload.user_code, payload.approve)?;
    Ok(Json(device))
}

pub(crate) async fn auth_device_token(
    State(state): State<DaemonState>,
    Json(payload): Json<DeviceTokenBody>,
) -> Result<Response, ApiError> {
    let mut store = state.accounts_store()?;
    let outcome: DeviceTokenOutcome =
        store.device_token(&payload.device_code, &payload.signature)?;
    if outcome.status == "pending" {
        return Ok((
            StatusCode::ACCEPTED,
            Json(json!({
                "status": "pending",
                "expires_at": outcome.expires_at,
            })),
        )
            .into_response());
    }
    let session = outcome
        .session
        .ok_or_else(|| ApiError::Internal("device token outcome had no session".into()))?;
    let body = json!({
        "status": "approved",
        "token": session.token,
        "account": session.account,
        "device": session.device,
        "session": {
            "kind": session.principal.session_kind,
            "scope": session.principal.scope,
            "expires_at": session.expires_at,
            "idle_expires_at": session.idle_expires_at,
        },
        "expires_at": session.expires_at,
    });
    Ok((StatusCode::OK, Json(body)).into_response())
}

pub(crate) async fn auth_rename_device(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(payload): Json<DeviceRenameBody>,
) -> Result<Json<crate::accounts::DeviceView>, ApiError> {
    let context = state.auth_context(&headers)?;
    Ok(Json(state.accounts_store()?.rename_device(
        &context.principal,
        &id,
        &payload.name,
    )?))
}

pub(crate) async fn auth_revoke_other_devices(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let context = state.auth_context(&headers)?;
    let count = state
        .accounts_store()?
        .revoke_other_devices(&context.principal)?;
    Ok(Json(json!({"status":"ok", "revoked_devices":count})))
}

pub(crate) async fn auth_revoke_device(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<crate::accounts::DeviceView>, ApiError> {
    let context = state.auth_context(&headers)?;
    Ok(Json(
        state
            .accounts_store()?
            .revoke_device(&context.principal, &id)?,
    ))
}

pub(crate) async fn remote_list_routes(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Json<Vec<crate::accounts::RemoteRouteView>>, ApiError> {
    let context = state.auth_context(&headers)?;
    Ok(Json(
        state.accounts_store()?.list_routes(&context.principal)?,
    ))
}

pub(crate) async fn remote_create_route(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<RemoteRouteBody>,
) -> Result<(StatusCode, Json<crate::accounts::RemoteRouteView>), ApiError> {
    let context = state.auth_context(&headers)?;
    let origin = local_origin(&headers);
    let route = state.accounts_store()?.create_route(
        &context.principal,
        &payload.name,
        &payload.service,
        payload.scope.as_deref().unwrap_or("read_only"),
        payload.instance.as_deref(),
        payload.ttl_minutes,
        state.public_base_url.as_deref(),
        Some(&origin),
    )?;
    Ok((StatusCode::CREATED, Json(route)))
}

pub(crate) async fn remote_route_action(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(payload): Json<RemoteRouteActionBody>,
) -> Result<Json<crate::accounts::RemoteRouteView>, ApiError> {
    let context = state.auth_context(&headers)?;
    Ok(Json(state.accounts_store()?.route_action(
        &context.principal,
        &id,
        &payload.action,
    )?))
}

fn public_proxy_auth_path(path: &str) -> bool {
    matches!(
        path,
        "/v1/auth/status"
            | "/v1/auth/setup"
            | "/v1/auth/register"
            | "/v1/auth/login"
            | "/v1/auth/recover"
            | "/v1/auth/devices/request"
            | "/v1/auth/devices/token"
    )
}

fn verify_cookie_csrf(
    store: &crate::accounts::AccountStore,
    headers: &HeaderMap,
) -> Result<(), ApiError> {
    let context = store.authenticate_token(
        &cookie_value(headers, "bw_session").unwrap_or_default(),
        CredentialSource::Cookie,
    )?;
    if context.source != CredentialSource::Cookie {
        return Ok(());
    }
    let supplied = headers
        .get("x-backwrite-csrf")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let expected = context.principal.csrf_token.as_bytes();
    if supplied.is_empty()
        || supplied.len() != expected.len()
        || !bool::from(supplied.as_bytes().ct_eq(expected))
    {
        return Err(ApiError::Forbidden("missing or invalid CSRF token".into()));
    }
    Ok(())
}

/// Global request guard:
/// - rejects cross-origin requests;
/// - enforces route status/account/device/scope checks and path rewriting for
///   `/proxy/{route_id}/...`;
/// - blocks direct API/Studio exposure on a configured public host so remote
///   access goes through an approved proxy URL;
/// - requires a per-session CSRF header on cookie-authenticated mutations.
pub(crate) async fn access_guard(
    State(state): State<DaemonState>,
    mut request: Request,
    next: Next,
) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    if !origin_allowed(request.headers(), state.public_base_url.as_deref()) {
        return ApiError::Forbidden("cross-origin request rejected".into()).into_response();
    }
    if let Some(tail) = path.strip_prefix("/proxy/") {
        let (route_id, rest) = tail.split_once('/').unwrap_or((tail, ""));
        if route_id.is_empty() {
            return ApiError::NotFound("proxy route not found".into()).into_response();
        }
        let store = match state.accounts_store() {
            Ok(store) => store,
            Err(error) => return error.into_response(),
        };
        let route = match store.active_route(route_id) {
            Ok(route) => route,
            Err(error) => return error.into_response(),
        };
        let target_path = if rest.is_empty() || rest == "/" || rest == "studio" {
            "/studio".to_string()
        } else {
            format!("/{rest}")
        };
        if !public_proxy_auth_path(&target_path) {
            let context = match state.auth_context(request.headers()) {
                Ok(context) => context,
                Err(error) => return error.into_response(),
            };
            if !matches!(method, Method::GET | Method::HEAD | Method::OPTIONS)
                && request.headers().get(AUTHORIZATION).is_none()
                && cookie_value(request.headers(), "bw_session").is_some()
            {
                if let Err(error) = verify_cookie_csrf(&store, request.headers()) {
                    return error.into_response();
                }
            }
            if context.principal.account_id != route.account_id {
                return ApiError::Forbidden("proxy route belongs to another account".into())
                    .into_response();
            }
            if context.principal.device_id.is_none() {
                return ApiError::Forbidden("an approved device is required".into())
                    .into_response();
            }
            if route.scope == "read_only"
                && !matches!(method, Method::GET | Method::HEAD | Method::OPTIONS)
            {
                return ApiError::Forbidden("this proxy route is read-only".into()).into_response();
            }
            if let Some(expected_instance) = &route.instance {
                let query = request.uri().query().unwrap_or("");
                let mut supplied = None;
                for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
                    if key == "instance" {
                        supplied = Some(value.into_owned());
                    }
                }
                if supplied.as_deref() != Some(expected_instance.as_str()) {
                    return ApiError::Forbidden(format!(
                        "proxy route is scoped to instance '{expected_instance}'"
                    ))
                    .into_response();
                }
            }
        }
        let query = request
            .uri()
            .query()
            .map(|value| format!("?{value}"))
            .unwrap_or_default();
        let rewritten = format!("{target_path}{query}");
        match rewritten.parse::<Uri>() {
            Ok(uri) => *request.uri_mut() = uri,
            Err(_) => {
                return ApiError::BadRequest("invalid proxy request path".into()).into_response();
            }
        }
        return next.run(request).await;
    }
    if host_matches_public(request.headers(), state.public_base_url.as_deref())
        && !matches!(request.uri().path(), p if p == "/favicon.ico" || p.starts_with("/assets/") || p.starts_with("/favicon"))
        && !request.uri().path().starts_with("/proxy/")
    {
        return ApiError::Forbidden(
            "use an authenticated remote-access proxy URL for this instance".into(),
        )
        .into_response();
    }
    if !matches!(method, Method::GET | Method::HEAD | Method::OPTIONS)
        && request.headers().get(AUTHORIZATION).is_none()
        && !public_proxy_auth_path(request.uri().path())
        && cookie_value(request.headers(), "bw_session").is_some()
    {
        let store = match state.accounts_store() {
            Ok(store) => store,
            Err(error) => return error.into_response(),
        };
        if let Err(error) = verify_cookie_csrf(&store, request.headers()) {
            return error.into_response();
        }
    }
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn host(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_str(value).expect("host header"));
        headers
    }

    #[test]
    fn local_setup_uses_real_peer_address() {
        let local_headers = host("localhost:17434");
        assert!(local_setup_allowed(
            SocketAddr::from(([127, 0, 0, 1], 50000)),
            &local_headers
        ));
        assert!(local_setup_allowed(
            SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 50000)),
            &local_headers
        ));
        assert!(local_setup_allowed(
            "[::ffff:127.0.0.1]:50000".parse().expect("mapped loopback"),
            &local_headers
        ));
        // A remote reverse proxy cannot fake localhost with Host or forwarded headers.
        assert!(!local_setup_allowed(
            SocketAddr::from(([203, 0, 113, 10], 50000)),
            &local_headers
        ));
        let mut forwarded = local_headers.clone();
        forwarded.insert("x-forwarded-for", HeaderValue::from_static("127.0.0.1"));
        assert!(!local_setup_allowed(
            SocketAddr::from(([127, 0, 0, 1], 50000)),
            &forwarded
        ));
        let mut forwarded_host = local_headers.clone();
        forwarded_host.insert("forwarded", HeaderValue::from_static("for=127.0.0.1"));
        assert!(!local_setup_allowed(
            SocketAddr::from(([127, 0, 0, 1], 50000)),
            &forwarded_host
        ));
        // A loopback peer with a non-local Host is not a local browser request.
        assert!(!local_setup_allowed(
            SocketAddr::from(([127, 0, 0, 1], 50000)),
            &host("remote.example.test")
        ));
    }
}
