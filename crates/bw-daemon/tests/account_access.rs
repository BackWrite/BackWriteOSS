// SPDX-License-Identifier: Apache-2.0

//! Focused integration tests for account onboarding, browser/device sessions,
//! device approval keys, and authenticated remote-access proxy URLs.

mod common;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use bw_daemon::{build_router, owner_setup_code, DaemonState};
use bw_engine::catalog::EngineKind;
use bw_engine::drivers::{InstanceConfig, InstancePaths};
use bw_engine::supervisor::save_instance_config;
use reqwest::header::{HeaderMap, HeaderValue};
use reqwest::Method;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rusqlite::Connection;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn seed_sqlite_instance(bw_home: &Path, name: &str) {
    common::seed_sqlite_runtime(bw_home, "3.55", "3.55.0");
    let paths = InstancePaths::for_instance(bw_home, name);
    fs::create_dir_all(&paths.main_data_dir).expect("create main_data_dir");
    fs::create_dir_all(&paths.config_dir).expect("create config_dir");
    fs::create_dir_all(&paths.run_dir).expect("create run_dir");
    fs::create_dir_all(&paths.logs_dir).expect("create logs_dir");
    let cfg = InstanceConfig::new(
        name.to_string(),
        EngineKind::Sqlite,
        "3.55".to_string(),
        "3.55.0".to_string(),
        None,
    );
    save_instance_config(&paths, &cfg).expect("save instance config");
    let conn = Connection::open(paths.main_data_dir.join("main.sqlite")).expect("open sqlite");
    conn.execute_batch(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL, role TEXT, is_protected INTEGER NOT NULL DEFAULT 0);
         INSERT INTO users VALUES (1, 'alice@acme.io', 'admin', 0);",
    )
    .expect("seed sqlite");
}

async fn spawn_daemon(state: DaemonState) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            build_router(state).into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    (addr, handle)
}

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in pairs {
        map.insert(
            reqwest::header::HeaderName::from_bytes(name.as_bytes()).expect("header name"),
            HeaderValue::from_str(value).expect("header value"),
        );
    }
    map
}

async fn request(
    client: &reqwest::Client,
    method: Method,
    url: &str,
    headers: HeaderMap,
    body: Option<Value>,
) -> (u16, HeaderMap, Value) {
    let mut builder = client.request(method, url).headers(headers);
    if let Some(body) = body {
        builder = builder
            .header("content-type", "application/json")
            .body(serde_json::to_string(&body).expect("serialize"));
    }
    let res = builder.send().await.expect("request");
    let status = res.status().as_u16();
    let response_headers = res.headers().clone();
    let text = res.text().await.expect("body");
    let value = serde_json::from_str(&text).unwrap_or(Value::String(text));
    (status, response_headers, value)
}

fn session_cookie(response_headers: &HeaderMap) -> String {
    response_headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("bw_session="))
        .map(|value| value.split(';').next().unwrap_or("").to_string())
        .expect("bw_session Set-Cookie")
}

async fn raw_http(addr: std::net::SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect raw");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write raw");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read raw");
    String::from_utf8_lossy(&buf).to_string()
}

#[tokio::test]
async fn account_device_and_proxy_flow() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path();
    seed_sqlite_instance(home, "demo");
    let public_url = "https://remote.example.test";
    let (addr, mut handle) =
        spawn_daemon(DaemonState::new(home, "demo").with_public_base_url(public_url)).await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .build()
        .expect("client");
    let base = format!("http://{addr}");

    // First-run status is public; API is closed without credentials.
    let (status, _, body) = request(
        &client,
        Method::GET,
        &format!("{base}/v1/auth/status"),
        HeaderMap::new(),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["setup_required"], true);
    let (status, _, _) = request(
        &client,
        Method::GET,
        &format!("{base}/v1/branches"),
        HeaderMap::new(),
        None,
    )
    .await;
    assert_eq!(status, 401);

    // Local setup code lives in a private local file and is required for setup.
    let _setup_code = owner_setup_code(home).expect("setup code").expect("code");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta =
            fs::metadata(home.join("state").join("owner-setup-code")).expect("setup metadata");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }
    let setup_body = json!({
        "setup_code": "WRONG-CODE",
        "email": "owner@example.test",
        "display_name": "Owner",
        "password": "correct-horse-battery"
    });
    let (status, _, _) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/setup"),
        HeaderMap::new(),
        Some(setup_body),
    )
    .await;
    assert_eq!(status, 401);

    let setup_body = json!({
        "username": "owner",
        "display_name": "Owner",
        "password": "correct-horse-battery"
    });
    let (status, setup_headers, setup) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/setup"),
        HeaderMap::new(),
        Some(setup_body),
    )
    .await;
    assert_eq!(status, 200, "{setup}");
    assert!(
        setup.get("token").is_none(),
        "browser setup must not return a manual token"
    );
    assert_eq!(setup["account"]["username"], "owner");
    assert_eq!(setup["account"]["role"], "owner");
    let raw_cookie = setup_headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("bw_session="))
        .expect("setup cookie")
        .to_string();
    assert!(raw_cookie.contains("HttpOnly"));
    assert!(raw_cookie.contains("SameSite=Lax"));
    assert!(raw_cookie.contains("Secure"));
    let cookie = session_cookie(&setup_headers);
    let csrf = setup["session"]["csrf_token"]
        .as_str()
        .expect("csrf")
        .to_string();
    assert!(owner_setup_code(home).expect("setup code check").is_none());

    // Cookie session works; unsafe requests require CSRF and a matching Origin.
    let (status, _, session) = request(
        &client,
        Method::GET,
        &format!("{base}/v1/auth/session"),
        headers(&[("cookie", &cookie)]),
        None,
    )
    .await;
    assert_eq!(status, 200, "{session}");
    assert_eq!(session["account"]["username"], "owner");
    assert_eq!(session["session"]["kind"], "browser");

    let (status, _, _) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/remote-access/routes"),
        headers(&[
            ("cookie", &cookie),
            ("origin", &base),
            ("content-type", "application/json"),
        ]),
        Some(json!({"name": "no-csrf", "service": "studio_api"})),
    )
    .await;
    assert_eq!(status, 403, "cookie mutation without CSRF must fail");

    let (status, _, _) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/devices/request"),
        headers(&[
            ("cookie", &cookie),
            ("origin", "https://evil.example.test"),
            ("x-backwrite-csrf", &csrf),
            ("content-type", "application/json"),
        ]),
        Some(json!({"name": "cross-origin", "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})),
    )
    .await;
    assert_eq!(status, 403, "cross-origin mutation must fail");

    // Password login and restart persistence.
    let (status, _, _) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/login"),
        HeaderMap::new(),
        Some(json!({"username": "owner", "password": "wrong-password"})),
    )
    .await;
    assert_eq!(status, 401);
    let (status, login_headers, login) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/login"),
        HeaderMap::new(),
        Some(json!({"username": "owner", "password": "correct-horse-battery"})),
    )
    .await;
    assert_eq!(status, 200, "{login}");
    let login_cookie = session_cookie(&login_headers);
    let login_csrf = login["session"]["csrf_token"]
        .as_str()
        .expect("login csrf")
        .to_string();

    handle.abort();
    let (addr, handle2) =
        spawn_daemon(DaemonState::new(home, "demo").with_public_base_url(public_url)).await;
    handle = handle2;
    let base = format!("http://{addr}");
    let (status, _, session) = request(
        &client,
        Method::GET,
        &format!("{base}/v1/auth/session"),
        headers(&[("cookie", &login_cookie)]),
        None,
    )
    .await;
    assert_eq!(
        status, 200,
        "session should survive daemon restart: {session}"
    );

    // Additional local accounts can be created with username + password.
    let (status, _, teammate) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/register"),
        HeaderMap::new(),
        Some(json!({
            "username": "teammate",
            "display_name": "Teammate",
            "password": "teammate-pass-123"
        })),
    )
    .await;
    assert_eq!(status, 201, "local self-registration: {teammate}");
    assert_eq!(teammate["username"], "teammate");
    assert_eq!(teammate["role"], "member");
    let (status, _, _) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/register"),
        HeaderMap::new(),
        Some(json!({
            "username": "teammate",
            "display_name": "Duplicate",
            "password": "teammate-pass-123"
        })),
    )
    .await;
    assert_eq!(status, 409, "duplicate username registration must fail");
    let (status, teammate_headers, teammate_login) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/login"),
        HeaderMap::new(),
        Some(json!({"username": "teammate", "password": "teammate-pass-123"})),
    )
    .await;
    assert_eq!(status, 200, "{teammate_login}");
    assert_eq!(teammate_login["account"]["username"], "teammate");
    assert_eq!(teammate_login["session"]["scope"], "member");
    let teammate_cookie = session_cookie(&teammate_headers);
    let teammate_csrf = teammate_login["session"]["csrf_token"]
        .as_str()
        .expect("teammate csrf")
        .to_string();
    let (status, _, _) = request(
        &client,
        Method::GET,
        &format!("{base}/v1/auth/accounts"),
        headers(&[("cookie", &teammate_cookie)]),
        None,
    )
    .await;
    assert_eq!(status, 403, "member account must not list accounts");
    let (status, _, _) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/accounts"),
        headers(&[
            ("cookie", &teammate_cookie),
            ("x-backwrite-csrf", &teammate_csrf),
            ("content-type", "application/json"),
        ]),
        Some(json!({
            "username": "blocked-account",
            "password": "blocked-pass-123"
        })),
    )
    .await;
    assert_eq!(status, 403, "member account must not create accounts");
    let (status, _, created_admin) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/accounts"),
        headers(&[
            ("cookie", &login_cookie),
            ("x-backwrite-csrf", &login_csrf),
            ("content-type", "application/json"),
        ]),
        Some(json!({
            "username": "ops-admin",
            "display_name": "Ops Admin",
            "password": "admin-pass-1234",
            "role": "admin"
        })),
    )
    .await;
    assert_eq!(status, 201, "{created_admin}");
    assert_eq!(created_admin["username"], "ops-admin");
    assert_eq!(created_admin["role"], "admin");
    let (status, _, account_list) = request(
        &client,
        Method::GET,
        &format!("{base}/v1/auth/accounts"),
        headers(&[("cookie", &login_cookie)]),
        None,
    )
    .await;
    assert_eq!(status, 200, "{account_list}");
    let usernames: Vec<&str> = account_list
        .as_array()
        .expect("accounts array")
        .iter()
        .filter_map(|item| item.get("username").and_then(Value::as_str))
        .collect();
    assert!(usernames.contains(&"owner"));
    assert!(usernames.contains(&"teammate"));
    assert!(usernames.contains(&"ops-admin"));

    // Device registration: request -> signed poll pending -> owner approve -> token.
    let seed = [7u8; 32];
    let key = Ed25519KeyPair::from_seed_unchecked(&seed).expect("ed25519 key");
    let public_key = URL_SAFE_NO_PAD.encode(key.public_key().as_ref());
    let (status, _, device_request) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/devices/request"),
        HeaderMap::new(),
        Some(json!({"name": "cli-laptop", "public_key": public_key})),
    )
    .await;
    assert_eq!(status, 200, "{device_request}");
    let device_code = device_request["device_code"].as_str().expect("device_code");
    let user_code = device_request["user_code"].as_str().expect("user_code");
    let signature = URL_SAFE_NO_PAD.encode(key.sign(device_code.as_bytes()).as_ref());
    let (status, _, token_body) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/devices/token"),
        HeaderMap::new(),
        Some(json!({"device_code": device_code, "signature": "AAAA"})),
    )
    .await;
    assert_eq!(status, 401, "bad device signature must fail: {token_body}");
    let (status, _, token_body) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/devices/token"),
        HeaderMap::new(),
        Some(json!({"device_code": device_code, "signature": signature})),
    )
    .await;
    assert_eq!(status, 202, "pending device poll: {token_body}");

    let owner_auth = headers(&[("cookie", &login_cookie), ("x-backwrite-csrf", &login_csrf)]);
    let (status, _, pending) = request(
        &client,
        Method::GET,
        &format!("{base}/v1/auth/devices/requests"),
        headers(&[("cookie", &login_cookie)]),
        None,
    )
    .await;
    assert_eq!(status, 200, "{pending}");
    assert!(pending
        .as_array()
        .expect("pending array")
        .iter()
        .any(|item| item["user_code"] == user_code));

    let (status, _, approved) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/devices/approve"),
        headers(&[
            ("cookie", &login_cookie),
            ("x-backwrite-csrf", &login_csrf),
            ("content-type", "application/json"),
        ]),
        Some(json!({"user_code": user_code, "approve": true})),
    )
    .await;
    assert_eq!(status, 200, "{approved}");
    assert_eq!(approved["status"], "approved");
    let device_id = approved["id"].as_str().expect("device id").to_string();

    let (status, _, token_body) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/devices/token"),
        HeaderMap::new(),
        Some(json!({"device_code": device_code, "signature": signature})),
    )
    .await;
    assert_eq!(status, 200, "{token_body}");
    let device_token = token_body["token"].as_str().expect("device token");
    assert!(device_token.starts_with("bw_dev_"));
    assert_eq!(token_body["session"]["scope"], "app");
    let auth_device = format!("Bearer {device_token}");

    let (status, _, devices) = request(
        &client,
        Method::GET,
        &format!("{base}/v1/auth/devices"),
        headers(&[("authorization", &auth_device)]),
        None,
    )
    .await;
    assert_eq!(status, 200, "{devices}");
    assert!(devices
        .as_array()
        .expect("devices array")
        .iter()
        .any(|item| item["id"] == device_id && item["status"] == "approved"));

    // App-scoped device cannot manage devices or remote routes.
    let (status, _, _) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/devices/approve"),
        headers(&[
            ("authorization", &auth_device),
            ("content-type", "application/json"),
        ]),
        Some(json!({"user_code": user_code, "approve": true})),
    )
    .await;
    assert_eq!(status, 403);
    let (status, _, _) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/remote-access/routes"),
        headers(&[
            ("authorization", &auth_device),
            ("content-type", "application/json"),
        ]),
        Some(json!({"name": "blocked", "service": "studio_api"})),
    )
    .await;
    assert_eq!(status, 403);

    // Owner creates authenticated proxy routes; native database TCP is rejected.
    let (status, _, rejected) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/remote-access/routes"),
        headers(&[
            ("cookie", &login_cookie),
            ("x-backwrite-csrf", &login_csrf),
            ("content-type", "application/json"),
        ]),
        Some(json!({"name": "native-db", "service": "postgres_tcp"})),
    )
    .await;
    assert_eq!(status, 400, "{rejected}");
    assert!(rejected["message"]
        .as_str()
        .unwrap_or("")
        .contains("native database TCP"));

    let (status, _, route) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/remote-access/routes"),
        headers(&[
            ("cookie", &login_cookie),
            ("x-backwrite-csrf", &login_csrf),
            ("content-type", "application/json"),
        ]),
        Some(json!({
            "name": "readonly-studio",
            "service": "studio_api",
            "scope": "read_only",
            "instance": "demo",
            "ttl_minutes": 60
        })),
    )
    .await;
    assert_eq!(status, 201, "{route}");
    assert_eq!(route["status"], "active");
    assert_eq!(route["local_only"], false);
    let route_id = route["id"].as_str().expect("route id");
    let route_url = route["url"].as_str().expect("route url");
    assert_eq!(route_url, format!("{public_url}/proxy/{route_id}/studio"));

    // Proxy requires credentials and an approved device; scope and instance are enforced.
    let (status, _, _) = request(
        &client,
        Method::GET,
        &format!("{base}/proxy/{route_id}/v1/health"),
        HeaderMap::new(),
        None,
    )
    .await;
    assert_eq!(status, 401);
    let (status, _, body) = request(
        &client,
        Method::GET,
        &format!("{base}/proxy/{route_id}/v1/health?instance=demo"),
        headers(&[("authorization", &auth_device)]),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, _, _) = request(
        &client,
        Method::GET,
        &format!("{base}/proxy/{route_id}/v1/health?instance=other"),
        headers(&[("authorization", &auth_device)]),
        None,
    )
    .await;
    assert_eq!(status, 403);
    let (status, _, _) = request(
        &client,
        Method::GET,
        &format!("{base}/proxy/{route_id}/v1/health"),
        headers(&[("authorization", &auth_device)]),
        None,
    )
    .await;
    assert_eq!(
        status, 403,
        "missing instance must fail for instance-scoped route"
    );
    let (status, _, _) = request(
        &client,
        Method::POST,
        &format!("{base}/proxy/{route_id}/v1/branches?instance=demo"),
        headers(&[
            ("authorization", &auth_device),
            ("content-type", "application/json"),
        ]),
        Some(json!({"name": "should-be-blocked", "from": "main"})),
    )
    .await;
    assert_eq!(status, 403, "read-only route must reject mutations");

    let (status, _, full_route) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/remote-access/routes"),
        headers(&[
            ("cookie", &login_cookie),
            ("x-backwrite-csrf", &login_csrf),
            ("content-type", "application/json"),
        ]),
        Some(json!({"name": "full-studio", "service": "studio_api", "scope": "full"})),
    )
    .await;
    assert_eq!(status, 201, "{full_route}");
    let full_id = full_route["id"].as_str().expect("full id");
    // Cookie mutations through the proxy still require CSRF; full scope permits POST.
    let (status, _, _) = request(
        &client,
        Method::POST,
        &format!("{base}/proxy/{full_id}/v1/remote-access/routes"),
        headers(&[
            ("cookie", &login_cookie),
            ("content-type", "application/json"),
        ]),
        Some(json!({"name": "proxy-mutation", "service": "studio_api"})),
    )
    .await;
    assert_eq!(status, 403);
    let (status, _, created) = request(
        &client,
        Method::POST,
        &format!("{base}/proxy/{full_id}/v1/remote-access/routes"),
        headers(&[
            ("cookie", &login_cookie),
            ("x-backwrite-csrf", &login_csrf),
            ("content-type", "application/json"),
        ]),
        Some(json!({"name": "proxy-mutation", "service": "studio_api", "scope": "read_only"})),
    )
    .await;
    assert_eq!(status, 201, "{created}");

    // Public-host gate blocks direct API/Studio but allows static assets and proxy URLs.
    let direct_public = raw_http(
        addr,
        "GET /v1/health HTTP/1.1\r\nHost: remote.example.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(direct_public.starts_with("HTTP/1.1 403"), "{direct_public}");
    let direct_studio = raw_http(
        addr,
        "GET /studio HTTP/1.1\r\nHost: remote.example.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(direct_studio.starts_with("HTTP/1.1 403"), "{direct_studio}");
    let asset_public = raw_http(
        addr,
        "GET /assets/app.js HTTP/1.1\r\nHost: remote.example.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(!asset_public.starts_with("HTTP/1.1 403"), "{asset_public}");
    let proxy_public = raw_http(
        addr,
        &format!(
            "GET /proxy/{route_id}/v1/health?instance=demo HTTP/1.1\r\nHost: remote.example.test\r\nAuthorization: Bearer {device_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(proxy_public.starts_with("HTTP/1.1 200"), "{proxy_public}");

    let public_register = raw_http(
        addr,
        "POST /v1/auth/register HTTP/1.1\r\nHost: remote.example.test\r\nContent-Type: application/json\r\nContent-Length: 55\r\nConnection: close\r\n\r\n{\"username\":\"public-user\",\"password\":\"public-pass-123\"}",
    )
    .await;
    assert!(
        public_register.starts_with("HTTP/1.1 403"),
        "{public_register}"
    );

    // Stop / start / revoke control route availability.
    let action = |action: &str| {
        let action_name = action.to_string();
        let base = base.clone();
        let login_cookie = login_cookie.clone();
        let login_csrf = login_csrf.clone();
        let client = client.clone();
        let route_id = route_id.to_string();
        async move {
            request(
                &client,
                Method::POST,
                &format!("{base}/v1/remote-access/routes/{route_id}/actions"),
                headers(&[
                    ("cookie", &login_cookie),
                    ("x-backwrite-csrf", &login_csrf),
                    ("content-type", "application/json"),
                ]),
                Some(json!({"action": action_name})),
            )
            .await
        }
    };
    let (status, _, stopped) = action("stop").await;
    assert_eq!(status, 200, "{stopped}");
    assert_eq!(stopped["status"], "stopped");
    let (status, _, _) = request(
        &client,
        Method::GET,
        &format!("{base}/proxy/{route_id}/v1/health?instance=demo"),
        headers(&[("authorization", &auth_device)]),
        None,
    )
    .await;
    assert_eq!(status, 403);
    let (status, _, active) = action("start").await;
    assert_eq!(status, 200, "{active}");
    assert_eq!(active["status"], "active");
    let (status, _, _) = request(
        &client,
        Method::GET,
        &format!("{base}/proxy/{route_id}/v1/health?instance=demo"),
        headers(&[("authorization", &auth_device)]),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let (status, _, revoked) = action("revoke").await;
    assert_eq!(status, 200, "{revoked}");
    let (status, _, _) = request(
        &client,
        Method::GET,
        &format!("{base}/proxy/{route_id}/v1/health?instance=demo"),
        headers(&[("authorization", &auth_device)]),
        None,
    )
    .await;
    assert_eq!(status, 403);
    let (status, _, _) = action("start").await;
    assert_eq!(status, 409, "revoked route cannot restart");

    // Revoking the device invalidates its token immediately.
    let (status, _, revoked_device) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/devices/{device_id}/revoke"),
        owner_auth.clone(),
        None,
    )
    .await;
    assert_eq!(status, 200, "{revoked_device}");
    assert_eq!(revoked_device["status"], "revoked");
    let (status, _, _) = request(
        &client,
        Method::GET,
        &format!("{base}/v1/auth/session"),
        headers(&[("authorization", &auth_device)]),
        None,
    )
    .await;
    assert_eq!(status, 401, "revoked device token must be rejected");

    // Logout requires CSRF, then invalidates the browser session.
    let (status, _, _) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/logout"),
        headers(&[("cookie", &login_cookie)]),
        None,
    )
    .await;
    assert_eq!(status, 403);
    let (status, logout_headers, _) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/logout"),
        headers(&[("cookie", &login_cookie), ("x-backwrite-csrf", &login_csrf)]),
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert!(logout_headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|value| value.contains("Max-Age=0")));
    let (status, _, _) = request(
        &client,
        Method::GET,
        &format!("{base}/v1/auth/session"),
        headers(&[("cookie", &login_cookie)]),
        None,
    )
    .await;
    assert_eq!(status, 401, "logged-out session must be rejected");

    let (status, _, events) = request(
        &client,
        Method::GET,
        &format!("{base}/v1/auth/security-events"),
        headers(&[("cookie", &cookie)]),
        None,
    )
    .await;
    // Setup session is still valid and can read account security events.
    assert_eq!(status, 200, "{events}");
    assert!(events
        .as_array()
        .expect("events array")
        .iter()
        .any(|event| event["event"] == "device_revoked"));
    let _ = &csrf;

    handle.abort();
    drop(client);
}

#[tokio::test]
async fn legacy_bearer_token_remains_compatible_without_creating_account_storage() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path();
    let state = DaemonState::new(home, "demo").with_auth_token("legacy-secret");
    let (addr, handle) = spawn_daemon(state).await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");
    let base = format!("http://{addr}");
    let (status, _, _) = request(
        &client,
        Method::GET,
        &format!("{base}/v1/auth/session"),
        HeaderMap::new(),
        None,
    )
    .await;
    assert_eq!(status, 401);
    let (status, _, body) = request(
        &client,
        Method::GET,
        &format!("{base}/v1/auth/session"),
        headers(&[("authorization", "Bearer legacy-secret")]),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["authenticated"], true);
    assert_eq!(body["legacy_token"], true);
    handle.abort();
}

#[tokio::test]
async fn account_creation_is_authorized_atomic_and_durable() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    seed_sqlite_instance(home, "demo");
    let (addr, handle) = spawn_daemon(DaemonState::new(home, "demo")).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let (status, setup_headers, setup) = request(
        &client, Method::POST, &format!("{base}/v1/auth/setup"), HeaderMap::new(),
        Some(json!({"username":"owner", "password":"owner-password-for-test"})),
    ).await;
    assert_eq!(status, 200, "{setup}");
    let cookie = session_cookie(&setup_headers);
    let csrf = setup["session"]["csrf_token"].as_str().unwrap();
    let auth = headers(&[("cookie", &cookie), ("x-backwrite-csrf", csrf)]);
    let url = format!("{base}/v1/auth/accounts");
    let body = json!({"username":"teammate", "password":"member-password-for-test", "role":"member"});
    for bad_headers in [
        HeaderMap::new(),
        headers(&[("cookie", &cookie)]),
        headers(&[("cookie", &cookie), ("x-backwrite-csrf", csrf), ("origin", "https://untrusted.example")]),
    ] {
        let (status, _, _) = request(&client, Method::POST, &url, bad_headers, Some(body.clone())).await;
        assert!(matches!(status, 401 | 403));
    }
    let mut unknown = body.clone();
    unknown["account_id"] = json!("caller-selected-id");
    let (status, _, _) = request(&client, Method::POST, &url, auth.clone(), Some(unknown)).await;
    assert_eq!(status, 422, "unknown creation authority must not be ignored");

    let db = Connection::open(home.join("state/accounts.sqlite")).unwrap();
    db.execute_batch("CREATE TRIGGER fail_creation_audit BEFORE INSERT ON security_events
        WHEN NEW.event='account_created' BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END;").unwrap();
    let (status, _, _) = request(&client, Method::POST, &url, auth.clone(), Some(body.clone())).await;
    assert_eq!(status, 500);
    let count: i64 = db.query_row("SELECT COUNT(*) FROM accounts WHERE username='teammate'", [], |r| r.get(0)).unwrap();
    assert_eq!(count, 0, "audit failure must roll back account creation");
    db.execute_batch("DROP TRIGGER fail_creation_audit").unwrap();
    let (status, _, created) = request(&client, Method::POST, &url, auth.clone(), Some(body.clone())).await;
    assert_eq!(status, 201, "{created}");
    assert!(created.get("password_hash").is_none());
    let (status, _, _) = request(&client, Method::POST, &url, auth.clone(), Some(body)).await;
    assert_eq!(status, 409);
    let (count, detail): (i64, String) = db.query_row(
        "SELECT COUNT(*),detail FROM security_events WHERE event='account_created'", [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    ).unwrap();
    assert_eq!(count, 1);
    assert!(detail.contains(setup["account"]["id"].as_str().unwrap()));
    assert!(!detail.contains("password-for-test"));

    // A still-signed-in former owner may create members as an admin, not owners/admins.
    db.execute("UPDATE accounts SET role='admin' WHERE username='owner'", []).unwrap();
    for role in ["owner", "admin"] {
        let (status, _, _) = request(&client, Method::POST, &url, auth.clone(),
            Some(json!({"username":"elevated", "password":"elevated-password-for-test", "role":role}))).await;
        assert_eq!(status, 403);
    }
    db.execute("UPDATE accounts SET status='disabled' WHERE username='owner'", []).unwrap();
    let (status, _, _) = request(&client, Method::POST, &url, auth,
        Some(json!({"username":"blocked", "password":"blocked-password-for-test"}))).await;
    assert_eq!(status, 401);
    handle.abort();
    let _ = handle.await;
    drop(db);

    let (addr, restarted) = spawn_daemon(DaemonState::new(home, "demo")).await;
    let base = format!("http://{addr}");
    let (status, login_headers, login) = request(&client, Method::POST, &format!("{base}/v1/auth/login"),
        HeaderMap::new(), Some(json!({"username":"teammate", "password":"member-password-for-test"}))).await;
    assert_eq!(status, 200, "{login}");
    assert_eq!(login["account"]["id"], created["id"]);
    let member_cookie = session_cookie(&login_headers);
    let member_csrf = login["session"]["csrf_token"].as_str().unwrap();
    let (status, _, _) = request(&client, Method::POST, &format!("{base}/v1/auth/accounts"),
        headers(&[("cookie", &member_cookie), ("x-backwrite-csrf", member_csrf)]),
        Some(json!({"username":"blocked", "password":"blocked-password-for-test"}))).await;
    assert_eq!(status, 403);
    let source = Connection::open(InstancePaths::for_instance(home, "demo").main_data_dir.join("main.sqlite")).unwrap();
    let email: String = source.query_row("SELECT email FROM users WHERE id=1", [], |r| r.get(0)).unwrap();
    assert_eq!(email, "alice@acme.io");
    restarted.abort();
    let _ = restarted.await;
}

#[tokio::test]
async fn password_change_revokes_sessions_and_pending_approvals() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path();
    seed_sqlite_instance(home, "demo");
    let (addr, handle) = spawn_daemon(DaemonState::new(home, "demo")).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap();
    let old_password = "original-password-for-test";
    let new_password = "replacement-password-for-test";
    let (status, response_headers, owner) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/setup"),
        HeaderMap::new(),
        Some(json!({"username":"owner", "password":old_password})),
    )
    .await;
    assert_eq!(status, 200, "{owner}");
    let cookie = session_cookie(&response_headers);
    let csrf = owner["session"]["csrf_token"].as_str().unwrap();
    let owner_headers = headers(&[("cookie", &cookie), ("x-backwrite-csrf", csrf)]);
    let password_url = format!("{base}/v1/auth/password");
    let change = json!({"current_password":old_password, "new_password":new_password});

    let (status, _, _) = request(
        &client,
        Method::POST,
        &password_url,
        HeaderMap::new(),
        Some(change.clone()),
    )
    .await;
    assert_eq!(status, 401);
    let (status, _, _) = request(
        &client,
        Method::POST,
        &password_url,
        headers(&[("cookie", &cookie)]),
        Some(change.clone()),
    )
    .await;
    assert_eq!(status, 403, "password changes require cookie CSRF proof");
    let mut wrong_origin = owner_headers.clone();
    wrong_origin.insert(
        "origin",
        HeaderValue::from_static("https://untrusted.example"),
    );
    let (status, _, _) = request(
        &client,
        Method::POST,
        &password_url,
        wrong_origin,
        Some(change.clone()),
    )
    .await;
    assert_eq!(status, 403);
    for (current, replacement, expected) in [
        ("not-the-current-password", new_password, 401),
        (old_password, "short", 400),
        (old_password, old_password, 400),
    ] {
        let (status, _, body) = request(
            &client,
            Method::POST,
            &password_url,
            owner_headers.clone(),
            Some(json!({"current_password":current,"new_password":replacement})),
        )
        .await;
        assert_eq!(status, expected, "{body}");
        assert!(
            !body.to_string().contains(current),
            "do not echo submitted passwords"
        );
    }
    let (status, _, _) = request(&client, Method::POST, &password_url,
        owner_headers.clone(), Some(json!({"current_password":old_password,"new_password":new_password,"account_id":"another-account"}))).await;
    assert_eq!(status, 422, "caller cannot select another account");

    let (status, second_headers, _) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/login"),
        HeaderMap::new(),
        Some(json!({"username":"owner","password":old_password})),
    )
    .await;
    assert_eq!(status, 200);
    let second_cookie = session_cookie(&second_headers);
    let (status, _, _) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/register"),
        HeaderMap::new(),
        Some(json!({"username":"member","password":"member-password-test"})),
    )
    .await;
    assert_eq!(status, 201);
    let (status, member_headers, _) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/login"),
        HeaderMap::new(),
        Some(json!({"username":"member","password":"member-password-test"})),
    )
    .await;
    assert_eq!(status, 200);
    let member_cookie = session_cookie(&member_headers);

    // One approved device already has a token; another approval has not been exchanged.
    let key = Ed25519KeyPair::from_seed_unchecked(&[19u8; 32]).unwrap();
    let mut issued_device = String::new();
    let mut pending_exchange = json!({});
    for index in 0..2 {
        let (status, _, device) = request(&client, Method::POST,
            &format!("{base}/v1/auth/devices/request"), HeaderMap::new(),
            Some(json!({"name":format!("password-device-{index}"),"public_key":URL_SAFE_NO_PAD.encode(key.public_key().as_ref())}))).await;
        assert_eq!(status, 200, "{device}");
        let (status, _, approved) = request(
            &client,
            Method::POST,
            &format!("{base}/v1/auth/devices/approve"),
            owner_headers.clone(),
            Some(json!({"user_code":device["user_code"],"approve":true})),
        )
        .await;
        assert_eq!(status, 200, "{approved}");
        let code = device["device_code"].as_str().unwrap();
        let exchange = json!({"device_code":code,"signature":URL_SAFE_NO_PAD.encode(key.sign(code.as_bytes()).as_ref())});
        if index == 0 {
            let (status, _, token) = request(
                &client,
                Method::POST,
                &format!("{base}/v1/auth/devices/token"),
                HeaderMap::new(),
                Some(exchange),
            )
            .await;
            assert_eq!(status, 200, "{token}");
            issued_device = format!("Bearer {}", token["token"].as_str().unwrap());
        } else {
            pending_exchange = exchange;
        }
    }
    let (status, _, _) = request(
        &client,
        Method::POST,
        &password_url,
        headers(&[("authorization", &issued_device)]),
        Some(change.clone()),
    )
    .await;
    assert_eq!(
        status, 403,
        "delegated application devices cannot change passwords"
    );

    // A failed session-revocation write must roll back the credential update too.
    let db = Connection::open(home.join("state/accounts.sqlite")).unwrap();
    db.execute_batch("CREATE TRIGGER fail_password_revocation BEFORE UPDATE OF revoked_at ON sessions BEGIN SELECT RAISE(ABORT, 'test revocation failure'); END;").unwrap();
    let (status, _, _) = request(
        &client,
        Method::POST,
        &password_url,
        owner_headers.clone(),
        Some(change.clone()),
    )
    .await;
    assert_eq!(status, 500);
    db.execute_batch("DROP TRIGGER fail_password_revocation;")
        .unwrap();
    let (status, _, _) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/login"),
        HeaderMap::new(),
        Some(json!({"username":"owner","password":old_password})),
    )
    .await;
    assert_eq!(status, 200, "failed transaction must preserve old password");
    let successes: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM security_events WHERE event='password_changed'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(successes, 0);

    let (status, changed_headers, body) = request(
        &client,
        Method::POST,
        &password_url,
        owner_headers.clone(),
        Some(change),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["reauthentication_required"], true);
    assert!(changed_headers
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("Max-Age=0"));
    for old_cookie in [&cookie, &second_cookie] {
        let (status, _, _) = request(
            &client,
            Method::GET,
            &format!("{base}/v1/auth/session"),
            headers(&[("cookie", old_cookie)]),
            None,
        )
        .await;
        assert_eq!(status, 401, "all old browser sessions must be revoked");
    }
    let (status, _, _) = request(
        &client,
        Method::GET,
        &format!("{base}/v1/auth/session"),
        headers(&[("authorization", &issued_device)]),
        None,
    )
    .await;
    assert_eq!(status, 401, "old device tokens must be revoked");
    let (status, _, _) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/devices/token"),
        HeaderMap::new(),
        Some(pending_exchange),
    )
    .await;
    assert_eq!(
        status, 403,
        "old device approval must not issue a fresh token"
    );
    let (status, _, _) = request(
        &client,
        Method::GET,
        &format!("{base}/v1/auth/session"),
        headers(&[("cookie", &member_cookie)]),
        None,
    )
    .await;
    assert_eq!(status, 200, "another account must remain signed in");

    handle.abort();
    let (addr, handle) = spawn_daemon(DaemonState::new(home, "demo")).await;
    let base = format!("http://{addr}");
    let (status, _, _) = request(
        &client,
        Method::GET,
        &format!("{base}/v1/auth/session"),
        headers(&[("cookie", &cookie)]),
        None,
    )
    .await;
    assert_eq!(status, 401, "revocation survives restart");
    let (status, _, _) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/login"),
        HeaderMap::new(),
        Some(json!({"username":"owner","password":old_password})),
    )
    .await;
    assert_eq!(status, 401);
    let (status, _, _) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/login"),
        HeaderMap::new(),
        Some(json!({"username":"owner","password":new_password})),
    )
    .await;
    assert_eq!(status, 200, "new password survives restart");
    let events: String = db
        .prepare("SELECT event,detail FROM security_events")
        .unwrap()
        .query_map([], |row| {
            Ok(format!(
                "{} {}",
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?
            ))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
        .join("\n");
    assert!(events.contains("password_changed"));
    assert!(!events.contains(old_password));
    assert!(!events.contains(new_password));
    let sql = Connection::open(
        InstancePaths::for_instance(home, "demo")
            .main_data_dir
            .join("main.sqlite"),
    )
    .unwrap();
    let email: String = sql
        .query_row("SELECT email FROM users WHERE id=1", [], |row| row.get(0))
        .unwrap();
    assert_eq!(
        email, "alice@acme.io",
        "changing credentials must not modify database data"
    );
    handle.abort();
}

#[tokio::test]
async fn password_change_throttles_failed_reauthentication() {
    let tmp = tempfile::tempdir().unwrap();
    let (addr, handle) = spawn_daemon(DaemonState::new(tmp.path(), "demo")).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap();
    let (status, response_headers, owner) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/setup"),
        HeaderMap::new(),
        Some(json!({"username":"owner", "password":"original-password-test"})),
    )
    .await;
    assert_eq!(status, 200, "{owner}");
    let cookie = session_cookie(&response_headers);
    let auth = headers(&[
        ("cookie", &cookie),
        (
            "x-backwrite-csrf",
            owner["session"]["csrf_token"].as_str().unwrap(),
        ),
    ]);
    for attempt in 0..9 {
        let (status, _, body) = request(&client, Method::POST,
            &format!("{base}/v1/auth/password"), auth.clone(),
            Some(json!({"current_password":"wrong-password-test","new_password":"new-password-test"}))).await;
        assert_eq!(
            status,
            if attempt < 8 { 401 } else { 429 },
            "attempt {attempt}: {body}"
        );
    }
    let (status, _, _) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/password"),
        auth,
        Some(
            json!({"current_password":"original-password-test","new_password":"new-password-test"}),
        ),
    )
    .await;
    assert_eq!(
        status, 429,
        "throttle must survive separate account-store connections"
    );
    let (status, _, _) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/login"),
        HeaderMap::new(),
        Some(json!({"username":"owner","password":"original-password-test"})),
    )
    .await;
    assert_eq!(
        status, 200,
        "failed password changes must not mutate account credentials"
    );
    handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_password_changes_have_one_winner() {
    let tmp = tempfile::tempdir().unwrap();
    let (addr, handle) = spawn_daemon(DaemonState::new(tmp.path(), "demo")).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap();
    let (status, response_headers, owner) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/setup"),
        HeaderMap::new(),
        Some(json!({"username":"owner", "password":"original-password-test"})),
    )
    .await;
    assert_eq!(status, 200, "{owner}");
    let cookie = session_cookie(&response_headers);
    let auth = headers(&[
        ("cookie", &cookie),
        (
            "x-backwrite-csrf",
            owner["session"]["csrf_token"].as_str().unwrap(),
        ),
    ]);
    let url = format!("{base}/v1/auth/password");
    let first = request(
        &client,
        Method::POST,
        &url,
        auth.clone(),
        Some(
            json!({"current_password":"original-password-test","new_password":"first-password-test"}),
        ),
    );
    let second = request(
        &client,
        Method::POST,
        &url,
        auth,
        Some(
            json!({"current_password":"original-password-test","new_password":"second-password-test"}),
        ),
    );
    let (first, second) = tokio::join!(first, second);
    let mut statuses = [first.0, second.0];
    statuses.sort();
    assert_eq!(
        statuses,
        [200, 401],
        "only one credential change may use the old session"
    );
    let winning_password = if first.0 == 200 {
        "first-password-test"
    } else {
        "second-password-test"
    };
    let (status, _, _) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/login"),
        HeaderMap::new(),
        Some(json!({"username":"owner","password":winning_password})),
    )
    .await;
    assert_eq!(status, 200);
    let db = Connection::open(tmp.path().join("state/accounts.sqlite")).unwrap();
    let successes: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM security_events WHERE event='password_changed'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(successes, 1);
    handle.abort();
}

// Exercise account administration through the real HTTP router and durable store.
async fn status_test_login(client: &reqwest::Client, base: &str, username: &str) -> HeaderMap {
    let (status, response, body) = request(
        client,
        Method::POST,
        &format!("{base}/v1/auth/login"),
        HeaderMap::new(),
        Some(json!({"username":username,"password":"status-password-test"})),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    headers(&[
        ("cookie", &session_cookie(&response)),
        (
            "x-backwrite-csrf",
            body["session"]["csrf_token"].as_str().unwrap(),
        ),
    ])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_status_lifecycle_is_durable_atomic_and_revokes_credentials() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    seed_sqlite_instance(home, "demo");
    let (addr, handle) = spawn_daemon(DaemonState::new(home, "demo")).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap();
    let (status, _, body) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/setup"),
        HeaderMap::new(),
        Some(json!({"username":"owner","password":"status-password-test"})),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let owner = status_test_login(&client, &base, "owner").await;
    for (username, role) in [
        ("member", "member"),
        ("admin", "admin"),
        ("otherowner", "owner"),
    ] {
        let (status, _, body) = request(
            &client,
            Method::POST,
            &format!("{base}/v1/auth/accounts"),
            owner.clone(),
            Some(json!({"username":username,"password":"status-password-test","role":role})),
        )
        .await;
        assert_eq!(status, 201, "{body}");
    }
    let member = status_test_login(&client, &base, "member").await;
    let admin = status_test_login(&client, &base, "admin").await;
    let url = format!("{base}/v1/auth/accounts/member/status");
    let disabled = json!({"status":"disabled"});
    for (auth, payload, expected) in [
        (HeaderMap::new(), disabled.clone(), 401),
        (
            headers(&[("cookie", owner["cookie"].to_str().unwrap())]),
            disabled.clone(),
            403,
        ),
        (member.clone(), disabled.clone(), 403),
        (owner.clone(), json!({"status":"deleted"}), 400),
        (
            owner.clone(),
            json!({"status":"disabled","role":"owner"}),
            422,
        ),
    ] {
        let (status, _, body) = request(&client, Method::POST, &url, auth, Some(payload)).await;
        assert_eq!(status, expected, "{body}");
    }
    let mut wrong_origin = owner.clone();
    wrong_origin.insert(
        "origin",
        HeaderValue::from_static("https://untrusted.example"),
    );
    assert_eq!(
        request(
            &client,
            Method::POST,
            &url,
            wrong_origin,
            Some(disabled.clone())
        )
        .await
        .0,
        403
    );
    for target in ["owner", "otherowner", "admin"] {
        let (status, _, body) = request(
            &client,
            Method::POST,
            &format!("{base}/v1/auth/accounts/{target}/status"),
            admin.clone(),
            Some(disabled.clone()),
        )
        .await;
        assert!(matches!(status, 400 | 403), "{body}");
    }
    assert_eq!(
        request(
            &client,
            Method::POST,
            &format!("{base}/v1/auth/accounts/owner/status"),
            owner.clone(),
            Some(disabled.clone())
        )
        .await
        .0,
        400
    );

    // Only owner/admin accounts can approve devices; test their lifecycle separately from member RBAC.
    let otherowner = status_test_login(&client, &base, "otherowner").await;
    // An issued device and an unexchanged approval must both lose access.
    let key = Ed25519KeyPair::from_seed_unchecked(&[29u8; 32]).unwrap();
    let mut token = String::new();
    let mut pending = json!({});
    for index in 0..2 {
        let (status, _, device) = request(
            &client,
            Method::POST,
            &format!("{base}/v1/auth/devices/request"),
            HeaderMap::new(),
            Some(json!({"name":format!("status-device-{index}"),
                "public_key":URL_SAFE_NO_PAD.encode(key.public_key().as_ref())})),
        )
        .await;
        assert_eq!(status, 200, "{device}");
        let (status, _, body) = request(
            &client,
            Method::POST,
            &format!("{base}/v1/auth/devices/approve"),
            otherowner.clone(),
            Some(json!({"user_code":device["user_code"],"approve":true})),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let code = device["device_code"].as_str().unwrap();
        let exchange = json!({"device_code":code,"signature":URL_SAFE_NO_PAD.encode(key.sign(code.as_bytes()).as_ref())});
        if index == 0 {
            let (status, _, body) = request(
                &client,
                Method::POST,
                &format!("{base}/v1/auth/devices/token"),
                HeaderMap::new(),
                Some(exchange),
            )
            .await;
            assert_eq!(status, 200, "{body}");
            token = format!("Bearer {}", body["token"].as_str().unwrap());
        } else {
            pending = exchange;
        }
    }
    assert_eq!(
        request(
            &client,
            Method::POST,
            &url,
            headers(&[("authorization", &token)]),
            Some(disabled.clone())
        )
        .await
        .0,
        403
    );
    let db = Connection::open(home.join("state/accounts.sqlite")).unwrap();
    db.execute_batch("CREATE TRIGGER fail_status_revocation BEFORE UPDATE OF revoked_at ON sessions BEGIN SELECT RAISE(ABORT, 'test revocation failure'); END;").unwrap();
    assert_eq!(
        request(
            &client,
            Method::POST,
            &url,
            owner.clone(),
            Some(disabled.clone())
        )
        .await
        .0,
        500
    );
    db.execute_batch("DROP TRIGGER fail_status_revocation;")
        .unwrap();
    let account_status: String = db
        .query_row(
            "SELECT status FROM accounts WHERE username='member'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(account_status, "active");
    let events: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM security_events WHERE event='account_disabled'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(events, 0);
    assert_eq!(
        request(
            &client,
            Method::GET,
            &format!("{base}/v1/auth/session"),
            member.clone(),
            None
        )
        .await
        .0,
        200
    );
    // Idempotent activation does not revoke an existing active session.
    assert_eq!(
        request(
            &client,
            Method::POST,
            &url,
            owner.clone(),
            Some(json!({"status":"active"}))
        )
        .await
        .0,
        200
    );
    assert_eq!(
        request(
            &client,
            Method::GET,
            &format!("{base}/v1/auth/session"),
            member.clone(),
            None
        )
        .await
        .0,
        200
    );
    // Admins can disable members, but cannot promote their authority.
    let (status, _, body) =
        request(&client, Method::POST, &url, admin.clone(), Some(disabled)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["status"], "disabled");
    let (status, _, _) = request(
        &client,
        Method::POST,
        &format!("{base}/v1/auth/login"),
        HeaderMap::new(),
        Some(json!({"username":"member","password":"status-password-test"})),
    )
    .await;
    assert_eq!(status, 401);
    assert_eq!(
        request(
            &client,
            Method::POST,
            &format!("{base}/v1/auth/accounts/otherowner/status"),
            owner.clone(),
            Some(json!({"status":"disabled"}))
        )
        .await
        .0,
        200
    );
    handle.abort();
    let (addr, handle) = spawn_daemon(DaemonState::new(home, "demo")).await;
    let base = format!("http://{addr}");
    let url = format!("{base}/v1/auth/accounts/member/status");
    let account_status: String = db
        .query_row(
            "SELECT status FROM accounts WHERE username='member'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(account_status, "disabled");
    for reenable in [false, true] {
        if reenable {
            assert_eq!(
                request(
                    &client,
                    Method::POST,
                    &url,
                    owner.clone(),
                    Some(json!({"status":"active"}))
                )
                .await
                .0,
                200
            );
        }
        if reenable {
            assert_eq!(
                request(
                    &client,
                    Method::POST,
                    &format!("{base}/v1/auth/accounts/otherowner/status"),
                    owner.clone(),
                    Some(json!({"status":"active"}))
                )
                .await
                .0,
                200
            );
        }
        for auth in [
            member.clone(),
            otherowner.clone(),
            headers(&[("authorization", &token)]),
        ] {
            assert_eq!(
                request(
                    &client,
                    Method::GET,
                    &format!("{base}/v1/auth/session"),
                    auth,
                    None
                )
                .await
                .0,
                401
            );
        }
        let (status, _, body) = request(
            &client,
            Method::POST,
            &format!("{base}/v1/auth/devices/token"),
            HeaderMap::new(),
            Some(pending.clone()),
        )
        .await;
        assert_ne!(status, 200, "old approval cannot be exchanged: {body}");
    }
    let fresh = status_test_login(&client, &base, "member").await;
    assert_eq!(
        request(
            &client,
            Method::GET,
            &format!("{base}/v1/auth/session"),
            fresh,
            None
        )
        .await
        .0,
        200
    );
    assert_eq!(
        request(
            &client,
            Method::GET,
            &format!("{base}/v1/auth/session"),
            admin,
            None
        )
        .await
        .0,
        200
    );
    let audit: Vec<(String,String,String)> = db.prepare("SELECT account_id,event,detail FROM security_events WHERE account_id=(SELECT id FROM accounts WHERE username='member') AND event IN ('account_disabled','account_enabled') ORDER BY timestamp,rowid").unwrap()
        .query_map([], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap().map(Result::unwrap).collect();
    assert_eq!(audit.len(), 2);
    let actor: String = db
        .query_row("SELECT id FROM accounts WHERE username='admin'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert!(audit[0].2.contains(&actor));
    assert!(audit
        .iter()
        .all(|event| !event.2.contains("status-password-test")));
    let data = Connection::open(
        InstancePaths::for_instance(home, "demo")
            .main_data_dir
            .join("main.sqlite"),
    )
    .unwrap();
    let count: i64 = data
        .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 1);
    handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_owner_disables_preserve_one_active_owner() {
    let tmp = tempfile::tempdir().unwrap();
    let (addr, handle) = spawn_daemon(DaemonState::new(tmp.path(), "demo")).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap();
    assert_eq!(
        request(
            &client,
            Method::POST,
            &format!("{base}/v1/auth/setup"),
            HeaderMap::new(),
            Some(json!({"username":"owner","password":"status-password-test"}))
        )
        .await
        .0,
        200
    );
    let first = status_test_login(&client, &base, "owner").await;
    assert_eq!(
        request(
            &client,
            Method::POST,
            &format!("{base}/v1/auth/accounts"),
            first.clone(),
            Some(json!({"username":"second","password":"status-password-test","role":"owner"}))
        )
        .await
        .0,
        201
    );
    let second = status_test_login(&client, &base, "second").await;
    let first_url = format!("{base}/v1/auth/accounts/second/status");
    let second_url = format!("{base}/v1/auth/accounts/owner/status");
    let (a, b) = tokio::join!(
        request(
            &client,
            Method::POST,
            &first_url,
            first,
            Some(json!({"status":"disabled"}))
        ),
        request(
            &client,
            Method::POST,
            &second_url,
            second,
            Some(json!({"status":"disabled"}))
        )
    );
    let mut statuses = [a.0, b.0];
    statuses.sort();
    assert_eq!(statuses, [200, 401], "{a:?} {b:?}");
    let db = Connection::open(tmp.path().join("state/accounts.sqlite")).unwrap();
    let owners: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM accounts WHERE role='owner' AND status='active'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(owners, 1);
    handle.abort();
}

async fn lifecycle_setup(client: &reqwest::Client, base: &str) -> HeaderMap {
    let (status, _, body) = request(
        client,
        Method::POST,
        &format!("{base}/v1/auth/setup"),
        HeaderMap::new(),
        Some(json!({"username":"owner","password":"status-password-test"})),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    status_test_login(client, base, "owner").await
}

async fn lifecycle_enroll(
    client: &reqwest::Client,
    base: &str,
    owner: &HeaderMap,
    seed: u8,
    exchange: bool,
) -> (String, Value, String) {
    let key = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
    let (status, _, device) = request(client, Method::POST, &format!("{base}/v1/auth/devices/request"), HeaderMap::new(),
        Some(json!({"name":"lifecycle-device","public_key":URL_SAFE_NO_PAD.encode(key.public_key().as_ref())}))).await;
    assert_eq!(status, 200, "{device}");
    let (status, _, approved) = request(
        client,
        Method::POST,
        &format!("{base}/v1/auth/devices/approve"),
        owner.clone(),
        Some(json!({"user_code":device["user_code"],"approve":true})),
    )
    .await;
    assert_eq!(status, 200, "{approved}");
    let code = device["device_code"].as_str().unwrap();
    let payload = json!({"device_code":code,"signature":URL_SAFE_NO_PAD.encode(key.sign(code.as_bytes()).as_ref())});
    let token = if exchange {
        let (status, _, body) = request(
            client,
            Method::POST,
            &format!("{base}/v1/auth/devices/token"),
            HeaderMap::new(),
            Some(payload.clone()),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        body["token"].as_str().unwrap().to_string()
    } else {
        String::new()
    };
    (approved["id"].as_str().unwrap().to_string(), payload, token)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bulk_revocation_and_logout_all_are_atomic_scoped_and_durable() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    seed_sqlite_instance(home, "demo");
    let (addr, handle) = spawn_daemon(DaemonState::new(home, "demo")).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap();
    let owner = lifecycle_setup(&client, &base).await;
    let other_browser = status_test_login(&client, &base, "owner").await;
    assert_eq!(
        request(
            &client,
            Method::POST,
            &format!("{base}/v1/auth/accounts"),
            owner.clone(),
            Some(json!({"username":"unrelated","password":"status-password-test","role":"owner"}))
        )
        .await
        .0,
        201
    );
    let unrelated = status_test_login(&client, &base, "unrelated").await;
    let (device_id, _, token) = lifecycle_enroll(&client, &base, &owner, 71, true).await;
    let (_, pending, _) = lifecycle_enroll(&client, &base, &owner, 72, false).await;
    let bulk = format!("{base}/v1/auth/devices/revoke-others");
    assert_eq!(
        request(
            &client,
            Method::POST,
            &bulk,
            HeaderMap::new(),
            Some(json!({}))
        )
        .await
        .0,
        401
    );
    assert_eq!(
        request(
            &client,
            Method::POST,
            &bulk,
            headers(&[("cookie", owner["cookie"].to_str().unwrap())]),
            Some(json!({}))
        )
        .await
        .0,
        403
    );
    let mut origin = owner.clone();
    origin.insert(
        "origin",
        HeaderValue::from_static("https://untrusted.example"),
    );
    assert_eq!(
        request(&client, Method::POST, &bulk, origin, Some(json!({})))
            .await
            .0,
        403
    );
    let bearer = format!("Bearer {token}");
    assert_eq!(
        request(
            &client,
            Method::POST,
            &bulk,
            headers(&[("authorization", &bearer)]),
            Some(json!({}))
        )
        .await
        .0,
        403
    );
    let db = Connection::open(home.join("state/accounts.sqlite")).unwrap();
    db.execute_batch("CREATE TRIGGER fail_device_session BEFORE UPDATE OF revoked_at ON sessions BEGIN SELECT RAISE(ABORT,'test failure'); END;").unwrap();
    assert_eq!(
        request(
            &client,
            Method::POST,
            &format!("{base}/v1/auth/devices/{device_id}/revoke"),
            owner.clone(),
            Some(json!({}))
        )
        .await
        .0,
        500
    );
    let status: String = db
        .query_row(
            "SELECT status FROM devices WHERE id=?1",
            [&device_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        status, "approved",
        "single-device update must roll back with session failure"
    );
    assert_eq!(
        request(&client, Method::POST, &bulk, owner.clone(), Some(json!({})))
            .await
            .0,
        500
    );
    db.execute_batch("DROP TRIGGER fail_device_session; CREATE TRIGGER fail_bulk_audit BEFORE INSERT ON security_events WHEN NEW.event='other_devices_revoked' BEGIN SELECT RAISE(ABORT,'test audit failure'); END;").unwrap();
    assert_eq!(
        request(&client, Method::POST, &bulk, owner.clone(), Some(json!({})))
            .await
            .0,
        500
    );
    assert_eq!(
        request(
            &client,
            Method::GET,
            &format!("{base}/v1/auth/session"),
            other_browser.clone(),
            None
        )
        .await
        .0,
        200
    );
    assert_eq!(
        request(
            &client,
            Method::GET,
            &format!("{base}/v1/auth/session"),
            headers(&[("authorization", &bearer)]),
            None
        )
        .await
        .0,
        200
    );
    db.execute_batch("DROP TRIGGER fail_bulk_audit;").unwrap();
    let (status, _, body) =
        request(&client, Method::POST, &bulk, owner.clone(), Some(json!({}))).await;
    assert_eq!(status, 200, "{body}");
    assert!(body["revoked_devices"].as_u64().unwrap() >= 3);
    assert_eq!(
        request(&client, Method::POST, &bulk, owner.clone(), Some(json!({})))
            .await
            .2["revoked_devices"],
        0
    );
    handle.abort();
    let (addr, handle) = spawn_daemon(DaemonState::new(home, "demo")).await;
    let base = format!("http://{addr}");
    for auth in [other_browser, headers(&[("authorization", &bearer)])] {
        assert_eq!(
            request(
                &client,
                Method::GET,
                &format!("{base}/v1/auth/session"),
                auth,
                None
            )
            .await
            .0,
            401
        );
    }
    for auth in [owner.clone(), unrelated.clone()] {
        assert_eq!(
            request(
                &client,
                Method::GET,
                &format!("{base}/v1/auth/session"),
                auth,
                None
            )
            .await
            .0,
            200
        );
    }
    assert_ne!(
        request(
            &client,
            Method::POST,
            &format!("{base}/v1/auth/devices/token"),
            HeaderMap::new(),
            Some(pending)
        )
        .await
        .0,
        200
    );
    let (_, pending, _) = lifecycle_enroll(&client, &base, &owner, 73, false).await;
    let fresh = status_test_login(&client, &base, "owner").await;
    let logout = format!("{base}/v1/auth/logout-all");
    db.execute_batch("CREATE TRIGGER fail_logout_audit BEFORE INSERT ON security_events WHEN NEW.event='logout_all' BEGIN SELECT RAISE(ABORT,'test audit failure'); END;").unwrap();
    assert_eq!(
        request(
            &client,
            Method::POST,
            &logout,
            owner.clone(),
            Some(json!({}))
        )
        .await
        .0,
        500
    );
    assert_eq!(
        request(
            &client,
            Method::GET,
            &format!("{base}/v1/auth/session"),
            fresh.clone(),
            None
        )
        .await
        .0,
        200
    );
    db.execute_batch("DROP TRIGGER fail_logout_audit;").unwrap();
    assert_eq!(
        request(
            &client,
            Method::POST,
            &logout,
            owner.clone(),
            Some(json!({}))
        )
        .await
        .0,
        200
    );
    handle.abort();
    let (addr, handle) = spawn_daemon(DaemonState::new(home, "demo")).await;
    let base = format!("http://{addr}");
    for auth in [owner, fresh] {
        assert_eq!(
            request(
                &client,
                Method::GET,
                &format!("{base}/v1/auth/session"),
                auth,
                None
            )
            .await
            .0,
            401
        );
    }
    assert_ne!(
        request(
            &client,
            Method::POST,
            &format!("{base}/v1/auth/devices/token"),
            HeaderMap::new(),
            Some(pending)
        )
        .await
        .0,
        200
    );
    assert_eq!(
        request(
            &client,
            Method::GET,
            &format!("{base}/v1/auth/session"),
            unrelated,
            None
        )
        .await
        .0,
        200
    );
    for event in ["other_devices_revoked", "logout_all"] {
        let count: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM security_events WHERE event=?1",
                [event],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);
    }
    let data = Connection::open(
        InstancePaths::for_instance(home, "demo")
            .main_data_dir
            .join("main.sqlite"),
    )
    .unwrap();
    assert_eq!(
        data.query_row("SELECT COUNT(*) FROM users", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_deletion_is_atomic_and_serializes_owner_races() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let (addr, handle) = spawn_daemon(DaemonState::new(home, "demo")).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap();
    let owner = lifecycle_setup(&client, &base).await;
    for (username, role) in [
        ("second", "owner"),
        ("admin", "admin"),
        ("member", "member"),
    ] {
        assert_eq!(
            request(
                &client,
                Method::POST,
                &format!("{base}/v1/auth/accounts"),
                owner.clone(),
                Some(json!({"username":username,"password":"status-password-test","role":role}))
            )
            .await
            .0,
            201
        );
    }
    let admin = status_test_login(&client, &base, "admin").await;
    let second = status_test_login(&client, &base, "second").await;
    let member = status_test_login(&client, &base, "member").await;
    for (auth, target, expected) in [
        (member.clone(), "admin", 403),
        (admin.clone(), "second", 403),
        (owner.clone(), "owner", 400),
    ] {
        assert_eq!(
            request(
                &client,
                Method::DELETE,
                &format!("{base}/v1/auth/accounts/{target}"),
                auth,
                None
            )
            .await
            .0,
            expected
        );
    }
    let db = Connection::open(home.join("state/accounts.sqlite")).unwrap();
    db.execute_batch("CREATE TRIGGER fail_delete BEFORE DELETE ON accounts BEGIN SELECT RAISE(ABORT,'test failure'); END;").unwrap();
    assert_eq!(
        request(
            &client,
            Method::DELETE,
            &format!("{base}/v1/auth/accounts/member"),
            admin.clone(),
            None
        )
        .await
        .0,
        500
    );
    assert_eq!(
        db.query_row(
            "SELECT COUNT(*) FROM security_events WHERE event='account_deleted'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    assert_eq!(
        request(
            &client,
            Method::GET,
            &format!("{base}/v1/auth/session"),
            member.clone(),
            None
        )
        .await
        .0,
        200
    );
    db.execute_batch("DROP TRIGGER fail_delete;").unwrap();
    assert_eq!(
        request(
            &client,
            Method::DELETE,
            &format!("{base}/v1/auth/accounts/member"),
            admin,
            None
        )
        .await
        .0,
        200
    );
    assert_eq!(
        request(
            &client,
            Method::GET,
            &format!("{base}/v1/auth/session"),
            member,
            None
        )
        .await
        .0,
        401
    );
    let first_url = format!("{base}/v1/auth/accounts/second");
    let second_url = format!("{base}/v1/auth/accounts/owner");
    let (a, b) = tokio::join!(
        request(&client, Method::DELETE, &first_url, owner, None),
        request(&client, Method::DELETE, &second_url, second, None)
    );
    let mut statuses = [a.0, b.0];
    statuses.sort();
    assert_eq!(statuses, [200, 401], "{a:?} {b:?}");
    assert_eq!(
        db.query_row(
            "SELECT COUNT(*) FROM accounts WHERE role='owner' AND status='active'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        1
    );
    assert_eq!(
        db.query_row(
            "SELECT COUNT(*) FROM security_events WHERE event='account_deleted'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        2
    );
    handle.abort();
}

async fn lifecycle_recovery_codes(
    client: &reqwest::Client,
    base: &str,
    auth: HeaderMap,
) -> Vec<String> {
    let (status, response, body) = request(
        client,
        Method::POST,
        &format!("{base}/v1/auth/recovery-codes"),
        auth,
        Some(json!({"current_password":"status-password-test"})),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(response["cache-control"], "no-store");
    body["codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_codes_are_reauthenticated_rotatable_and_atomic_single_use() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    seed_sqlite_instance(home, "demo");
    let (addr, handle) = spawn_daemon(DaemonState::new(home, "demo")).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap();
    let owner = lifecycle_setup(&client, &base).await;
    let codes_url = format!("{base}/v1/auth/recovery-codes");
    let recover_url = format!("{base}/v1/auth/recover");
    assert_eq!(
        request(
            &client,
            Method::POST,
            &codes_url,
            HeaderMap::new(),
            Some(json!({"current_password":"status-password-test"}))
        )
        .await
        .0,
        401
    );
    assert_eq!(
        request(
            &client,
            Method::POST,
            &codes_url,
            headers(&[("cookie", owner["cookie"].to_str().unwrap())]),
            Some(json!({"current_password":"status-password-test"}))
        )
        .await
        .0,
        403
    );
    assert_eq!(
        request(
            &client,
            Method::POST,
            &codes_url,
            owner.clone(),
            Some(json!({"current_password":"wrong-password-test"}))
        )
        .await
        .0,
        401
    );
    let old = lifecycle_recovery_codes(&client, &base, owner.clone()).await;
    let codes = lifecycle_recovery_codes(&client, &base, owner.clone()).await;
    assert_eq!(codes.len(), 8);
    assert!(codes.iter().all(|c| c.starts_with("bw_recovery_")));
    assert_ne!(old, codes);
    let db = Connection::open(home.join("state/accounts.sqlite")).unwrap();
    let hashes: Vec<String> = db
        .prepare("SELECT code_hash FROM recovery_codes")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(hashes.len(), 8);
    assert!(hashes.iter().all(|h| h.len() == 64 && !codes.contains(h)));
    let failed = |username: &str, code: &str| json!({"username":username,"recovery_code":code,"new_password":"new-recovery-password"});
    let (_, _, unknown) = request(
        &client,
        Method::POST,
        &recover_url,
        HeaderMap::new(),
        Some(failed("unknown", &codes[0])),
    )
    .await;
    let (status, _, wrong) = request(
        &client,
        Method::POST,
        &recover_url,
        HeaderMap::new(),
        Some(failed("owner", "wrong-code")),
    )
    .await;
    assert_eq!(status, 401);
    assert_eq!(unknown, wrong, "do not enumerate accounts");
    assert_eq!(
        request(
            &client,
            Method::POST,
            &recover_url,
            HeaderMap::new(),
            Some(failed("owner", &old[0]))
        )
        .await
        .0,
        401
    );
    let mut wrong_origin = HeaderMap::new();
    wrong_origin.insert(
        "origin",
        HeaderValue::from_static("https://untrusted.example"),
    );
    assert_eq!(
        request(
            &client,
            Method::POST,
            &recover_url,
            wrong_origin,
            Some(failed("owner", &codes[0]))
        )
        .await
        .0,
        403
    );
    assert_eq!(
        request(
            &client,
            Method::POST,
            &recover_url,
            HeaderMap::new(),
            Some(json!({"username":"owner","recovery_code":codes[0],"new_password":"short"}))
        )
        .await
        .0,
        400
    );
    let (_, pending, _) = lifecycle_enroll(&client, &base, &owner, 81, false).await;
    let (_, _, token) = lifecycle_enroll(&client, &base, &owner, 82, true).await;
    let bearer = format!("Bearer {token}");
    assert_eq!(
        request(
            &client,
            Method::POST,
            &codes_url,
            headers(&[("authorization", &bearer)]),
            Some(json!({"current_password":"status-password-test"}))
        )
        .await
        .0,
        401
    );
    db.execute_batch("CREATE TRIGGER fail_recovery_audit BEFORE INSERT ON security_events WHEN NEW.event='password_recovered' BEGIN SELECT RAISE(ABORT,'test audit failure'); END;").unwrap();
    assert_eq!(
        request(
            &client,
            Method::POST,
            &recover_url,
            HeaderMap::new(),
            Some(failed("owner", &codes[0]))
        )
        .await
        .0,
        500
    );
    assert_eq!(
        request(
            &client,
            Method::GET,
            &format!("{base}/v1/auth/session"),
            owner.clone(),
            None
        )
        .await
        .0,
        200
    );
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM recovery_codes", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        8
    );
    db.execute_batch("DROP TRIGGER fail_recovery_audit;")
        .unwrap();
    handle.abort();
    let (addr, handle) = spawn_daemon(DaemonState::new(home, "demo")).await;
    let base = format!("http://{addr}");
    let recover_url = format!("{base}/v1/auth/recover");
    // Two competing resets with one code have exactly one winner.
    let a = failed("owner", &codes[0]);
    let b = json!({"username":"owner","recovery_code":codes[0],"new_password":"second-recovery-password"});
    let (a, b) = tokio::join!(
        request(
            &client,
            Method::POST,
            &recover_url,
            HeaderMap::new(),
            Some(a)
        ),
        request(
            &client,
            Method::POST,
            &recover_url,
            HeaderMap::new(),
            Some(b)
        )
    );
    let mut statuses = [a.0, b.0];
    statuses.sort();
    assert_eq!(statuses, [200, 401]);
    let winner = if a.0 == 200 {
        "new-recovery-password"
    } else {
        "second-recovery-password"
    };
    for auth in [owner, headers(&[("authorization", &bearer)])] {
        assert_eq!(
            request(
                &client,
                Method::GET,
                &format!("{base}/v1/auth/session"),
                auth,
                None
            )
            .await
            .0,
            401
        );
    }
    assert_ne!(
        request(
            &client,
            Method::POST,
            &format!("{base}/v1/auth/devices/token"),
            HeaderMap::new(),
            Some(pending)
        )
        .await
        .0,
        200
    );
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM recovery_codes", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        db.query_row(
            "SELECT COUNT(*) FROM security_events WHERE event='password_recovered'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        1
    );
    assert_eq!(
        request(
            &client,
            Method::POST,
            &format!("{base}/v1/auth/login"),
            HeaderMap::new(),
            Some(json!({"username":"owner","password":winner}))
        )
        .await
        .0,
        200
    );
    assert_eq!(
        request(
            &client,
            Method::POST,
            &format!("{base}/v1/auth/login"),
            HeaderMap::new(),
            Some(json!({"username":"owner","password":"status-password-test"}))
        )
        .await
        .0,
        401
    );
    let logs: String = db
        .prepare("SELECT detail FROM security_events")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(Result::unwrap)
        .collect::<Vec<_>>()
        .join(" ");
    assert!(codes.iter().all(|code| !logs.contains(code)));
    assert!(!logs.contains(winner));
    let data = Connection::open(
        InstancePaths::for_instance(home, "demo")
            .main_data_dir
            .join("main.sqlite"),
    )
    .unwrap();
    assert_eq!(
        data.query_row("SELECT COUNT(*) FROM users", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_invalidation_and_throttling_survive_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let (addr, handle) = spawn_daemon(DaemonState::new(home, "demo")).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap();
    let owner = lifecycle_setup(&client, &base).await;
    assert_eq!(
        request(
            &client,
            Method::POST,
            &format!("{base}/v1/auth/accounts"),
            owner.clone(),
            Some(json!({"username":"member","password":"status-password-test","role":"member"}))
        )
        .await
        .0,
        201
    );
    let member = status_test_login(&client, &base, "member").await;
    let codes = lifecycle_recovery_codes(&client, &base, member.clone()).await;
    let attempt = |code: &str| json!({"username":"member","recovery_code":code,"new_password":"recovered-member-password"});
    let url = format!("{base}/v1/auth/recover");
    for _ in 0..8 {
        assert_eq!(
            request(
                &client,
                Method::POST,
                &url,
                HeaderMap::new(),
                Some(attempt("invalid"))
            )
            .await
            .0,
            401
        );
    }
    handle.abort();
    let (addr, handle) = spawn_daemon(DaemonState::new(home, "demo")).await;
    let base = format!("http://{addr}");
    assert_eq!(
        request(
            &client,
            Method::POST,
            &format!("{base}/v1/auth/recover"),
            HeaderMap::new(),
            Some(attempt(&codes[0]))
        )
        .await
        .0,
        429
    );
    let db = Connection::open(home.join("state/accounts.sqlite")).unwrap();
    db.execute("UPDATE throttle SET window_start=0", [])
        .unwrap();
    let status_url = format!("{base}/v1/auth/accounts/member/status");
    for status in ["disabled", "active"] {
        assert_eq!(
            request(
                &client,
                Method::POST,
                &status_url,
                owner.clone(),
                Some(json!({"status":status}))
            )
            .await
            .0,
            200
        );
    }
    assert_eq!(
        request(
            &client,
            Method::POST,
            &format!("{base}/v1/auth/recover"),
            HeaderMap::new(),
            Some(attempt(&codes[0]))
        )
        .await
        .0,
        401
    );
    let member = status_test_login(&client, &base, "member").await;
    let codes = lifecycle_recovery_codes(&client, &base, member.clone()).await;
    assert_eq!(request(&client,Method::POST,&format!("{base}/v1/auth/password"),member,Some(json!({"current_password":"status-password-test","new_password":"member-changed-password"}))).await.0,200);
    assert_eq!(
        request(
            &client,
            Method::POST,
            &format!("{base}/v1/auth/recover"),
            HeaderMap::new(),
            Some(attempt(&codes[0]))
        )
        .await
        .0,
        401
    );
    handle.abort();
}
