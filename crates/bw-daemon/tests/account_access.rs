// SPDX-License-Identifier: Apache-2.0

//! Focused integration tests for account onboarding, browser/device sessions,
//! device approval keys, and authenticated remote-access proxy URLs.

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
