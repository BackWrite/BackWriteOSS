// SPDX-License-Identifier: Apache-2.0

//! Account, registered-device, and authenticated remote-access CLI commands.

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use clap::Subcommand;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const CREDENTIALS_FILE: &str = "credentials.json";
const DEVICE_KEY_FILE: &str = "account_device_ed25519.key";

#[derive(Subcommand, Debug)]
pub enum AccountCommands {
    /// Print the local one-time first-owner setup code while setup is required.
    SetupCode,
    /// Create the first owner account and register this CLI as an approved owner device.
    Setup {
        /// Daemon URL to send the setup request to.
        #[arg(long, default_value = "http://127.0.0.1:7432")]
        daemon: String,
        /// Owner username (letters, numbers, dot, underscore or hyphen).
        #[arg(long)]
        username: Option<String>,
        /// Optional owner email address.
        #[arg(long)]
        email: Option<String>,
        /// Owner display name.
        #[arg(long, default_value = "Owner")]
        display_name: String,
        /// Owner password (or set BACKWRITE_ACCOUNT_PASSWORD).
        #[arg(long)]
        password: Option<String>,
        /// Local one-time setup code (otherwise read automatically from this Backwrite home).
        #[arg(long)]
        setup_code: Option<String>,
        /// Registered device name shown in Account & Devices.
        #[arg(long, default_value = "CLI owner device")]
        device_name: String,
    },
    /// Register this CLI device: prints a user code, waits for approval, and saves credentials.
    Register {
        /// Daemon URL.
        #[arg(long, default_value = "http://127.0.0.1:7432")]
        daemon: String,
        /// Registered device name shown in Account & Devices.
        #[arg(long, default_value = "CLI device")]
        device_name: String,
        /// Seconds to wait for owner approval in the browser.
        #[arg(long, default_value_t = 180)]
        wait_seconds: u64,
    },
    /// Alias for `register`: sign in this device with the approval-code flow.
    Login {
        /// Daemon URL.
        #[arg(long, default_value = "http://127.0.0.1:7432")]
        daemon: String,
        /// Registered device name shown in Account & Devices.
        #[arg(long, default_value = "CLI device")]
        device_name: String,
        /// Seconds to wait for owner approval in the browser.
        #[arg(long, default_value_t = 180)]
        wait_seconds: u64,
    },
    /// Show the signed-in account and registered device for this home.
    Status {
        /// Override the saved daemon URL.
        #[arg(long)]
        daemon: Option<String>,
    },
    /// End this device session and remove saved credentials.
    Logout,
    /// Revoke every account session and unexchanged device approval.
    LogoutAll,
    /// Enable a local account (owner/admin role restrictions apply).
    Enable { account: String },
    /// Disable a local account and revoke its sessions.
    Disable { account: String },
    /// Permanently delete another local account and its access records.
    Delete { account: String },
    /// Rotate recovery codes after password reauthentication; displayed once.
    RecoveryCodes {
        /// Current password (or set BACKWRITE_ACCOUNT_PASSWORD).
        #[arg(long)]
        password: Option<String>,
    },
    /// Reset a forgotten password using a pre-enrolled code. No active session required.
    Recover {
        #[arg(long, default_value = "http://127.0.0.1:7432")]
        daemon: String,
        #[arg(long)]
        username: String,
        /// Private file containing one recovery code; never pass codes in command-line arguments.
        #[arg(long)]
        recovery_code_file: PathBuf,
        /// New password (or set BACKWRITE_ACCOUNT_PASSWORD).
        #[arg(long)]
        password: Option<String>,
    },
    /// Create another local account (owner/admin only).
    Create {
        #[arg(long)]
        username: String,
        #[arg(long)]
        display_name: Option<String>,
        /// New account password (or set BACKWRITE_ACCOUNT_PASSWORD).
        #[arg(long)]
        password: Option<String>,
        /// Account role: member, admin, or owner.
        #[arg(long, default_value = "member")]
        role: String,
    },
    /// List local accounts (owner/admin only).
    List,
    /// List, approve, deny, rename, or revoke registered devices.
    Devices {
        #[command(subcommand)]
        action: DeviceCommands,
    },
    /// Create and control authenticated Studio HTTP proxy URLs.
    Remote {
        #[command(subcommand)]
        action: RemoteCommands,
    },
}

#[derive(Subcommand, Debug)]
pub enum DeviceCommands {
    /// List all registered devices for the signed-in account.
    List,
    /// List pending device registration requests and their user codes.
    Pending,
    /// Approve a pending device by user code.
    Approve { user_code: String },
    /// Deny a pending device by user code.
    Deny { user_code: String },
    /// Rename a registered device.
    Rename { device_id: String, name: String },
    /// Revoke a registered device and invalidate its sessions immediately.
    Revoke { device_id: String },
    /// Revoke all other devices, retaining the current registered device.
    RevokeOthers,
}

#[derive(Subcommand, Debug)]
pub enum RemoteCommands {
    /// List proxy routes for the signed-in account.
    List,
    /// Create an authenticated Studio API proxy route.
    Create {
        #[arg(long)]
        name: String,
        /// Route scope: `read_only` (GET/HEAD only) or `full`.
        #[arg(long, default_value = "read_only")]
        scope: String,
        /// Optional instance scope; requests must pass `?instance=<name>`.
        #[arg(long)]
        instance: Option<String>,
        /// Route lifetime in minutes (5..10080, default 120).
        #[arg(long)]
        ttl_minutes: Option<u32>,
    },
    /// Stop a route (temporary pause).
    Stop { route_id: String },
    /// Start a stopped route.
    Start { route_id: String },
    /// Permanently revoke a route.
    Revoke { route_id: String },
}

#[derive(Serialize, Deserialize, Debug, Clone)]
struct Credentials {
    daemon_url: String,
    token: String,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    account_id: Option<String>,
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    device_name: String,
    #[serde(default)]
    scope: Option<String>,
}

struct DaemonClient {
    http: reqwest::Client,
    base: String,
}

impl DaemonClient {
    fn new(base: &str) -> Result<Self> {
        let base = base.trim().trim_end_matches('/').to_string();
        let url = reqwest::Url::parse(&base).context("invalid daemon URL")?;
        let loopback = url.host_str().is_some_and(|host| {
            host == "localhost"
                || host
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        });
        if !matches!(url.scheme(), "http" | "https") || (url.scheme() == "http" && !loopback) {
            bail!("account credentials require HTTPS except on localhost/loopback");
        }
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            bail!("daemon URL must not contain credentials, a query or a fragment");
        }
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(Duration::from_secs(30))
            .build()
            .context("build HTTP client")?;
        Ok(Self { http, base })
    }

    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        bearer: Option<&str>,
        body: Option<Value>,
    ) -> Result<Value> {
        let mut builder = self
            .http
            .request(method.clone(), format!("{}{path}", self.base));
        if let Some(token) = bearer {
            builder = builder.header("Authorization", format!("Bearer {token}"));
        }
        if let Some(body) = body {
            builder = builder
                .header("content-type", "application/json")
                .body(serde_json::to_string(&body)?);
        }
        let response = builder
            .send()
            .await
            .with_context(|| format!("contact daemon at {}", self.base))?;
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        let value: Value = serde_json::from_str(&text).unwrap_or(Value::String(text));
        if !status.is_success() {
            let message = value
                .get("message")
                .and_then(Value::as_str)
                .or_else(|| value.as_str())
                .unwrap_or("request failed");
            bail!(
                "daemon returned HTTP {} for {path}: {message}",
                status.as_u16()
            );
        }
        Ok(value)
    }
}

fn state_dir(home: &Path) -> Result<PathBuf> {
    let path = home.join("state");
    fs::create_dir_all(&path).with_context(|| format!("create {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o700));
    }
    Ok(path)
}

fn credentials_path(home: &Path) -> Result<PathBuf> {
    Ok(state_dir(home)?.join(CREDENTIALS_FILE))
}

fn write_private(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    file.write_all(content.as_bytes())?;
    file.flush()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn load_credentials(home: &Path) -> Result<Option<Credentials>> {
    let path = credentials_path(home)?;
    if !path.exists() {
        return Ok(None);
    }
    let text = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    let credentials: Credentials =
        serde_json::from_str(&text).context("parse saved credentials.json")?;
    Ok(Some(credentials))
}

fn save_credentials(home: &Path, credentials: &Credentials) -> Result<PathBuf> {
    let path = credentials_path(home)?;
    let content = serde_json::to_string_pretty(credentials)?;
    write_private(&path, &content)?;
    Ok(path)
}

fn require_credentials(home: &Path) -> Result<Credentials> {
    load_credentials(home)?.ok_or_else(|| {
        anyhow!(
            "this CLI device is not registered yet; run `bw account register --daemon <url>` and approve the user code in Account & Devices"
        )
    })
}

fn resolve_daemon(arg: Option<String>, credentials: Option<&Credentials>) -> String {
    arg.filter(|value| !value.trim().is_empty())
        .or_else(|| {
            std::env::var("BACKWRITE_DAEMON_URL")
                .ok()
                .filter(|value| !value.trim().is_empty())
        })
        .or_else(|| credentials.map(|item| item.daemon_url.clone()))
        .unwrap_or_else(|| "http://127.0.0.1:7432".to_string())
}

fn password_from_arg(arg: Option<String>) -> Result<String> {
    arg.filter(|value| !value.is_empty())
        .or_else(|| {
            std::env::var("BACKWRITE_ACCOUNT_PASSWORD")
                .ok()
                .filter(|value| !value.is_empty())
        })
        .ok_or_else(|| {
            anyhow!("password required; pass --password or set BACKWRITE_ACCOUNT_PASSWORD")
        })
}

fn load_or_create_seed(home: &Path) -> Result<[u8; 32]> {
    let path = state_dir(home)?.join(DEVICE_KEY_FILE);
    if path.exists() {
        let text = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        let bytes = URL_SAFE_NO_PAD
            .decode(text.trim())
            .map_err(|_| anyhow!("invalid device key file {}", path.display()))?;
        let seed: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow!("device key file must contain 32 bytes"))?;
        return Ok(seed);
    }
    let rng = SystemRandom::new();
    let mut seed = [0u8; 32];
    rng.fill(&mut seed)
        .map_err(|_| anyhow!("generate device key seed"))?;
    write_private(&path, &URL_SAFE_NO_PAD.encode(seed))?;
    Ok(seed)
}

fn device_key(home: &Path) -> Result<(Ed25519KeyPair, String)> {
    let seed = load_or_create_seed(home)?;
    let key = Ed25519KeyPair::from_seed_unchecked(&seed)
        .map_err(|_| anyhow!("load Ed25519 device key"))?;
    let public_key = URL_SAFE_NO_PAD.encode(key.public_key().as_ref());
    Ok((key, public_key))
}

fn sign_device_code(key: &Ed25519KeyPair, device_code: &str) -> String {
    URL_SAFE_NO_PAD.encode(key.sign(device_code.as_bytes()).as_ref())
}

fn human_value(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => serde_json::to_string_pretty(other).unwrap_or_else(|_| other.to_string()),
    }
}

async fn run_setup_code(home: &Path, json_output: bool) -> Result<()> {
    let code = bw_daemon::owner_setup_code(home).map_err(|error| anyhow!(error))?;
    match code {
        Some(code) => {
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "status": "setup_required",
                        "setup_code": code,
                        "setup_code_file": home.join("state").join("owner-setup-code").display().to_string()
                    }))?
                );
            } else {
                println!("{code}");
            }
        }
        None => {
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({"status": "setup_complete"}))?
                );
            } else {
                println!("Owner setup is already complete; sign in or register a device instead.");
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_setup(
    home: &Path,
    json_output: bool,
    daemon: String,
    username: Option<String>,
    email: Option<String>,
    display_name: String,
    password: Option<String>,
    setup_code: Option<String>,
    device_name: String,
) -> Result<()> {
    let password = password_from_arg(password)?;
    let username = username.filter(|value| !value.trim().is_empty());
    let email = email.filter(|value| !value.trim().is_empty());
    if username.is_none() && email.is_none() {
        bail!("provide --username (or --email for a legacy email-style account)");
    }
    let setup_code = match setup_code.filter(|code| !code.trim().is_empty()) {
        Some(code) => Some(code),
        None => bw_daemon::owner_setup_code(home).map_err(|error| anyhow!(error))?,
    };
    let (_, public_key) = device_key(home)?;
    let client = DaemonClient::new(&daemon)?;
    let mut body = json!({
        "display_name": display_name,
        "password": password,
        "device_name": device_name,
        "device_public_key": public_key
    });
    if let Some(code) = setup_code {
        body["setup_code"] = json!(code.trim());
    }
    if let Some(username) = username {
        body["username"] = json!(username);
    }
    if let Some(email) = email {
        body["email"] = json!(email);
    }
    let response = client
        .request(reqwest::Method::POST, "/v1/auth/setup", None, Some(body))
        .await?;
    let token = response
        .get("token")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("daemon did not return a CLI device token"))?
        .to_string();
    let credentials = Credentials {
        daemon_url: client.base.clone(),
        token,
        username: response
            .pointer("/account/username")
            .and_then(Value::as_str)
            .map(str::to_string),
        email: response
            .pointer("/account/email")
            .and_then(Value::as_str)
            .map(str::to_string),
        account_id: response
            .pointer("/account/id")
            .and_then(Value::as_str)
            .map(str::to_string),
        device_id: response
            .pointer("/device/id")
            .and_then(Value::as_str)
            .map(str::to_string),
        device_name,
        scope: response
            .pointer("/session/scope")
            .and_then(Value::as_str)
            .map(str::to_string),
    };
    let path = save_credentials(home, &credentials)?;
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "status": "ok",
                "daemon_url": client.base,
                "account": response.get("account").cloned().unwrap_or(Value::Null),
                "device": response.get("device").cloned().unwrap_or(Value::Null),
                "credentials_file": path.display().to_string()
            }))?
        );
    } else {
        println!(
            "Owner account created. Device '{}' is approved and credentials are saved to {}.",
            credentials.device_name,
            path.display()
        );
    }
    Ok(())
}

async fn run_register(
    home: &Path,
    json_output: bool,
    daemon: String,
    device_name: String,
    wait_seconds: u64,
) -> Result<()> {
    let (key, public_key) = device_key(home)?;
    let client = DaemonClient::new(&daemon)?;
    let request = client
        .request(
            reqwest::Method::POST,
            "/v1/auth/devices/request",
            None,
            Some(json!({"name": device_name, "public_key": public_key})),
        )
        .await?;
    let device_code = request
        .get("device_code")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("daemon did not return a device_code"))?
        .to_string();
    let user_code = request
        .get("user_code")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("daemon did not return a user_code"))?
        .to_string();
    let verification_uri = request
        .get("verification_uri")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if !json_output {
        println!("Device registration requested for '{device_name}'.");
        println!("Open: {verification_uri}");
        println!("Approve user code: {user_code}");
        println!("Waiting for approval in a signed-in browser...");
    }
    let deadline = Instant::now() + Duration::from_secs(wait_seconds.max(1));
    loop {
        let signature = sign_device_code(&key, &device_code);
        let response = client
            .request(
                reqwest::Method::POST,
                "/v1/auth/devices/token",
                None,
                Some(json!({"device_code": device_code, "signature": signature})),
            )
            .await?;
        match response.get("status").and_then(Value::as_str) {
            Some("approved") => {
                let token = response
                    .get("token")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("daemon did not return a device token"))?
                    .to_string();
                let credentials = Credentials {
                    daemon_url: client.base.clone(),
                    token,
                    username: response
                        .pointer("/account/username")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    email: response
                        .pointer("/account/email")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    account_id: response
                        .pointer("/account/id")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    device_id: response
                        .pointer("/device/id")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    device_name,
                    scope: response
                        .pointer("/session/scope")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                };
                let path = save_credentials(home, &credentials)?;
                if json_output {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "status": "approved",
                            "daemon_url": client.base,
                            "account": response.get("account").cloned().unwrap_or(Value::Null),
                            "device": response.get("device").cloned().unwrap_or(Value::Null),
                            "credentials_file": path.display().to_string()
                        }))?
                    );
                } else {
                    println!(
                        "Device '{}' approved. Credentials saved to {}.",
                        credentials.device_name,
                        path.display()
                    );
                }
                return Ok(());
            }
            Some("pending") => {}
            other => bail!("unexpected device token status: {other:?}"),
        }
        if Instant::now() >= deadline {
            bail!(
                "timed out waiting for approval of user code {user_code}; run `bw account register` again"
            );
        }
        tokio::time::sleep(Duration::from_millis(1500)).await;
    }
}

async fn run_status(home: &Path, json_output: bool, daemon: Option<String>) -> Result<()> {
    let credentials = require_credentials(home)?;
    let base = resolve_daemon(daemon, Some(&credentials));
    let client = DaemonClient::new(&base)?;
    let session = client
        .request(
            reqwest::Method::GET,
            "/v1/auth/session",
            Some(&credentials.token),
            None,
        )
        .await?;
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "status": "signed_in",
                "daemon_url": base,
                "credentials_file": credentials_path(home)?.display().to_string(),
                "session": session
            }))?
        );
    } else {
        let identity = session
            .pointer("/account/username")
            .and_then(Value::as_str)
            .or(credentials.username.as_deref())
            .or(credentials.email.as_deref())
            .unwrap_or("unknown");
        let device = session
            .pointer("/session/device_name")
            .and_then(Value::as_str)
            .unwrap_or(&credentials.device_name);
        let scope = session
            .pointer("/session/scope")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        println!("Signed in as {identity} on device '{device}' (scope {scope}) at {base}");
    }
    Ok(())
}

async fn run_logout(home: &Path, json_output: bool) -> Result<()> {
    let credentials = require_credentials(home)?;
    let client = DaemonClient::new(&credentials.daemon_url)?;
    client
        .request(
            reqwest::Method::POST,
            "/v1/auth/logout",
            Some(&credentials.token),
            Some(json!({})),
        )
        .await?;
    let path = credentials_path(home)?;
    let _ = fs::remove_file(&path);
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(
                &json!({"status": "signed_out", "removed": path.display().to_string()})
            )?
        );
    } else {
        println!("Signed out on this device; saved credentials removed.");
    }
    Ok(())
}

async fn run_create_account(
    home: &Path,
    json_output: bool,
    username: String,
    display_name: Option<String>,
    password: Option<String>,
    role: String,
) -> Result<()> {
    let password = password_from_arg(password)?;
    let credentials = require_credentials(home)?;
    let client = DaemonClient::new(&credentials.daemon_url)?;
    let mut body = json!({
        "username": username,
        "password": password,
        "role": role
    });
    if let Some(display_name) = display_name.filter(|value| !value.trim().is_empty()) {
        body["display_name"] = json!(display_name);
    }
    let account = client
        .request(
            reqwest::Method::POST,
            "/v1/auth/accounts",
            Some(&credentials.token),
            Some(body),
        )
        .await?;
    if json_output {
        println!("{}", serde_json::to_string_pretty(&account)?);
    } else {
        let username = account
            .get("username")
            .and_then(Value::as_str)
            .unwrap_or("—");
        let role = account.get("role").and_then(Value::as_str).unwrap_or("—");
        println!("Created local account '{username}' with role '{role}'.");
    }
    Ok(())
}

async fn run_list_accounts(home: &Path, json_output: bool) -> Result<()> {
    let credentials = require_credentials(home)?;
    let client = DaemonClient::new(&credentials.daemon_url)?;
    let accounts = client
        .request(
            reqwest::Method::GET,
            "/v1/auth/accounts",
            Some(&credentials.token),
            None,
        )
        .await?;
    if json_output {
        println!("{}", serde_json::to_string_pretty(&accounts)?);
    } else if let Some(items) = accounts.as_array() {
        if items.is_empty() {
            println!("No local accounts.");
        }
        for item in items {
            let username = item.get("username").and_then(Value::as_str).unwrap_or("—");
            let role = item.get("role").and_then(Value::as_str).unwrap_or("—");
            let status = item.get("status").and_then(Value::as_str).unwrap_or("—");
            println!("{username}  role={role}  status={status}");
        }
    } else {
        println!("{}", human_value(&accounts));
    }
    Ok(())
}

fn account_control_path(account: &str) -> Result<String> {
    let account = account.trim();
    if account.is_empty()
        || matches!(account, "." | "..")
        || account.len() > 128
        || !account
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    {
        bail!("expected an account ID or username, not a URL or path");
    }
    Ok(format!("/v1/auth/accounts/{account}"))
}

async fn run_account_control(
    home: &Path,
    json_output: bool,
    account: String,
    status: Option<&str>,
) -> Result<()> {
    let credentials = require_credentials(home)?;
    let client = DaemonClient::new(&credentials.daemon_url)?;
    let mut path = account_control_path(&account)?;
    let (method, body) = if let Some(status) = status {
        path.push_str("/status");
        (reqwest::Method::POST, Some(json!({"status":status})))
    } else {
        (reqwest::Method::DELETE, None)
    };
    let value = client
        .request(method, &path, Some(&credentials.token), body)
        .await?;
    if json_output {
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        println!("{}", human_value(&value));
    }
    Ok(())
}

async fn run_recovery_codes(
    home: &Path,
    json_output: bool,
    password: Option<String>,
) -> Result<()> {
    let credentials = require_credentials(home)?;
    let client = DaemonClient::new(&credentials.daemon_url)?;
    let response = client
        .request(
            reqwest::Method::POST,
            "/v1/auth/recovery-codes",
            Some(&credentials.token),
            Some(json!({"current_password":password_from_arg(password)?})),
        )
        .await?;
    if json_output {
        println!("{}", serde_json::to_string_pretty(&response)?);
    } else {
        println!("Save these recovery codes privately; they are displayed once. Previous codes are invalid.");
        for code in response["codes"]
            .as_array()
            .context("missing recovery codes")?
        {
            println!("{}", code.as_str().context("invalid recovery code")?);
        }
    }
    Ok(())
}

async fn run_recover(
    json_output: bool,
    daemon: String,
    username: String,
    recovery_code_file: PathBuf,
    password: Option<String>,
) -> Result<()> {
    let file = fs::File::open(&recovery_code_file).context("open recovery code file")?;
    let metadata = file.metadata().context("inspect recovery code file")?;
    if !metadata.is_file() || metadata.len() > 1024 {
        bail!("expected a small private recovery code file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            bail!("recovery code file must not be accessible to other users (chmod 600)");
        }
    }
    let mut code = String::new();
    std::io::Read::read_to_string(&mut std::io::Read::take(file, 1025), &mut code)
        .context("read recovery code")?;
    if code.len() > 1024 {
        bail!("recovery code file is too large");
    }
    let client = DaemonClient::new(&daemon)?;
    let response=client.request(reqwest::Method::POST,"/v1/auth/recover",None,
        Some(json!({"username":username,"recovery_code":code.trim(),"new_password":password_from_arg(password)?}))).await?;
    if json_output {
        println!("{}", serde_json::to_string_pretty(&response)?);
    } else {
        println!("Password recovered. All sessions, approvals and recovery codes invalidated; sign in and save new codes.");
    }
    Ok(())
}

async fn run_logout_all(home: &Path, json_output: bool) -> Result<()> {
    let credentials = require_credentials(home)?;
    let client = DaemonClient::new(&credentials.daemon_url)?;
    let value = client
        .request(
            reqwest::Method::POST,
            "/v1/auth/logout-all",
            Some(&credentials.token),
            Some(json!({})),
        )
        .await?;
    fs::remove_file(credentials_path(home)?)
        .context("sessions revoked but saved credentials could not be removed")?;
    if json_output {
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        println!("All account sessions and unexchanged approvals invalidated; sign in again.");
    }
    Ok(())
}

async fn run_devices(home: &Path, json_output: bool, action: DeviceCommands) -> Result<()> {
    let credentials = require_credentials(home)?;
    let client = DaemonClient::new(&credentials.daemon_url)?;
    let (method, path, body) = match action {
        DeviceCommands::RevokeOthers => (
            reqwest::Method::POST,
            "/v1/auth/devices/revoke-others".to_string(),
            Some(json!({})),
        ),
        DeviceCommands::List => (reqwest::Method::GET, "/v1/auth/devices".to_string(), None),
        DeviceCommands::Pending => (
            reqwest::Method::GET,
            "/v1/auth/devices/requests".to_string(),
            None,
        ),
        DeviceCommands::Approve { user_code } => (
            reqwest::Method::POST,
            "/v1/auth/devices/approve".to_string(),
            Some(json!({"user_code": user_code, "approve": true})),
        ),
        DeviceCommands::Deny { user_code } => (
            reqwest::Method::POST,
            "/v1/auth/devices/approve".to_string(),
            Some(json!({"user_code": user_code, "approve": false})),
        ),
        DeviceCommands::Rename { device_id, name } => (
            reqwest::Method::PATCH,
            format!("/v1/auth/devices/{device_id}"),
            Some(json!({"name": name})),
        ),
        DeviceCommands::Revoke { device_id } => (
            reqwest::Method::POST,
            format!("/v1/auth/devices/{device_id}/revoke"),
            Some(json!({})),
        ),
    };
    let value = client
        .request(method, &path, Some(&credentials.token), body)
        .await?;
    if json_output {
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else if let Some(items) = value.as_array() {
        if items.is_empty() {
            println!("No entries.");
        }
        for item in items {
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .or_else(|| item.get("user_code").and_then(Value::as_str))
                .unwrap_or("—");
            let status = item.get("status").and_then(Value::as_str).unwrap_or("—");
            let id = item.get("id").and_then(Value::as_str).unwrap_or("");
            if id.is_empty() {
                println!("{name}  status={status}");
            } else {
                println!("{id}  {name}  status={status}");
            }
        }
    } else {
        println!("{}", human_value(&value));
    }
    Ok(())
}

async fn run_remote(home: &Path, json_output: bool, action: RemoteCommands) -> Result<()> {
    let credentials = require_credentials(home)?;
    let client = DaemonClient::new(&credentials.daemon_url)?;
    let (method, path, body) = match action {
        RemoteCommands::List => (
            reqwest::Method::GET,
            "/v1/remote-access/routes".to_string(),
            None,
        ),
        RemoteCommands::Create {
            name,
            scope,
            instance,
            ttl_minutes,
        } => {
            let mut body = json!({
                "name": name,
                "service": "studio_api",
                "scope": scope
            });
            if let Some(instance) = instance.filter(|value| !value.trim().is_empty()) {
                body["instance"] = json!(instance);
            }
            if let Some(ttl) = ttl_minutes {
                body["ttl_minutes"] = json!(ttl);
            }
            (
                reqwest::Method::POST,
                "/v1/remote-access/routes".to_string(),
                Some(body),
            )
        }
        RemoteCommands::Stop { route_id } => (
            reqwest::Method::POST,
            format!("/v1/remote-access/routes/{route_id}/actions"),
            Some(json!({"action": "stop"})),
        ),
        RemoteCommands::Start { route_id } => (
            reqwest::Method::POST,
            format!("/v1/remote-access/routes/{route_id}/actions"),
            Some(json!({"action": "start"})),
        ),
        RemoteCommands::Revoke { route_id } => (
            reqwest::Method::POST,
            format!("/v1/remote-access/routes/{route_id}/actions"),
            Some(json!({"action": "revoke"})),
        ),
    };
    let value = client
        .request(method, &path, Some(&credentials.token), body)
        .await?;
    if json_output {
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else if let Some(items) = value.as_array() {
        if items.is_empty() {
            println!("No proxy routes.");
        }
        for item in items {
            let id = item.get("id").and_then(Value::as_str).unwrap_or("");
            let name = item.get("name").and_then(Value::as_str).unwrap_or("—");
            let status = item.get("status").and_then(Value::as_str).unwrap_or("—");
            let scope = item.get("scope").and_then(Value::as_str).unwrap_or("—");
            let url = item.get("url").and_then(Value::as_str).unwrap_or("");
            println!("{id}  {name}  status={status}  scope={scope}\n  {url}");
        }
    } else {
        let id = value.get("id").and_then(Value::as_str).unwrap_or("");
        let status = value.get("status").and_then(Value::as_str).unwrap_or("—");
        let url = value.get("url").and_then(Value::as_str).unwrap_or("");
        println!("{id}  status={status}\n  {url}");
    }
    Ok(())
}

pub async fn handle_account(home: &Path, json_output: bool, action: AccountCommands) -> Result<()> {
    match action {
        AccountCommands::SetupCode => run_setup_code(home, json_output).await,
        AccountCommands::Setup {
            daemon,
            username,
            email,
            display_name,
            password,
            setup_code,
            device_name,
        } => {
            run_setup(
                home,
                json_output,
                daemon,
                username,
                email,
                display_name,
                password,
                setup_code,
                device_name,
            )
            .await
        }
        AccountCommands::Register {
            daemon,
            device_name,
            wait_seconds,
        }
        | AccountCommands::Login {
            daemon,
            device_name,
            wait_seconds,
        } => run_register(home, json_output, daemon, device_name, wait_seconds).await,
        AccountCommands::Status { daemon } => run_status(home, json_output, daemon).await,
        AccountCommands::Logout => run_logout(home, json_output).await,
        AccountCommands::RecoveryCodes { password } => {
            run_recovery_codes(home, json_output, password).await
        }
        AccountCommands::Recover {
            daemon,
            username,
            recovery_code_file,
            password,
        } => run_recover(json_output, daemon, username, recovery_code_file, password).await,
        AccountCommands::LogoutAll => run_logout_all(home, json_output).await,
        AccountCommands::Enable { account } => {
            run_account_control(home, json_output, account, Some("active")).await
        }
        AccountCommands::Disable { account } => {
            run_account_control(home, json_output, account, Some("disabled")).await
        }
        AccountCommands::Delete { account } => {
            run_account_control(home, json_output, account, None).await
        }
        AccountCommands::Create {
            username,
            display_name,
            password,
            role,
        } => run_create_account(home, json_output, username, display_name, password, role).await,
        AccountCommands::List => run_list_accounts(home, json_output).await,
        AccountCommands::Devices { action } => run_devices(home, json_output, action).await,
        AccountCommands::Remote { action } => run_remote(home, json_output, action).await,
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;

    #[test]
    fn account_transport_requires_https_except_loopback() {
        for url in [
            "http://example.com",
            "http://127.0.0.1.example.com",
            "http://user:secret@localhost",
            "https://host/?token=secret",
            "https://host/#secret",
            "file:///tmp/daemon",
        ] {
            assert!(DaemonClient::new(url).is_err(), "{url}");
        }
        for url in [
            "http://127.0.0.1:7432",
            "http://[::1]:7432",
            "http://localhost:7432",
            "https://example.com/proxy/route",
        ] {
            assert!(DaemonClient::new(url).is_ok(), "{url}");
        }
    }

    #[test]
    fn account_control_rejects_path_and_query_injection() {
        for value in [
            "",
            ".",
            "..",
            "../owner",
            "a/b",
            "owner?status=active",
            "owner#fragment",
            "%2e%2e",
            "https://host",
        ] {
            assert!(account_control_path(value).is_err(), "{value}");
        }
        assert_eq!(
            account_control_path(" acct-123 ").unwrap(),
            "/v1/auth/accounts/acct-123"
        );
        assert_eq!(
            account_control_path("User.Name_1").unwrap(),
            "/v1/auth/accounts/User.Name_1"
        );
    }
}
