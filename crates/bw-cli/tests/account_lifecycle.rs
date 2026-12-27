// SPDX-License-Identifier: Apache-2.0
//! Exercise the shipped CLI and a real CLI-started daemon with a disposable home.
use serde_json::{json, Value};
use std::{
    path::Path,
    process::{Child, Command, Output, Stdio},
    time::Duration,
};

struct Daemon(Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
async fn run(home: &Path, args: &[&str], password: &str) -> Output {
    let home = home.to_path_buf();
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let password = password.to_string();
    tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_bw"))
            .env("BACKWRITE_HOME", home)
            .env("BACKWRITE_ACCOUNT_PASSWORD", password)
            .env_remove("BACKWRITE_DAEMON_TOKEN")
            .arg("--json")
            .args(args)
            .output()
            .expect("run CLI")
    })
    .await
    .unwrap()
}
fn success(out: Output) -> Value {
    assert!(
        out.status.success(),
        "CLI failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("CLI JSON result")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shipped_cli_manages_access_and_recovers_without_token_copying() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let _daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_bw"))
            .env("BACKWRITE_HOME", home)
            .env_remove("BACKWRITE_DAEMON_TOKEN")
            .args(["daemon", "start", "--port", &port.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();
    let mut ready = false;
    for _ in 0..100 {
        if client
            .get(format!("{base}/v1/auth/status"))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "real CLI daemon did not become ready");
    let pass = "cli-lifecycle-password";
    success(
        run(
            home,
            &["account", "setup", "--daemon", &base, "--username", "owner"],
            pass,
        )
        .await,
    );
    success(run(home, &["account", "create", "--username", "member"], pass).await);
    assert_eq!(
        success(run(home, &["account", "disable", "member"], pass).await)["status"],
        "disabled"
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/auth/login"))
            .header("content-type", "application/json")
            .body(json!({"username":"member","password":pass}).to_string())
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
    assert_eq!(
        success(run(home, &["account", "enable", "member"], pass).await)["status"],
        "active"
    );
    assert!(client
        .post(format!("{base}/v1/auth/login"))
        .header("content-type", "application/json")
        .body(json!({"username":"member","password":pass}).to_string())
        .send()
        .await
        .unwrap()
        .status()
        .is_success());
    success(run(home, &["account", "delete", "member"], pass).await);
    let browser = client
        .post(format!("{base}/v1/auth/login"))
        .header("content-type", "application/json")
        .body(json!({"username":"owner","password":pass}).to_string())
        .send()
        .await
        .unwrap();
    let cookie = browser
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|h| h.to_str().ok())
        .find(|h| h.starts_with("bw_session="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let bulk = success(run(home, &["account", "devices", "revoke-others"], pass).await);
    assert!(bulk["revoked_devices"].as_u64().unwrap() >= 1);
    assert_eq!(
        client
            .get(format!("{base}/v1/auth/session"))
            .header("cookie", &cookie)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
    success(run(home, &["account", "status"], pass).await);
    // A failed network logout must not claim server revocation or erase retry credentials.
    let offline = home.join("offline");
    std::fs::create_dir_all(offline.join("state")).unwrap();
    let mut creds: Value =
        serde_json::from_slice(&std::fs::read(home.join("state/credentials.json")).unwrap())
            .unwrap();
    creds["daemon_url"] = json!("http://127.0.0.1:0");
    let offline_credentials = offline.join("state/credentials.json");
    std::fs::write(&offline_credentials, serde_json::to_vec(&creds).unwrap()).unwrap();
    assert!(!run(&offline, &["account", "logout"], pass)
        .await
        .status
        .success());
    assert!(offline_credentials.exists());
    let codes = success(run(home, &["account", "recovery-codes"], pass).await);
    assert_eq!(codes["codes"].as_array().unwrap().len(), 8);
    let code_file = home.join("recovery-code");
    std::fs::write(&code_file, codes["codes"][0].as_str().unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&code_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    success(run(home, &["account", "logout-all"], pass).await);
    assert!(!home.join("state/credentials.json").exists());
    let new_pass = "cli-new-recovery-password";
    success(
        run(
            home,
            &[
                "account",
                "recover",
                "--daemon",
                &base,
                "--username",
                "owner",
                "--recovery-code-file",
                code_file.to_str().unwrap(),
            ],
            new_pass,
        )
        .await,
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/auth/login"))
            .header("content-type", "application/json")
            .body(json!({"username":"owner","password":pass}).to_string())
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
    assert!(client
        .post(format!("{base}/v1/auth/login"))
        .header("content-type", "application/json")
        .body(json!({"username":"owner","password":new_pass}).to_string())
        .send()
        .await
        .unwrap()
        .status()
        .is_success());
    let replay = run(
        home,
        &[
            "account",
            "recover",
            "--daemon",
            &base,
            "--username",
            "owner",
            "--recovery-code-file",
            code_file.to_str().unwrap(),
        ],
        "another-password-test",
    )
    .await;
    assert!(!replay.status.success());
    assert!(!String::from_utf8_lossy(&replay.stderr).contains(codes["codes"][0].as_str().unwrap()));
}
