// SPDX-License-Identifier: Apache-2.0
//! Owner-only foreground gateway control; a stop succeeds only after session drainage.
use anyhow::{anyhow, Context, Result};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};

fn control_path(home: &Path, branch: &str) -> PathBuf {
    use std::hash::{Hash, Hasher};
    let mut hash = std::collections::hash_map::DefaultHasher::new();
    branch.hash(&mut hash);
    home.join("state")
        .join("gateway-control")
        .join(format!("{:016x}.json", hash.finish()))
}

#[cfg(unix)]
pub struct Control {
    listener: UnixListener,
    record: PathBuf,
    socket: PathBuf,
    token: String,
    branch: String,
}

#[cfg(unix)]
impl Control {
    pub fn bind(home: &Path, branch: &str) -> Result<Self> {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let record = control_path(home, branch);
        let dir = record
            .parent()
            .ok_or_else(|| anyhow!("missing control directory"))?;
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        let mut reservation = std::fs::OpenOptions::new().create_new(true).write(true).mode(0o600)
            .open(&record).context("gateway control already exists; inspect existing proxy before removing stale state")?;
        let socket = record.with_extension("sock");
        let listener = match UnixListener::bind(&socket) {
            Ok(listener) => listener,
            Err(error) => {
                let _ = std::fs::remove_file(&record);
                return Err(error.into());
            }
        };
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))?;
        let token = bw_gateway::TokenAuthority::generate_ephemeral()
            .issue_proxy_token(
                "foreground-control",
                bw_gateway::GatewayRole::Admin,
                None,
                None,
                86400,
            )?
            .token;
        let control = Self {
            listener,
            record,
            socket,
            token,
            branch: branch.into(),
        };
        reservation.write_all(
            serde_json::to_string(&serde_json::json!({
                "branch": branch, "socket": control.socket, "token": control.token,
                "pid": std::process::id()
            }))?
            .as_bytes(),
        )?;
        reservation.sync_all()?;
        Ok(control)
    }

    pub async fn wait(&self) -> Result<UnixStream> {
        loop {
            let (mut connection, _) = self.listener.accept().await?;
            let mut request = Vec::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                (&mut connection).take(4096).read_to_end(&mut request),
            )
            .await??;
            let value: serde_json::Value = match serde_json::from_slice(&request) {
                Ok(value) => value,
                Err(_) => continue,
            };
            if value["token"].as_str() == Some(&self.token)
                && value["branch"].as_str() == Some(&self.branch)
            {
                return Ok(connection);
            }
        }
    }
}

#[cfg(unix)]
impl Drop for Control {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.record);
        let _ = std::fs::remove_file(&self.socket);
    }
}

pub async fn stop(home: &Path, branch: &str) -> Result<()> {
    #[cfg(unix)]
    {
        let record = control_path(home, branch);
        if record.exists() {
            let value: serde_json::Value = serde_json::from_slice(&std::fs::read(&record)?)?;
            if value["branch"].as_str() != Some(branch) {
                return Err(anyhow!("gateway control identity mismatch"));
            }
            let socket = value["socket"]
                .as_str()
                .ok_or_else(|| anyhow!("missing control socket"))?;
            let mut connection = UnixStream::connect(socket)
                .await
                .context("proxy control endpoint unavailable; no stop was confirmed")?;
            connection
                .write_all(serde_json::to_string(&value)?.as_bytes())
                .await?;
            connection.shutdown().await?;
            let mut response = Vec::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(15),
                connection.take(4096).read_to_end(&mut response),
            )
            .await??;
            let reply: serde_json::Value = serde_json::from_slice(&response)?;
            if reply["stopped"].as_bool() == Some(true) {
                return Ok(());
            }
            return Err(anyhow!("proxy did not confirm a clean stop"));
        }
    }
    let base = std::env::var("BACKWRITE_DAEMON_URL").context(
        "no tracked foreground proxy; configure BACKWRITE_DAEMON_URL for daemon control",
    )?;
    let token = std::env::var("BACKWRITE_DAEMON_TOKEN").context("daemon bearer token required")?;
    let response = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()?
        .post(format!(
            "{}/v1/gateway/proxy/stop",
            base.trim_end_matches('/')
        ))
        .bearer_auth(token)
        .header("Content-Type", "application/json")
        .body(serde_json::json!({"branch":branch}).to_string())
        .send()
        .await?
        .error_for_status()?;
    let reply: serde_json::Value = serde_json::from_str(&response.text().await?)?;
    if reply["stopped"].as_bool() != Some(true) {
        return Err(anyhow!("daemon has no running proxy for this branch"));
    }
    Ok(())
}
