// SPDX-License-Identifier: Apache-2.0

//! MySQL and MariaDB client/server proxy.
//!
//! The authentication handshake is relayed unchanged. `COM_QUERY` is
//! classified before forwarding; blocked statements get error 1142. Text and
//! binary result rows are masked by column name.
//!
//! A branch switch opens a new authenticated session. Session `SET`
//! statements and the current database are replayed on the branch. An open
//! transaction, `autocommit=0`, temporary tables or prepared statements cannot
//! move, so the switch is refused with a clear error instead of losing state.
//! Prepared statements are guarded from their SQL text at prepare time and
//! may execute on the session's current backend. A prepared statement that
//! needs a branch switches before it is prepared; an open prepared statement
//! blocks a later branch switch until it is closed.

use crate::{connect, MysqlBranchAuth, WireConfig};
use bw_ast::{Policy, Verdict};
use rsa::pkcs8::DecodePublicKey;
use rsa::{Oaep, RsaPublicKey};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const COM_QUERY: u8 = 0x03;
const COM_STMT_PREPARE: u8 = 0x16;
const COM_STMT_EXECUTE: u8 = 0x17;
const COM_STMT_SEND_LONG_DATA: u8 = 0x18;
const COM_STMT_CLOSE: u8 = 0x19;
const COM_STMT_RESET: u8 = 0x1a;
const CLIENT_COMPRESS: u32 = 0x0000_0020;
const CLIENT_SSL: u32 = 0x0000_0800;
const CLIENT_MULTI_STATEMENTS: u32 = 0x0001_0000;
const CLIENT_MULTI_RESULTS: u32 = 0x0002_0000;
const CLIENT_PS_MULTI_RESULTS: u32 = 0x0004_0000;
const CLIENT_DEPRECATE_EOF: u32 = 0x0100_0000;
const CLIENT_OPTIONAL_RESULTSET_METADATA: u32 = 0x0200_0000;
const CLIENT_ZSTD_COMPRESSION: u32 = 0x0400_0000;
const CLIENT_QUERY_ATTRIBUTES: u32 = 0x0800_0000;

/// Serves one MySQL connection.
///
/// # Errors
/// Returns an error when the backend closes or a packet is malformed.
pub async fn handle(mut client: TcpStream, config: Arc<WireConfig>) -> anyhow::Result<()> {
    let mut backend = connect(config.backend).await?;
    let (connected, initial_db, mut deprecate_eof) = handshake(&mut client, &mut backend).await?;
    if !connected {
        return Ok(());
    }
    let mut state = SessionState::new(initial_db);
    let real_masker = config.masker();
    let mut masker = if config.mask.masked_branches_only {
        bw_mask::Masker::default()
    } else {
        real_masker.clone()
    };
    let mut on_branch = false;
    loop {
        let (seq, packet) = match read_packet(&mut client).await {
            Ok(Some(packet)) => packet,
            Ok(None) | Err(_) => return Ok(()),
        };
        match packet.first().copied() {
            Some(COM_QUERY) => {}
            Some(COM_STMT_PREPARE) => {
                let sql = String::from_utf8_lossy(&packet[1..]).to_string();
                let verdict = Policy::check(&sql)?;
                if !authorize_branch(
                    &mut client,
                    &mut backend,
                    &config,
                    &state,
                    &verdict,
                    &mut on_branch,
                    &mut deprecate_eof,
                    &mut masker,
                    &real_masker,
                    seq,
                )
                .await?
                {
                    continue;
                }
                write_packet(&mut backend, seq, &packet).await?;
                if let Some(stmt_id) =
                    relay_prepare_response(&mut backend, &mut client, &masker, deprecate_eof)
                        .await?
                {
                    state.add_prepared(stmt_id, sql);
                }
                continue;
            }
            Some(COM_STMT_EXECUTE) => {
                let Some(stmt_id) = statement_id(&packet) else {
                    send_error(
                        &mut client,
                        seq,
                        "malformed prepared statement execute packet",
                    )
                    .await?;
                    continue;
                };
                let Some(sql) = state.prepared_sql(stmt_id) else {
                    send_error(
                        &mut client,
                        seq,
                        "backwrite does not know this prepared statement; prepare it again",
                    )
                    .await?;
                    continue;
                };
                let verdict = Policy::check(&sql)?;
                if verdict.route_to_branch {
                    if config.branch_backend.is_some() {
                        if !on_branch {
                            send_error(
                                &mut client,
                                seq,
                                "backwrite cannot move a prepared statement to the branch; close it and prepare it again",
                            )
                            .await?;
                            continue;
                        }
                    } else {
                        send_error(
                            &mut client,
                            seq,
                            &format!("backwrite blocked this statement: {}", verdict.rule),
                        )
                        .await?;
                        continue;
                    }
                } else if !verdict.allowed {
                    send_error(
                        &mut client,
                        seq,
                        &format!("backwrite blocked this statement: {}", verdict.rule),
                    )
                    .await?;
                    continue;
                }
                state.observe(&sql);
                write_packet(&mut backend, seq, &packet).await?;
                relay_query_response(&mut backend, &mut client, &masker, true, deprecate_eof)
                    .await?;
                continue;
            }
            Some(COM_STMT_CLOSE) => {
                if let Some(stmt_id) = statement_id(&packet) {
                    state.remove_prepared(stmt_id);
                }
                write_packet(&mut backend, seq, &packet).await?;
                continue;
            }
            Some(COM_STMT_RESET) => {
                write_packet(&mut backend, seq, &packet).await?;
                relay_until_ready(&mut backend, &mut client).await?;
                continue;
            }
            Some(COM_STMT_SEND_LONG_DATA) => {
                write_packet(&mut backend, seq, &packet).await?;
                continue;
            }
            _ => {
                write_packet(&mut backend, seq, &packet).await?;
                relay_until_ready(&mut backend, &mut client).await?;
                continue;
            }
        }
        let sql = String::from_utf8_lossy(&packet[1..]).to_string();
        state.observe(&sql);
        let verdict = Policy::check(&sql)?;
        if !authorize_branch(
            &mut client,
            &mut backend,
            &config,
            &state,
            &verdict,
            &mut on_branch,
            &mut deprecate_eof,
            &mut masker,
            &real_masker,
            seq,
        )
        .await?
        {
            continue;
        }
        write_packet(&mut backend, seq, &packet).await?;
        relay_query_response(&mut backend, &mut client, &masker, false, deprecate_eof).await?;
    }
}

#[allow(clippy::too_many_arguments)]
async fn authorize_branch(
    client: &mut TcpStream,
    backend: &mut TcpStream,
    config: &WireConfig,
    state: &SessionState,
    verdict: &Verdict,
    on_branch: &mut bool,
    deprecate_eof: &mut bool,
    masker: &mut bw_mask::Masker,
    real_masker: &bw_mask::Masker,
    seq: u8,
) -> anyhow::Result<bool> {
    if verdict.route_to_branch {
        let Some(branch) = config.branch_backend else {
            send_error(
                client,
                seq,
                &format!("backwrite blocked this statement: {}", verdict.rule),
            )
            .await?;
            return Ok(false);
        };
        if *on_branch {
            return Ok(true);
        }
        if let Some(reason) = state.blocker() {
            send_error(
                client,
                seq,
                &format!("backwrite cannot switch to the branch: {reason}"),
            )
            .await?;
            return Ok(false);
        }
        match switch_to_branch(branch, config.branch_auth.as_ref(), *deprecate_eof).await {
            Ok((mut fresh, branch_deprecate)) => {
                if let Err(error) = state.replay(&mut fresh).await {
                    send_error(
                        client,
                        seq,
                        &format!("backwrite cannot copy session state to the branch: {error}"),
                    )
                    .await?;
                    return Ok(false);
                }
                *backend = fresh;
                *deprecate_eof = branch_deprecate;
                *masker = real_masker.clone();
                *on_branch = true;
                Ok(true)
            }
            Err(error) => {
                send_error(
                    client,
                    seq,
                    &format!("backwrite cannot switch to the branch: {error}"),
                )
                .await?;
                Ok(false)
            }
        }
    } else if !verdict.allowed {
        send_error(
            client,
            seq,
            &format!("backwrite blocked this statement: {}", verdict.rule),
        )
        .await?;
        Ok(false)
    } else {
        Ok(true)
    }
}

/// Opens and authenticates a fresh connection to the branch backend.
///
/// MySQL scrambles the login with the server seed, so the client's response
/// cannot be replayed to another server. The proxy logs in with its own branch
/// credentials instead. `mysql_native_password` and `caching_sha2_password`
/// are supported, including fast auth and the RSA public-key exchange used by
/// a fresh caching_sha2 account. TLS-only policies are rejected with a clear
/// error.
async fn switch_to_branch(
    branch: std::net::SocketAddr,
    auth: Option<&MysqlBranchAuth>,
    deprecate_eof: bool,
) -> anyhow::Result<(TcpStream, bool)> {
    let auth = auth.ok_or_else(|| {
        anyhow::anyhow!(
            "branch credentials are not configured (--branch-user and --branch-password-env/--branch-password-file)"
        )
    })?;
    if auth.user.is_empty() {
        anyhow::bail!("branch user is empty");
    }
    let mut stream = connect(branch).await?;
    let (_, greeting) = read_packet(&mut stream)
        .await?
        .ok_or_else(|| anyhow::anyhow!("branch closed during greeting"))?;
    let branch_capabilities = greeting_capabilities(&greeting).unwrap_or(0);
    let use_deprecate_eof = deprecate_eof && branch_capabilities & CLIENT_DEPRECATE_EOF != 0;
    let (mut seed, mut plugin) = greeting_seed_and_plugin(&greeting)?;
    let mut capabilities: u32 =
        0x0000_0001 | 0x0000_0004 | 0x0000_0200 | 0x0000_2000 | 0x0000_8000 | 0x0008_0000;
    if use_deprecate_eof {
        capabilities |= CLIENT_DEPRECATE_EOF;
    }
    if auth.database.is_some() {
        capabilities |= 0x0000_0008;
    }
    let mut response = Vec::new();
    response.extend_from_slice(&capabilities.to_le_bytes());
    response.extend_from_slice(&(16u32 * 1024 * 1024).to_le_bytes());
    response.push(45);
    response.extend_from_slice(&[0u8; 23]);
    response.extend_from_slice(auth.user.as_bytes());
    response.push(0);
    let scramble = scramble_for(&plugin, &auth.password, &seed)?;
    response.push(scramble.len() as u8);
    response.extend_from_slice(&scramble);
    if let Some(database) = &auth.database {
        response.extend_from_slice(database.as_bytes());
        response.push(0);
    }
    response.extend_from_slice(plugin.as_bytes());
    response.push(0);
    write_packet(&mut stream, 1, &response).await?;
    let mut awaiting_key = false;
    loop {
        let (seq, packet) = read_packet(&mut stream)
            .await?
            .ok_or_else(|| anyhow::anyhow!("branch closed during login"))?;
        match packet.first().copied() {
            Some(0x00) => return Ok((stream, use_deprecate_eof)),
            Some(0xff) => {
                let message = packet.get(3..).unwrap_or(&packet);
                anyhow::bail!("branch login failed: {}", String::from_utf8_lossy(message));
            }
            Some(0xfe) => {
                let rest = &packet[1..];
                let name_end = rest
                    .iter()
                    .position(|b| *b == 0)
                    .ok_or_else(|| anyhow::anyhow!("bad auth switch packet"))?;
                plugin = String::from_utf8_lossy(&rest[..name_end]).to_string();
                let mut new_seed = rest[name_end + 1..].to_vec();
                while new_seed.last() == Some(&0) {
                    new_seed.pop();
                }
                let reply = scramble_for(&plugin, &auth.password, &new_seed)?;
                seed = new_seed;
                write_packet(&mut stream, seq.wrapping_add(1), &reply).await?;
            }
            Some(0x01) => {
                let code = packet.get(1).copied().unwrap_or(0);
                if code == 0x03 {
                    // Fast authentication succeeded; the OK packet follows.
                    continue;
                }
                if code == 0x04 {
                    if auth.password.is_empty() {
                        anyhow::bail!("branch asked for full auth but the password is empty");
                    }
                    write_packet(&mut stream, seq.wrapping_add(1), &[0x02]).await?;
                    awaiting_key = true;
                    continue;
                }
                if awaiting_key {
                    let pem = String::from_utf8_lossy(&packet[1..]).to_string();
                    let encrypted = encrypt_password(&pem, &auth.password, &seed)?;
                    write_packet(&mut stream, seq.wrapping_add(1), &encrypted).await?;
                    awaiting_key = false;
                    continue;
                }
                anyhow::bail!("unexpected branch authentication data");
            }
            _ => anyhow::bail!("unexpected branch login packet"),
        }
    }
}

fn greeting_seed_and_plugin(greeting: &[u8]) -> anyhow::Result<(Vec<u8>, String)> {
    if greeting.first() != Some(&10) {
        anyhow::bail!("unsupported branch protocol version");
    }
    let mut offset = 1;
    let version_end = greeting[offset..]
        .iter()
        .position(|b| *b == 0)
        .ok_or_else(|| anyhow::anyhow!("bad greeting"))?
        + offset;
    offset = version_end + 1 + 4;
    let first = greeting
        .get(offset..offset + 8)
        .ok_or_else(|| anyhow::anyhow!("short greeting seed"))?;
    offset += 8 + 1;
    offset += 2;
    offset += 1;
    offset += 2;
    offset += 2;
    let auth_len = *greeting.get(offset).unwrap_or(&0) as usize;
    offset += 1 + 10;
    let second_len = auth_len
        .saturating_sub(8)
        .max(13)
        .min(greeting.len().saturating_sub(offset));
    let second = greeting
        .get(offset..offset + second_len)
        .ok_or_else(|| anyhow::anyhow!("short greeting seed part two"))?;
    let mut seed = first.to_vec();
    seed.extend_from_slice(second);
    while seed.last() == Some(&0) {
        seed.pop();
    }
    offset += second_len;
    let plugin = greeting
        .get(offset..)
        .and_then(|rest| rest.iter().position(|b| *b == 0).map(|end| &rest[..end]))
        .map(|name| String::from_utf8_lossy(name).to_string())
        .unwrap_or_default();
    if seed.len() < 8 {
        anyhow::bail!("short branch seed");
    }
    Ok((seed, plugin))
}

fn scramble_for(plugin: &str, password: &str, seed: &[u8]) -> anyhow::Result<Vec<u8>> {
    match plugin {
        "mysql_native_password" => Ok(native_scramble(password, seed)),
        "caching_sha2_password" => Ok(sha2_scramble(password, seed)),
        other => anyhow::bail!(
            "branch backend uses {other}; supported plugins are mysql_native_password and caching_sha2_password"
        ),
    }
}

fn sha2_scramble(password: &str, seed: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let hash1 = Sha256::digest(password.as_bytes());
    let hash2 = Sha256::digest(hash1);
    let mut hasher = Sha256::new();
    hasher.update(hash2);
    hasher.update(seed);
    let hash3 = hasher.finalize();
    hash1
        .iter()
        .zip(hash3.iter())
        .map(|(left, right)| left ^ right)
        .collect()
}

fn encrypt_password(pem: &str, password: &str, seed: &[u8]) -> anyhow::Result<Vec<u8>> {
    let key = RsaPublicKey::from_public_key_pem(pem.trim())
        .map_err(|e| anyhow::anyhow!("branch public key: {e}"))?;
    let mut plain = password.as_bytes().to_vec();
    plain.push(0);
    if !seed.is_empty() {
        for (index, byte) in plain.iter_mut().enumerate() {
            *byte ^= seed[index % seed.len()];
        }
    }
    let mut rng = rand::thread_rng();
    key.encrypt(&mut rng, Oaep::new::<Sha1>(), &plain)
        .map_err(|e| anyhow::anyhow!("branch password encryption: {e}"))
}

fn native_scramble(password: &str, seed: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let stage1 = Sha1::digest(password.as_bytes());
    let stage2 = Sha1::digest(stage1);
    let mut hasher = Sha1::new();
    hasher.update(seed);
    hasher.update(stage2);
    let stage3 = hasher.finalize();
    stage1
        .iter()
        .zip(stage3.iter())
        .map(|(left, right)| left ^ right)
        .collect()
}

async fn handshake(
    client: &mut TcpStream,
    backend: &mut TcpStream,
) -> anyhow::Result<(bool, Option<String>, bool)> {
    let (seq, mut greeting) = match read_packet(backend).await? {
        Some(packet) => packet,
        None => return Ok((false, None, false)),
    };
    strip_unsupported_capabilities(&mut greeting)?;
    let server_capabilities = greeting_capabilities(&greeting)?;
    write_packet(client, seq, &greeting).await?;
    let (seq, mut response) = match read_packet(client).await? {
        Some(packet) => packet,
        None => return Ok((false, None, false)),
    };
    let client_capabilities = response
        .get(..4)
        .map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        .unwrap_or(0);
    if client_capabilities & (CLIENT_SSL | CLIENT_COMPRESS | CLIENT_ZSTD_COMPRESSION) != 0 {
        write_packet(
            client,
            seq.wrapping_add(1),
            &error_packet("wire proxy does not support TLS or compression; reconnect without SSL"),
        )
        .await?;
        return Ok((false, None, false));
    }
    let client_capabilities = client_capabilities
        & !(CLIENT_QUERY_ATTRIBUTES
            | CLIENT_OPTIONAL_RESULTSET_METADATA
            | CLIENT_MULTI_STATEMENTS
            | CLIENT_MULTI_RESULTS
            | CLIENT_PS_MULTI_RESULTS);
    if response.len() >= 4 {
        response[..4].copy_from_slice(&client_capabilities.to_le_bytes());
    }
    let deprecate_eof = server_capabilities & client_capabilities & CLIENT_DEPRECATE_EOF != 0;
    let database = client_database(&response);
    write_packet(backend, seq, &response).await?;
    loop {
        let (seq, packet) = match read_packet(backend).await? {
            Some(packet) => packet,
            None => return Ok((false, None, false)),
        };
        write_packet(client, seq, &packet).await?;
        match packet.first().copied() {
            Some(0x00) => return Ok((true, database, deprecate_eof)),
            Some(0xff) => return Ok((false, database, deprecate_eof)),
            Some(0xfe) => {
                let Some((seq, reply)) = read_packet(client).await? else {
                    return Ok((false, database, deprecate_eof));
                };
                write_packet(backend, seq, &reply).await?;
            }
            Some(0x01) if packet.get(1) != Some(&0x03) => {
                let Some((seq, reply)) = read_packet(client).await? else {
                    return Ok((false, database, deprecate_eof));
                };
                write_packet(backend, seq, &reply).await?;
            }
            _ => {}
        }
    }
}

fn greeting_capabilities(greeting: &[u8]) -> anyhow::Result<u32> {
    if greeting.first() != Some(&10) {
        anyhow::bail!("unsupported server protocol version");
    }
    let mut offset = 1;
    let version_end = greeting[offset..]
        .iter()
        .position(|b| *b == 0)
        .ok_or_else(|| anyhow::anyhow!("bad greeting"))?
        + offset;
    offset = version_end + 1 + 4 + 8 + 1;
    let lower = greeting
        .get(offset..offset + 2)
        .ok_or_else(|| anyhow::anyhow!("short greeting capabilities"))?;
    let lower = u16::from_le_bytes([lower[0], lower[1]]);
    let upper = greeting
        .get(offset + 5..offset + 7)
        .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
        .unwrap_or(0);
    Ok(u32::from(lower) | (u32::from(upper) << 16))
}

fn strip_unsupported_capabilities(greeting: &mut [u8]) -> anyhow::Result<()> {
    if greeting.first() != Some(&10) {
        anyhow::bail!("unsupported server protocol version");
    }
    let mut offset = 1;
    let version_end = greeting[offset..]
        .iter()
        .position(|b| *b == 0)
        .ok_or_else(|| anyhow::anyhow!("bad greeting"))?
        + offset;
    offset = version_end + 1 + 4 + 8 + 1;
    let lower = greeting
        .get_mut(offset..offset + 2)
        .ok_or_else(|| anyhow::anyhow!("short greeting capabilities"))?;
    let mut lower_value = u16::from_le_bytes([lower[0], lower[1]]);
    lower_value &= !(CLIENT_SSL as u16 | CLIENT_COMPRESS as u16);
    lower.copy_from_slice(&lower_value.to_le_bytes());
    if let Some(upper) = greeting.get_mut(offset + 5..offset + 7) {
        let mut upper_value = u16::from_le_bytes([upper[0], upper[1]]);
        let unsupported_upper = ((CLIENT_ZSTD_COMPRESSION
            | CLIENT_OPTIONAL_RESULTSET_METADATA
            | CLIENT_QUERY_ATTRIBUTES
            | CLIENT_MULTI_STATEMENTS
            | CLIENT_MULTI_RESULTS
            | CLIENT_PS_MULTI_RESULTS)
            >> 16) as u16;
        upper_value &= !unsupported_upper;
        upper.copy_from_slice(&upper_value.to_le_bytes());
    }
    Ok(())
}

fn client_database(response: &[u8]) -> Option<String> {
    if response.len() < 32 {
        return None;
    }
    let capabilities = u32::from_le_bytes([response[0], response[1], response[2], response[3]]);
    if capabilities & 0x0000_0008 == 0 {
        return None;
    }
    let mut offset = 4 + 4 + 1 + 23;
    let user_end = response[offset..].iter().position(|b| *b == 0)? + offset;
    offset = user_end + 1;
    if capabilities & 0x0020_0000 != 0 {
        let (len, next) = lenenc_int(response, offset)?;
        offset = next + len as usize;
    } else if capabilities & 0x0000_8000 != 0 {
        let len = *response.get(offset)? as usize;
        offset += 1 + len;
    } else {
        let end = response[offset..].iter().position(|b| *b == 0)? + offset;
        offset = end + 1;
    }
    let end = response.get(offset..)?.iter().position(|b| *b == 0)? + offset;
    let database = String::from_utf8_lossy(&response[offset..end]).to_string();
    if database.is_empty() {
        None
    } else {
        Some(database)
    }
}

/// Session state that can be replayed on a branch, and state that cannot.
struct SessionState {
    sets: Vec<String>,
    temp_tables: BTreeSet<String>,
    prepared: BTreeMap<u32, String>,
    in_transaction: bool,
    autocommit_off: bool,
    database: Option<String>,
}

impl SessionState {
    fn new(database: Option<String>) -> Self {
        Self {
            sets: Vec::new(),
            temp_tables: BTreeSet::new(),
            prepared: BTreeMap::new(),
            in_transaction: false,
            autocommit_off: false,
            database,
        }
    }

    fn add_prepared(&mut self, stmt_id: u32, sql: String) {
        self.prepared.insert(stmt_id, sql);
    }

    fn remove_prepared(&mut self, stmt_id: u32) {
        self.prepared.remove(&stmt_id);
    }

    fn prepared_sql(&self, stmt_id: u32) -> Option<String> {
        self.prepared.get(&stmt_id).cloned()
    }

    fn observe(&mut self, sql: &str) {
        let trimmed = sql.trim();
        let upper = trimmed.to_ascii_uppercase();
        if upper == "BEGIN" || upper.starts_with("BEGIN ") || upper.starts_with("START TRANSACTION")
        {
            self.in_transaction = true;
            return;
        }
        if upper == "COMMIT" || upper.starts_with("COMMIT ") || upper == "ROLLBACK" {
            self.in_transaction = false;
            return;
        }
        if let Some(rest) = upper.strip_prefix("USE ") {
            let name = rest.trim().trim_matches('`').trim_matches(';').to_string();
            if !name.is_empty() {
                self.database = Some(name);
            }
            return;
        }
        if upper.starts_with("CREATE TEMPORARY TABLE") {
            if let Some(name) = temporary_table_name(trimmed) {
                self.temp_tables.insert(name);
            }
            return;
        }
        if upper.starts_with("DROP TEMPORARY TABLE") {
            let rest = upper
                .find("TABLE")
                .map(|at| &trimmed[at + 5..])
                .unwrap_or("");
            for name in rest.split(',') {
                let name = name
                    .trim()
                    .trim_start_matches("IF EXISTS")
                    .trim()
                    .trim_matches('`')
                    .trim_end_matches(';');
                if !name.is_empty() {
                    self.temp_tables.remove(name);
                }
            }
            return;
        }
        if upper.starts_with("SET ") {
            if upper.starts_with("SET GLOBAL")
                || upper.starts_with("SET PERSIST")
                || upper.starts_with("SET @@GLOBAL")
                || upper.starts_with("SET @@PERSIST")
            {
                return;
            }
            if upper.contains("AUTOCOMMIT") {
                let off = upper.contains("=0")
                    || upper.contains("= 0")
                    || upper.contains("=OFF")
                    || upper.contains("= OFF");
                let on = upper.contains("=1")
                    || upper.contains("= 1")
                    || upper.contains("=ON")
                    || upper.contains("= ON");
                if off {
                    self.autocommit_off = true;
                } else if on {
                    self.autocommit_off = false;
                }
            }
            self.sets.push(trimmed.trim_end_matches(';').to_string());
        }
    }

    fn blocker(&self) -> Option<String> {
        if self.in_transaction {
            return Some(
                "the session has an open transaction; COMMIT or ROLLBACK before a branch statement"
                    .into(),
            );
        }
        if self.autocommit_off {
            return Some(
                "the session runs with autocommit=0; set autocommit=1 before a branch statement"
                    .into(),
            );
        }
        if !self.temp_tables.is_empty() {
            return Some(format!(
                "temporary tables cannot move to the branch: {}; drop them first",
                self.temp_tables
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !self.prepared.is_empty() {
            return Some(format!(
                "prepared statements cannot move to the branch: {}; close them first",
                self.prepared
                    .keys()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        None
    }

    async fn replay(&self, stream: &mut TcpStream) -> anyhow::Result<()> {
        if let Some(database) = &self.database {
            let mut packet = vec![0x02];
            packet.extend_from_slice(database.as_bytes());
            run_ok(stream, &packet).await?;
        }
        for statement in &self.sets {
            let mut packet = vec![COM_QUERY];
            packet.extend_from_slice(statement.as_bytes());
            run_ok(stream, &packet).await?;
        }
        Ok(())
    }
}

async fn run_ok(stream: &mut TcpStream, packet: &[u8]) -> anyhow::Result<()> {
    write_packet(stream, 0, packet).await?;
    let (_, reply) = read_packet(stream)
        .await?
        .ok_or_else(|| anyhow::anyhow!("branch closed while replaying session state"))?;
    match reply.first().copied() {
        Some(0x00) => Ok(()),
        Some(0xff) => {
            let message = reply.get(3..).unwrap_or(&reply);
            anyhow::bail!(
                "branch rejected session state: {}",
                String::from_utf8_lossy(message)
            )
        }
        _ => anyhow::bail!("unexpected branch reply while replaying session state"),
    }
}

fn temporary_table_name(sql: &str) -> Option<String> {
    let upper = sql.to_ascii_uppercase();
    let at = upper.find("TABLE")?;
    let rest = sql[at + 5..].trim_start();
    let rest = if rest.to_ascii_uppercase().starts_with("IF NOT EXISTS") {
        rest[13..].trim_start()
    } else {
        rest
    };
    let name = rest
        .split(|c: char| c.is_whitespace() || c == '(')
        .next()?
        .trim_matches('`');
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

async fn relay_until_ready(backend: &mut TcpStream, client: &mut TcpStream) -> anyhow::Result<()> {
    loop {
        let (seq, packet) = match read_packet(backend).await? {
            Some(packet) => packet,
            None => return Ok(()),
        };
        write_packet(client, seq, &packet).await?;
        if matches!(packet.first(), Some(0x00) | Some(0xff) | Some(0xfe)) {
            return Ok(());
        }
    }
}

async fn relay_prepare_response(
    backend: &mut TcpStream,
    client: &mut TcpStream,
    masker: &bw_mask::Masker,
    deprecate_eof: bool,
) -> anyhow::Result<Option<u32>> {
    let (seq, first) = match read_packet(backend).await? {
        Some(packet) => packet,
        None => return Ok(None),
    };
    let statement_id = if first.first() == Some(&0x00) && first.len() >= 9 {
        Some(u32::from_le_bytes([first[1], first[2], first[3], first[4]]))
    } else {
        None
    };
    let num_columns = if first.len() >= 7 {
        u16::from_le_bytes([first[5], first[6]]) as usize
    } else {
        0
    };
    let num_params = if first.len() >= 9 {
        u16::from_le_bytes([first[7], first[8]]) as usize
    } else {
        0
    };
    write_packet(client, seq, &first).await?;
    if statement_id.is_none() {
        return Ok(None);
    }
    for (is_result_column, count) in [(false, num_params), (true, num_columns)] {
        if count == 0 {
            continue;
        }
        for _ in 0..count {
            let (seq, packet) = match read_packet(backend).await? {
                Some(packet) => packet,
                None => return Ok(None),
            };
            let packet = if is_result_column {
                column_definition_for_wire(&packet, masker)
            } else {
                packet
            };
            write_packet(client, seq, &packet).await?;
        }
        if !deprecate_eof {
            let (seq, eof) = match read_packet(backend).await? {
                Some(packet) => packet,
                None => return Ok(None),
            };
            write_packet(client, seq, &eof).await?;
        }
    }
    Ok(statement_id)
}

#[derive(Debug, Clone)]
struct Column {
    name: String,
    type_code: u8,
    masked: bool,
    masked_as_text: bool,
}

async fn relay_query_response(
    backend: &mut TcpStream,
    client: &mut TcpStream,
    masker: &bw_mask::Masker,
    binary: bool,
    deprecate_eof: bool,
) -> anyhow::Result<()> {
    let (seq, first) = match read_packet(backend).await? {
        Some(packet) => packet,
        None => return Ok(()),
    };
    let head = first.first().copied();
    if head != Some(0x00) && head != Some(0xff) {
        let count = lenenc_int(&first, 0)
            .map(|(value, _)| value as usize)
            .filter(|value| *value <= 65_535)
            .unwrap_or(0);
        if count > 0 {
            write_packet(client, seq, &first).await?;
            let mut columns = Vec::with_capacity(count);
            for _ in 0..count {
                let (seq, definition) = match read_packet(backend).await? {
                    Some(packet) => packet,
                    None => return Ok(()),
                };
                let name = column_name(&definition);
                let type_code = column_type_code(&definition).unwrap_or(0xfd);
                let masked = !masker.is_empty() && masker.matches_field(&name);
                let masked_as_text = masked && !is_string_type(type_code);
                let wire_definition = if masked_as_text {
                    rewrite_column_as_string(&definition)
                } else {
                    definition
                };
                columns.push(Column {
                    name,
                    type_code,
                    masked,
                    masked_as_text,
                });
                write_packet(client, seq, &wire_definition).await?;
            }
            let any_masked = columns.iter().any(|column| column.masked);
            let mut saw_column_eof = false;
            loop {
                let (seq, row) = match read_packet(backend).await? {
                    Some(row) => row,
                    None => return Ok(()),
                };
                match row.first().copied() {
                    Some(0xfe) => {
                        write_packet(client, seq, &row).await?;
                        if deprecate_eof || saw_column_eof {
                            return Ok(());
                        }
                        saw_column_eof = true;
                    }
                    Some(0xff) => {
                        write_packet(client, seq, &row).await?;
                        return Ok(());
                    }
                    _ => {
                        if !any_masked {
                            write_packet(client, seq, &row).await?;
                            continue;
                        }
                        let masked = if binary {
                            mask_binary_row(&row, &columns, masker)?
                        } else {
                            mask_text_row(&row, &columns, masker)?
                        };
                        write_packet(client, seq, &masked).await?;
                    }
                }
            }
        }
    }
    write_packet(client, seq, &first).await?;
    if head == Some(0x00) || head == Some(0xff) {
        return Ok(());
    }
    relay_until_ready(backend, client).await
}

fn mask_text_row(
    row: &[u8],
    columns: &[Column],
    masker: &bw_mask::Masker,
) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(row.len());
    let mut offset = 0;
    for column in columns {
        let (len, next) = lenenc_int(row, offset).ok_or_else(|| {
            anyhow::anyhow!("malformed mysql text row at column '{}'", column.name)
        })?;
        if len == u64::MAX {
            out.push(0xfb);
            offset = next;
            continue;
        }
        let end = next
            .checked_add(len as usize)
            .filter(|end| *end <= row.len())
            .ok_or_else(|| {
                anyhow::anyhow!("truncated mysql text row at column '{}'", column.name)
            })?;
        if column.masked {
            let text = String::from_utf8_lossy(&row[next..end]);
            let masked = masker
                .mask_cell(&column.name, &text)
                .unwrap_or_else(|| "***".to_string());
            push_lenenc(&mut out, masked.len() as u64);
            out.extend_from_slice(masked.as_bytes());
        } else {
            out.extend_from_slice(&row[offset..end]);
        }
        offset = end;
    }
    if offset != row.len() {
        anyhow::bail!(
            "mysql text row has trailing bytes after {offset} of {}",
            row.len()
        );
    }
    Ok(out)
}

fn is_string_type(type_code: u8) -> bool {
    matches!(
        type_code,
        0x00 | 0x0f
            | 0x10
            | 0xf5
            | 0xf6
            | 0xf7
            | 0xf8
            | 0xf9
            | 0xfa
            | 0xfb
            | 0xfc
            | 0xfd
            | 0xfe
            | 0xff
    )
}

fn binary_fixed_end(type_code: u8, row: &[u8], offset: usize) -> Option<usize> {
    let length = match type_code {
        0x01 => 1,
        0x02 | 0x0d => 2,
        0x03 | 0x04 | 0x09 => 4,
        0x05 | 0x08 => 8,
        0x06 => 0,
        0x07 | 0x0a | 0x0b | 0x0c => {
            let length = *row.get(offset)? as usize;
            let end = offset.checked_add(1)?.checked_add(length)?;
            return (end <= row.len()).then_some(end);
        }
        _ => return None,
    };
    let end = offset.checked_add(length)?;
    (end <= row.len()).then_some(end)
}

fn decode_binary_temporal(type_code: u8, row: &[u8], offset: usize) -> Option<(String, usize)> {
    let length = *row.get(offset)? as usize;
    let start = offset.checked_add(1)?;
    let end = start.checked_add(length)?;
    let body = row.get(start..end)?;
    let text = match type_code {
        0x0a => {
            if length == 0 {
                "0000-00-00".to_string()
            } else if length == 4 {
                format!(
                    "{:04}-{:02}-{:02}",
                    u16::from_le_bytes([body[0], body[1]]),
                    body[2],
                    body[3]
                )
            } else {
                return None;
            }
        }
        0x07 | 0x0c => {
            if length == 0 {
                "0000-00-00 00:00:00".to_string()
            } else if !matches!(length, 4 | 7 | 11) {
                return None;
            } else {
                let date = format!(
                    "{:04}-{:02}-{:02}",
                    u16::from_le_bytes([body[0], body[1]]),
                    body[2],
                    body[3]
                );
                if length == 4 {
                    format!("{date} 00:00:00")
                } else if length == 7 {
                    format!("{date} {:02}:{:02}:{:02}", body[4], body[5], body[6])
                } else {
                    let micros = u32::from_le_bytes([body[7], body[8], body[9], body[10]]);
                    if micros == 0 {
                        format!("{date} {:02}:{:02}:{:02}", body[4], body[5], body[6])
                    } else {
                        format!(
                            "{date} {:02}:{:02}:{:02}.{micros:06}",
                            body[4], body[5], body[6]
                        )
                    }
                }
            }
        }
        0x0b => {
            if length == 0 {
                "00:00:00".to_string()
            } else if !matches!(length, 8 | 12) {
                return None;
            } else {
                let negative = body[0] != 0;
                let days = u32::from_le_bytes([body[1], body[2], body[3], body[4]]);
                let hours = days.checked_mul(24)?.checked_add(u32::from(body[5]))?;
                let sign = if negative { "-" } else { "" };
                if length == 8 {
                    format!("{sign}{hours:02}:{:02}:{:02}", body[6], body[7])
                } else {
                    let micros = u32::from_le_bytes([body[8], body[9], body[10], body[11]]);
                    if micros == 0 {
                        format!("{sign}{hours:02}:{:02}:{:02}", body[6], body[7])
                    } else {
                        format!("{sign}{hours:02}:{:02}:{:02}.{micros:06}", body[6], body[7])
                    }
                }
            }
        }
        _ => return None,
    };
    Some((text, end))
}

fn decode_binary_value(type_code: u8, row: &[u8], offset: usize) -> Option<(String, usize)> {
    match type_code {
        0x06 => Some((String::new(), offset)),
        0x01 => {
            let value = i8::from_le_bytes([*row.get(offset)?]);
            Some((value.to_string(), offset + 1))
        }
        0x02 => {
            let end = offset.checked_add(2)?;
            let bytes = row.get(offset..end)?;
            let value = i16::from_le_bytes([bytes[0], bytes[1]]);
            Some((value.to_string(), end))
        }
        0x0d => {
            let end = offset.checked_add(2)?;
            let bytes = row.get(offset..end)?;
            let value = u16::from_le_bytes([bytes[0], bytes[1]]);
            Some((value.to_string(), end))
        }
        0x03 | 0x09 => {
            let end = offset.checked_add(4)?;
            let bytes = row.get(offset..end)?;
            let value = i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            Some((value.to_string(), end))
        }
        0x08 => {
            let end = offset.checked_add(8)?;
            let bytes = row.get(offset..end)?;
            let value = i64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
            Some((value.to_string(), end))
        }
        0x04 => {
            let end = offset.checked_add(4)?;
            let bytes = row.get(offset..end)?;
            let value = f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            Some((value.to_string(), end))
        }
        0x05 => {
            let end = offset.checked_add(8)?;
            let bytes = row.get(offset..end)?;
            let value = f64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
            Some((value.to_string(), end))
        }
        0x07 | 0x0a | 0x0b | 0x0c => decode_binary_temporal(type_code, row, offset),
        _ => None,
    }
}

fn mask_binary_row(
    row: &[u8],
    columns: &[Column],
    masker: &bw_mask::Masker,
) -> anyhow::Result<Vec<u8>> {
    if row.first() != Some(&0x00) {
        anyhow::bail!("unexpected mysql binary row header");
    }
    let bitmap_len = (columns.len() + 7 + 2) / 8;
    if row.len() < 1 + bitmap_len {
        anyhow::bail!("truncated mysql binary row bitmap");
    }
    let mut out = Vec::with_capacity(row.len());
    out.push(0x00);
    out.extend_from_slice(&row[1..1 + bitmap_len]);
    let mut offset = 1 + bitmap_len;
    for (index, column) in columns.iter().enumerate() {
        let bit_index = index + 2;
        let is_null = (row[1 + bit_index / 8] >> (bit_index % 8)) & 1 != 0;
        if is_null {
            continue;
        }
        if is_string_type(column.type_code) {
            let (len, next) = lenenc_int(row, offset).ok_or_else(|| {
                anyhow::anyhow!("malformed mysql binary string at column '{}'", column.name)
            })?;
            if len == u64::MAX {
                anyhow::bail!(
                    "invalid null length in mysql binary column '{}'",
                    column.name
                );
            }
            let end = next
                .checked_add(len as usize)
                .filter(|end| *end <= row.len())
                .ok_or_else(|| {
                    anyhow::anyhow!("truncated mysql binary string at column '{}'", column.name)
                })?;
            if column.masked {
                let text = String::from_utf8_lossy(&row[next..end]);
                let masked = masker
                    .mask_cell(&column.name, &text)
                    .unwrap_or_else(|| "***".to_string());
                push_lenenc(&mut out, masked.len() as u64);
                out.extend_from_slice(masked.as_bytes());
            } else {
                out.extend_from_slice(&row[offset..end]);
            }
            offset = end;
        } else if column.masked_as_text {
            let (text, end) = decode_binary_value(column.type_code, row, offset).ok_or_else(|| {
                anyhow::anyhow!(
                    "cannot decode masked mysql column '{}' with type {:#x}; refusing to forward it",
                    column.name,
                    column.type_code
                )
            })?;
            let masked = masker
                .mask_cell(&column.name, &text)
                .unwrap_or_else(|| "***".to_string());
            push_lenenc(&mut out, masked.len() as u64);
            out.extend_from_slice(masked.as_bytes());
            offset = end;
        } else {
            let end = binary_fixed_end(column.type_code, row, offset).ok_or_else(|| {
                anyhow::anyhow!(
                    "unsupported mysql binary column '{}' type {:#x}",
                    column.name,
                    column.type_code
                )
            })?;
            out.extend_from_slice(&row[offset..end]);
            offset = end;
        }
    }
    if offset != row.len() {
        anyhow::bail!(
            "mysql binary row has trailing bytes after {offset} of {}",
            row.len()
        );
    }
    Ok(out)
}

async fn read_packet(stream: &mut TcpStream) -> anyhow::Result<Option<(u8, Vec<u8>)>> {
    let mut head = [0u8; 4];
    match stream.read_exact(&mut head).await {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let len = (head[0] as usize) | ((head[1] as usize) << 8) | ((head[2] as usize) << 16);
    if len > 16 * 1024 * 1024 {
        anyhow::bail!("mysql packet too large: {len}");
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    Ok(Some((head[3], body)))
}

async fn write_packet(stream: &mut TcpStream, seq: u8, body: &[u8]) -> anyhow::Result<()> {
    let len = body.len();
    let head = [
        (len & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        ((len >> 16) & 0xff) as u8,
        seq,
    ];
    stream.write_all(&head).await?;
    stream.write_all(body).await?;
    Ok(())
}

async fn send_error(client: &mut TcpStream, seq: u8, message: &str) -> anyhow::Result<()> {
    write_packet(client, seq.wrapping_add(1), &error_packet(message)).await
}

fn statement_id(packet: &[u8]) -> Option<u32> {
    let bytes = packet.get(1..5)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn error_packet(message: &str) -> Vec<u8> {
    let mut out = vec![0xff];
    out.extend_from_slice(&1142u16.to_le_bytes());
    out.push(b'#');
    out.extend_from_slice(b"42000");
    out.extend_from_slice(message.as_bytes());
    out
}

fn lenenc_int(bytes: &[u8], offset: usize) -> Option<(u64, usize)> {
    let first = *bytes.get(offset)? as u64;
    match first {
        0xfb => Some((u64::MAX, offset + 1)),
        0xfc => {
            let value = u16::from_le_bytes([*bytes.get(offset + 1)?, *bytes.get(offset + 2)?]);
            Some((value as u64, offset + 3))
        }
        0xfd => {
            let value = u32::from_le_bytes([
                0,
                *bytes.get(offset + 1)?,
                *bytes.get(offset + 2)?,
                *bytes.get(offset + 3)?,
            ]);
            Some((value as u64, offset + 4))
        }
        0xfe => {
            let mut value = [0u8; 8];
            value.copy_from_slice(bytes.get(offset + 1..offset + 9)?);
            Some((u64::from_le_bytes(value), offset + 9))
        }
        n if n < 0xfb => Some((n, offset + 1)),
        _ => None,
    }
}

fn push_lenenc(out: &mut Vec<u8>, value: u64) {
    if value < 251 {
        out.push(value as u8);
    } else if value < 65_536 {
        out.push(0xfc);
        out.extend_from_slice(&(value as u16).to_le_bytes());
    } else {
        out.push(0xfd);
        out.extend_from_slice(&(value as u32).to_le_bytes()[..3]);
    }
}

fn read_lenenc_str(bytes: &[u8], offset: usize) -> Option<(String, usize)> {
    let (len, next) = lenenc_int(bytes, offset)?;
    let end = next + len as usize;
    Some((
        String::from_utf8_lossy(bytes.get(next..end)?).to_string(),
        end,
    ))
}

fn column_name(packet: &[u8]) -> String {
    let mut offset = 0;
    for _ in 0..4 {
        match read_lenenc_str(packet, offset) {
            Some((_, next)) => offset = next,
            None => return String::new(),
        }
    }
    read_lenenc_str(packet, offset)
        .map(|(name, _)| name)
        .unwrap_or_default()
}

fn column_fixed_offset(packet: &[u8]) -> Option<usize> {
    let mut offset = 0;
    for _ in 0..6 {
        let (_, next) = read_lenenc_str(packet, offset)?;
        offset = next;
    }
    let (_, next) = lenenc_int(packet, offset)?;
    Some(next)
}

fn column_type_code(packet: &[u8]) -> Option<u8> {
    let fixed = column_fixed_offset(packet)?;
    packet.get(fixed.checked_add(2 + 4)?).copied()
}

fn rewrite_column_as_string(packet: &[u8]) -> Vec<u8> {
    let mut out = packet.to_vec();
    let Some(fixed) = column_fixed_offset(packet) else {
        return out;
    };
    if fixed + 10 > out.len() {
        return out;
    }
    // utf8mb4 collation 45, 1024 byte max display length, VAR_STRING type.
    out[fixed] = 0x2d;
    out[fixed + 1] = 0x00;
    out[fixed + 2..fixed + 6].copy_from_slice(&1024u32.to_le_bytes());
    out[fixed + 6] = 0xfd;
    let flags = u16::from_le_bytes([out[fixed + 7], out[fixed + 8]]) & !0x0080;
    out[fixed + 7..fixed + 9].copy_from_slice(&flags.to_le_bytes());
    out[fixed + 9] = 0;
    out
}

fn column_definition_for_wire(packet: &[u8], masker: &bw_mask::Masker) -> Vec<u8> {
    let name = column_name(packet);
    let type_code = column_type_code(packet).unwrap_or(0xfd);
    if !masker.is_empty() && masker.matches_field(&name) && !is_string_type(type_code) {
        rewrite_column_as_string(packet)
    } else {
        packet.to_vec()
    }
}
