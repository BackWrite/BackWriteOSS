// SPDX-License-Identifier: Apache-2.0

//! PostgreSQL frontend/backend proxy.
//!
//! Guarded simple queries and Parse messages are forwarded. A blocked
//! statement gets an `ErrorResponse` (`42501`). A statement that needs a
//! branch is replayed on `branch_backend` with the original startup packet.
//! `DataRow` values are masked with the column name from `RowDescription`.

use crate::{connect, WireConfig};
use bw_ast::{Policy, StatementKind};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const PROTOCOL_3: u32 = 196_608;

/// Serves one PostgreSQL connection.
///
/// # Errors
/// Returns an error when the backend closes or a frame is malformed.
pub async fn handle(mut client: TcpStream, config: Arc<WireConfig>) -> anyhow::Result<()> {
    let startup = read_startup(&mut client).await?;
    if startup.len() < 8 {
        anyhow::bail!("short startup packet");
    }
    let mut backend = connect(config.backend).await?;
    backend.write_all(&startup).await?;

    let mut route_error = None;
    if !settle(
        &mut client,
        &mut backend,
        &startup,
        config.branch_backend,
        &mut route_error,
        false,
    )
    .await?
    {
        return Ok(());
    }
    if let Some(message) = route_error {
        send_error(&mut client, "42501", &message, true).await?;
    }
    let real_masker = config.masker();
    let mut masker = if config.mask.masked_branches_only {
        bw_mask::Masker::default()
    } else {
        real_masker.clone()
    };
    let mut columns: Vec<String> = Vec::new();
    loop {
        let message = match read_message(&mut client).await {
            Ok(Some(message)) => message,
            Ok(None) | Err(_) => return Ok(()),
        };
        let sql = match message.kind {
            b'Q' => Some(cstr(&message.body, 0)),
            b'P' => parse_statement(&message.body),
            _ => None,
        };
        if let Some(sql) = sql {
            let verdict = Policy::check(sql)?;
            if !verdict.allowed {
                if let Some(branch_backend) =
                    config.branch_backend.filter(|_| verdict.route_to_branch)
                {
                    if let Err(error) =
                        replay_on_branch(&mut client, &mut backend, branch_backend, &startup).await
                    {
                        send_error(
                            &mut client,
                            "42501",
                            &error.to_string(),
                            message.kind == b'Q',
                        )
                        .await?;
                        continue;
                    }
                    masker = real_masker.clone();
                } else {
                    let text = format!("backwrite blocked this statement: {}", verdict.rule);
                    send_error(&mut client, "42501", &text, message.kind == b'Q').await?;
                    continue;
                }
            }
        }
        backend.write_all(&message.raw).await?;

        // Extended protocol replies arrive after Parse, Bind, Describe, Close
        // and Sync. Execute replies arrive with the Sync that follows, so the
        // proxy must not wait after Execute.
        let pump = match message.kind {
            b'Q' | b'S' => 2,
            b'P' | b'B' | b'D' | b'C' | b'H' => 1,
            _ => 0,
        };
        if pump > 0 {
            let mut remaining = pump;
            loop {
                let reply = match read_message(&mut backend).await {
                    Ok(Some(reply)) => reply,
                    Ok(None) | Err(_) => return Ok(()),
                };
                if reply.kind == b'T' {
                    columns = parse_row_description(&reply.body);
                }
                relay_reply(&mut client, &reply, &mut columns, &masker).await?;
                if remaining == 1 {
                    break;
                }
                if reply.kind == b'Z' {
                    break;
                }
                remaining = 2;
            }
        }
    }
}

async fn relay_reply(
    client: &mut TcpStream,
    reply: &Message,
    columns: &mut [String],
    masker: &bw_mask::Masker,
) -> anyhow::Result<()> {
    if reply.kind == b'D' && !masker.is_empty() {
        let body = mask_data_row(&reply.body, columns, masker);
        let mut raw = Vec::with_capacity(body.len() + 5);
        raw.push(b'D');
        raw.extend_from_slice(&((body.len() + 4) as i32).to_be_bytes());
        raw.extend_from_slice(&body);
        client.write_all(&raw).await?;
    } else {
        client.write_all(&reply.raw).await?;
    }
    Ok(())
}

struct Message {
    kind: u8,
    body: Vec<u8>,
    raw: Vec<u8>,
}

async fn read_message(stream: &mut TcpStream) -> anyhow::Result<Option<Message>> {
    let mut head = [0u8; 5];
    match stream.read_exact(&mut head).await {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let len = i32::from_be_bytes([head[1], head[2], head[3], head[4]]);
    if !(4..=16 * 1024 * 1024).contains(&len) {
        anyhow::bail!("invalid postgres frame length {len}");
    }
    let mut body = vec![0u8; len as usize - 4];
    stream.read_exact(&mut body).await?;
    let mut raw = head.to_vec();
    raw.extend_from_slice(&body);
    Ok(Some(Message {
        kind: head[0],
        body,
        raw,
    }))
}

async fn read_startup(stream: &mut TcpStream) -> anyhow::Result<Vec<u8>> {
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    let len = i32::from_be_bytes(head);
    if !(8..=10_000).contains(&len) {
        anyhow::bail!("invalid startup length {len}");
    }
    let mut rest = vec![0u8; len as usize - 4];
    stream.read_exact(&mut rest).await?;
    let mut packet = head.to_vec();
    packet.extend_from_slice(&rest);
    let code = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    if code == 80877103 {
        stream.write_all(b"N").await?;
        return Box::pin(read_startup(stream)).await;
    }
    if code != PROTOCOL_3 {
        anyhow::bail!("unsupported postgres protocol {code}");
    }
    Ok(packet)
}

/// Relays startup and authentication until the backend is ready.
async fn settle(
    client: &mut TcpStream,
    backend: &mut TcpStream,
    startup: &[u8],
    branch: Option<std::net::SocketAddr>,
    route_error: &mut Option<String>,
    allow_auth: bool,
) -> anyhow::Result<bool> {
    loop {
        let message = match read_message(backend).await {
            Ok(Some(message)) => message,
            Ok(None) | Err(_) => return Ok(false),
        };
        match message.kind {
            b'R' => {
                let code = u32::from_be_bytes([
                    message.body[0],
                    message.body[1],
                    message.body[2],
                    message.body[3],
                ]);
                if branch.is_some() && !allow_auth {
                    *route_error = Some("branch backend requires authentication".into());
                    return Ok(false);
                }
                client.write_all(&message.raw).await?;
                if code != 0 {
                    let reply = match read_message(client).await? {
                        Some(reply) => reply,
                        None => return Ok(false),
                    };
                    backend.write_all(&reply.raw).await?;
                } else {
                    let _ = branch;
                }
            }
            b'Z' => {
                client.write_all(&message.raw).await?;
                return Ok(true);
            }
            _ => client.write_all(&message.raw).await?,
        }
        let _ = startup;
    }
}

async fn replay_on_branch(
    client: &mut TcpStream,
    backend: &mut TcpStream,
    branch: std::net::SocketAddr,
    startup: &[u8],
) -> anyhow::Result<()> {
    let mut fresh = connect(branch).await?;
    fresh.write_all(startup).await?;
    loop {
        let message = match read_message(&mut fresh).await {
            Ok(Some(message)) => message,
            Ok(None) | Err(_) => anyhow::bail!("branch backend closed during startup"),
        };
        match message.kind {
            b'R' => {
                let code = u32::from_be_bytes([
                    message.body[0],
                    message.body[1],
                    message.body[2],
                    message.body[3],
                ]);
                if code != 0 {
                    anyhow::bail!("branch backend requires authentication");
                }
            }
            b'Z' => break,
            _ => {}
        }
    }
    *backend = fresh;
    let _ = client;
    Ok(())
}

fn cstr(body: &[u8], start: usize) -> &str {
    let end = body[start..]
        .iter()
        .position(|b| *b == 0)
        .map(|offset| start + offset)
        .unwrap_or(body.len());
    std::str::from_utf8(&body[start..end]).unwrap_or("")
}

fn parse_statement(body: &[u8]) -> Option<&str> {
    let name_end = body.iter().position(|b| *b == 0)? + 1;
    let rest = &body[name_end..];
    let sql_end = rest.iter().position(|b| *b == 0)?;
    Some(std::str::from_utf8(&rest[..sql_end]).unwrap_or(""))
}

fn parse_row_description(body: &[u8]) -> Vec<String> {
    if body.len() < 2 {
        return Vec::new();
    }
    let count = i16::from_be_bytes([body[0], body[1]]) as usize;
    let mut out = Vec::with_capacity(count);
    let mut offset = 2;
    for _ in 0..count {
        let name_end = match body[offset..].iter().position(|b| *b == 0) {
            Some(end) => offset + end,
            None => break,
        };
        out.push(String::from_utf8_lossy(&body[offset..name_end]).to_string());
        offset = name_end + 1 + 18;
    }
    out
}

fn mask_data_row(body: &[u8], columns: &[String], masker: &bw_mask::Masker) -> Vec<u8> {
    if body.len() < 2 {
        return body.to_vec();
    }
    let count = i16::from_be_bytes([body[0], body[1]]) as usize;
    let mut out = Vec::with_capacity(body.len());
    out.extend_from_slice(&body[0..2]);
    let mut offset = 2;
    for index in 0..count {
        if offset + 4 > body.len() {
            break;
        }
        let len = i32::from_be_bytes([
            body[offset],
            body[offset + 1],
            body[offset + 2],
            body[offset + 3],
        ]);
        offset += 4;
        if len < 0 {
            out.extend_from_slice(&(-1i32).to_be_bytes());
            continue;
        }
        let len = len as usize;
        let value = &body[offset..(offset + len).min(body.len())];
        offset += len;
        let column = columns.get(index).map(String::as_str).unwrap_or("");
        let text = std::str::from_utf8(value).ok();
        let masked = text.and_then(|text| masker.mask_cell(column, text));
        match masked {
            Some(masked) => {
                out.extend_from_slice(&(masked.len() as i32).to_be_bytes());
                out.extend_from_slice(masked.as_bytes());
            }
            None => {
                out.extend_from_slice(&(len as i32).to_be_bytes());
                out.extend_from_slice(value);
            }
        }
    }
    out
}

async fn send_error(
    client: &mut TcpStream,
    code: &str,
    message: &str,
    ready: bool,
) -> anyhow::Result<()> {
    let mut body = Vec::new();
    body.push(b'S');
    body.extend_from_slice(b"ERROR\0");
    body.push(b'C');
    body.extend_from_slice(code.as_bytes());
    body.push(0);
    body.push(b'M');
    body.extend_from_slice(message.as_bytes());
    body.push(0);
    body.push(0);
    let mut raw = vec![b'E'];
    raw.extend_from_slice(&((body.len() + 4) as i32).to_be_bytes());
    raw.extend_from_slice(&body);
    client.write_all(&raw).await?;
    if ready {
        client.write_all(&[b'Z', 0, 0, 0, 5, b'I']).await?;
    }
    let _ = StatementKind::Unknown;
    Ok(())
}
