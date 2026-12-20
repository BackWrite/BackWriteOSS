// SPDX-License-Identifier: Apache-2.0

//! Valkey and Redis RESP proxy.
//!
//! Commands are parsed from RESP arrays, guarded, then forwarded. `AUTH` is
//! remembered so a routed command can authenticate on the branch. Bulk replies
//! for `GET`, `MGET`, `HGET` and `GETDEL` are masked when the key matches a
//! rule.

use crate::{connect, WireConfig};
use bw_ast::Policy;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Serves one Valkey connection.
///
/// # Errors
/// Returns an error when the backend closes or RESP is malformed.
pub async fn handle(mut client: TcpStream, config: Arc<WireConfig>) -> anyhow::Result<()> {
    let mut backend = connect(config.backend).await?;
    let real_masker = config.masker();
    let mut masker = if config.mask.masked_branches_only {
        bw_mask::Masker::default()
    } else {
        real_masker.clone()
    };
    let mut auth: Vec<Vec<Vec<u8>>> = Vec::new();
    loop {
        let (raw, args) = match read_command(&mut client).await {
            Ok(Some(command)) => command,
            Ok(None) | Err(_) => return Ok(()),
        };
        let text = args
            .first()
            .map(|arg| String::from_utf8_lossy(arg).to_string())
            .unwrap_or_default();
        if text.eq_ignore_ascii_case("AUTH") {
            auth.push(args.clone());
        }
        if !text.is_empty() {
            let sql = format!(
                "{} {}",
                text,
                args.get(1)
                    .map(|a| String::from_utf8_lossy(a))
                    .unwrap_or_default()
            );
            let verdict = Policy::check(&sql)?;
            if !verdict.allowed {
                let message = format!("-ERR backwrite blocked this command: {}\r\n", verdict.rule);
                client.write_all(message.as_bytes()).await?;
                continue;
            }
            if verdict.route_to_branch {
                if let Some(branch) = config.branch_backend {
                    if let Err(error) = route_command(&mut backend, branch, &auth, &raw).await {
                        let message = format!("-ERR branch routing failed: {error}\r\n");
                        client.write_all(message.as_bytes()).await?;
                        continue;
                    }
                    masker = real_masker.clone();
                }
            }
        }
        backend.write_all(&raw).await?;
        let reply = read_reply(&mut backend).await?;
        let masked = mask_reply(reply, &text, &args, &masker);
        client.write_all(&masked).await?;
    }
}

async fn route_command(
    backend: &mut TcpStream,
    branch: std::net::SocketAddr,
    auth: &[Vec<Vec<u8>>],
    raw: &[u8],
) -> anyhow::Result<()> {
    let mut fresh = connect(branch).await?;
    for command in auth {
        fresh.write_all(&encode_command(command)).await?;
        let _ = read_reply(&mut fresh).await?;
    }
    fresh.write_all(raw).await?;
    *backend = fresh;
    Ok(())
}

fn encode_command(args: &[Vec<u8>]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for arg in args {
        out.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
        out.extend_from_slice(arg);
        out.extend_from_slice(b"\r\n");
    }
    out
}

struct Reply {
    raw: Vec<u8>,
    bulk: Option<Vec<u8>>,
}

async fn read_reply(stream: &mut TcpStream) -> anyhow::Result<Reply> {
    let mut raw = Vec::new();
    read_value(stream, &mut raw).await?;
    Ok(Reply { raw, bulk: None })
}

async fn read_value(stream: &mut TcpStream, raw: &mut Vec<u8>) -> anyhow::Result<()> {
    let marker = read_line(stream, raw).await?;
    match marker.first().copied() {
        Some(b'+') | Some(b'-') | Some(b':') => Ok(()),
        Some(b'$') => {
            let len: i64 = String::from_utf8_lossy(&marker[1..]).trim().parse()?;
            if len >= 0 {
                let mut data = vec![0u8; len as usize + 2];
                stream.read_exact(&mut data).await?;
                raw.extend_from_slice(&data);
            }
            Ok(())
        }
        Some(b'*') | Some(b'~') | Some(b'>') => {
            let count: i64 = String::from_utf8_lossy(&marker[1..]).trim().parse()?;
            for _ in 0..count.max(0) {
                Box::pin(read_value(stream, raw)).await?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

async fn read_line(stream: &mut TcpStream, raw: &mut Vec<u8>) -> anyhow::Result<Vec<u8>> {
    let mut line = Vec::new();
    loop {
        let byte = stream.read_u8().await?;
        raw.push(byte);
        if byte == b'\r' {
            let next = stream.read_u8().await?;
            raw.push(next);
            if next == b'\n' {
                return Ok(line);
            }
        } else {
            line.push(byte);
        }
    }
}

async fn read_command(stream: &mut TcpStream) -> anyhow::Result<Option<(Vec<u8>, Vec<Vec<u8>>)>> {
    let mut raw = Vec::new();
    let marker = match read_line(stream, &mut raw).await {
        Ok(line) => line,
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .map(|io| io.kind() == std::io::ErrorKind::UnexpectedEof)
                .unwrap_or(false) =>
        {
            return Ok(None)
        }
        Err(error) => return Err(error),
    };
    if marker.first() != Some(&b'*') {
        let text = String::from_utf8_lossy(&marker).trim().to_string();
        let args = text
            .split_whitespace()
            .map(|w| w.as_bytes().to_vec())
            .collect();
        return Ok(Some((raw, args)));
    }
    let count: usize = String::from_utf8_lossy(&marker[1..]).trim().parse()?;
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        let head = read_line(stream, &mut raw).await?;
        if head.first() != Some(&b'$') {
            continue;
        }
        let len: usize = String::from_utf8_lossy(&head[1..]).trim().parse()?;
        let mut data = vec![0u8; len + 2];
        stream.read_exact(&mut data).await?;
        raw.extend_from_slice(&data);
        data.truncate(len);
        args.push(data);
    }
    Ok(Some((raw, args)))
}

fn mask_reply(
    mut reply: Reply,
    command: &str,
    args: &[Vec<u8>],
    masker: &bw_mask::Masker,
) -> Vec<u8> {
    let command = command.to_ascii_uppercase();
    let keys: Vec<String> = match command.as_str() {
        "GET" | "GETDEL" | "HGET" => args
            .get(1)
            .map(|k| vec![String::from_utf8_lossy(k).to_string()])
            .unwrap_or_default(),
        "MGET" => args[1..]
            .iter()
            .map(|k| String::from_utf8_lossy(k).to_string())
            .collect(),
        _ => return reply.raw,
    };
    if keys.is_empty() || masker.is_empty() {
        return reply.raw;
    }
    if command == "MGET" && reply.raw.first() == Some(&b'*') {
        if let Some(masked) = mask_array(&reply.raw, &keys, masker) {
            reply.raw = masked;
        }
        return reply.raw;
    }
    if let Some(text) = bulk_payload(&reply.raw).map(<[u8]>::to_vec) {
        if let Some(key) = keys.first() {
            let text = String::from_utf8_lossy(&text).to_string();
            if let Some(masked) = mask_value(key, &text, masker) {
                reply.raw = bulk_encode(masked.as_bytes());
                reply.bulk = None;
            }
        }
    }
    reply.raw
}

fn mask_value(key: &str, value: &str, masker: &bw_mask::Masker) -> Option<String> {
    if let Some(masked) = masker.mask_cell(key, value) {
        return Some(masked);
    }
    let trimmed = value.trim();
    if !trimmed.starts_with('{') && !trimmed.starts_with('[') {
        return None;
    }
    let document: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    let masked = masker.mask_json(&document);
    if masked == document {
        None
    } else {
        Some(masked.to_string())
    }
}

fn mask_array(raw: &[u8], keys: &[String], masker: &bw_mask::Masker) -> Option<Vec<u8>> {
    let line_end = raw.windows(2).position(|w| w == b"\r\n")?;
    let count: usize = std::str::from_utf8(&raw[1..line_end]).ok()?.parse().ok()?;
    let mut out = raw[..line_end + 2].to_vec();
    let mut offset = line_end + 2;
    for index in 0..count {
        let start = offset;
        if raw.get(offset) != Some(&b'$') {
            return None;
        }
        let len_end = raw[offset..].windows(2).position(|w| w == b"\r\n")? + offset;
        let len: i64 = std::str::from_utf8(&raw[offset + 1..len_end])
            .ok()?
            .parse()
            .ok()?;
        offset = len_end + 2;
        if len < 0 {
            out.extend_from_slice(&raw[start..offset]);
            continue;
        }
        offset += len as usize + 2;
        let value = raw.get(len_end + 2..offset - 2)?;
        let key = keys.get(index).map(String::as_str).unwrap_or("");
        match mask_value(key, &String::from_utf8_lossy(value), masker) {
            Some(masked) => out.extend_from_slice(&bulk_encode(masked.as_bytes())),
            None => out.extend_from_slice(&raw[start..offset]),
        }
    }
    Some(out)
}

fn bulk_payload(raw: &[u8]) -> Option<&[u8]> {
    if raw.first() != Some(&b'$') {
        return None;
    }
    let line_end = raw.windows(2).position(|w| w == b"\r\n")?;
    let len: i64 = std::str::from_utf8(&raw[1..line_end]).ok()?.parse().ok()?;
    if len < 0 {
        return None;
    }
    let start = line_end + 2;
    raw.get(start..start + len as usize)
}

fn bulk_encode(value: &[u8]) -> Vec<u8> {
    let mut out = format!("${}\r\n", value.len()).into_bytes();
    out.extend_from_slice(value);
    out.extend_from_slice(b"\r\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use bw_mask::{MaskConfig, MaskRule, Strategy};

    fn rule_masker() -> bw_mask::Masker {
        bw_mask::Masker::new(&MaskConfig {
            masked_branches_only: false,
            hash_key: None,
            rules: vec![
                MaskRule {
                    path: "*.email".into(),
                    strategy: Strategy::Email,
                },
                MaskRule {
                    path: "*.phone".into(),
                    strategy: Strategy::Phone,
                },
            ],
        })
    }

    #[test]
    fn masks_json_string_values_by_field_rules() {
        let payload = r#"{"email":"acceptance@example.com","phone":"+15551234567"}"#;
        let reply = Reply {
            raw: bulk_encode(payload.as_bytes()),
            bulk: None,
        };
        let args = vec![b"GET".to_vec(), b"acceptance:pii".to_vec()];
        let raw = mask_reply(reply, "GET", &args, &rule_masker());
        let masked: serde_json::Value =
            serde_json::from_slice(bulk_payload(&raw).expect("bulk payload")).expect("json");
        assert_eq!(masked["email"], "a***@example.com");
        assert_eq!(masked["phone"], "***4567");
    }

    #[test]
    fn leaves_plain_values_without_field_rules_unchanged() {
        let reply = Reply {
            raw: bulk_encode(b"source-value"),
            bulk: None,
        };
        let args = vec![b"GET".to_vec(), b"acceptance:pii".to_vec()];
        let raw = mask_reply(reply, "GET", &args, &rule_masker());
        assert_eq!(bulk_payload(&raw), Some(&b"source-value"[..]));
    }
}
