// SPDX-License-Identifier: Apache-2.0

//! MongoDB OP_MSG proxy.
//!
//! Whole messages are relayed. `dropDatabase` and `drop` commands are blocked.
//! Reply documents are rewritten with [`crate::bson`] so matching string fields
//! are masked. Branch routing works for backends that accept unauthenticated
//! local connections; SCRAM state cannot be replayed.

use crate::{bson, connect, WireConfig};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const OP_REPLY: i32 = 1;
const OP_QUERY: i32 = 2004;
const OP_MSG: i32 = 2013;

/// Serves one MongoDB connection.
///
/// # Errors
/// Returns an error when the backend closes or a frame is malformed.
pub async fn handle(mut client: TcpStream, config: Arc<WireConfig>) -> anyhow::Result<()> {
    let mut backend = connect(config.backend).await?;
    let real_masker = config.masker();
    let mut masker = if config.mask.masked_branches_only {
        bw_mask::Masker::default()
    } else {
        real_masker.clone()
    };
    let mut on_branch = false;
    loop {
        let (opcode, request_id, _reply_to, raw, body) = match read_message(&mut client).await {
            Ok(Some(message)) => message,
            Ok(None) | Err(_) => return Ok(()),
        };
        let command = command_name(opcode, &body);
        let is_drop_database = command
            .as_deref()
            .is_some_and(|name| name.eq_ignore_ascii_case("dropDatabase"));
        let is_drop_collection = command
            .as_deref()
            .is_some_and(|name| name.eq_ignore_ascii_case("drop"));
        if is_drop_database || (is_drop_collection && config.branch_backend.is_none()) {
            let message = if is_drop_database {
                "dropDatabase is blocked; use a disposable branch"
            } else {
                "drop is blocked; use a disposable branch"
            };
            let reply = if opcode == OP_QUERY {
                error_query_reply(request_id, message, 13)
            } else {
                error_message(request_id, message, 13)
            };
            client.write_all(&reply).await?;
            continue;
        }
        if is_drop_collection && !on_branch {
            if let Some(branch) = config.branch_backend {
                match connect(branch).await {
                    Ok(fresh) => {
                        backend = fresh;
                        masker = real_masker.clone();
                        on_branch = true;
                    }
                    Err(error) => {
                        let message = format!("backwrite cannot switch to the branch: {error}");
                        let reply = if opcode == OP_QUERY {
                            error_query_reply(request_id, &message, 13)
                        } else {
                            error_message(request_id, &message, 13)
                        };
                        client.write_all(&reply).await?;
                        continue;
                    }
                }
            }
        }
        backend.write_all(&raw).await?;
        let (reply_opcode, _, _, reply_raw, reply_body) = match read_message(&mut backend).await {
            Ok(Some(message)) => message,
            Ok(None) | Err(_) => return Ok(()),
        };
        let masked = if reply_opcode == OP_REPLY {
            mask_query_reply(&reply_raw, &reply_body, &masker)?
        } else {
            mask_message(&reply_raw, &reply_body, &masker)
        };
        client.write_all(&masked).await?;
    }
}

async fn read_message(
    stream: &mut TcpStream,
) -> anyhow::Result<Option<(i32, i32, i32, Vec<u8>, Vec<u8>)>> {
    let mut head = [0u8; 16];
    match stream.read_exact(&mut head).await {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let len = i32::from_le_bytes([head[0], head[1], head[2], head[3]]);
    if !(16..=48 * 1024 * 1024).contains(&len) {
        anyhow::bail!("invalid mongo message length {len}");
    }
    let request_id = i32::from_le_bytes([head[4], head[5], head[6], head[7]]);
    let reply_to = i32::from_le_bytes([head[8], head[9], head[10], head[11]]);
    let opcode = i32::from_le_bytes([head[12], head[13], head[14], head[15]]);
    let mut body = vec![0u8; len as usize - 16];
    stream.read_exact(&mut body).await?;
    let mut raw = head.to_vec();
    raw.extend_from_slice(&body);
    if opcode == 2012 {
        anyhow::bail!("compressed mongo messages are not supported; disable client compression");
    }
    if !matches!(opcode, OP_QUERY | OP_REPLY | OP_MSG) {
        anyhow::bail!("unsupported mongo opcode {opcode}");
    }
    Ok(Some((opcode, request_id, reply_to, raw, body)))
}

fn mask_query_reply(raw: &[u8], body: &[u8], masker: &bw_mask::Masker) -> anyhow::Result<Vec<u8>> {
    if masker.is_empty() || body.len() < 20 {
        return Ok(raw.to_vec());
    }
    let count = i32::from_le_bytes([body[16], body[17], body[18], body[19]]);
    if count < 0 {
        anyhow::bail!("invalid mongo reply document count {count}");
    }
    let mut out_body = body[..20].to_vec();
    let mut offset = 20;
    for _ in 0..count {
        if offset + 4 > body.len() {
            anyhow::bail!("truncated mongo reply document");
        }
        let len = i32::from_le_bytes([
            body[offset],
            body[offset + 1],
            body[offset + 2],
            body[offset + 3],
        ]);
        if len < 5 {
            anyhow::bail!("invalid mongo reply document length {len}");
        }
        let end = offset
            .checked_add(len as usize)
            .filter(|end| *end <= body.len())
            .ok_or_else(|| anyhow::anyhow!("truncated mongo reply document"))?;
        out_body.extend_from_slice(&bson::mask_document(&body[offset..end], "", masker));
        offset = end;
    }
    let mut out = ((out_body.len() + 16) as i32).to_le_bytes().to_vec();
    out.extend_from_slice(&raw[4..12]);
    out.extend_from_slice(&OP_REPLY.to_le_bytes());
    out.extend_from_slice(&out_body);
    Ok(out)
}

fn mask_message(raw: &[u8], body: &[u8], masker: &bw_mask::Masker) -> Vec<u8> {
    if masker.is_empty() || body.len() < 4 {
        return raw.to_vec();
    }
    let flags = i32::from_le_bytes([body[0], body[1], body[2], body[3]]);
    let has_checksum = flags & 1 != 0;
    let payload_end = if has_checksum {
        match body.len().checked_sub(4) {
            Some(end) if end >= 4 => end,
            _ => return raw.to_vec(),
        }
    } else {
        body.len()
    };
    let clean_flags = if has_checksum { flags & !1 } else { flags };
    let mut out_body = clean_flags.to_le_bytes().to_vec();
    let mut offset = 4;
    while offset < payload_end {
        let kind = body[offset];
        offset += 1;
        if kind == 0 {
            if offset + 4 > payload_end {
                return raw.to_vec();
            }
            let len = i32::from_le_bytes([
                body[offset],
                body[offset + 1],
                body[offset + 2],
                body[offset + 3],
            ]);
            let end = match usize::try_from(len)
                .ok()
                .and_then(|len| offset.checked_add(len))
                .filter(|end| *end <= payload_end)
            {
                Some(end) if end - offset >= 5 => end,
                _ => return raw.to_vec(),
            };
            out_body.push(0);
            out_body.extend_from_slice(&bson::mask_document(&body[offset..end], "", masker));
            offset = end;
        } else if kind == 1 {
            if offset + 4 > payload_end {
                return raw.to_vec();
            }
            let len = i32::from_le_bytes([
                body[offset],
                body[offset + 1],
                body[offset + 2],
                body[offset + 3],
            ]);
            let end = match usize::try_from(len)
                .ok()
                .and_then(|len| offset.checked_add(len))
                .filter(|end| *end <= payload_end)
            {
                Some(end) if end - offset >= 5 => end,
                _ => return raw.to_vec(),
            };
            out_body.push(1);
            let size_at = out_body.len();
            out_body.extend_from_slice(&[0u8; 4]);
            offset += 4;
            let Some(name_end) = body[offset..end]
                .iter()
                .position(|b| *b == 0)
                .map(|at| offset + at)
            else {
                return raw.to_vec();
            };
            out_body.extend_from_slice(&body[offset..=name_end]);
            offset = name_end + 1;
            while offset < end {
                if offset + 4 > end {
                    return raw.to_vec();
                }
                let doc_len = i32::from_le_bytes([
                    body[offset],
                    body[offset + 1],
                    body[offset + 2],
                    body[offset + 3],
                ]);
                let doc_end = match usize::try_from(doc_len)
                    .ok()
                    .and_then(|len| offset.checked_add(len))
                    .filter(|doc_end| *doc_end <= end)
                {
                    Some(doc_end) if doc_end - offset >= 5 => doc_end,
                    _ => return raw.to_vec(),
                };
                out_body.extend_from_slice(&bson::mask_document(
                    &body[offset..doc_end],
                    "",
                    masker,
                ));
                offset = doc_end;
            }
            let Ok(section_len) = i32::try_from(out_body.len() - size_at) else {
                return raw.to_vec();
            };
            out_body[size_at..size_at + 4].copy_from_slice(&section_len.to_le_bytes());
        } else {
            out_body.extend_from_slice(&body[offset - 1..payload_end]);
            break;
        }
    }
    let Ok(total_len) = i32::try_from(out_body.len() + 16) else {
        return raw.to_vec();
    };
    let mut out = total_len.to_le_bytes().to_vec();
    out.extend_from_slice(&raw[4..12]);
    out.extend_from_slice(&OP_MSG.to_le_bytes());
    out.extend_from_slice(&out_body);
    out
}

fn command_name(opcode: i32, body: &[u8]) -> Option<String> {
    match opcode {
        OP_QUERY => {
            if body.len() < 4 {
                return None;
            }
            let namespace_end = body[4..].iter().position(|b| *b == 0)? + 4;
            let doc_start = namespace_end.checked_add(1 + 8)?;
            bson::first_key(body.get(doc_start..)?)
        }
        OP_MSG => {
            if body.len() < 5 || body[4] != 0 {
                return None;
            }
            bson::first_key(body.get(5..)?)
        }
        _ => None,
    }
}

fn error_query_reply(request_id: i32, message: &str, code: i32) -> Vec<u8> {
    let document = bson::error_document(message, code);
    let mut body = Vec::new();
    body.extend_from_slice(&0i32.to_le_bytes());
    body.extend_from_slice(&0i64.to_le_bytes());
    body.extend_from_slice(&0i32.to_le_bytes());
    body.extend_from_slice(&1i32.to_le_bytes());
    body.extend_from_slice(&document);
    let mut out = ((body.len() + 16) as i32).to_le_bytes().to_vec();
    out.extend_from_slice(&request_id.to_le_bytes());
    out.extend_from_slice(&request_id.to_le_bytes());
    out.extend_from_slice(&OP_REPLY.to_le_bytes());
    out.extend_from_slice(&body);
    out
}

fn error_message(request_id: i32, message: &str, code: i32) -> Vec<u8> {
    let document = bson::error_document(message, code);
    let mut body = 0i32.to_le_bytes().to_vec();
    body.push(0);
    body.extend_from_slice(&document);
    let mut out = ((body.len() + 16) as i32).to_le_bytes().to_vec();
    out.extend_from_slice(&request_id.to_le_bytes());
    out.extend_from_slice(&request_id.to_le_bytes());
    out.extend_from_slice(&OP_MSG.to_le_bytes());
    out.extend_from_slice(&body);
    out
}
