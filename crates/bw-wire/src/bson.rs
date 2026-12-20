// SPDX-License-Identifier: Apache-2.0

//! Minimal BSON rewrite used by the MongoDB proxy.
//!
//! Only the string, document and array types are rewritten. Other values are
//! copied byte for byte, so the document stays valid.

use bw_mask::Masker;

const STRING: u8 = 0x02;
const DOCUMENT: u8 = 0x03;
const ARRAY: u8 = 0x04;
const SYMBOL: u8 = 0x0e;

/// Rewrites one BSON document, masking string fields below `prefix`.
#[must_use]
pub fn mask_document(document: &[u8], prefix: &str, masker: &Masker) -> Vec<u8> {
    if document.len() < 5 || masker.is_empty() {
        return document.to_vec();
    }
    let mut out = vec![0u8; 4];
    let mut offset = 4;
    while offset < document.len() && document[offset] != 0 {
        let kind = document[offset];
        offset += 1;
        let name_end = match document[offset..].iter().position(|b| *b == 0) {
            Some(end) => offset + end,
            None => break,
        };
        let name = String::from_utf8_lossy(&document[offset..name_end]).to_string();
        let path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}.{name}")
        };
        out.push(kind);
        out.extend_from_slice(&document[offset..=name_end]);
        offset = name_end + 1;
        match kind {
            STRING | SYMBOL => {
                if offset + 4 > document.len() {
                    break;
                }
                let len = i32::from_le_bytes([
                    document[offset],
                    document[offset + 1],
                    document[offset + 2],
                    document[offset + 3],
                ]);
                if len < 1 {
                    break;
                }
                let value_start = offset + 4;
                let value_end = (value_start + len as usize - 1).min(document.len());
                let value = String::from_utf8_lossy(&document[value_start..value_end]).to_string();
                offset = (value_end + 1).min(document.len());
                match masker.mask_cell(&path, &value) {
                    Some(masked) => {
                        out.extend_from_slice(&((masked.len() + 1) as i32).to_le_bytes());
                        out.extend_from_slice(masked.as_bytes());
                        out.push(0);
                    }
                    None => {
                        out.extend_from_slice(&len.to_le_bytes());
                        out.extend_from_slice(&document[value_start..value_end]);
                        out.push(0);
                    }
                }
            }
            DOCUMENT | ARRAY => {
                if offset + 4 > document.len() {
                    break;
                }
                let len = i32::from_le_bytes([
                    document[offset],
                    document[offset + 1],
                    document[offset + 2],
                    document[offset + 3],
                ]) as usize;
                let end = (offset + len).min(document.len());
                let nested = mask_document(&document[offset..end], &path, masker);
                out.extend_from_slice(&nested);
                offset = end;
            }
            _ => match skip_value(kind, document, offset) {
                Some(end) if end <= document.len() => {
                    out.extend_from_slice(&document[offset..end]);
                    offset = end;
                }
                _ => {
                    out.extend_from_slice(&document[offset..]);
                    offset = document.len();
                }
            },
        }
    }
    out.push(0);
    let len = (out.len() as i32).to_le_bytes();
    out[..4].copy_from_slice(&len);
    out
}

fn skip_value(kind: u8, bytes: &[u8], offset: usize) -> Option<usize> {
    let int32 = |at: usize| -> Option<usize> {
        let slice = bytes.get(at..at + 4)?;
        Some(i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize)
    };
    let cstring = |at: usize| -> Option<usize> {
        bytes
            .get(at..)?
            .iter()
            .position(|b| *b == 0)
            .map(|p| at + p + 1)
    };
    match kind {
        0x01 | 0x09 | 0x11 | 0x12 => Some(offset + 8),
        0x06 | 0x0A | 0x7F | 0xFF => Some(offset),
        0x08 => Some(offset + 1),
        0x10 => Some(offset + 4),
        0x13 => Some(offset + 16),
        0x07 => Some(offset + 12),
        0x05 => {
            let len = int32(offset)?;
            Some(offset + 4 + 1 + len)
        }
        0x0B => {
            let first = cstring(offset)?;
            cstring(first)
        }
        0x0C => {
            let after_oid = offset + 12;
            cstring(after_oid)
        }
        0x0D | 0x0E => {
            let len = int32(offset)?;
            Some(offset + 4 + len)
        }
        0x0F => {
            let len = int32(offset)?;
            Some(offset + len)
        }
        _ => None,
    }
}

/// Returns the first field name of a BSON document.
#[must_use]
pub fn first_key(document: &[u8]) -> Option<String> {
    if document.len() < 5 {
        return None;
    }
    let len = i32::from_le_bytes([document[0], document[1], document[2], document[3]]);
    let end = usize::try_from(len).ok()?;
    if end < 5 || end > document.len() || document[4] == 0 {
        return None;
    }
    let name_end = document[5..end].iter().position(|b| *b == 0)? + 5;
    Some(String::from_utf8_lossy(&document[5..name_end]).to_string())
}

/// Builds a small BSON error document `{ ok: 0.0, errmsg, code }`.
#[must_use]
pub fn error_document(message: &str, code: i32) -> Vec<u8> {
    let mut elements = Vec::new();
    elements.push(0x01);
    elements.extend_from_slice(b"ok\0");
    elements.extend_from_slice(&0f64.to_le_bytes());
    elements.push(STRING);
    elements.extend_from_slice(b"errmsg\0");
    elements.extend_from_slice(&((message.len() + 1) as i32).to_le_bytes());
    elements.extend_from_slice(message.as_bytes());
    elements.push(0);
    elements.push(0x10);
    elements.extend_from_slice(b"code\0");
    elements.extend_from_slice(&code.to_le_bytes());
    let mut out = ((elements.len() + 5) as i32).to_le_bytes().to_vec();
    out.extend_from_slice(&elements);
    out.push(0);
    out
}
