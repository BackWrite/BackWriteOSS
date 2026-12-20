// SPDX-License-Identifier: Apache-2.0

//! Routes CDC event payloads through `bw-gateway`'s `AES-256-GCM` + `HMAC-SHA256`
//! blind-index + format-preserving masking engine before publishing to Valkey or NATS.

use crate::capture::CdcEvent;
use crate::config::CdcScrubConfig;
use crate::error::CdcResult;
use bw_gateway::{mask_read_format, ColumnPolicy, CryptoEngine, PiiTransformer};
use serde_json::{Map, Value};
use std::collections::BTreeSet;

/// Scrubs all PII columns inside `event` (`before` and `after` maps) using `crypto` and `cfg`.
///
/// Guarantees fail-closed protection:
/// - `DENY_HIDDEN` columns are removed completely from the payload.
/// - `CIPHERTEXT_ONLY` / `BLIND_INDEX_ONLY` / `ALLOW_WRITE` encrypt values with `AES-256-GCM`
///   bound to `aad = "cdc:<instance>:<branch>:<table>.<col>"`, and optionally emit `<col>_bidx`.
/// - `MASK_READ` applies format-preserving redaction (`j***@acme.com`, `***-**-1234`).
/// - `SYNTHETIC_SWAP` replaces values with deterministic FK-consistent fake tokens.
/// - Any sensitive column name (`email`, `ssn`, `phone`, `dob`, `password`, `secret`, `token`,
///   `iban`, `mrn`, `card`) without an explicit policy automatically receives
///   `cfg.default_sensitive_policy`.
///
/// # Errors
/// Returns [`crate::CdcError::Scrub`] if encryption or blind-index derivation fails.
pub fn scrub_cdc_event(
    event: &mut CdcEvent,
    crypto: &CryptoEngine,
    cfg: &CdcScrubConfig,
) -> CdcResult<()> {
    let mut scrubbed = BTreeSet::new();
    let table = event.table_name.clone();
    let instance = event.instance.clone();
    let branch = event.branch.clone();

    let mut before = event.before.clone();
    let mut after = event.after.clone();
    if let Some(ref mut before) = before {
        scrub_map(
            before,
            &instance,
            &branch,
            &table,
            crypto,
            cfg,
            &mut scrubbed,
        )?;
    }
    if let Some(ref mut after) = after {
        scrub_map(
            after,
            &instance,
            &branch,
            &table,
            crypto,
            cfg,
            &mut scrubbed,
        )?;
    }

    event.before = before;
    event.after = after;
    event.scrubbed_columns = scrubbed.into_iter().collect();
    event.pii_scrubbed = true;
    Ok(())
}

fn scrub_map(
    map: &mut Map<String, Value>,
    instance: &str,
    branch: &str,
    table: &str,
    crypto: &CryptoEngine,
    cfg: &CdcScrubConfig,
    scrubbed_cols: &mut BTreeSet<String>,
) -> CdcResult<()> {
    let keys: Vec<String> = map.keys().cloned().collect();
    let mut additions: Vec<(String, Value)> = Vec::new();
    let mut removals: Vec<String> = Vec::new();

    for col in keys {
        let Some(policy) = resolve_column_policy(table, &col, cfg) else {
            continue;
        };
        if matches!(
            policy,
            ColumnPolicy::AllowPlaintext | ColumnPolicy::ReadOnly
        ) {
            continue;
        }
        scrubbed_cols.insert(col.clone());
        if matches!(policy, ColumnPolicy::DenyHidden) {
            removals.push(col);
            continue;
        }
        let Some(val) = map.get(&col) else {
            continue;
        };
        if val.is_null() {
            continue;
        }
        let raw_text = match val {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        let aad = format!("cdc:{instance}:{branch}:{table}.{col}");
        if raw_text.starts_with("enc_v")
            && matches!(
                policy,
                ColumnPolicy::CiphertextOnly | ColumnPolicy::AllowWrite
            )
        {
            // An envelope prefix is untrusted input, not evidence that PII was protected.
            crypto.decrypt_field(&raw_text, &aad)?;
            continue;
        }
        match policy {
            ColumnPolicy::MaskRead => {
                let masked = mask_read_format(&raw_text, &col);
                map.insert(col, Value::String(masked));
            }
            ColumnPolicy::SyntheticSwap => {
                let bidx = crypto.blind_index(&raw_text)?;
                let suffix = bidx
                    .strip_prefix("bidx:")
                    .unwrap_or(&bidx)
                    .chars()
                    .take(8)
                    .collect::<String>();
                let synthetic = if col.to_ascii_lowercase().contains("email") {
                    format!("user_{suffix}@example.test")
                } else {
                    format!("syn_{suffix}")
                };
                map.insert(col, Value::String(synthetic));
            }
            ColumnPolicy::BlindIndexOnly => {
                let bidx = crypto.blind_index(&raw_text)?;
                map.insert(col, Value::String(bidx));
            }
            ColumnPolicy::CiphertextOnly | ColumnPolicy::AllowWrite => {
                let enc = crypto.encrypt_field(&raw_text, &aad)?;
                if cfg.emit_blind_index {
                    let bidx = crypto.blind_index(&raw_text)?;
                    additions.push((format!("{col}_bidx"), Value::String(bidx)));
                }
                map.insert(col, Value::String(enc));
            }
            ColumnPolicy::DenyHidden
            | ColumnPolicy::AllowPlaintext
            | ColumnPolicy::ReadOnly
            | _ => {}
        }
    }

    for col in removals {
        map.remove(&col);
    }
    for (k, v) in additions {
        map.entry(k).or_insert(v);
    }
    Ok(())
}

fn resolve_column_policy(table: &str, col: &str, cfg: &CdcScrubConfig) -> Option<ColumnPolicy> {
    let fq = format!(
        "{}.{}",
        table.to_ascii_lowercase(),
        col.to_ascii_lowercase()
    );
    let col_lc = col.to_ascii_lowercase();
    for (k, v) in &cfg.column_policies {
        let k_lc = k.to_ascii_lowercase();
        if k_lc == fq || k_lc == col_lc {
            return Some(*v);
        }
    }
    if is_sensitive_column_name(&col_lc) {
        return Some(cfg.default_sensitive_policy);
    }
    None
}

/// Returns `true` if a column name matches common PII/PHI/secret patterns.
pub fn is_sensitive_column_name(col_lc: &str) -> bool {
    const PATTERNS: &[&str] = &[
        "email",
        "ssn",
        "social_security",
        "phone",
        "mobile",
        "dob",
        "birth_date",
        "date_of_birth",
        "password",
        "passwd",
        "secret",
        "api_key",
        "token",
        "iban",
        "card_number",
        "credit_card",
        "pan",
        "mrn",
        "medical_record",
        "passport",
    ];
    PATTERNS.iter().any(|p| col_lc.contains(p))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::parse_mysql_binlog_event;
    use crate::config::CdcSourceEngine;
    use serde_json::json;

    fn event(value: &str) -> CdcEvent {
        parse_mysql_binlog_event(
            "stream",
            "app",
            "main",
            CdcSourceEngine::MysqlBinlog,
            &json!({"schema":"shop", "table":"users", "op":"UPDATE_ROWS", "gtid":"test:1",
                "before":{"email":"alice@example.test"}, "after":{"email":value}}),
        )
        .expect("fixture")
    }

    #[test]
    fn forged_envelope_does_not_bypass_scrubbing_or_partially_mutate_event() {
        let crypto = CryptoEngine::ephemeral();
        let mut event = event("enc_v1:not-a-valid-envelope");
        let original = serde_json::to_value(&event).expect("original");
        assert!(scrub_cdc_event(&mut event, &crypto, &CdcScrubConfig::default()).is_err());
        assert_eq!(serde_json::to_value(&event).expect("unchanged"), original);
    }

    #[test]
    fn ciphertext_is_authenticated_against_event_context_and_blind_index_prefix_is_not_trusted() {
        let crypto = CryptoEngine::ephemeral();
        let wrong = crypto
            .encrypt_field("secret", "cdc:other:main:users.email")
            .expect("encrypt");
        assert!(scrub_cdc_event(&mut event(&wrong), &crypto, &CdcScrubConfig::default()).is_err());
        let valid = crypto
            .encrypt_field("secret", "cdc:app:main:users.email")
            .expect("encrypt");
        let mut safe = event(&valid);
        scrub_cdc_event(&mut safe, &crypto, &CdcScrubConfig::default()).expect("authenticate");
        assert_eq!(safe.after.as_ref().expect("after")["email"], valid);
        let mut prefixed = event("bidx:still-plaintext");
        scrub_cdc_event(&mut prefixed, &crypto, &CdcScrubConfig::default())
            .expect("encrypt prefix");
        let ciphertext = prefixed.after.as_ref().expect("after")["email"]
            .as_str()
            .expect("ciphertext");
        assert_eq!(
            &*crypto
                .decrypt_field(ciphertext, "cdc:app:main:users.email")
                .expect("decrypt"),
            "bidx:still-plaintext"
        );
    }
}
