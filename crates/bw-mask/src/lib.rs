// SPDX-License-Identifier: Apache-2.0

//! PII masking for query responses.
//!
//! [`Masker`] applies ordered [`MaskRule`]s to JSON documents and to single
//! text cells returned by the wire proxy. Hashes use HMAC-SHA256 with the
//! configured key, so the same value masks to the same token across rows and
//! branches, and the token cannot be reversed without the key.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;

/// Masking strategy for one field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Strategy {
    /// Replace the whole value with `***`.
    Full,
    /// Keep a prefix and suffix, mask the middle.
    Partial {
        /// Characters kept at the start.
        keep_prefix: usize,
        /// Characters kept at the end.
        keep_suffix: usize,
    },
    /// Deterministic HMAC-SHA256 token, first 16 hex characters.
    Hash,
    /// Keep the first character and the domain: `a***@example.com`.
    Email,
    /// Keep the last four digits.
    Phone,
    /// Replace the value with JSON `null`.
    Null,
    /// Replace the value with `[masked]`.
    Opaque,
}

/// One mask rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaskRule {
    /// Field path: `email`, `*.email`, `users.*.card_number`.
    pub path: String,
    /// Strategy applied to matching fields.
    pub strategy: Strategy,
}

/// Masking configuration, also loaded from `bw-mask.yaml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MaskConfig {
    /// Refuse plaintext connections when set; only branches pass through.
    #[serde(default)]
    pub masked_branches_only: bool,
    /// HMAC key for [`Strategy::Hash`].
    #[serde(default)]
    pub hash_key: Option<String>,
    /// Ordered rules; the first match wins.
    #[serde(default)]
    pub rules: Vec<MaskRule>,
}

/// Compiled masker.
#[derive(Debug, Clone, Default)]
pub struct Masker {
    rules: Vec<(Pattern, Strategy)>,
    key: Vec<u8>,
}

impl Masker {
    /// Builds a masker from configuration.
    #[must_use]
    pub fn new(config: &MaskConfig) -> Self {
        let key = config
            .hash_key
            .clone()
            .unwrap_or_else(|| "backwrite-default-mask-key".to_string());
        Self {
            rules: config
                .rules
                .iter()
                .map(|rule| (Pattern::parse(&rule.path), rule.strategy.clone()))
                .collect(),
            key: key.into_bytes(),
        }
    }

    /// `true` when no rule is configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// `true` when a rule matches `field`, even before a value is known.
    #[must_use]
    pub fn matches_field(&self, field: &str) -> bool {
        self.rules.iter().any(|(pattern, _)| pattern.matches(field))
    }

    /// Masks one named text cell.
    #[must_use]
    pub fn mask_cell(&self, field: &str, value: &str) -> Option<String> {
        self.rules
            .iter()
            .find(|(pattern, _)| pattern.matches(field))
            .map(|(_, strategy)| self.apply(strategy, value))
    }

    /// Masks matching fields in a JSON document.
    #[must_use]
    pub fn mask_json(&self, value: &Value) -> Value {
        self.walk(value, "")
    }

    fn walk(&self, value: &Value, path: &str) -> Value {
        match value {
            Value::Object(map) => {
                let mut out = serde_json::Map::with_capacity(map.len());
                for (key, child) in map {
                    let child_path = if path.is_empty() {
                        key.clone()
                    } else {
                        format!("{path}.{key}")
                    };
                    let masked = self
                        .rules
                        .iter()
                        .find(|(pattern, _)| pattern.matches(&child_path))
                        .map(|(_, strategy)| match strategy {
                            Strategy::Null => Value::Null,
                            _ => Value::String(self.apply(strategy, &scalar(child))),
                        });
                    out.insert(
                        key.clone(),
                        masked.unwrap_or_else(|| self.walk(child, &child_path)),
                    );
                }
                Value::Object(out)
            }
            Value::Array(items) => Value::Array(
                items
                    .iter()
                    .enumerate()
                    .map(|(index, child)| self.walk(child, &format!("{path}.{index}")))
                    .collect(),
            ),
            other => other.clone(),
        }
    }

    fn apply(&self, strategy: &Strategy, value: &str) -> String {
        match strategy {
            Strategy::Full => "***".to_string(),
            Strategy::Partial {
                keep_prefix,
                keep_suffix,
            } => {
                let chars: Vec<char> = value.chars().collect();
                if chars.len() <= keep_prefix + keep_suffix {
                    return "***".to_string();
                }
                let head: String = chars[..*keep_prefix].iter().collect();
                let tail: String = chars[chars.len() - keep_suffix..].iter().collect();
                format!("{head}***{tail}")
            }
            Strategy::Hash => {
                type HmacSha256 = Hmac<Sha256>;
                if let Ok(mut mac) = HmacSha256::new_from_slice(&self.key) {
                    mac.update(value.as_bytes());
                    hex::encode(mac.finalize().into_bytes())[..16].to_string()
                } else {
                    use sha2::Digest;
                    hex::encode(Sha256::digest(value.as_bytes()))[..16].to_string()
                }
            }
            Strategy::Email => match value.split_once('@') {
                Some((local, domain)) => {
                    let first = local.chars().next().unwrap_or('*');
                    format!("{first}***@{domain}")
                }
                None => "***".to_string(),
            },
            Strategy::Phone => {
                let digits: String = value.chars().filter(char::is_ascii_digit).collect();
                if digits.len() < 4 {
                    "***".to_string()
                } else {
                    format!("***{}", &digits[digits.len() - 4..])
                }
            }
            Strategy::Null => String::new(),
            Strategy::Opaque => "[masked]".to_string(),
        }
    }
}

fn scalar(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

#[derive(Debug, Clone)]
struct Pattern {
    segments: Vec<String>,
}

impl Pattern {
    fn parse(path: &str) -> Self {
        let segments = path
            .replace('[', ".")
            .replace(']', "")
            .replace("..", ".")
            .trim_matches('.')
            .split('.')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        Self { segments }
    }

    fn matches(&self, path: &str) -> bool {
        let parts: Vec<&str> = path.split('.').filter(|s| !s.is_empty()).collect();
        if self.segments.is_empty() || parts.is_empty() {
            return false;
        }
        // SQL cells carry only the column name; compare it with the rule leaf.
        if parts.len() == 1 {
            return self
                .segments
                .last()
                .is_some_and(|segment| segment == "*" || segment == parts[0]);
        }
        if self.matches_parts(&parts) {
            return true;
        }
        // JSON array indexes are traversal details; `users.card` must match `users.0.card`.
        let without_indexes: Vec<&str> = parts
            .iter()
            .copied()
            .filter(|part| !part.chars().all(|c| c.is_ascii_digit()))
            .collect();
        without_indexes.len() != parts.len()
            && !without_indexes.is_empty()
            && self.matches_parts(&without_indexes)
    }

    fn matches_parts(&self, parts: &[&str]) -> bool {
        if self.segments.len() > parts.len() {
            return false;
        }
        let offset = parts.len() - self.segments.len();
        self.segments
            .iter()
            .enumerate()
            .all(|(i, segment)| segment == "*" || segment == parts[offset + i])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn masker() -> Masker {
        Masker::new(&MaskConfig {
            masked_branches_only: false,
            hash_key: Some("test-key".into()),
            rules: vec![
                MaskRule {
                    path: "*.email".into(),
                    strategy: Strategy::Email,
                },
                MaskRule {
                    path: "users.card".into(),
                    strategy: Strategy::Hash,
                },
                MaskRule {
                    path: "*.phone".into(),
                    strategy: Strategy::Phone,
                },
            ],
        })
    }

    #[test]
    fn masks_nested_documents_and_arrays() {
        let doc = serde_json::json!({
            "users": [{"email": "alice@example.com", "card": "4111111111111111", "phone": "+15551234567"}]
        });
        let out = masker().mask_json(&doc);
        assert_eq!(out["users"][0]["email"], "a***@example.com");
        assert_eq!(out["users"][0]["phone"], "***4567");
        assert_eq!(out["users"][0]["card"].as_str().map(str::len), Some(16));
        assert_ne!(out["users"][0]["card"], "4111111111111111");
    }

    #[test]
    fn hash_is_deterministic_across_documents() {
        let one = masker().mask_cell("card", "4111").expect("rule");
        let two = masker().mask_cell("card", "4111").expect("rule");
        assert_eq!(one, two);
        assert_eq!(one.len(), 16);
    }
}
