// SPDX-License-Identifier: Apache-2.0

//! Wire-level PII cryptography (`AES-256-GCM`), `HKDF-SHA256` key derivation,
//! deterministic `HMAC-SHA256` blind indexes, format-preserving masking,
//! FK-consistent synthetic substitution, side-channel DB error/`NOTICE` scrubbing,
//! schema introspection filtering, and CDC payload scrubbing.

use crate::error::{GatewayError, GatewayResult};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock, RwLock};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Column-level PII protection mode enforced by the 7-layer policy matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum ColumnPolicy {
    /// Authorized human/admin session: decrypt `enc_v*` transparently to plaintext.
    AllowPlaintext,
    /// Allow writing to this column (encrypting on wire when configured as PII).
    AllowWrite,
    /// Read-only access (rejects writes).
    ReadOnly,
    /// Format-preserving redaction (`j***@acme.com`, `***-**-1234`).
    MaskRead,
    /// Return raw `enc_v<N>:...` authenticated ciphertext without decrypting.
    CiphertextOnly,
    /// Allow exact-match `WHERE` lookups via HMAC blind index only; never return plaintext.
    BlindIndexOnly,
    /// Deterministic FK-consistent fake value (`user_8492@example.test`) across joined tables.
    SyntheticSwap,
    /// Strip column completely from `SELECT *`, result sets, and schema introspection.
    DenyHidden,
}

/// Pluggable key provider trait (OSS: [`LocalKeyProvider`]; ENT: AWS/GCP KMS, Vault, PKCS#11 HSM).
pub trait KeyProvider: Send + Sync {
    /// Returns the currently active key version used for new encryptions (e.g., `1` -> `enc_v1`).
    fn active_version(&self) -> u32;

    /// Returns the 32-byte `AES-256-GCM` encryption key for `version` wrapped in [`Zeroizing`].
    ///
    /// # Errors
    /// Returns [`GatewayError::Crypto`] if `version` is unknown or key derivation fails.
    fn encryption_key(&self, version: u32) -> GatewayResult<Zeroizing<[u8; 32]>>;

    /// Returns the 32-byte `HMAC-SHA256` blind-index subkey for `version` wrapped in [`Zeroizing`].
    ///
    /// # Errors
    /// Returns [`GatewayError::Crypto`] if `version` is unknown or key derivation fails.
    fn blind_index_key(&self, version: u32) -> GatewayResult<Zeroizing<[u8; 32]>>;
}

/// Pluggable PII transformation interface implemented by [`CryptoEngine`].
pub trait PiiTransformer: Send + Sync {
    /// Encrypts `plaintext` into a versioned `AES-256-GCM` envelope (`enc_v<N>:<nonce>:<ct>`).
    ///
    /// # Errors
    /// Returns [`GatewayError::Crypto`] on encryption failure.
    fn encrypt_field(&self, plaintext: &str, aad: &str) -> GatewayResult<String>;

    /// Decrypts a versioned `enc_v<N>:...` envelope into a [`Zeroizing<String>`].
    ///
    /// # Errors
    /// Returns [`GatewayError::Crypto`] if malformed, key version missing, or tag invalid.
    fn decrypt_field(&self, envelope: &str, aad: &str) -> GatewayResult<Zeroizing<String>>;

    /// Computes a deterministic, normalized `HMAC-SHA256` blind index (`bidx:<hex>`).
    ///
    /// # Errors
    /// Returns [`GatewayError::Crypto`] if key derivation fails.
    fn blind_index(&self, plaintext: &str) -> GatewayResult<String>;
}

/// Local versioned keyring deriving separate AES-GCM and HMAC blind-index subkeys
/// via `HKDF-SHA256`, wrapping all raw key material in `Zeroizing<[u8; 32]>`.
pub struct LocalKeyProvider {
    active_version: RwLock<u32>,
    masters: RwLock<HashMap<u32, Zeroizing<[u8; 32]>>>,
}

impl std::fmt::Debug for LocalKeyProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let active = self.active_version.read().map(|g| *g).unwrap_or(1);
        f.debug_struct("LocalKeyProvider")
            .field("active_version", &active)
            .field("masters", &"<redacted>")
            .finish()
    }
}

impl LocalKeyProvider {
    /// Creates a new [`LocalKeyProvider`] initialized with key version `1`.
    pub fn new(master_key_v1: [u8; 32]) -> Self {
        let mut map = HashMap::new();
        map.insert(1, Zeroizing::new(master_key_v1));
        Self {
            active_version: RwLock::new(1),
            masters: RwLock::new(map),
        }
    }

    /// Generates an ephemeral CSPRNG master key for local/test usage.
    pub fn generate_ephemeral() -> Self {
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        Self::new(key)
    }

    /// Loads or creates a persistent `0o600` local master key at `<bw_home>/state/gateway.key`.
    ///
    /// # Errors
    /// Returns [`GatewayError::Io`] or [`GatewayError::Crypto`] if reading/writing fails.
    pub fn load_or_create(bw_home: &std::path::Path) -> GatewayResult<Self> {
        let state_dir = bw_home.join("state");
        std::fs::create_dir_all(&state_dir)
            .map_err(|e| GatewayError::io(format!("create {}", state_dir.display()), e))?;
        let key_path = state_dir.join("gateway.key");
        if key_path.exists() {
            let hex_raw = Zeroizing::new(
                std::fs::read_to_string(&key_path)
                    .map_err(|e| GatewayError::io(format!("read {}", key_path.display()), e))?,
            );
            let decoded = Zeroizing::new(
                hex::decode(hex_raw.trim())
                    .map_err(|e| GatewayError::Crypto(format!("decode gateway.key hex: {e}")))?,
            );
            if decoded.len() != 32 {
                return Err(GatewayError::Crypto(
                    "gateway.key must decode to exactly 32 bytes".to_string(),
                ));
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&decoded);
            return Ok(Self::new(key));
        }

        let mut key = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut key[..]);
        let hex_encoded = Zeroizing::new(hex::encode(&key[..]));
        if let Some(parent) = key_path.parent() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
                    .map_err(|e| GatewayError::io(format!("chmod 0700 {}", parent.display()), e))?;
            }
        }
        std::fs::write(&key_path, hex_encoded.as_bytes())
            .map_err(|e| GatewayError::io(format!("write {}", key_path.display()), e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| GatewayError::io(format!("chmod 0600 {}", key_path.display()), e))?;
        }
        Ok(Self::new(*key))
    }

    /// Registers a new rotated key version and promotes it to active without
    /// breaking decryption of older `enc_v<old>` envelopes.
    ///
    /// # Errors
    /// Returns [`GatewayError::Crypto`] if `version == 0` or the lock is poisoned.
    pub fn rotate_key(&self, version: u32, new_master_key: [u8; 32]) -> GatewayResult<()> {
        if version == 0 {
            return Err(GatewayError::Crypto("key version must be >= 1".to_string()));
        }
        let mut masters = self
            .masters
            .write()
            .map_err(|_| GatewayError::Crypto("keyring lock poisoned".to_string()))?;
        masters.insert(version, Zeroizing::new(new_master_key));
        let mut active = self
            .active_version
            .write()
            .map_err(|_| GatewayError::Crypto("active_version lock poisoned".to_string()))?;
        *active = version;
        Ok(())
    }

    fn derive_subkey(&self, version: u32, info: &[u8]) -> GatewayResult<Zeroizing<[u8; 32]>> {
        let masters = self
            .masters
            .read()
            .map_err(|_| GatewayError::Crypto("keyring lock poisoned".to_string()))?;
        let master = masters
            .get(&version)
            .ok_or_else(|| GatewayError::Crypto(format!("unknown key version v{version}")))?;
        let hk = Hkdf::<Sha256>::new(Some(b"backwrite-gateway-hkdf-salt-v1"), &master[..]);
        let mut okm = Zeroizing::new([0u8; 32]);
        hk.expand(info, &mut okm[..])
            .map_err(|e| GatewayError::Crypto(format!("HKDF expand failed: {e}")))?;
        Ok(okm)
    }
}

impl KeyProvider for LocalKeyProvider {
    fn active_version(&self) -> u32 {
        self.active_version.read().map(|g| *g).unwrap_or(1)
    }

    fn encryption_key(&self, version: u32) -> GatewayResult<Zeroizing<[u8; 32]>> {
        let info = format!("bw-gateway/aes-256-gcm/v{version}");
        self.derive_subkey(version, info.as_bytes())
    }

    fn blind_index_key(&self, version: u32) -> GatewayResult<Zeroizing<[u8; 32]>> {
        let info = format!("bw-gateway/blind-index/v{version}");
        self.derive_subkey(version, info.as_bytes())
    }
}

/// High-level wire-level PII crypto, blind-index, masking, and synthetic-swap engine.
#[derive(Clone)]
pub struct CryptoEngine {
    keys: Arc<dyn KeyProvider>,
}

impl std::fmt::Debug for CryptoEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CryptoEngine")
            .field("active_version", &self.keys.active_version())
            .finish()
    }
}

impl CryptoEngine {
    /// Creates a new [`CryptoEngine`] backed by `keys`.
    pub fn new(keys: Arc<dyn KeyProvider>) -> Self {
        Self { keys }
    }

    /// Creates an ephemeral [`CryptoEngine`] for local tests or previews.
    pub fn ephemeral() -> Self {
        Self::new(Arc::new(LocalKeyProvider::generate_ephemeral()))
    }

    /// Returns the active key version number.
    pub fn active_version(&self) -> u32 {
        self.keys.active_version()
    }

    /// Returns `true` if `value` is already a Backwrite `enc_v<N>:...` ciphertext envelope.
    pub fn is_encrypted_envelope(value: &str) -> bool {
        let Some(rest) = value.strip_prefix("enc_v") else {
            return false;
        };
        let mut parts = rest.split(':');
        let Some(ver) = parts.next() else {
            return false;
        };
        let Some(nonce) = parts.next() else {
            return false;
        };
        let Some(ct) = parts.next() else {
            return false;
        };
        parts.next().is_none()
            && !ver.is_empty()
            && ver.chars().all(|c| c.is_ascii_digit())
            && !nonce.is_empty()
            && !ct.is_empty()
    }

    /// Computes a normalized domain blind-index (`bidx_dom:<32-hex>`) for email addresses
    /// so agents can search by corporate domain without exposing personal emails.
    ///
    /// # Errors
    /// Returns [`GatewayError::Crypto`] if `value` has no `@domain` or key derivation fails.
    pub fn domain_blind_index(&self, email: &str) -> GatewayResult<String> {
        let Some((_, domain)) = email.trim().rsplit_once('@') else {
            return Err(GatewayError::Crypto(
                "domain_blind_index requires an email containing '@'".to_string(),
            ));
        };
        let norm = domain.trim().to_ascii_lowercase();
        let subkey = self.keys.blind_index_key(self.keys.active_version())?;
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&subkey[..])
            .map_err(|e| GatewayError::Crypto(format!("init domain HMAC: {e}")))?;
        mac.update(b"domain:");
        mac.update(norm.as_bytes());
        let tag = hex::encode(mac.finalize().into_bytes());
        Ok(format!("bidx_dom:{}", &tag[..32]))
    }

    /// Deterministic FK-consistent synthetic substitution keyed by the blind-index HMAC
    /// (`alice@acme.com` always maps to the same `user_<hex>@example.test` across every table).
    ///
    /// # Errors
    /// Returns [`GatewayError::Crypto`] if key derivation fails.
    pub fn synthetic_swap(&self, value: &str, column_hint: &str) -> GatewayResult<String> {
        let bidx = self.blind_index(value)?;
        let token = bidx.strip_prefix("bidx:").unwrap_or(&bidx);
        let short = &token[..12.min(token.len())];
        let hint = column_hint.to_ascii_lowercase();
        if value.contains('@') || hint.contains("email") {
            Ok(format!("user_{short}@example.test"))
        } else if hint.contains("phone") || hint.contains("mobile") {
            let digits = u32::from_str_radix(&short[..8.min(short.len())], 16).unwrap_or(1000);
            Ok(format!(
                "+1-555-{:03}-{:04}",
                (digits / 10_000) % 1000,
                digits % 10_000
            ))
        } else if hint.contains("ssn") {
            let digits = u32::from_str_radix(&short[..8.min(short.len())], 16).unwrap_or(1234);
            Ok(format!(
                "900-{:02}-{:04}",
                (digits / 10_000) % 100,
                digits % 10_000
            ))
        } else {
            Ok(format!("syn_{short}"))
        }
    }

    /// Applies the declared [`ColumnPolicy`] when returning a database cell to a client/agent.
    ///
    /// Returns `Ok(None)` when the policy is [`ColumnPolicy::DenyHidden`].
    ///
    /// # Errors
    /// Returns [`GatewayError::Crypto`] if decryption or encryption fails.
    pub fn transform_for_read(
        &self,
        raw_value: &str,
        policy: ColumnPolicy,
        column_name: &str,
        aad: &str,
    ) -> GatewayResult<Option<String>> {
        match policy {
            ColumnPolicy::DenyHidden => Ok(None),
            ColumnPolicy::AllowPlaintext | ColumnPolicy::AllowWrite | ColumnPolicy::ReadOnly => {
                if Self::is_encrypted_envelope(raw_value) {
                    let pt = self.decrypt_field(raw_value, aad)?;
                    Ok(Some(pt.as_str().to_string()))
                } else {
                    Ok(Some(raw_value.to_string()))
                }
            }
            ColumnPolicy::MaskRead => {
                let pt = if Self::is_encrypted_envelope(raw_value) {
                    self.decrypt_field(raw_value, aad)?
                } else {
                    Zeroizing::new(raw_value.to_string())
                };
                Ok(Some(mask_read_format(&pt, column_name)))
            }
            ColumnPolicy::CiphertextOnly => {
                if Self::is_encrypted_envelope(raw_value) {
                    Ok(Some(raw_value.to_string()))
                } else {
                    Ok(Some(self.encrypt_field(raw_value, aad)?))
                }
            }
            ColumnPolicy::BlindIndexOnly => {
                let pt = if Self::is_encrypted_envelope(raw_value) {
                    self.decrypt_field(raw_value, aad)?
                } else {
                    Zeroizing::new(raw_value.to_string())
                };
                Ok(Some(self.blind_index(&pt)?))
            }
            ColumnPolicy::SyntheticSwap => {
                let pt = if Self::is_encrypted_envelope(raw_value) {
                    self.decrypt_field(raw_value, aad)?
                } else {
                    Zeroizing::new(raw_value.to_string())
                };
                Ok(Some(self.synthetic_swap(&pt, column_name)?))
            }
        }
    }

    /// Scrubs or encrypts sensitive PII fields inside a JSON CDC event payload
    /// (PostgreSQL WAL, MySQL binlog, MongoDB oplog) **before** publishing to
    /// Valkey 8 or NATS JetStream.
    ///
    /// # Errors
    /// Returns [`GatewayError::Crypto`] if encryption fails.
    pub fn scrub_cdc_event_json(
        &self,
        payload: &mut serde_json::Value,
        pii_columns: &HashSet<String>,
        mode: ColumnPolicy,
    ) -> GatewayResult<u64> {
        let mut scrubbed = 0u64;
        self.scrub_json_recursive(payload, pii_columns, mode, &mut scrubbed)?;
        Ok(scrubbed)
    }

    fn scrub_json_recursive(
        &self,
        node: &mut serde_json::Value,
        pii_columns: &HashSet<String>,
        mode: ColumnPolicy,
        count: &mut u64,
    ) -> GatewayResult<()> {
        match node {
            serde_json::Value::Object(map) => {
                let mut to_remove = Vec::new();
                for (k, v) in map.iter_mut() {
                    let k_lc = k.to_ascii_lowercase();
                    if pii_columns.contains(&k_lc) {
                        if let Some(raw) = v.as_str() {
                            match self.transform_for_read(raw, mode, k, k)? {
                                Some(replaced) => {
                                    *v = serde_json::Value::String(replaced);
                                    *count = count.saturating_add(1);
                                }
                                None => {
                                    to_remove.push(k.clone());
                                    *count = count.saturating_add(1);
                                }
                            }
                            continue;
                        }
                    }
                    self.scrub_json_recursive(v, pii_columns, mode, count)?;
                }
                for key in to_remove {
                    map.remove(&key);
                }
            }
            serde_json::Value::Array(items) => {
                for item in items.iter_mut() {
                    self.scrub_json_recursive(item, pii_columns, mode, count)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

impl PiiTransformer for CryptoEngine {
    fn encrypt_field(&self, plaintext: &str, aad: &str) -> GatewayResult<String> {
        let version = self.keys.active_version();
        let raw_key = self.keys.encryption_key(version)?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&raw_key[..]));

        let mut nonce_bytes = Zeroizing::new([0u8; 12]);
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes[..]);
        let nonce = Nonce::from_slice(&nonce_bytes[..]);

        let ct = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| GatewayError::Crypto("AES-256-GCM encryption failed".to_string()))?;

        let nonce_b64 = URL_SAFE_NO_PAD.encode(&nonce_bytes[..]);
        let ct_b64 = URL_SAFE_NO_PAD.encode(&ct);
        Ok(format!("enc_v{version}:{nonce_b64}:{ct_b64}"))
    }

    fn decrypt_field(&self, envelope: &str, aad: &str) -> GatewayResult<Zeroizing<String>> {
        let Some(rest) = envelope.strip_prefix("enc_v") else {
            return Err(GatewayError::Crypto(
                "ciphertext envelope missing 'enc_v' prefix".to_string(),
            ));
        };
        let parts: Vec<&str> = rest.split(':').collect();
        if parts.len() != 3 {
            return Err(GatewayError::Crypto(
                "ciphertext envelope must have 3 colon-separated fields".to_string(),
            ));
        }
        let version: u32 = parts[0]
            .parse()
            .map_err(|_| GatewayError::Crypto("invalid key version in envelope".to_string()))?;
        let nonce_vec = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(parts[1])
                .map_err(|_| GatewayError::Crypto("invalid base64url nonce".to_string()))?,
        );
        if nonce_vec.len() != 12 {
            return Err(GatewayError::Crypto(
                "AES-256-GCM nonce must be exactly 12 bytes".to_string(),
            ));
        }
        let ct_vec = URL_SAFE_NO_PAD
            .decode(parts[2])
            .map_err(|_| GatewayError::Crypto("invalid base64url ciphertext".to_string()))?;

        let raw_key = self.keys.encryption_key(version)?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&raw_key[..]));
        let plaintext_bytes = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce_vec[..]),
                    Payload {
                        msg: &ct_vec,
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| {
                    GatewayError::Crypto(
                        "AES-256-GCM authentication failed (tampered ciphertext, tag, or AAD)"
                            .to_string(),
                    )
                })?,
        );
        let text = String::from_utf8(plaintext_bytes.to_vec())
            .map_err(|_| GatewayError::Crypto("decrypted plaintext is not valid UTF-8".into()))?;
        Ok(Zeroizing::new(text))
    }

    fn blind_index(&self, plaintext: &str) -> GatewayResult<String> {
        let normalized = Zeroizing::new(plaintext.trim().to_ascii_lowercase());
        // Always derive blind-index using key v1 (or active if v1 absent) for search stability.
        let subkey = self
            .keys
            .blind_index_key(1)
            .or_else(|_| self.keys.blind_index_key(self.keys.active_version()))?;
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&subkey[..])
            .map_err(|e| GatewayError::Crypto(format!("init blind-index HMAC: {e}")))?;
        mac.update(normalized.as_bytes());
        let hex_digest = hex::encode(mac.finalize().into_bytes());
        Ok(format!("bidx:{hex_digest}"))
    }
}

impl CryptoEngine {
    /// Computes a deterministic, tenant-scoped vaultless token (`tok_<kind>_<16-hex>`)
    /// using HMAC-SHA256 keyed by the active blind-index subkey + `tenant_id` + `entity_kind`.
    /// Agents can safely `JOIN`, `GROUP BY`, and `COUNT(DISTINCT)` on tokenized PANs/IBANs/emails
    /// without last-4 collisions and without cross-tenant correlation.
    ///
    /// # Errors
    /// Returns [`GatewayError::Crypto`] if HMAC initialization fails.
    pub fn deterministic_token(
        &self,
        tenant_id: &str,
        entity_kind: &str,
        plaintext: &str,
    ) -> GatewayResult<String> {
        let normalized = plaintext.trim().to_ascii_lowercase();
        let kind_slug: String = entity_kind
            .trim()
            .to_ascii_lowercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        let subkey = self.keys.blind_index_key(self.keys.active_version())?;
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&subkey[..])
            .map_err(|e| GatewayError::Crypto(format!("init deterministic token HMAC: {e}")))?;
        mac.update(b"bw:tok:v1:");
        mac.update(tenant_id.trim().as_bytes());
        mac.update(b":");
        mac.update(kind_slug.as_bytes());
        mac.update(b":");
        mac.update(normalized.as_bytes());
        let digest = mac.finalize().into_bytes();
        Ok(format!("tok_{kind_slug}_{}", hex::encode(&digest[..8])))
    }
}

/// Applies format-preserving masking (`j***@acme.com`, `***-**-1234`, `***-***-4567`).
pub fn mask_read_format(plaintext: &str, column_hint: &str) -> String {
    let trimmed = plaintext.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let hint = column_hint.to_ascii_lowercase();
    if let Some((local, domain)) = trimmed.split_once('@') {
        let first = local.chars().next().unwrap_or('*');
        return format!("{first}***@{domain}");
    }
    if hint.contains("ssn")
        || (trimmed.len() == 11 && trimmed.as_bytes()[3] == b'-' && trimmed.as_bytes()[6] == b'-')
    {
        let tail: String = trimmed
            .chars()
            .rev()
            .take(4)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        return format!("***-**-{tail}");
    }
    if hint.contains("pan") || hint.contains("card") || crate::dlp::is_valid_luhn(trimmed) {
        let digits: String = trimmed.chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() >= 13 {
            let last4 = &digits[digits.len() - 4..];
            // PCI DSS 4.0.1 Req 3.4.1 optional BIN-preserving (`first6_last4`) mode
            if hint.contains("bin") || hint.contains("first6_last4") {
                return mask_pan_bin_preserving(&digits);
            }
            return format!("****-****-****-{last4}");
        }
    }
    if hint.contains("iban") || crate::dlp::is_valid_iban_mod97(trimmed) {
        let clean: String = trimmed
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_uppercase())
            .collect();
        if clean.len() >= 15 {
            let prefix = &clean[..4];
            let last2 = &clean[clean.len() - 2..];
            return format!("{prefix} **** **** **** **{last2}");
        }
    }
    if hint.contains("phone") || hint.contains("mobile") {
        let digits: String = trimmed.chars().filter(|c| c.is_ascii_digit()).collect();
        let last4 = if digits.len() >= 4 {
            &digits[digits.len() - 4..]
        } else {
            "****"
        };
        return format!("***-***-{last4}");
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 2 {
        "***".to_string()
    } else {
        format!("{}***{}", chars[0], chars[chars.len() - 1])
    }
}

/// PCI DSS 4.0.1 Req 3.4.1 optional BIN-preserving PAN mask (`4532-01**-****-0366`)
/// displaying the first 6 digits (BIN) and last 4 digits so support/fraud teams can
/// identify card networks without requiring `AllowPlaintext`.
pub fn mask_pan_bin_preserving(pan: &str) -> String {
    let digits: String = pan.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() < 13 {
        return "****-****-****-****".to_string();
    }
    let first4 = &digits[..4];
    let bin56 = &digits[4..6];
    let last4 = &digits[digits.len() - 4..];
    format!("{first4}-{bin56}**-****-{last4}")
}

/// Scrubs side-channel PII leaks from database `ErrorResponse`, `NoticeResponse`,
/// `WARNING`, and `RAISE` messages before forwarding them to AI agents or logs.
///
/// Specifically neutralizes:
/// - Postgres `Key (email)=(alice@acme.com) already exists`
/// - MySQL `Duplicate entry 'alice@acme.com' for key ...`
/// - Inline email addresses, SSNs, 16-digit card numbers, `bw_tok_...`, and URI passwords.
pub fn scrub_error_message(message: &str) -> String {
    static PG_KEY_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static MYSQL_DUP_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static EMAIL_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static SSN_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static CARD_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static TOKEN_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static URI_PASS_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let mut out = message.to_string();

    if let Some(re) =
        PG_KEY_RE.get_or_init(|| Regex::new(r"(?i)(Key\s*\([^)]+\)\s*=\s*\()([^)]+)(\))").ok())
    {
        out = re.replace_all(&out, "${1}<redacted>${3}").into_owned();
    }
    if let Some(re) =
        MYSQL_DUP_RE.get_or_init(|| Regex::new(r"(?i)(Duplicate entry\s+')([^']+)(')").ok())
    {
        out = re.replace_all(&out, "${1}<redacted>${3}").into_owned();
    }
    if let Some(re) =
        EMAIL_RE.get_or_init(|| Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}").ok())
    {
        out = re.replace_all(&out, "<redacted_email>").into_owned();
    }
    if let Some(re) = SSN_RE.get_or_init(|| Regex::new(r"\b\d{3}-\d{2}-\d{4}\b").ok()) {
        out = re.replace_all(&out, "***-**-****").into_owned();
    }
    if let Some(re) = CARD_RE.get_or_init(|| Regex::new(r"\b(?:\d[ -]*?){13,19}\b").ok()) {
        out = re.replace_all(&out, "<redacted_pan>").into_owned();
    }
    if let Some(re) = TOKEN_RE.get_or_init(|| Regex::new(r"bw_tok_[A-Za-z0-9_-]+").ok()) {
        out = re.replace_all(&out, "bw_tok_<redacted>").into_owned();
    }
    if let Some(re) = URI_PASS_RE
        .get_or_init(|| Regex::new(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:\s/@]*:)([^@\s]+)(@)").ok())
    {
        out = re.replace_all(&out, "${1}***${3}").into_owned();
    }

    // Strip internal VPC private IPv4/ports, cloud metadata IP (169.254.169.254),
    // IPv6 link-local/ULA/loopback (fe80::, fc00::/fd00::, ::1), managed DB hostnames, and stack traces.
    static PRIVATE_IP_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = PRIVATE_IP_RE.get_or_init(|| {
        Regex::new(
            r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|127\.0\.0\.1|169\.254\.169\.254)(?::\d{1,5})?\b",
        )
        .ok()
    }) {
        out = re.replace_all(&out, "<redacted_host>").into_owned();
    }
    static IPV6_PRIV_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = IPV6_PRIV_RE.get_or_init(|| {
        Regex::new(r"(?i)(?:\[?(?:fe80:[0-9a-f:]+|f[cd][0-9a-f]{2}:[0-9a-f:]+|::1)\]?(?::\d{1,5})?)")
            .ok()
    }) {
        out = re.replace_all(&out, "<redacted_host>").into_owned();
    }
    static INTERNAL_HOST_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = INTERNAL_HOST_RE.get_or_init(|| {
        Regex::new(r"\b[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.(?:internal|local|svc\.cluster\.local|rds\.amazonaws\.com|database\.azure\.com|neon\.tech|supabase\.co|cloudsql|cloud\.google\.com|goog)(?::\d{1,5})?\b")
            .ok()
    }) {
        out = re.replace_all(&out, "<redacted_host>").into_owned();
    }
    // Neutralize Postgres `DETAIL:` / `HINT:` / `CONTEXT:` lines that echo offending row values
    static PG_DETAIL_LINE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(re) = PG_DETAIL_LINE_RE.get_or_init(|| {
        Regex::new(r"(?im)^(\s*(?:DETAIL|HINT|CONTEXT):\s*)(.+)$").ok()
    }) {
        out = re
            .replace_all(&out, |caps: &regex::Captures<'_>| {
                let prefix = &caps[1];
                let body = &caps[2];
                let dlp = crate::dlp::redact_content_dlp(body);
                format!("{prefix}{}", dlp.redacted)
            })
            .into_owned();
    }
    if let Some(bt_idx) = out.find("stack backtrace:") {
        out.truncate(bt_idx);
        out.push_str("<redacted_stacktrace>");
    }

    // Also run Streaming Content DLP on error text (catches IBANs, JWTs, AWS/Stripe keys).
    let dlp = crate::dlp::redact_content_dlp(&out);
    if !dlp.findings.is_empty() {
        out = dlp.redacted;
    }

    out
}

/// Filters `DENY_HIDDEN` column rows out of schema introspection result sets
/// (`information_schema.columns`, `pg_catalog.pg_attribute`, `SHOW COLUMNS`, `PRAGMA table_info`).
pub fn filter_introspection_rows(
    rows: Vec<Vec<String>>,
    table_name: Option<&str>,
    column_name_idx: usize,
    hidden_columns: &HashSet<String>,
) -> Vec<Vec<String>> {
    rows.into_iter()
        .filter(|row| {
            let Some(col) = row.get(column_name_idx) else {
                return true;
            };
            let col_lc = col.to_ascii_lowercase();
            if hidden_columns.contains(&col_lc) {
                return false;
            }
            if let Some(tbl) = table_name {
                let qualified = format!("{}.{col_lc}", tbl.to_ascii_lowercase());
                if hidden_columns.contains(&qualified) {
                    return false;
                }
            }
            true
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_gcm_roundtrip_tamper_rejection_and_zero_downtime_key_rotation() {
        let kp = Arc::new(LocalKeyProvider::new([0x11; 32]));
        let crypto = CryptoEngine::new(kp.clone());

        let ct_v1 = crypto
            .encrypt_field("alice@acme.com", "users.email")
            .expect("encrypt v1");
        assert!(ct_v1.starts_with("enc_v1:"));
        assert!(!ct_v1.contains("alice@acme.com"));

        let pt = crypto
            .decrypt_field(&ct_v1, "users.email")
            .expect("decrypt v1");
        assert_eq!(pt.as_str(), "alice@acme.com");

        // Wrong AAD must fail authentication.
        assert!(crypto.decrypt_field(&ct_v1, "users.ssn").is_err());

        // Tampered ciphertext/tag must fail closed.
        let mut tampered = ct_v1.clone();
        let last = tampered.pop().unwrap_or('A');
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert!(crypto.decrypt_field(&tampered, "users.email").is_err());

        // Zero-downtime rotation: rotate to v2; new rows use enc_v2, old enc_v1 rows still decrypt.
        kp.rotate_key(2, [0x22; 32]).expect("rotate to v2");
        let ct_v2 = crypto
            .encrypt_field("bob@acme.com", "users.email")
            .expect("encrypt v2");
        assert!(ct_v2.starts_with("enc_v2:"));
        assert_eq!(
            crypto
                .decrypt_field(&ct_v1, "users.email")
                .expect("decrypt v1 after rotation")
                .as_str(),
            "alice@acme.com"
        );
        assert_eq!(
            crypto
                .decrypt_field(&ct_v2, "users.email")
                .expect("decrypt v2")
                .as_str(),
            "bob@acme.com"
        );
    }

    #[test]
    fn blind_index_masking_synthetic_swap_error_scrub_and_cdc_scrub() {
        let crypto = CryptoEngine::ephemeral();

        // Blind index is deterministic & case/whitespace-normalized.
        let b1 = crypto.blind_index("  Alice@Acme.COM ").expect("bidx 1");
        let b2 = crypto.blind_index("alice@acme.com").expect("bidx 2");
        assert!(b1.starts_with("bidx:"));
        assert_eq!(b1, b2);
        let dom = crypto.domain_blind_index("alice@acme.com").expect("dom");
        assert!(dom.starts_with("bidx_dom:"));

        // Format-preserving masking.
        assert_eq!(
            mask_read_format("john.doe@acme.com", "email"),
            "j***@acme.com"
        );
        assert_eq!(mask_read_format("123-45-6789", "ssn"), "***-**-6789");
        assert_eq!(mask_read_format("+1-555-867-5309", "phone"), "***-***-5309");

        // Synthetic swap is deterministic across joined tables.
        let s1 = crypto
            .synthetic_swap("alice@acme.com", "users.email")
            .expect("syn 1");
        let s2 = crypto
            .synthetic_swap("alice@acme.com", "orders.email")
            .expect("syn 2");
        assert_eq!(s1, s2);
        assert!(s1.ends_with("@example.test"));

        // Side-channel DB error & NOTICE scrubbing strips leaked PII.
        let pg_err =
            "ERROR: duplicate key value violates unique constraint: Key (email)=(alice@acme.com) already exists";
        let scrubbed = scrub_error_message(pg_err);
        assert!(!scrubbed.contains("alice@acme.com"));
        assert!(scrubbed.contains("Key (email)=(<redacted>)"));

        let notice =
            "NOTICE: user 123-45-6789 connected via postgres://admin:s3cr3t@db.local:5432/app";
        let scrubbed_notice = scrub_error_message(notice);
        assert!(!scrubbed_notice.contains("123-45-6789"));
        assert!(!scrubbed_notice.contains("s3cr3t"));

        // Schema introspection filtering strips DENY_HIDDEN columns.
        let hidden: HashSet<String> = ["users.ssn".to_string()].into_iter().collect();
        let rows = vec![
            vec!["0".into(), "id".into(), "INTEGER".into()],
            vec!["1".into(), "ssn".into(), "TEXT".into()],
            vec!["2".into(), "email".into(), "TEXT".into()],
        ];
        let filtered = filter_introspection_rows(rows, Some("users"), 1, &hidden);
        assert_eq!(filtered.len(), 2);
        assert!(filtered.iter().all(|r| r[1] != "ssn"));

        // CDC event scrubbing encrypts/masks before NATS/Valkey publish.
        let mut cdc = serde_json::json!({
            "op": "INSERT",
            "table": "users",
            "after": { "id": 1, "email": "ceo@acme.com", "ssn": "123-45-6789" }
        });
        let pii: HashSet<String> = ["email".into(), "ssn".into()].into_iter().collect();
        let n = crypto
            .scrub_cdc_event_json(&mut cdc, &pii, ColumnPolicy::CiphertextOnly)
            .expect("scrub cdc");
        assert_eq!(n, 2);
        assert!(cdc["after"]["email"]
            .as_str()
            .is_some_and(CryptoEngine::is_encrypted_envelope));
    }
}
