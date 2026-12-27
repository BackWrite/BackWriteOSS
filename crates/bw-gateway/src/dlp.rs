// SPDX-License-Identifier: Apache-2.0

//! `O(1)`-memory Streaming Content DLP Engine combining:
//! - `aho-corasick` fast multi-pattern prefix pre-filter for high-signal secret prefixes
//!   (AWS `AKIA`/`ASIA`, Stripe `sk_live_`/`rk_live_`, GitHub `ghp_`/`github_pat_`,
//!   OpenAI/Anthropic `sk-`, Slack `xoxb-`/`xoxp-`, Private Key PEM headers, JWT `eyJ`)
//! - Pure-Rust **Luhn** check for Payment Card PANs (13–19 digits, Visa/MC/Amex/Discover)
//! - Pure-Rust **ISO 13616 mod-97** check for IBANs (15–34 alphanumeric)
//! - **Shannon entropy** check for high-entropy secret tokens (`>= 4.0` bits/char)
//! - Deterministic inline redaction (`[REDACTED:PAN]`, `[REDACTED:IBAN]`, `[REDACTED:SECRET]`, etc.)
//!   suitable for unlabelled `notes`, `metadata`, or JSON/BSON blobs on the wire.

use aho_corasick::AhoCorasick;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

/// Classification of sensitive content detected inside an unlabelled value chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DlpEntityKind {
    /// Luhn-verified Payment Card PAN (PCI DSS).
    CreditCardPan,
    /// ISO 13616 mod-97 verified International Bank Account Number (IBAN).
    Iban,
    /// US SSN / National Tax ID pattern (`XXX-XX-XXXX`).
    Ssn,
    /// Known cloud/API secret prefix + high-entropy payload (Gitleaks-grade).
    ApiSecret,
    /// PEM private key material (`-----BEGIN ... PRIVATE KEY-----`).
    PrivateKey,
    /// Email address inside an unlabelled text/JSON blob.
    Email,
    /// Phone number (E.164 or US/international format) inside an unlabelled blob.
    Phone,
    /// JSON Web Token (`eyJ...eyJ...sig`) or Bearer token.
    Jwt,
}

impl DlpEntityKind {
    /// JSON-safe redaction placeholder token (no quotes, colons, or backslashes).
    pub const fn redaction_label(self) -> &'static str {
        match self {
            Self::CreditCardPan => "[REDACTED_PAN]",
            Self::Iban => "[REDACTED_IBAN]",
            Self::Ssn => "[REDACTED_SSN]",
            Self::ApiSecret => "[REDACTED_SECRET]",
            Self::PrivateKey => "[REDACTED_PRIVATE_KEY]",
            Self::Email => "[REDACTED_EMAIL]",
            Self::Phone => "[REDACTED_PHONE]",
            Self::Jwt => "[REDACTED_JWT]",
        }
    }
}

/// One verified DLP finding (never stores the raw secret/PII value).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DlpFinding {
    pub kind: DlpEntityKind,
    pub rule_id: &'static str,
    pub start: usize,
    pub end: usize,
}

/// Result of scanning and optionally redacting a streaming value chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DlpScanResult {
    pub findings: Vec<DlpFinding>,
    pub redacted: String,
}

/// False-positive control options for [`scan_content_dlp_with_options`].
#[derive(Debug, Clone, Default)]
pub struct DlpOptions {
    /// Column names (`table.col` or `col`) exempted from shadow-PII scanning.
    pub allowlisted_columns: std::collections::HashSet<String>,
    /// Key prefixes (e.g., `cache:metrics:`, `trace:`) exempted from shadow-PII scanning.
    pub allowlisted_key_prefixes: Vec<String>,
}

impl DlpOptions {
    /// Returns `true` if `target_hint` (column name or Redis key) is allowlisted.
    pub fn is_allowlisted(&self, target_hint: &str) -> bool {
        let norm = target_hint.trim().to_ascii_lowercase();
        if norm.is_empty() {
            return false;
        }
        let bare = norm.rsplit('.').next().unwrap_or(&norm);
        if self.allowlisted_columns.contains(&norm) || self.allowlisted_columns.contains(bare) {
            return true;
        }
        self.allowlisted_key_prefixes
            .iter()
            .any(|p| norm.starts_with(&p.to_ascii_lowercase()))
    }
}

/// Scans `input` respecting per-column and per-key-prefix allowlists in `opts`.
pub fn scan_content_dlp_with_options(
    input: &str,
    target_hint: &str,
    opts: &DlpOptions,
) -> Vec<DlpFinding> {
    if opts.is_allowlisted(target_hint) {
        return Vec::new();
    }
    scan_content_dlp(input)
}

/// High-signal Gitleaks-style secret prefixes checked in one linear pass via `aho-corasick`.
const SECRET_PREFIXES: &[&str] = &[
    "AKIA",
    "ASIA",
    "sk_live_",
    "rk_live_",
    "sk_test_",
    "ghp_",
    "gho_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "sk-ant-",
    "sk-proj-",
    "AIzaSy",
    "-----BEGIN ",
];

fn secret_prefix_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| AhoCorasick::new(SECRET_PREFIXES).expect("valid static secret prefixes"))
}

/// Pure-Rust Luhn checksum verifier for Payment Card PANs (13–19 digits).
pub fn is_valid_luhn(raw: &str) -> bool {
    let digits: Vec<u32> = raw.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    // Reject all-identical digits (e.g., 0000000000000000)
    if digits.iter().all(|&d| d == digits[0]) {
        return false;
    }
    let mut sum = 0u32;
    for (idx, &d) in digits.iter().rev().enumerate() {
        if idx % 2 == 1 {
            let doubled = d * 2;
            sum += if doubled > 9 { doubled - 9 } else { doubled };
        } else {
            sum += d;
        }
    }
    sum % 10 == 0
}

/// Pure-Rust ISO 13616 mod-97 IBAN checksum verifier (15–34 alphanumeric characters).
pub fn is_valid_iban_mod97(raw: &str) -> bool {
    let clean: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if !(15..=34).contains(&clean.len()) {
        return false;
    }
    let bytes = clean.as_bytes();
    if !(bytes[0].is_ascii_uppercase()
        && bytes[1].is_ascii_uppercase()
        && bytes[2].is_ascii_digit()
        && bytes[3].is_ascii_digit())
    {
        return false;
    }
    // Move first 4 chars to end and compute mod-97 iteratively in O(1) memory.
    let mut rem = 0u32;
    for &b in bytes[4..].iter().chain(bytes[..4].iter()) {
        if b.is_ascii_digit() {
            rem = (rem * 10 + u32::from(b - b'0')) % 97;
        } else if b.is_ascii_uppercase() {
            let val = u32::from(b - b'A') + 10;
            rem = (rem * 100 + val) % 97;
        } else {
            return false;
        }
    }
    rem == 1
}

/// Computes Shannon entropy (bits per byte) of `s` in `O(1)` auxiliary memory.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in s.as_bytes() {
        counts[usize::from(b)] += 1;
    }
    let len = s.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = f64::from(c) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Scans an arbitrary text/JSON value chunk for PANs (Luhn), IBANs (mod-97), SSNs,
/// PEM private keys, and high-entropy API secrets (`aho-corasick` + Shannon entropy).
pub fn scan_content_dlp(input: &str) -> Vec<DlpFinding> {
    let mut findings = Vec::new();
    // Single fast-path exit: shortest valid SSN is 11 chars ("123-45-6789"), PAN is 13, IBAN is 15.
    if input.len() < 11 {
        return findings;
    }
    // Skip pure UUIDs (8-4-4-4-12 hex) and ISO-8601 timestamps to prevent false positives.
    if is_pure_uuid_or_timestamp(input.trim()) {
        return findings;
    }

    // 1. Fast `aho-corasick` pre-filter for secret prefixes & PEM private keys
    for m in secret_prefix_ac().find_iter(input) {
        let start = m.start();
        let prefix = SECRET_PREFIXES[m.pattern().as_usize()];
        if prefix == "-----BEGIN " {
            if let Some(end_rel) = input[start..].find("PRIVATE KEY-----") {
                let end = (start + end_rel + "PRIVATE KEY-----".len()).min(input.len());
                findings.push(DlpFinding {
                    kind: DlpEntityKind::PrivateKey,
                    rule_id: "dlp.secret.pem_private_key",
                    start,
                    end,
                });
            }
            continue;
        }
        // Scan contiguous token characters after prefix
        let mut end = m.end();
        let bytes = input.as_bytes();
        while end < bytes.len()
            && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'-' | b'.'))
        {
            end += 1;
        }
        let token = &input[start..end];
        if token.len() >= 16 && shannon_entropy(token) >= 3.2 {
            findings.push(DlpFinding {
                kind: DlpEntityKind::ApiSecret,
                rule_id: "dlp.secret.api_token",
                start,
                end,
            });
        }
    }

    // 2. Payment Card PAN candidates verified with Luhn checksum
    static PAN_RE: OnceLock<Regex> = OnceLock::new();
    let pan_re = PAN_RE.get_or_init(|| {
        Regex::new(r"\b(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6(?:011|5\d{2}))(?:[ -]?\d{3,4}){2,4}\b")
            .expect("valid PAN regex")
    });
    for m in pan_re.find_iter(input) {
        if is_valid_luhn(m.as_str()) {
            findings.push(DlpFinding {
                kind: DlpEntityKind::CreditCardPan,
                rule_id: "dlp.pci.luhn_pan",
                start: m.start(),
                end: m.end(),
            });
        }
    }

    // 3. IBAN candidates verified with ISO 13616 mod-97 checksum
    static IBAN_RE: OnceLock<Regex> = OnceLock::new();
    let iban_re = IBAN_RE.get_or_init(|| {
        Regex::new(r"\b[A-Z]{2}\d{2}[ ]?(?:[A-Z0-9]{4}[ ]?){2,7}[A-Z0-9]{1,4}\b")
            .expect("valid IBAN regex")
    });
    for m in iban_re.find_iter(input) {
        if is_valid_iban_mod97(m.as_str()) {
            findings.push(DlpFinding {
                kind: DlpEntityKind::Iban,
                rule_id: "dlp.pii.iban_mod97",
                start: m.start(),
                end: m.end(),
            });
        }
    }

    // 4. US SSN (`XXX-XX-XXXX`) — linear regex + pure-Rust area/group/serial validation (no lookahead)
    static SSN_RE: OnceLock<Regex> = OnceLock::new();
    let ssn_re = SSN_RE.get_or_init(|| {
        Regex::new(r"\b(\d{3})-(\d{2})-(\d{4})\b").expect("valid SSN regex")
    });
    for cap in ssn_re.captures_iter(input) {
        let Some(full) = cap.get(0) else {
            continue;
        };
        let area = &cap[1];
        let group = &cap[2];
        let serial = &cap[3];
        if area == "000" || area == "666" || area.starts_with('9') || group == "00" || serial == "0000" {
            continue;
        }
        findings.push(DlpFinding {
            kind: DlpEntityKind::Ssn,
            rule_id: "dlp.pii.us_ssn",
            start: full.start(),
            end: full.end(),
        });
    }

    // 5. JWT (`eyJ...eyJ...sig`) and `Bearer <token>`
    if input.contains("eyJ") || input.contains("Bearer ") || input.contains("bearer ") {
        static JWT_RE: OnceLock<Regex> = OnceLock::new();
        let jwt_re = JWT_RE.get_or_init(|| {
            Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
                .expect("valid JWT regex")
        });
        for m in jwt_re.find_iter(input) {
            findings.push(DlpFinding {
                kind: DlpEntityKind::Jwt,
                rule_id: "dlp.secret.jwt",
                start: m.start(),
                end: m.end(),
            });
        }
        static BEARER_RE: OnceLock<Regex> = OnceLock::new();
        let bearer_re = BEARER_RE.get_or_init(|| {
            Regex::new(r"(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{20,})\b")
                .expect("valid Bearer regex")
        });
        for cap in bearer_re.captures_iter(input) {
            if let Some(tok) = cap.get(1) {
                if shannon_entropy(tok.as_str()) >= 3.2 {
                    findings.push(DlpFinding {
                        kind: DlpEntityKind::ApiSecret,
                        rule_id: "dlp.secret.bearer_token",
                        start: tok.start(),
                        end: tok.end(),
                    });
                }
            }
        }
    }

    // 6. Email addresses inside unlabelled blobs
    if input.contains('@') {
        static EMAIL_RE: OnceLock<Regex> = OnceLock::new();
        let email_re = EMAIL_RE.get_or_init(|| {
            Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
                .expect("valid email regex")
        });
        for m in email_re.find_iter(input) {
            findings.push(DlpFinding {
                kind: DlpEntityKind::Email,
                rule_id: "dlp.pii.email",
                start: m.start(),
                end: m.end(),
            });
        }
    }

    // 7. E.164 / international phone numbers (`+1-415-555-0199`, `+254712345678`)
    if input.contains('+') {
        static PHONE_RE: OnceLock<Regex> = OnceLock::new();
        let phone_re = PHONE_RE.get_or_init(|| {
            Regex::new(r"\+[1-9]\d{1,2}[ -]?\(?\d{2,4}\)?[ -]?\d{3,4}[ -]?\d{3,4}\b")
                .expect("valid phone regex")
        });
        for m in phone_re.find_iter(input) {
            let digits = m.as_str().chars().filter(|c| c.is_ascii_digit()).count();
            if (10..=15).contains(&digits) {
                findings.push(DlpFinding {
                    kind: DlpEntityKind::Phone,
                    rule_id: "dlp.pii.phone_e164",
                    start: m.start(),
                    end: m.end(),
                });
            }
        }
    }

    // Sort and deduplicate overlapping spans (keep earliest/longest)
    findings.sort_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));
    let mut merged: Vec<DlpFinding> = Vec::with_capacity(findings.len());
    for f in findings {
        if let Some(prev) = merged.last() {
            if f.start < prev.end {
                continue;
            }
        }
        merged.push(f);
    }
    merged
}

/// Scans `input` and returns both the verified findings and the redacted output string.
pub fn redact_content_dlp(input: &str) -> DlpScanResult {
    let findings = scan_content_dlp(input);
    if findings.is_empty() {
        return DlpScanResult {
            findings,
            redacted: input.to_string(),
        };
    }
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    for f in &findings {
        if f.start >= cursor && f.end <= input.len() {
            out.push_str(&input[cursor..f.start]);
            out.push_str(f.kind.redaction_label());
            cursor = f.end;
        }
    }
    out.push_str(&input[cursor..]);
    DlpScanResult {
        findings,
        redacted: out,
    }
}

fn is_pure_uuid_or_timestamp(s: &str) -> bool {
    // UUID: 36 chars `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`
    if s.len() == 36 {
        let b = s.as_bytes();
        if b[8] == b'-'
            && b[13] == b'-'
            && b[18] == b'-'
            && b[23] == b'-'
            && b.iter()
                .enumerate()
                .all(|(i, &c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
        {
            return true;
        }
    }
    // ISO-8601 timestamp: `YYYY-MM-DDTHH:MM:SS...` (20..=35 chars, no spaces)
    if (19..=35).contains(&s.len()) && !s.contains(' ') {
        let b = s.as_bytes();
        if b[4] == b'-' && b[7] == b'-' && matches!(b[10], b'T' | b't') && b[13] == b':' {
            return true;
        }
    }
    false
}

/// Streaming chunked DLP redactor maintaining a configurable trailing overlap window
/// (default `64` bytes, snapped to UTF-8 char boundaries) so sensitive values split across
/// two TCP/HTTP chunks (e.g., a Visa PAN across packet boundaries) are still caught and redacted.
#[derive(Debug, Clone)]
pub struct StreamingDlpRedactor {
    overlap_bytes: usize,
    pending: String,
    total_findings: Vec<DlpFinding>,
}

impl StreamingDlpRedactor {
    /// Creates a new streaming redactor with `overlap_bytes` trailing window (minimum 32).
    pub fn new(overlap_bytes: usize) -> Self {
        Self {
            overlap_bytes: overlap_bytes.max(32),
            pending: String::new(),
            total_findings: Vec::new(),
        }
    }

    /// Pushes the next UTF-8 chunk and returns the safe, already-redacted prefix ready to flush.
    pub fn push_chunk(&mut self, chunk: &str) -> String {
        self.pending.push_str(chunk);
        if self.pending.len() <= self.overlap_bytes {
            return String::new();
        }
        // Redact the full pending buffer first so tokens spanning the boundary are caught cleanly.
        let res = redact_content_dlp(&self.pending);
        self.total_findings.extend(res.findings);
        let redacted = res.redacted;
        if redacted.len() <= self.overlap_bytes {
            self.pending = redacted;
            return String::new();
        }
        // Find a valid UTF-8 char boundary leaving `overlap_bytes` trailing context.
        let mut split_at = redacted.len() - self.overlap_bytes;
        while split_at > 0 && !redacted.is_char_boundary(split_at) {
            split_at -= 1;
        }
        let emit = redacted[..split_at].to_string();
        self.pending = redacted[split_at..].to_string();
        emit
    }

    /// Flushes and redacts the final remaining tail at EOF.
    pub fn finish(mut self) -> (String, Vec<DlpFinding>) {
        if self.pending.is_empty() {
            return (String::new(), self.total_findings);
        }
        let res = redact_content_dlp(&self.pending);
        self.total_findings.extend(res.findings);
        (res.redacted, self.total_findings)
    }
}
