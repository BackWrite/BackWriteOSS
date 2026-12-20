// SPDX-License-Identifier: Apache-2.0

//! Deterministic Synthetic PII Seeder generating safe RFC 2606 `@example.test` emails,
//! `555-01XX` reserved phone numbers, and invalid-prefix `900-XX-XXXX` SSN placeholders
//! so AI agents can populate branch schemas without ever touching real customer data.

use crate::error::{HarnessError, HarnessResult};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// A single synthetic user/customer fixture row guaranteed to contain zero real PII.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyntheticRow {
    /// Deterministic 1-based row ID.
    pub id: u64,
    /// Full synthetic name.
    pub full_name: String,
    /// RFC 2606 reserved `@example.test` email.
    pub email: String,
    /// Reserved fictional North American `555-01XX` phone number.
    pub phone: String,
    /// Invalid-area-prefix `900-XX-XXXX` synthetic SSN placeholder.
    pub ssn_placeholder: String,
    /// Synthetic tenant slug.
    pub tenant_id: String,
}

/// Output produced by [`generate_synthetic_seed`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyntheticSeedBatch {
    /// Deterministic seed string used.
    pub seed: String,
    /// Target SQL table name.
    pub table_name: String,
    /// Generated synthetic rows.
    pub rows: Vec<SyntheticRow>,
    /// Ready-to-run SQL `INSERT` statements.
    pub insert_sql: String,
}

const FIRST_NAMES: &[&str] = &[
    "Amina", "Devon", "Priya", "Mateo", "Lin", "Soren", "Nadia", "Kofi", "Hannah", "Tariq",
    "Elena", "Kenji", "Zara", "Lucas", "Mei", "Omar",
];
const LAST_NAMES: &[&str] = &[
    "Okafor",
    "Lindqvist",
    "Patel",
    "Silva",
    "Tanaka",
    "Vargas",
    "Haddad",
    "Mensah",
    "Novak",
    "Kowalski",
    "Moreau",
    "Sato",
    "Ibrahim",
    "Chen",
    "Reyes",
    "Bauer",
];

/// Deterministically generates `count` (1..=5000) synthetic fixture rows and SQL `INSERT` statements.
///
/// # Errors
/// Returns [`HarnessError::InvalidInput`] if `table_name` is unsafe or `count == 0`.
pub fn generate_synthetic_seed(
    table_name: &str,
    count: usize,
    seed: &str,
) -> HarnessResult<SyntheticSeedBatch> {
    if table_name.is_empty()
        || table_name.len() > 64
        || !table_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(HarnessError::InvalidInput(format!(
            "unsafe SQL table name '{table_name}'"
        )));
    }
    if count == 0 || count > 5000 {
        return Err(HarnessError::InvalidInput(
            "synthetic seed row count must be between 1 and 5000".into(),
        ));
    }
    let effective_seed = if seed.trim().is_empty() {
        "backwrite-default-seed"
    } else {
        seed.trim()
    };
    let mut rows = Vec::with_capacity(count);
    let mut sql = String::new();
    for idx in 1..=count {
        let hash = Sha256::digest(format!("{effective_seed}:{idx}").as_bytes());
        let f_idx = usize::from(hash[0]) % FIRST_NAMES.len();
        let l_idx = usize::from(hash[1]) % LAST_NAMES.len();
        let first = FIRST_NAMES[f_idx];
        let last = LAST_NAMES[l_idx];
        let full_name = format!("{first} {last}");
        let email = format!(
            "{}.{}.{:02x}{:02x}@example.test",
            first.to_ascii_lowercase(),
            last.to_ascii_lowercase(),
            hash[2],
            hash[3]
        );
        let phone = format!("+1-555-01{:02}", usize::from(hash[4]) % 100);
        let ssn_placeholder = format!(
            "900-{:02}-{:04}",
            usize::from(hash[5]) % 100,
            (u16::from(hash[6]) * 256 + u16::from(hash[7])) % 10_000
        );
        let tenant_id = format!("tenant_{:02}", (usize::from(hash[8]) % 8) + 1);
        let id = u64::try_from(idx).unwrap_or(0);
        sql.push_str(&format!(
            "INSERT INTO \"{table_name}\" (id, full_name, email, phone, ssn, tenant_id) \
             VALUES ({id}, '{full_name}', '{email}', '{phone}', '{ssn_placeholder}', '{tenant_id}');\n"
        ));
        rows.push(SyntheticRow {
            id,
            full_name,
            email,
            phone,
            ssn_placeholder,
            tenant_id,
        });
    }
    Ok(SyntheticSeedBatch {
        seed: effective_seed.to_string(),
        table_name: table_name.to_string(),
        rows,
        insert_sql: sql,
    })
}
