// SPDX-License-Identifier: Apache-2.0

//! One-way rights-filtered public-data CDC projection syncers:
//! - [`firestore`]: `Firestore -> Postgres/DuckDB` with deletion & consent-withdrawal propagation
//! - [`mongodb`]: `MongoDB -> ClickHouse/DuckDB` with rights filtering & PII scrubbing

pub mod firestore;
pub mod mongodb;
