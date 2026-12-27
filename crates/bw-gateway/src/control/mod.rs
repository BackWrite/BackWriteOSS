// SPDX-License-Identifier: Apache-2.0

//! Universal Database Command Control Engine (`bw-gateway::control`).
//!
//! Replaces per-engine hardcoded blocklists with:
//! - [`ops::UniversalOp`] canonical operation taxonomy
//! - [`maps::CommandRegistry`] compile-time `phf` `O(1)` maps + hot-reloadable overrides
//! - [`scanners`] deep structural SQL / BSON / RESP scanners
//! - [`pointers::DataPointer`] canonical resource addressing (`sql://`, `doc://`, `kv://`, `olap://`)
//! - [`catchers`] obfuscation, homoglyph, tautology, dynamic-SQL, cross-tenant, and cost traps
//! - [`decision::ControlDecision`] unified policy evaluation output

pub mod catchers;
pub mod decision;
pub mod maps;
pub mod ops;
pub mod pointers;
pub mod scanners;

pub use catchers::{is_mongo_filter_tautological, run_sql_catchers, CatcherHit};
pub use decision::{evaluate_scan, ControlDecision};
pub use maps::{
    lookup_clickhouse_op, lookup_cloud_nosql_op, lookup_cql_op, lookup_cypher_op,
    lookup_elastic_op, lookup_mongo_op, lookup_resp_op, lookup_sql_command_op,
    lookup_sql_function_op, CommandRegistry, EngineFamily,
};
pub use ops::UniversalOp;
pub use pointers::{DataPointer, PointerResolver};
pub use scanners::{scan_mongo_bson_deep, scan_resp_deep, scan_sql_deep, ScanReport};
