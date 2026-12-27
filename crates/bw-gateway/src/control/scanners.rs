// SPDX-License-Identifier: Apache-2.0

//! Deep Structural Scanners (`scanners/`) walking SQL ASTs, MongoDB BSON pipelines
//! (`$out`, `$merge`, `$lookup`, `bulkWrite`, `runCommand`), and RESP commands/transactions
//! to extract canonical [`UniversalOp`]s, [`DataPointer`]s, and [`CatcherHit`]s.

use crate::auth::SessionContext;
use crate::control::catchers::{is_mongo_filter_tautological, run_sql_catchers, CatcherHit};
use crate::control::maps::{CommandRegistry, EngineFamily};
use crate::control::ops::UniversalOp;
use crate::control::pointers::DataPointer;
use bson::{Bson, Document};

/// Maximum recursion depth for nested BSON/pipeline/CTE scans (fail-closed DoS cap).
pub const MAX_SCAN_DEPTH: usize = 32;
/// Maximum AST/BSON nodes visited per scan (fail-closed DoS cap).
pub const MAX_SCAN_NODES: usize = 4_096;
/// Maximum raw SQL/payload bytes accepted by structural scanners (1 MiB fail-closed DoS cap).
pub const MAX_SCAN_BYTES: usize = 1024 * 1024;

/// Complete structural scan output consumed by [`crate::control::decision::evaluate_scan`].
#[derive(Debug, Clone, Default)]
pub struct ScanReport {
    /// All canonical operations detected (including nested CTEs, subqueries, and pipeline stages).
    pub ops: Vec<UniversalOp>,
    /// Canonical resource pointers touched by the payload.
    pub pointers: Vec<DataPointer>,
    /// Any evasion-catcher safety traps triggered.
    pub hits: Vec<CatcherHit>,
    /// Normalized primary command/collection metadata for audit logging.
    pub primary_command: String,
    /// Primary target table, collection, or keyspace if resolved.
    pub primary_object: Option<String>,
}

/// Deeply scans a SQL payload using text catchers + `CommandRegistry` function lookups.
pub fn scan_sql_deep(
    sql: &str,
    alias: &str,
    session: &SessionContext,
    max_offset: u64,
    registry: &CommandRegistry,
) -> ScanReport {
    let mut report = ScanReport {
        primary_command: "sql".to_string(),
        ..Default::default()
    };
    if sql.len() > MAX_SCAN_BYTES {
        report.ops.push(UniversalOp::ExecScript);
        report.hits.push(CatcherHit {
            rule_id: "catcher.dos.payload_too_large",
            detail: format!(
                "SQL payload ({} bytes) exceeds scanner DoS budget ({MAX_SCAN_BYTES} bytes)",
                sql.len()
            ),
            op: UniversalOp::ExecScript,
        });
        return report;
    }
    report.hits.extend(run_sql_catchers(sql, session, max_offset));

    // Scan function-call identifiers via O(1) phf registry.
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
            {
                i += 1;
            }
            let ident = &sql[start..i];
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if bytes.get(j) == Some(&b'(') {
                if let Some(op) = registry.lookup(EngineFamily::Sql, ident) {
                    if !report.ops.contains(&op) {
                        report.ops.push(op);
                    }
                    if op.is_blocked_for_non_admin() {
                        report.hits.push(CatcherHit {
                            rule_id: op.rule_id(),
                            detail: format!(
                                "SQL function '{ident}()' maps to blocked operation '{op:?}'"
                            ),
                            op,
                        });
                    }
                }
            }
        } else {
            i += 1;
        }
    }

    let _ = alias;
    report
}

/// Deeply walks a MongoDB BSON command document (`OP_MSG`/`OP_QUERY`):
/// - Resolves primary command via `CommandRegistry` (`phf` `O(1)` + runtime overrides)
/// - Unwraps `runCommand` wrappers recursively
/// - Inspects `aggregate` pipeline stages (`$out`, `$merge`, `$lookup` target collections, `$where`, `$accumulator`, `$function`)
/// - Inspects `bulkWrite` operation arrays
/// - Catches tautological / empty filters (`{}`, `{ _id: { $exists: true } }`) on `delete` / `update`
pub fn scan_mongo_bson_deep(
    doc: &Document,
    alias: &str,
    db: &str,
    require_where: bool,
    registry: &CommandRegistry,
) -> ScanReport {
    let mut report = ScanReport::default();
    let Some((cmd_key, cmd_val)) = doc.iter().next() else {
        report.hits.push(CatcherHit {
            rule_id: "mongo.empty_command",
            detail: "empty MongoDB command document (fail-closed)".to_string(),
            op: UniversalOp::ExecScript,
        });
        return report;
    };

    report.primary_command = cmd_key.clone();
    let collection = cmd_val.as_str().map(str::to_string);
    report.primary_object = collection.clone();
    if let Some(ref coll) = collection {
        report
            .pointers
            .push(DataPointer::doc(alias, db, coll, None));
    }

    let cmd_lc = cmd_key.to_ascii_lowercase();
    if let Some(op) = registry.lookup(EngineFamily::Mongo, &cmd_lc) {
        report.ops.push(op);
        if op.is_blocked_for_non_admin() {
            report.hits.push(CatcherHit {
                rule_id: op.rule_id(),
                detail: format!("MongoDB command '{cmd_key}' maps to blocked operation '{op:?}'"),
                op,
            });
        }
    }

    // Unwrap nested `runCommand` document if present.
    if cmd_lc == "runcommand" {
        if let Some(inner) = cmd_val.as_document() {
            let sub = scan_mongo_bson_deep(inner, alias, db, require_where, registry);
            report.ops.extend(sub.ops);
            report.pointers.extend(sub.pointers);
            report.hits.extend(sub.hits);
        }
    }

    // Inspect `aggregate` pipeline stages deeply (including `$lookup.from` restricted collections).
    if cmd_lc == "aggregate" {
        if let Ok(pipeline) = doc.get_array("pipeline") {
            for stage in pipeline {
                if let Some(stage_doc) = stage.as_document() {
                    for (stage_key, stage_val) in stage_doc {
                        let sk = stage_key.to_ascii_lowercase();
                        match sk.as_str() {
                            "$out" | "$merge" => {
                                report.ops.push(UniversalOp::WriteBulk);
                                report.hits.push(CatcherHit {
                                    rule_id: "mongo.pipeline.write_stage_blocked",
                                    detail: format!(
                                        "MongoDB aggregation write stage '{stage_key}' is blocked"
                                    ),
                                    op: UniversalOp::ExecScript,
                                });
                            }
                            "$where" | "$function" | "$accumulator" => {
                                report.ops.push(UniversalOp::ExecScript);
                                report.hits.push(CatcherHit {
                                    rule_id: "mongo.pipeline.js_eval_blocked",
                                    detail: format!(
                                        "MongoDB JS stage '{stage_key}' is blocked"
                                    ),
                                    op: UniversalOp::ExecScript,
                                });
                            }
                            "$lookup" => {
                                if let Some(lookup_doc) = stage_val.as_document() {
                                    if let Ok(from_coll) = lookup_doc.get_str("from") {
                                        report.pointers.push(DataPointer::doc(
                                            alias, db, from_coll, None,
                                        ));
                                    }
                                }
                            }
                            "$graphlookup" => {
                                if let Some(gl_doc) = stage_val.as_document() {
                                    if let Ok(from_coll) = gl_doc.get_str("from") {
                                        report.pointers.push(DataPointer::doc(
                                            alias, db, from_coll, None,
                                        ));
                                    }
                                }
                            }
                            "$unionwith" => {
                                if let Some(coll_str) = stage_val.as_str() {
                                    report.pointers.push(DataPointer::doc(
                                        alias, db, coll_str, None,
                                    ));
                                } else if let Some(uw_doc) = stage_val.as_document() {
                                    if let Ok(coll_str) = uw_doc.get_str("coll") {
                                        report.pointers.push(DataPointer::doc(
                                            alias, db, coll_str, None,
                                        ));
                                    }
                                }
                            }
                            "$match" | "$project" | "$sort" | "$group" | "$addfields" | "$set" => {
                                if let Some(sub_doc) = stage_val.as_document() {
                                    let coll = collection.as_deref().unwrap_or("collection");
                                    collect_mongo_field_paths(
                                        sub_doc,
                                        alias,
                                        db,
                                        coll,
                                        &mut report.pointers,
                                    );
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    // Inspect `bulkWrite` ops array recursively.
    if cmd_lc == "bulkwrite" {
        if let Ok(ops) = doc.get_array("ops") {
            for entry in ops {
                if let Some(op_doc) = entry.as_document() {
                    if let Ok(filter) = op_doc.get_document("filter") {
                        if require_where && is_mongo_filter_tautological(filter) {
                            report.ops.push(UniversalOp::WriteDeleteUnscoped);
                            report.hits.push(CatcherHit {
                                rule_id: "catcher.tautology.mongo_bulk_unscoped",
                                detail: "MongoDB bulkWrite contains empty or tautological filter"
                                    .to_string(),
                                op: UniversalOp::WriteDeleteUnscoped,
                            });
                        }
                    }
                }
            }
        }
    }

    // Collect non-projection filter/sort/projection field paths for side-channel column ACL checks.
    if let Some(ref coll) = collection {
        for clause in ["filter", "query", "sort", "projection"] {
            if let Ok(clause_doc) = doc.get_document(clause) {
                collect_mongo_field_paths(clause_doc, alias, db, coll, &mut report.pointers);
            }
        }
    }

    // Recursive scan for `$where`, `$function`, `$accumulator` anywhere in BSON tree
    // with strict depth and node-count DoS budgets (fail-closed).
    let mut visited_nodes = 0usize;
    walk_bson_for_js_exec(doc, 0, &mut visited_nodes, &mut report);

    // Catch `findAndModify` with `remove: true` (hidden delete) and check filter tautology.
    if cmd_lc == "findandmodify" {
        let is_remove = doc.get_bool("remove").unwrap_or(false);
        let q_bad = doc
            .get_document("query")
            .map(is_mongo_filter_tautological)
            .unwrap_or(true);
        if is_remove {
            if require_where && q_bad {
                report.ops.push(UniversalOp::WriteDeleteUnscoped);
                report.hits.push(CatcherHit {
                    rule_id: "catcher.tautology.mongo_find_and_modify_remove",
                    detail: "MongoDB findAndModify(remove: true) with empty/tautological query is blocked"
                        .to_string(),
                    op: UniversalOp::WriteDeleteUnscoped,
                });
            } else {
                report.ops.push(UniversalOp::WriteDeleteScoped);
            }
        }
    }

    // Catch `mapReduce` writing to `out: { replace / merge / reduce }`
    if cmd_lc == "mapreduce" {
        if let Ok(out_doc) = doc.get_document("out") {
            if out_doc.contains_key("replace")
                || out_doc.contains_key("merge")
                || out_doc.contains_key("reduce")
            {
                report.ops.push(UniversalOp::WriteBulk);
                report.hits.push(CatcherHit {
                    rule_id: "catcher.mongo.mapreduce_out_write",
                    detail: "MongoDB mapReduce with mutating `out` target is blocked".to_string(),
                    op: UniversalOp::WriteBulk,
                });
            }
        }
    }

    // Catch `update` using aggregation-pipeline array `u: [ { $set: ... }, { $out: ... } ]`
    if cmd_lc == "update" {
        if let Ok(updates) = doc.get_array("updates") {
            for entry in updates {
                if let Some(entry_doc) = entry.as_document() {
                    if let Ok(u_arr) = entry_doc.get_array("u") {
                        for stage in u_arr {
                            if let Some(stage_doc) = stage.as_document() {
                                for (sk, sv) in stage_doc {
                                    let sk_lc = sk.to_ascii_lowercase();
                                    if matches!(sk_lc.as_str(), "$out" | "$merge") {
                                        report.ops.push(UniversalOp::WriteBulk);
                                        report.hits.push(CatcherHit {
                                            rule_id: "catcher.mongo.update_pipeline_write",
                                            detail: format!(
                                                "MongoDB update pipeline stage '{sk}' is blocked"
                                            ),
                                            op: UniversalOp::WriteBulk,
                                        });
                                    }
                                    if let Some(sub) = sv.as_document() {
                                        let coll = collection.as_deref().unwrap_or("collection");
                                        collect_mongo_field_paths(
                                            sub,
                                            alias,
                                            db,
                                            coll,
                                            &mut report.pointers,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Tautology & un-scoped filter check on `delete` / `remove` / `update`.
    if require_where && (cmd_lc == "delete" || cmd_lc == "remove") {
        if let Ok(deletes) = doc.get_array("deletes") {
            for entry in deletes {
                if let Some(entry_doc) = entry.as_document() {
                    let bad = entry_doc
                        .get_document("q")
                        .map(is_mongo_filter_tautological)
                        .unwrap_or(true);
                    if bad {
                        report.ops.push(UniversalOp::WriteDeleteUnscoped);
                        report.hits.push(CatcherHit {
                            rule_id: "catcher.tautology.mongo_unscoped_delete",
                            detail: "MongoDB un-scoped or tautological delete filter is blocked"
                                .to_string(),
                            op: UniversalOp::WriteDeleteUnscoped,
                        });
                    }
                }
            }
        }
    }
    if require_where && cmd_lc == "update" {
        if let Ok(updates) = doc.get_array("updates") {
            for entry in updates {
                if let Some(entry_doc) = entry.as_document() {
                    let bad = entry_doc
                        .get_document("q")
                        .map(is_mongo_filter_tautological)
                        .unwrap_or(true);
                    if bad {
                        report.ops.push(UniversalOp::WriteUpdateUnscoped);
                        report.hits.push(CatcherHit {
                            rule_id: "catcher.tautology.mongo_unscoped_update",
                            detail: "MongoDB un-scoped or tautological update filter is blocked"
                                .to_string(),
                            op: UniversalOp::WriteUpdateUnscoped,
                        });
                    }
                }
            }
        }
    }

    report
}

fn collect_mongo_field_paths(
    doc: &Document,
    alias: &str,
    db: &str,
    coll: &str,
    out: &mut Vec<DataPointer>,
) {
    for (k, v) in doc {
        if !k.starts_with('$') {
            let ptr = DataPointer::doc(alias, db, coll, Some(k));
            if !out.contains(&ptr) {
                out.push(ptr);
            }
        }
        match v {
            Bson::String(s) if s.starts_with('$') && s.len() > 1 && !s.starts_with("$$") => {
                let field = &s[1..];
                let ptr = DataPointer::doc(alias, db, coll, Some(field));
                if !out.contains(&ptr) {
                    out.push(ptr);
                }
            }
            Bson::Document(sub) => collect_mongo_field_paths(sub, alias, db, coll, out),
            Bson::Array(arr) => {
                for item in arr {
                    match item {
                        Bson::Document(sub) => {
                            collect_mongo_field_paths(sub, alias, db, coll, out);
                        }
                        Bson::String(s)
                            if s.starts_with('$') && s.len() > 1 && !s.starts_with("$$") =>
                        {
                            let ptr = DataPointer::doc(alias, db, coll, Some(&s[1..]));
                            if !out.contains(&ptr) {
                                out.push(ptr);
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}

fn walk_bson_for_js_exec(
    doc: &Document,
    depth: usize,
    visited_nodes: &mut usize,
    report: &mut ScanReport,
) {
    if depth > MAX_SCAN_DEPTH {
        report.ops.push(UniversalOp::ExecScript);
        report.hits.push(CatcherHit {
            rule_id: "catcher.dos.max_depth_exceeded",
            detail: format!(
                "BSON nesting depth exceeded DoS limit ({MAX_SCAN_DEPTH}); fail-closed"
            ),
            op: UniversalOp::ExecScript,
        });
        return;
    }
    for (k, v) in doc {
        *visited_nodes += 1;
        if *visited_nodes > MAX_SCAN_NODES {
            report.ops.push(UniversalOp::ExecScript);
            report.hits.push(CatcherHit {
                rule_id: "catcher.dos.max_nodes_exceeded",
                detail: format!(
                    "BSON node count exceeded DoS limit ({MAX_SCAN_NODES}); fail-closed"
                ),
                op: UniversalOp::ExecScript,
            });
            return;
        }
        let klc = k.to_ascii_lowercase();
        if matches!(klc.as_str(), "$where" | "$function" | "$accumulator") {
            report.ops.push(UniversalOp::ExecScript);
            report.hits.push(CatcherHit {
                rule_id: "catcher.dynamic_sql.mongo_js_eval",
                detail: format!("MongoDB JavaScript execution ('{k}') is blocked"),
                op: UniversalOp::ExecScript,
            });
        }
        match v {
            Bson::Document(sub) => walk_bson_for_js_exec(sub, depth + 1, visited_nodes, report),
            Bson::Array(arr) => {
                for item in arr {
                    if let Bson::Document(sub) = item {
                        walk_bson_for_js_exec(sub, depth + 1, visited_nodes, report);
                    }
                }
            }
            _ => {}
        }
    }
}

/// Deeply scans a Valkey/Redis RESP command array (`["GET", "branch:key"]`),
/// resolving `UniversalOp` via `phf` `CommandRegistry`, enforcing subcommand distinctions
/// (`CONFIG GET` vs `CONFIG SET`, `ACL LIST` vs `ACL SETUSER`), blocking `RESTORE`/`MIGRATE`/
/// `MODULE LOAD`/Lua escapes, and checking tenant key-prefix isolation.
pub fn scan_resp_deep(
    args: &[String],
    alias: &str,
    session: &SessionContext,
    registry: &CommandRegistry,
) -> ScanReport {
    let mut report = ScanReport::default();
    if args.len() > MAX_SCAN_NODES {
        report.ops.push(UniversalOp::ExecScript);
        report.hits.push(CatcherHit {
            rule_id: "catcher.dos.resp_args_exceeded",
            detail: format!("RESP argument count exceeded DoS limit ({MAX_SCAN_NODES})"),
            op: UniversalOp::ExecScript,
        });
        return report;
    }
    let Some(cmd) = args.first() else {
        return report;
    };
    let cmd_upper = cmd.to_ascii_uppercase();
    let sub_upper = args.get(1).map(|s| s.to_ascii_uppercase());
    report.primary_command = cmd_upper.clone();

    // Subcommand-aware classification (`CONFIG GET` vs `CONFIG SET`, `ACL LIST` vs `ACL SETUSER`, `MODULE LOAD`)
    let resolved_op = match (cmd_upper.as_str(), sub_upper.as_deref()) {
        ("CONFIG", Some("GET")) => Some(UniversalOp::ReadMeta),
        ("CONFIG", Some("SET" | "REWRITE" | "RESETSTAT")) => Some(UniversalOp::AdminConfigChange),
        ("ACL", Some("WHOAMI" | "LIST" | "USERS" | "CAT" | "GETUSER")) => {
            Some(UniversalOp::ReadMeta)
        }
        ("ACL", Some("SETUSER" | "DELUSER" | "LOAD" | "SAVE")) => {
            Some(UniversalOp::AdminRoleGrant)
        }
        ("MODULE", Some("LOAD" | "LOADEX" | "UNLOAD")) => Some(UniversalOp::ExecScript),
        ("RESTORE" | "MIGRATE", _) => Some(UniversalOp::AdminServerControl),
        ("EVAL" | "EVALSHA" | "EVAL_RO" | "EVALSHA_RO" | "FCALL" | "FCALL_RO", _) => {
            Some(UniversalOp::ExecScript)
        }
        _ => registry.lookup(EngineFamily::Resp, cmd),
    };

    if let Some(op) = resolved_op {
        report.ops.push(op);
        if op.is_blocked_for_non_admin() {
            report.hits.push(CatcherHit {
                rule_id: op.rule_id(),
                detail: format!(
                    "RESP command '{}{}' maps to blocked operation '{op:?}'",
                    cmd_upper,
                    sub_upper
                        .as_deref()
                        .map(|s| format!(" {s}"))
                        .unwrap_or_default()
                ),
                op,
            });
        }
    }

    // Track KV DataPointer and verify tenant key-prefix isolation if `session.tenant_id` is set.
    if let Some(key) = args.get(1) {
        if !matches!(
            report.primary_command.as_str(),
            "AUTH" | "PING" | "ECHO" | "HELLO" | "CLIENT" | "SELECT" | "QUIT" | "MULTI" | "EXEC"
        ) {
            report.primary_object = Some(key.clone());
            report.pointers.push(DataPointer::kv(alias, 0, key));
            if let Some(ref tenant) = session.tenant_id {
                let required_prefix = format!("tenant:{tenant}:");
                if key.starts_with("tenant:") && !key.starts_with(&required_prefix) {
                    report.hits.push(CatcherHit {
                        rule_id: "catcher.cross_tenant.kv_prefix_mismatch",
                        detail: format!(
                            "KV key '{key}' violates tenant prefix isolation ('{required_prefix}*')"
                        ),
                        op: UniversalOp::AdminRoleGrant,
                    });
                }
            }
        }
    }

    report
}
