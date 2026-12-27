#![no_main]

use bson::Document;
use bw_gateway::control::{evaluate_scan, scan_mongo_bson_deep, CommandRegistry};
use bw_gateway::GatewayRole;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let registry = CommandRegistry::new();
    let mut cursor = data;
    // Arbitrary/truncated BSON must return safe Err or fail-closed Block without panicking.
    if let Ok(doc) = Document::from_reader(&mut cursor) {
        let report = scan_mongo_bson_deep(&doc, "fuzz-mongo", "main", true, &registry);
        let _decision = evaluate_scan(&report, GatewayRole::BranchDev);
    }
});
