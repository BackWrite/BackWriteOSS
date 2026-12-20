// SPDX-License-Identifier: Apache-2.0
use crate::branch_model::{date, flag, text};
use serde_json::Value;
#[derive(Default)]
pub struct Filters<'a> {
    pub search: &'a str,
    pub branch: &'a str,
    pub engine: &'a str,
    pub pin: &'a str,
    pub trigger: &'a str,
    pub after: &'a str,
    pub before: &'a str,
}
pub fn provenance<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get("provenance").map(|p| text(p, key)).unwrap_or("")
}
pub fn filter(values: &[Value], f: &Filters<'_>) -> Vec<Value> {
    let needle = f.search.trim().to_lowercase();
    let timestamp = |s: &str| {
        chrono::DateTime::parse_from_rfc3339(s)
            .ok()
            .map(|v| v.timestamp())
    };
    let mut result = values
        .iter()
        .filter(|v| {
            let hay = [
                text(v, "snapshot_id"),
                text(v, "tag"),
                text(v, "source_branch"),
                text(v, "wal_coordinate"),
                provenance(v, "author"),
                provenance(v, "note"),
            ]
            .join(" ")
            .to_lowercase();
            let matches = |wanted: &str, actual: &str| {
                wanted.is_empty() || wanted == "all" || wanted == actual
            };
            hay.contains(&needle)
                && matches(f.branch, text(v, "source_branch"))
                && matches(f.engine, text(v, "engine"))
                && matches(f.trigger, provenance(v, "trigger"))
                && (f.pin.is_empty()
                    || f.pin == "all"
                    || (f.pin == "pinned" && flag(v, "pinned"))
                    || (f.pin == "unpinned" && !flag(v, "pinned")))
                && timestamp(f.after).map_or(true, |start| {
                    date(v, "created_at").is_some_and(|d| d >= start)
                })
                && timestamp(f.before)
                    .map_or(true, |end| date(v, "created_at").is_some_and(|d| d <= end))
        })
        .cloned()
        .collect::<Vec<_>>();
    result.sort_by(|a, b| {
        date(b, "created_at")
            .cmp(&date(a, "created_at"))
            .then_with(|| text(a, "snapshot_id").cmp(text(b, "snapshot_id")))
    });
    result
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn search_and_facets_do_not_guess_legacy_provenance() {
        let snapshots = vec![
            json!({"snapshot_id":"snap-a","source_branch":"main","engine":"postgres","wal_coordinate":"0/ABC","pinned":true,"provenance":{"trigger":"pre-agent","author":"codex"}}),
            json!({"snapshot_id":"snap-b","engine":"sqlite"}),
        ];
        assert_eq!(
            filter(
                &snapshots,
                &Filters {
                    search: "0/abc",
                    pin: "pinned",
                    trigger: "pre-agent",
                    ..Default::default()
                }
            )
            .len(),
            1
        );
        assert!(filter(
            &snapshots,
            &Filters {
                engine: "sqlite",
                trigger: "manual",
                ..Default::default()
            }
        )
        .is_empty());
    }
    #[test]
    fn timestamp_windows_are_inclusive_and_missing_dates_do_not_match() {
        let values = vec![
            json!({"snapshot_id":"a","created_at":"2026-12-16T10:00:00Z"}),
            json!({"snapshot_id":"b"}),
        ];
        assert_eq!(
            filter(
                &values,
                &Filters {
                    after: "2026-12-16T10:00:00Z",
                    before: "2026-12-16T10:00:00Z",
                    ..Default::default()
                }
            )
            .len(),
            1
        );
    }
}

/// Missing or overflowing measurements must not masquerade as an exact total.
pub fn allocated_bytes(values: &[Value]) -> Option<u64> {
    values.iter().try_fold(0u64, |total, snapshot| {
        total.checked_add(snapshot.pointer("/disk_usage/allocated_bytes")?.as_u64()?)
    })
}

/// A removed/filtered recovery point never silently selects a different snapshot.
pub fn selected_index(values: &[Value], selected_id: &str) -> Option<usize> {
    if selected_id.is_empty() {
        return (!values.is_empty()).then_some(0);
    }
    values
        .iter()
        .position(|snapshot| text(snapshot, "snapshot_id") == selected_id)
}

#[cfg(test)]
mod recovery_selection_tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn storage_total_requires_every_measurement_and_rejects_overflow() {
        assert_eq!(allocated_bytes(&[]), Some(0));
        assert_eq!(
            allocated_bytes(&[json!({"disk_usage":{"allocated_bytes":0}})]),
            Some(0)
        );
        assert_eq!(
            allocated_bytes(&[
                json!({"disk_usage":{"allocated_bytes":12}}),
                json!({"disk_usage":{"allocated_bytes":30}})
            ]),
            Some(42)
        );
        assert_eq!(
            allocated_bytes(&[
                json!({"disk_usage":{"allocated_bytes":12}}),
                json!({"storage_error":"unavailable"})
            ]),
            None
        );
        assert_eq!(
            allocated_bytes(&[
                json!({"disk_usage":{"allocated_bytes":u64::MAX}}),
                json!({"disk_usage":{"allocated_bytes":1}})
            ]),
            None
        );
    }
    #[test]
    fn selection_keeps_snapshot_identity_across_refresh_filter_and_removal() {
        let a = json!({"snapshot_id":"a"});
        let b = json!({"snapshot_id":"b"});
        assert_eq!(selected_index(&[a.clone(), b.clone()], "b"), Some(1));
        assert_eq!(selected_index(&[b.clone(), a.clone()], "b"), Some(0));
        assert_eq!(selected_index(&[a], "b"), None);
        assert_eq!(selected_index(&[], "b"), None);
        assert_eq!(selected_index(&[b], ""), Some(0));
    }
}
