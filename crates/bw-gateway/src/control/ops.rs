// SPDX-License-Identifier: Apache-2.0

//! Universal canonical operation taxonomy (`UniversalOp`) shared across all SQL,
//! NoSQL, KV, OLAP, and cloud database adapters.

use serde::{Deserialize, Serialize};

/// Canonical database operation normalized from raw engine wire commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UniversalOp {
    // ── Read ─────────────────────────────────────────────────────────────────
    /// Indexed single-row / single-key point lookup.
    ReadPoint,
    /// Bounded range or filtered query.
    ReadRange,
    /// Unbounded full-table, full-collection, or full-keyspace scan (`KEYS *`, DynamoDB `Scan`).
    ReadFullScan,
    /// Analytical or pipeline aggregation.
    ReadAggregate,
    /// Schema, catalog, or server metadata inspection.
    ReadMeta,

    // ── Write ────────────────────────────────────────────────────────────────
    /// Row / document / key insertion.
    WriteInsert,
    /// Scoped mutation with non-tautological filter.
    WriteUpdateScoped,
    /// Un-scoped mutation missing a valid filter (`UPDATE` without `WHERE`, Mongo `{}`).
    WriteUpdateUnscoped,
    /// Scoped deletion with non-tautological filter.
    WriteDeleteScoped,
    /// Un-scoped deletion missing a valid filter (`DELETE` without `WHERE`, Mongo `{}`).
    WriteDeleteUnscoped,
    /// Bulk write / batch mutation (`bulkWrite`, `BatchWriteItem`, `COPY`).
    WriteBulk,

    // ── Schema / DDL ─────────────────────────────────────────────────────────
    /// Create database, schema, table, view, or collection.
    SchemaCreate,
    /// Alter existing schema or table definition.
    SchemaAlter,
    /// Drop or truncate database, schema, table, collection, or keyspace (`FLUSHALL`).
    SchemaDrop,
    /// Create index.
    IndexCreate,
    /// Drop index (`DROP INDEX`, `dropIndexes`, `FT.DROPINDEX`).
    IndexDrop,

    // ── Admin / Privilege ────────────────────────────────────────────────────
    /// Create database user or role.
    AdminUserCreate,
    /// Drop database user or role.
    AdminUserDrop,
    /// Grant or revoke roles/privileges (`GRANT`, `REVOKE`, `ACL SETUSER`).
    AdminRoleGrant,
    /// Runtime server configuration mutation (`CONFIG SET`, `ALTER SYSTEM`, `setParameter`).
    AdminConfigChange,
    /// Server lifecycle or replication control (`SHUTDOWN`, `DEBUG`, `SLAVEOF`, `CLUSTER`).
    AdminServerControl,

    // ── Code / File / Egress ─────────────────────────────────────────────────
    /// Server-side code/script execution (`eval`, `mapReduce`, `$where`, Lua `EVAL`, `xp_cmdshell`).
    ExecScript,
    /// Host filesystem read/write (`pg_read_file`, `LOAD_FILE`, `INTO OUTFILE`, `COPY PROGRAM`).
    FileSystemAccess,
    /// Outbound network egress from DB engine (`dblink`, `httpfs`, `OPENROWSET`, `MIGRATE`).
    NetworkEgress,

    // ── Transaction / Session ────────────────────────────────────────────────
    /// Begin transaction (`BEGIN`, `MULTI`).
    TxBegin,
    /// Commit transaction (`COMMIT`, `EXEC`).
    TxCommit,
    /// Rollback transaction (`ROLLBACK`, `DISCARD`).
    TxRollback,
    /// Session parameter/auth command (`SET`, `AUTH`, `PING`, `HELLO`).
    SessionSet,
}

impl UniversalOp {
    /// Returns `true` for operations that mutate data or schema.
    pub const fn is_write(self) -> bool {
        matches!(
            self,
            Self::WriteInsert
                | Self::WriteUpdateScoped
                | Self::WriteUpdateUnscoped
                | Self::WriteDeleteScoped
                | Self::WriteDeleteUnscoped
                | Self::WriteBulk
                | Self::SchemaCreate
                | Self::SchemaAlter
                | Self::SchemaDrop
                | Self::IndexCreate
                | Self::IndexDrop
        )
    }

    /// Returns `true` for operations that are unconditionally blocked for non-admin sessions.
    pub const fn is_blocked_for_non_admin(self) -> bool {
        matches!(
            self,
            Self::SchemaDrop
                | Self::IndexDrop
                | Self::WriteUpdateUnscoped
                | Self::WriteDeleteUnscoped
                | Self::AdminUserCreate
                | Self::AdminUserDrop
                | Self::AdminRoleGrant
                | Self::AdminConfigChange
                | Self::AdminServerControl
                | Self::ExecScript
                | Self::FileSystemAccess
                | Self::NetworkEgress
                | Self::ReadFullScan
        )
    }

    /// Returns a stable machine-readable rule ID for audit logs and `ControlDecision::Block`.
    pub const fn rule_id(self) -> &'static str {
        match self {
            Self::SchemaDrop => "op.schema_drop",
            Self::IndexDrop => "op.index_drop",
            Self::WriteUpdateUnscoped => "op.write_update_unscoped",
            Self::WriteDeleteUnscoped => "op.write_delete_unscoped",
            Self::AdminUserCreate => "op.admin_user_create",
            Self::AdminUserDrop => "op.admin_user_drop",
            Self::AdminRoleGrant => "op.admin_role_grant",
            Self::AdminConfigChange => "op.admin_config_change",
            Self::AdminServerControl => "op.admin_server_control",
            Self::ExecScript => "op.exec_script",
            Self::FileSystemAccess => "op.filesystem_access",
            Self::NetworkEgress => "op.network_egress",
            Self::ReadFullScan => "op.read_full_scan",
            _ => "op.allowed",
        }
    }
}
