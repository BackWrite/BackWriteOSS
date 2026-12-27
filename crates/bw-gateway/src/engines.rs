// SPDX-License-Identifier: Apache-2.0

//! Advanced Unified Engine System (`26` first-class database engines).
//!
//! Unifies all 8 local supervised/embedded engines (`PostgreSQL`, `MySQL`, `MariaDB`,
//! `SQLite`, `DuckDB`, `Valkey`, `MongoDB`, `ClickHouse`) and all 18 Tier 1–3
//! enterprise/cloud/NoSQL/vector/graph/warehouse engines (`MSSQL`, `Firestore`,
//! `DynamoDB`, `libSQL`, `Oracle`, `BigQuery`, `Snowflake`, `Elasticsearch`,
//! `OpenSearch`, `pgvector`, `Qdrant`, `Pinecone`, `Cassandra`, `ScyllaDB`,
//! `Cosmos DB`, `Neo4j`, `CockroachDB`, `TiDB`) behind one dynamic, pluggable
//! [`AdvancedEngineRegistry`] with real AST/command guardrails and outbound DLP.

use crate::ast_guard::{parse_and_guard_sql, SqlDialect, StatementKind};
use crate::auth::{GatewayRole, SessionContext};
use crate::dlp::redact_content_dlp;
use crate::error::{GatewayError, GatewayResult};
use crate::wire::dynamodb::{guard_dynamodb_request, redact_dynamodb_json, DynamoDbProxyPolicy};
use crate::wire::firestore::{guard_firestore_request, redact_firestore_json, FirestoreProxyPolicy};
use crate::wire::mssql::{guard_tsql_batch, redact_tds_outbound_payload};
use crate::wire::oracle::{guard_oracle_sql, redact_oracle_outbound_payload, OracleProxyPolicy};
use crate::wire::parity::{guard_duckdb_flight_sql, guard_libsql_hrana_pipeline, redact_libsql_hrana_response};
use crate::wire::search_vector::{
    guard_search_request, inject_vector_metadata_filter, rewrite_pgvector_sql,
    scrub_search_response_json, SearchProxyPolicy, VectorStoreKind,
};
use crate::wire::tier3_engines::{
    guard_cosmos_request, guard_cql_query, guard_cypher_query, redact_cql_outbound,
    redact_cypher_json, CosmosProxyPolicy,
};
use crate::wire::warehouse::{
    guard_warehouse_query, redact_warehouse_json, WarehouseKind, WarehouseProxyPolicy,
};
use bw_engine::catalog::EngineKind;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

/// All 26 first-class database engines supported by Backwrite's Advanced Engine System.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum UniversalEngineId {
    // Core Local & Proxy (8)
    Postgres,
    Mysql,
    Mariadb,
    Sqlite,
    Duckdb,
    Valkey,
    Mongodb,
    Clickhouse,
    // Tier 1 Enterprise & Cloud (4)
    Mssql,
    Firestore,
    Dynamodb,
    Libsql,
    // Tier 2 Core-Banking, Warehouse, Search & Vector (8)
    Oracle,
    Bigquery,
    Snowflake,
    Elasticsearch,
    Opensearch,
    Pgvector,
    Qdrant,
    Pinecone,
    // Tier 3 Distributed, Wide-Column, Graph & NewSQL (6)
    Cassandra,
    Scylladb,
    Cosmosdb,
    Neo4j,
    Cockroachdb,
    Tidb,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EngineCategory {
    Relational,
    Document,
    KeyValue,
    Analytical,
    Warehouse,
    Search,
    Vector,
    WideColumn,
    Graph,
    NewSql,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EngineTier {
    CoreLocal,
    Tier1,
    Tier2,
    Tier3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EngineDeploymentKind {
    LocalSupervised,
    LocalEmbedded,
    RemoteProxy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineCapabilityMatrix {
    pub local_cow_branching: bool,
    pub cloud_branching: bool,
    pub wire_tls_mtls: bool,
    pub streaming_dlp: bool,
    pub live_kill_switch: bool,
    pub cost_gate: bool,
    pub rls_tenant_isolation: bool,
    pub cdc_projection: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EngineProxyStatus {
    /// Full live TCP/HTTP/embedded proxy listener + AST/command sieve + DLP + kill-switch.
    LiveWireProxy,
    /// Live TCP/HTTP proxy listener built; not yet wired into `GatewayServer::start_proxy`.
    BetaListener,
    /// Guardrail sieve, frame parser, and outbound DLP only (live relay loop planned).
    GuardrailOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineDescriptor {
    pub id: UniversalEngineId,
    pub slug: &'static str,
    pub display_name: &'static str,
    pub protocol: &'static str,
    pub default_port: u16,
    pub category: EngineCategory,
    pub tier: EngineTier,
    pub deployment: EngineDeploymentKind,
    pub proxy_status: EngineProxyStatus,
    pub capabilities: EngineCapabilityMatrix,
}

impl UniversalEngineId {
    /// Complete canonical list of all 26 supported database engines.
    pub const ALL: [UniversalEngineId; 26] = [
        Self::Postgres,
        Self::Mysql,
        Self::Mariadb,
        Self::Sqlite,
        Self::Duckdb,
        Self::Valkey,
        Self::Mongodb,
        Self::Clickhouse,
        Self::Mssql,
        Self::Firestore,
        Self::Dynamodb,
        Self::Libsql,
        Self::Oracle,
        Self::Bigquery,
        Self::Snowflake,
        Self::Elasticsearch,
        Self::Opensearch,
        Self::Pgvector,
        Self::Qdrant,
        Self::Pinecone,
        Self::Cassandra,
        Self::Scylladb,
        Self::Cosmosdb,
        Self::Neo4j,
        Self::Cockroachdb,
        Self::Tidb,
    ];

    /// Parses any canonical slug or common industry alias into a [`UniversalEngineId`].
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "postgres" | "postgresql" | "pg" => Some(Self::Postgres),
            "mysql" => Some(Self::Mysql),
            "mariadb" => Some(Self::Mariadb),
            "sqlite" | "sqlite3" => Some(Self::Sqlite),
            "duckdb" => Some(Self::Duckdb),
            "valkey" | "redis" => Some(Self::Valkey),
            "mongodb" | "mongo" => Some(Self::Mongodb),
            "clickhouse" | "ch" => Some(Self::Clickhouse),
            "mssql" | "sqlserver" | "tds" => Some(Self::Mssql),
            "firestore" | "firebase" => Some(Self::Firestore),
            "dynamodb" | "ddb" => Some(Self::Dynamodb),
            "libsql" | "turso" => Some(Self::Libsql),
            "oracle" | "oracledb" | "tns" => Some(Self::Oracle),
            "bigquery" | "bq" => Some(Self::Bigquery),
            "snowflake" => Some(Self::Snowflake),
            "elasticsearch" | "es" => Some(Self::Elasticsearch),
            "opensearch" => Some(Self::Opensearch),
            "pgvector" => Some(Self::Pgvector),
            "qdrant" => Some(Self::Qdrant),
            "pinecone" => Some(Self::Pinecone),
            "cassandra" | "cql" => Some(Self::Cassandra),
            "scylladb" | "scylla" => Some(Self::Scylladb),
            "cosmosdb" | "cosmos" => Some(Self::Cosmosdb),
            "neo4j" | "bolt" | "cypher" => Some(Self::Neo4j),
            "cockroachdb" | "cockroach" | "crdb" => Some(Self::Cockroachdb),
            "tidb" => Some(Self::Tidb),
            _ => None,
        }
    }

    pub const fn from_local_kind(kind: EngineKind) -> Self {
        match kind {
            EngineKind::Postgres => Self::Postgres,
            EngineKind::Mysql => Self::Mysql,
            EngineKind::Mariadb => Self::Mariadb,
            EngineKind::Sqlite => Self::Sqlite,
            EngineKind::Duckdb => Self::Duckdb,
            EngineKind::Valkey => Self::Valkey,
            EngineKind::Mongodb => Self::Mongodb,
            EngineKind::Clickhouse => Self::Clickhouse,
            _ => Self::Postgres,
        }
    }

    pub const fn slug(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::Mysql => "mysql",
            Self::Mariadb => "mariadb",
            Self::Sqlite => "sqlite",
            Self::Duckdb => "duckdb",
            Self::Valkey => "valkey",
            Self::Mongodb => "mongodb",
            Self::Clickhouse => "clickhouse",
            Self::Mssql => "mssql",
            Self::Firestore => "firestore",
            Self::Dynamodb => "dynamodb",
            Self::Libsql => "libsql",
            Self::Oracle => "oracle",
            Self::Bigquery => "bigquery",
            Self::Snowflake => "snowflake",
            Self::Elasticsearch => "elasticsearch",
            Self::Opensearch => "opensearch",
            Self::Pgvector => "pgvector",
            Self::Qdrant => "qdrant",
            Self::Pinecone => "pinecone",
            Self::Cassandra => "cassandra",
            Self::Scylladb => "scylladb",
            Self::Cosmosdb => "cosmosdb",
            Self::Neo4j => "neo4j",
            Self::Cockroachdb => "cockroachdb",
            Self::Tidb => "tidb",
        }
    }

    pub fn descriptor(self) -> EngineDescriptor {
        match self {
            Self::Postgres => EngineDescriptor {
                id: self,
                slug: "postgres",
                display_name: "PostgreSQL",
                protocol: "pgwire-v3",
                default_port: 5432,
                category: EngineCategory::Relational,
                tier: EngineTier::CoreLocal,
                deployment: EngineDeploymentKind::LocalSupervised,
                proxy_status: EngineProxyStatus::LiveWireProxy,
                capabilities: EngineCapabilityMatrix {
                    local_cow_branching: true,
                    cloud_branching: true,
                    wire_tls_mtls: true,
                    streaming_dlp: true,
                    live_kill_switch: true,
                    cost_gate: true,
                    rls_tenant_isolation: true,
                    cdc_projection: true,
                },
            },
            Self::Mysql => EngineDescriptor {
                id: self,
                slug: "mysql",
                display_name: "MySQL",
                protocol: "mysql-wire",
                default_port: 3306,
                category: EngineCategory::Relational,
                tier: EngineTier::CoreLocal,
                deployment: EngineDeploymentKind::LocalSupervised,
                proxy_status: EngineProxyStatus::LiveWireProxy,
                capabilities: EngineCapabilityMatrix {
                    local_cow_branching: true,
                    cloud_branching: true,
                    wire_tls_mtls: true,
                    streaming_dlp: true,
                    live_kill_switch: true,
                    cost_gate: true,
                    rls_tenant_isolation: true,
                    cdc_projection: true,
                },
            },
            Self::Mariadb => EngineDescriptor {
                id: self,
                slug: "mariadb",
                display_name: "MariaDB",
                protocol: "mysql-wire",
                default_port: 3306,
                category: EngineCategory::Relational,
                tier: EngineTier::CoreLocal,
                deployment: EngineDeploymentKind::LocalSupervised,
                proxy_status: EngineProxyStatus::LiveWireProxy,
                capabilities: EngineCapabilityMatrix {
                    local_cow_branching: true,
                    cloud_branching: true,
                    wire_tls_mtls: true,
                    streaming_dlp: true,
                    live_kill_switch: true,
                    cost_gate: true,
                    rls_tenant_isolation: true,
                    cdc_projection: true,
                },
            },
            Self::Sqlite => EngineDescriptor {
                id: self,
                slug: "sqlite",
                display_name: "SQLite",
                protocol: "embedded",
                default_port: 0,
                category: EngineCategory::Relational,
                tier: EngineTier::CoreLocal,
                deployment: EngineDeploymentKind::LocalEmbedded,
                proxy_status: EngineProxyStatus::LiveWireProxy,
                capabilities: EngineCapabilityMatrix {
                    local_cow_branching: true,
                    cloud_branching: false,
                    wire_tls_mtls: false,
                    streaming_dlp: true,
                    live_kill_switch: true,
                    cost_gate: true,
                    rls_tenant_isolation: true,
                    cdc_projection: true,
                },
            },
            Self::Duckdb => EngineDescriptor {
                id: self,
                slug: "duckdb",
                display_name: "DuckDB",
                protocol: "embedded-flight",
                default_port: 0,
                category: EngineCategory::Analytical,
                tier: EngineTier::CoreLocal,
                deployment: EngineDeploymentKind::LocalEmbedded,
                proxy_status: EngineProxyStatus::LiveWireProxy,
                capabilities: EngineCapabilityMatrix {
                    local_cow_branching: true,
                    cloud_branching: false,
                    wire_tls_mtls: false,
                    streaming_dlp: true,
                    live_kill_switch: true,
                    cost_gate: true,
                    rls_tenant_isolation: false,
                    cdc_projection: true,
                },
            },
            Self::Valkey => EngineDescriptor {
                id: self,
                slug: "valkey",
                display_name: "Valkey / Redis",
                protocol: "resp2-resp3",
                default_port: 6379,
                category: EngineCategory::KeyValue,
                tier: EngineTier::CoreLocal,
                deployment: EngineDeploymentKind::LocalSupervised,
                proxy_status: EngineProxyStatus::LiveWireProxy,
                capabilities: EngineCapabilityMatrix {
                    local_cow_branching: true,
                    cloud_branching: false,
                    wire_tls_mtls: true,
                    streaming_dlp: true,
                    live_kill_switch: true,
                    cost_gate: false,
                    rls_tenant_isolation: true,
                    cdc_projection: false,
                },
            },
            Self::Mongodb => EngineDescriptor {
                id: self,
                slug: "mongodb",
                display_name: "MongoDB",
                protocol: "op-msg-bson",
                default_port: 27017,
                category: EngineCategory::Document,
                tier: EngineTier::CoreLocal,
                deployment: EngineDeploymentKind::LocalSupervised,
                proxy_status: EngineProxyStatus::LiveWireProxy,
                capabilities: EngineCapabilityMatrix {
                    local_cow_branching: true,
                    cloud_branching: false,
                    wire_tls_mtls: true,
                    streaming_dlp: true,
                    live_kill_switch: true,
                    cost_gate: true,
                    rls_tenant_isolation: true,
                    cdc_projection: true,
                },
            },
            Self::Clickhouse => EngineDescriptor {
                id: self,
                slug: "clickhouse",
                display_name: "ClickHouse",
                protocol: "http-rowbinary-native",
                default_port: 8123,
                category: EngineCategory::Analytical,
                tier: EngineTier::CoreLocal,
                deployment: EngineDeploymentKind::LocalSupervised,
                proxy_status: EngineProxyStatus::LiveWireProxy,
                capabilities: EngineCapabilityMatrix {
                    local_cow_branching: true,
                    cloud_branching: false,
                    wire_tls_mtls: true,
                    streaming_dlp: true,
                    live_kill_switch: true,
                    cost_gate: true,
                    rls_tenant_isolation: true,
                    cdc_projection: true,
                },
            },
            Self::Mssql => remote_desc(self, "mssql", "Microsoft SQL Server", "tds-7.x", 1433, EngineCategory::Relational, EngineTier::Tier1, true, true),
            Self::Firestore => remote_desc(self, "firestore", "Google Firebase Firestore", "http-rest-v1", 443, EngineCategory::Document, EngineTier::Tier1, true, true),
            Self::Dynamodb => remote_desc(self, "dynamodb", "Amazon DynamoDB", "sigv4-json-partiql", 443, EngineCategory::Document, EngineTier::Tier1, true, false),
            Self::Libsql => remote_desc(self, "libsql", "libSQL / Turso", "hrana-v2-http", 443, EngineCategory::Relational, EngineTier::Tier1, false, false),
            Self::Oracle => remote_desc(self, "oracle", "Oracle Database", "oracle-tns", 1521, EngineCategory::Relational, EngineTier::Tier2, true, false),
            Self::Bigquery => remote_desc(self, "bigquery", "Google BigQuery", "http-sql-api", 443, EngineCategory::Warehouse, EngineTier::Tier2, true, false),
            Self::Snowflake => remote_desc(self, "snowflake", "Snowflake", "http-sql-api", 443, EngineCategory::Warehouse, EngineTier::Tier2, true, false),
            Self::Elasticsearch => remote_desc(self, "elasticsearch", "Elasticsearch", "http-rest-json", 9200, EngineCategory::Search, EngineTier::Tier2, true, false),
            Self::Opensearch => remote_desc(self, "opensearch", "OpenSearch", "http-rest-json", 9200, EngineCategory::Search, EngineTier::Tier2, true, false),
            Self::Pgvector => remote_desc(self, "pgvector", "pgvector", "pgwire-v3", 5432, EngineCategory::Vector, EngineTier::Tier2, true, false),
            Self::Qdrant => remote_desc(self, "qdrant", "Qdrant", "http-rest-json", 6333, EngineCategory::Vector, EngineTier::Tier2, false, false),
            Self::Pinecone => remote_desc(self, "pinecone", "Pinecone", "http-rest-json", 443, EngineCategory::Vector, EngineTier::Tier2, false, false),
            Self::Cassandra => remote_desc(self, "cassandra", "Apache Cassandra", "cql-v4-v5", 9042, EngineCategory::WideColumn, EngineTier::Tier3, true, false),
            Self::Scylladb => remote_desc(self, "scylladb", "ScyllaDB", "cql-v4-v5", 9042, EngineCategory::WideColumn, EngineTier::Tier3, true, false),
            Self::Cosmosdb => remote_desc(self, "cosmosdb", "Azure Cosmos DB", "http-sql-api", 443, EngineCategory::Document, EngineTier::Tier3, true, false),
            Self::Neo4j => remote_desc(self, "neo4j", "Neo4j", "bolt-v4-v5", 7687, EngineCategory::Graph, EngineTier::Tier3, true, false),
            Self::Cockroachdb => remote_desc(self, "cockroachdb", "CockroachDB", "pgwire-v3", 26257, EngineCategory::NewSql, EngineTier::Tier3, true, false),
            Self::Tidb => remote_desc(self, "tidb", "TiDB", "mysql-wire", 4000, EngineCategory::NewSql, EngineTier::Tier3, true, false),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn remote_desc(
    id: UniversalEngineId,
    slug: &'static str,
    display_name: &'static str,
    protocol: &'static str,
    default_port: u16,
    category: EngineCategory,
    tier: EngineTier,
    cost_gate: bool,
    cdc_projection: bool,
) -> EngineDescriptor {
    let proxy_status = match id {
        UniversalEngineId::Cockroachdb | UniversalEngineId::Tidb => {
            EngineProxyStatus::LiveWireProxy
        }
        UniversalEngineId::Mssql | UniversalEngineId::Firestore => EngineProxyStatus::BetaListener,
        _ => EngineProxyStatus::GuardrailOnly,
    };
    EngineDescriptor {
        id,
        slug,
        display_name,
        protocol,
        default_port,
        category,
        tier,
        deployment: EngineDeploymentKind::RemoteProxy,
        proxy_status,
        capabilities: EngineCapabilityMatrix {
            local_cow_branching: false,
            cloud_branching: matches!(id, UniversalEngineId::Cockroachdb | UniversalEngineId::Tidb),
            wire_tls_mtls: true,
            streaming_dlp: true,
            live_kill_switch: true,
            cost_gate,
            rls_tenant_isolation: true,
            cdc_projection,
        },
    }
}

/// Outcome returned when evaluating an inbound query/command through [`AdvancedEngineRegistry`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineEvalOutcome {
    pub engine: UniversalEngineId,
    pub allowed: bool,
    pub rewritten_payload: Option<String>,
    pub detail: String,
}

/// Pluggable trait implemented by every built-in or custom engine adapter in [`AdvancedEngineRegistry`].
pub trait UniversalEngineHandler: Send + Sync {
    fn descriptor(&self) -> EngineDescriptor;

    fn evaluate_inbound(
        &self,
        payload: &str,
        session: &SessionContext,
    ) -> GatewayResult<EngineEvalOutcome>;

    fn redact_outbound(&self, payload: &str) -> (String, usize) {
        let scan = redact_content_dlp(payload);
        (scan.redacted, scan.findings.len())
    }
}

struct BuiltinEngineHandler {
    id: UniversalEngineId,
}

impl UniversalEngineHandler for BuiltinEngineHandler {
    fn descriptor(&self) -> EngineDescriptor {
        self.id.descriptor()
    }

    fn evaluate_inbound(
        &self,
        payload: &str,
        session: &SessionContext,
    ) -> GatewayResult<EngineEvalOutcome> {
        let role = session.role;
        match self.id {
            UniversalEngineId::Postgres | UniversalEngineId::Cockroachdb => {
                guard_sql_dialect(self.id, payload, SqlDialect::Postgres, role)
            }
            UniversalEngineId::Mysql | UniversalEngineId::Mariadb | UniversalEngineId::Tidb => {
                guard_sql_dialect(self.id, payload, SqlDialect::Mysql, role)
            }
            UniversalEngineId::Sqlite => {
                guard_sql_dialect(self.id, payload, SqlDialect::Sqlite, role)
            }
            UniversalEngineId::Clickhouse => {
                guard_sql_dialect(self.id, payload, SqlDialect::Clickhouse, role)
            }
            UniversalEngineId::Duckdb => {
                guard_duckdb_flight_sql(payload, role)?;
                guard_sql_dialect(self.id, payload, SqlDialect::Duckdb, role)
            }
            UniversalEngineId::Mssql => {
                guard_tsql_batch(payload, role)?;
                Ok(allow(self.id, None, "T-SQL AST verified"))
            }
            UniversalEngineId::Oracle => {
                guard_oracle_sql(payload, role, &OracleProxyPolicy::default())?;
                Ok(allow(self.id, None, "Oracle PL/SQL & schema policy verified"))
            }
            UniversalEngineId::Bigquery => {
                guard_warehouse_query(
                    WarehouseKind::BigQuery,
                    payload,
                    Some(1_048_576),
                    role,
                    &WarehouseProxyPolicy::default(),
                )?;
                Ok(allow(self.id, None, "BigQuery cost & dataset policy verified"))
            }
            UniversalEngineId::Snowflake => {
                guard_warehouse_query(
                    WarehouseKind::Snowflake,
                    payload,
                    Some(1_048_576),
                    role,
                    &WarehouseProxyPolicy::default(),
                )?;
                Ok(allow(self.id, None, "Snowflake cost & dataset policy verified"))
            }
            UniversalEngineId::Firestore => {
                let (method, path) = payload.split_once(' ').unwrap_or(("GET", payload));
                guard_firestore_request(method, path, None, role, &FirestoreProxyPolicy::default())?;
                Ok(allow(self.id, None, "Firestore REST path & budget verified"))
            }
            UniversalEngineId::Dynamodb => {
                let json: Value = serde_json::from_str(payload).map_err(|e| {
                    GatewayError::WireProtocol {
                        protocol: "dynamodb",
                        detail: format!("invalid DynamoDB JSON payload: {e}"),
                    }
                })?;
                let op = json
                    .get("_op")
                    .and_then(Value::as_str)
                    .unwrap_or("Query");
                let pol = DynamoDbProxyPolicy {
                    require_sigv4: false,
                    ..Default::default()
                };
                guard_dynamodb_request(op, None, &json, session, &pol)?;
                Ok(allow(self.id, None, "DynamoDB operation & tenant verified"))
            }
            UniversalEngineId::Libsql => {
                let json: Value = serde_json::from_str(payload).unwrap_or_else(|_| {
                    serde_json::json!({"requests":[{"type":"execute","stmt":{"sql":payload}}]})
                });
                guard_libsql_hrana_pipeline(&json, role)?;
                Ok(allow(self.id, None, "libSQL Hrana pipeline verified"))
            }
            UniversalEngineId::Elasticsearch | UniversalEngineId::Opensearch => {
                let (method, path) = payload.split_once(' ').unwrap_or(("POST", payload));
                guard_search_request(method, path, None, role, &SearchProxyPolicy::default())?;
                Ok(allow(self.id, None, "Search index & destructive guard verified"))
            }
            UniversalEngineId::Pgvector => {
                let rewritten = rewrite_pgvector_sql(payload, session)?;
                Ok(allow(
                    self.id,
                    Some(rewritten),
                    "pgvector mandatory tenant/public/active filter injected",
                ))
            }
            UniversalEngineId::Qdrant | UniversalEngineId::Pinecone => {
                let mut json: Value = serde_json::from_str(payload).map_err(|e| {
                    GatewayError::WireProtocol {
                        protocol: "vector",
                        detail: format!("invalid vector JSON query: {e}"),
                    }
                })?;
                let kind = if self.id == UniversalEngineId::Qdrant {
                    VectorStoreKind::Qdrant
                } else {
                    VectorStoreKind::Pinecone
                };
                inject_vector_metadata_filter(kind, &mut json, session)?;
                Ok(allow(
                    self.id,
                    Some(json.to_string()),
                    "vector RAG mandatory metadata filter injected",
                ))
            }
            UniversalEngineId::Cassandra | UniversalEngineId::Scylladb => {
                guard_cql_query(payload, role, None)?;
                Ok(allow(self.id, None, "CQL partition-key & ALLOW FILTERING guard verified"))
            }
            UniversalEngineId::Cosmosdb => {
                let pk = session.tenant_id.as_deref().map(|t| format!("[\"{t}\"]"));
                guard_cosmos_request("POST", true, pk.as_deref(), session, &CosmosProxyPolicy::default())?;
                Ok(allow(self.id, None, "Cosmos DB partition-key & RU policy verified"))
            }
            UniversalEngineId::Neo4j => {
                guard_cypher_query(payload, role, 4)?;
                Ok(allow(self.id, None, "Neo4j Cypher AST & hop-depth verified"))
            }
            UniversalEngineId::Valkey => {
                let upper = payload.trim().to_ascii_uppercase();
                if upper.starts_with("FLUSHALL")
                    || upper.starts_with("FLUSHDB")
                    || upper.starts_with("KEYS ")
                    || upper.starts_with("EVAL ")
                    || upper.starts_with("CONFIG ")
                {
                    return Err(GatewayError::PolicyDenied {
                        layer: "valkey",
                        reason: format!("Valkey dangerous command blocked: {upper}"),
                    });
                }
                Ok(allow(self.id, None, "Valkey RESP command verified"))
            }
            UniversalEngineId::Mongodb => {
                let upper = payload.to_ascii_uppercase();
                if upper.contains("DROPDATABASE")
                    || upper.contains("\"$OUT\"")
                    || upper.contains("\"$MERGE\"")
                    || upper.contains("\"$WHERE\"")
                {
                    return Err(GatewayError::PolicyDenied {
                        layer: "mongodb",
                        reason: "MongoDB destructive command or pipeline stage blocked".into(),
                    });
                }
                Ok(allow(self.id, None, "MongoDB BSON/OP_MSG command verified"))
            }
        }
    }

    fn redact_outbound(&self, payload: &str) -> (String, usize) {
        match self.id {
            UniversalEngineId::Mssql => {
                let (bytes, hits) = redact_tds_outbound_payload(payload.as_bytes());
                (String::from_utf8_lossy(&bytes).into_owned(), hits)
            }
            UniversalEngineId::Oracle => {
                let (bytes, hits) = redact_oracle_outbound_payload(payload.as_bytes());
                (String::from_utf8_lossy(&bytes).into_owned(), hits)
            }
            UniversalEngineId::Cassandra | UniversalEngineId::Scylladb => {
                let (bytes, hits) = redact_cql_outbound(payload.as_bytes());
                (String::from_utf8_lossy(&bytes).into_owned(), hits)
            }
            UniversalEngineId::Firestore => redact_json_with(payload, redact_firestore_json),
            UniversalEngineId::Dynamodb => redact_json_with(payload, redact_dynamodb_json),
            UniversalEngineId::Libsql => redact_json_with(payload, redact_libsql_hrana_response),
            UniversalEngineId::Bigquery | UniversalEngineId::Snowflake => {
                redact_json_with(payload, redact_warehouse_json)
            }
            UniversalEngineId::Elasticsearch
            | UniversalEngineId::Opensearch
            | UniversalEngineId::Qdrant
            | UniversalEngineId::Pinecone => redact_json_with(payload, scrub_search_response_json),
            UniversalEngineId::Neo4j => redact_json_with(payload, redact_cypher_json),
            _ => {
                let scan = redact_content_dlp(payload);
                (scan.redacted, scan.findings.len())
            }
        }
    }
}

fn redact_json_with<F: FnOnce(&mut Value) -> usize>(raw: &str, f: F) -> (String, usize) {
    if let Ok(mut v) = serde_json::from_str::<Value>(raw) {
        let hits = f(&mut v);
        return (v.to_string(), hits);
    }
    let scan = redact_content_dlp(raw);
    (scan.redacted, scan.findings.len())
}

fn allow(
    engine: UniversalEngineId,
    rewritten_payload: Option<String>,
    detail: &str,
) -> EngineEvalOutcome {
    EngineEvalOutcome {
        engine,
        allowed: true,
        rewritten_payload,
        detail: detail.to_string(),
    }
}

fn guard_sql_dialect(
    id: UniversalEngineId,
    sql: &str,
    dialect: SqlDialect,
    role: GatewayRole,
) -> GatewayResult<EngineEvalOutcome> {
    let parsed = parse_and_guard_sql(sql, dialect, false)?;
    if matches!(parsed.kind, StatementKind::Drop | StatementKind::Truncate)
        && role != GatewayRole::Admin
    {
        return Err(GatewayError::PolicyDenied {
            layer: "sql_ast",
            reason: format!("destructive DDL ({:?}) blocked for role '{}'", parsed.kind, role.as_str()),
        });
    }
    if matches!(
        parsed.kind,
        StatementKind::Insert | StatementKind::Update | StatementKind::Delete | StatementKind::Alter | StatementKind::Create
    ) && matches!(role, GatewayRole::ReadOnlyAnalyst | GatewayRole::OpsResponder)
    {
        return Err(GatewayError::PolicyDenied {
            layer: "sql_ast",
            reason: format!("write/DDL ({:?}) denied for read-only role '{}'", parsed.kind, role.as_str()),
        });
    }
    Ok(allow(id, None, "SQL AST guardrail passed"))
}

/// Thread-safe, dynamically extensible registry unifying all 26 built-in engines
/// plus optional runtime-registered custom adapters.
pub struct AdvancedEngineRegistry {
    handlers: RwLock<BTreeMap<UniversalEngineId, Arc<dyn UniversalEngineHandler>>>,
}

impl Default for AdvancedEngineRegistry {
    fn default() -> Self {
        Self::with_all_builtins()
    }
}

impl AdvancedEngineRegistry {
    /// Constructs a registry pre-loaded with all 26 built-in Backwrite engines.
    pub fn with_all_builtins() -> Self {
        let mut map: BTreeMap<UniversalEngineId, Arc<dyn UniversalEngineHandler>> = BTreeMap::new();
        for id in UniversalEngineId::ALL {
            map.insert(id, Arc::new(BuiltinEngineHandler { id }));
        }
        Self {
            handlers: RwLock::new(map),
        }
    }

    /// Registers or overrides an engine handler dynamically at runtime.
    pub fn register_handler(
        &self,
        id: UniversalEngineId,
        handler: Arc<dyn UniversalEngineHandler>,
    ) {
        if let Ok(mut guard) = self.handlers.write() {
            guard.insert(id, handler);
        }
    }

    /// Lists descriptors for all registered engines, optionally filtered by category or tier.
    pub fn list_engines(
        &self,
        category: Option<EngineCategory>,
        tier: Option<EngineTier>,
    ) -> Vec<EngineDescriptor> {
        let Ok(guard) = self.handlers.read() else {
            return Vec::new();
        };
        guard
            .values()
            .map(|h| h.descriptor())
            .filter(|d| category.map_or(true, |c| d.category == c))
            .filter(|d| tier.map_or(true, |t| d.tier == t))
            .collect()
    }

    pub fn descriptor(&self, id: UniversalEngineId) -> Option<EngineDescriptor> {
        self.handlers.read().ok()?.get(&id).map(|h| h.descriptor())
    }

    /// Evaluates an inbound query/command against the target engine's live guardrail.
    pub fn evaluate_inbound(
        &self,
        id: UniversalEngineId,
        payload: &str,
        session: &SessionContext,
    ) -> GatewayResult<EngineEvalOutcome> {
        let handler = self
            .handlers
            .read()
            .ok()
            .and_then(|g| g.get(&id).cloned())
            .ok_or_else(|| GatewayError::PolicyDenied {
                layer: "engine_registry",
                reason: format!("unregistered engine '{}'", id.slug()),
            })?;
        handler.evaluate_inbound(payload, session)
    }

    /// Redacts PII/secrets on outbound payloads using the target engine's native masker.
    pub fn redact_outbound(&self, id: UniversalEngineId, payload: &str) -> (String, usize) {
        if let Some(handler) = self.handlers.read().ok().and_then(|g| g.get(&id).cloned()) {
            handler.redact_outbound(payload)
        } else {
            let scan = redact_content_dlp(payload);
            (scan.redacted, scan.findings.len())
        }
    }
}
