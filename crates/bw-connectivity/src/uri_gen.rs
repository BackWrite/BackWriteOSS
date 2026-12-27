// SPDX-License-Identifier: Apache-2.0
//! Virtual connection string & multi-format exporter (`backwrite uri`).
//!
//! Generates engine-native virtual URIs embedding the agent role, signed
//! ephemeral proxy token (`bw_tok_*`), access mode (`ro`, `rw-hitl`, `observe`),
//! and target alias/branch—never exposing upstream database hosts or passwords.

use anyhow::{bail, ensure, Result};
use serde::{Deserialize, Serialize};
use url::Url;

/// Target database engine for virtual URI generation (all 26 supported engines + generic HTTP proxy).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VirtualEngine {
    Postgres,
    Mysql,
    Mariadb,
    Sqlite,
    Duckdb,
    Mongodb,
    Valkey,
    Clickhouse,
    Mssql,
    Oracle,
    Cassandra,
    Scylladb,
    Neo4j,
    Cockroachdb,
    Tidb,
    Pgvector,
    Firestore,
    Dynamodb,
    Bigquery,
    Snowflake,
    Elasticsearch,
    Opensearch,
    Qdrant,
    Pinecone,
    Cosmosdb,
    Libsql,
    HttpProxy,
}

impl VirtualEngine {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "postgres" | "postgresql" | "pg" => Ok(Self::Postgres),
            "mysql" => Ok(Self::Mysql),
            "mariadb" => Ok(Self::Mariadb),
            "sqlite" | "sqlite3" => Ok(Self::Sqlite),
            "duckdb" => Ok(Self::Duckdb),
            "mongodb" | "mongo" => Ok(Self::Mongodb),
            "valkey" | "redis" => Ok(Self::Valkey),
            "clickhouse" | "ch" => Ok(Self::Clickhouse),
            "mssql" | "sqlserver" | "tds" => Ok(Self::Mssql),
            "oracle" | "oracledb" | "tns" => Ok(Self::Oracle),
            "cassandra" | "cql" => Ok(Self::Cassandra),
            "scylladb" | "scylla" => Ok(Self::Scylladb),
            "neo4j" | "bolt" => Ok(Self::Neo4j),
            "cockroachdb" | "crdb" => Ok(Self::Cockroachdb),
            "tidb" => Ok(Self::Tidb),
            "pgvector" => Ok(Self::Pgvector),
            "firestore" | "firebase" => Ok(Self::Firestore),
            "dynamodb" | "ddb" => Ok(Self::Dynamodb),
            "bigquery" | "bq" => Ok(Self::Bigquery),
            "snowflake" => Ok(Self::Snowflake),
            "elasticsearch" | "es" => Ok(Self::Elasticsearch),
            "opensearch" => Ok(Self::Opensearch),
            "qdrant" => Ok(Self::Qdrant),
            "pinecone" => Ok(Self::Pinecone),
            "cosmosdb" | "cosmos" => Ok(Self::Cosmosdb),
            "libsql" | "turso" => Ok(Self::Libsql),
            "http" | "https" | "http-proxy" => Ok(Self::HttpProxy),
            other => bail!("unsupported virtual URI engine: {other}"),
        }
    }

    pub const fn default_port(self) -> u16 {
        match self {
            Self::Postgres | Self::Pgvector => 5432,
            Self::Mysql | Self::Mariadb => 3306,
            Self::Mongodb => 27017,
            Self::Valkey => 6379,
            Self::Clickhouse => 8443,
            Self::Mssql => 1433,
            Self::Oracle => 1521,
            Self::Cassandra | Self::Scylladb => 9042,
            Self::Neo4j => 7687,
            Self::Cockroachdb => 26257,
            Self::Tidb => 4000,
            Self::Elasticsearch | Self::Opensearch => 9200,
            Self::Qdrant => 6333,
            Self::Sqlite
            | Self::Duckdb
            | Self::Firestore
            | Self::Dynamodb
            | Self::Bigquery
            | Self::Snowflake
            | Self::Pinecone
            | Self::Cosmosdb
            | Self::Libsql
            | Self::HttpProxy => 443,
        }
    }
}

/// Access mode encoded into the virtual connection URI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VirtualAccessMode {
    Ro,
    RwHitl,
    Observe,
}

impl VirtualAccessMode {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ro" | "read-only" | "readonly" => Ok(Self::Ro),
            "rw-hitl" | "hitl" | "rw" => Ok(Self::RwHitl),
            "observe" | "audit" => Ok(Self::Observe),
            other => bail!("unsupported virtual access mode: {other}"),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ro => "ro",
            Self::RwHitl => "rw-hitl",
            Self::Observe => "observe",
        }
    }
}

/// Output format for `backwrite uri <alias> --format ...`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UriExportFormat {
    Raw,
    Env,
    DockerCompose,
    Mcp,
    Prisma,
    Drizzle,
    Sqlalchemy,
    Gha,
}

impl UriExportFormat {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "raw" => Ok(Self::Raw),
            "env" | "dotenv" => Ok(Self::Env),
            "docker-compose" | "compose" => Ok(Self::DockerCompose),
            "mcp" => Ok(Self::Mcp),
            "prisma" => Ok(Self::Prisma),
            "drizzle" => Ok(Self::Drizzle),
            "sqlalchemy" => Ok(Self::Sqlalchemy),
            "gha" | "github-actions" => Ok(Self::Gha),
            other => bail!("unsupported URI export format: {other}"),
        }
    }
}

/// Input specification for building a virtual Backwrite proxy URI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirtualUriSpec {
    pub alias: String,
    pub branch: String,
    pub engine: VirtualEngine,
    pub proxy_host: String,
    pub proxy_port: u16,
    pub agent_role: String,
    /// Ephemeral signed token (`bw_tok_...`), never an upstream database password.
    pub proxy_token: String,
    pub mode: VirtualAccessMode,
    /// TTL label (`15m`, `1h`, `24h`, `ci-run`) embedded for client diagnostics.
    pub ttl_label: String,
    /// Require TLS (`sslmode=verify-full` / `rediss://` / `tls=true`).
    pub require_tls: bool,
}

/// Builds an engine-native virtual connection URI with strict percent-encoding
/// and zero upstream credential leakage.
pub fn generate_virtual_uri(spec: &VirtualUriSpec) -> Result<String> {
    ensure!(!spec.alias.trim().is_empty(), "alias must not be empty");
    ensure!(!spec.branch.trim().is_empty(), "branch must not be empty");
    ensure!(
        !spec.proxy_host.trim().is_empty(),
        "proxy_host must not be empty"
    );
    ensure!(spec.proxy_port != 0, "proxy_port must be nonzero");
    ensure!(
        !spec.agent_role.trim().is_empty(),
        "agent_role must not be empty"
    );
    ensure!(
        spec.proxy_token.starts_with("bw_tok_"),
        "virtual URI password must be an ephemeral Backwrite proxy token (bw_tok_*), never a raw DB password"
    );

    let scheme = match spec.engine {
        VirtualEngine::Postgres | VirtualEngine::Cockroachdb | VirtualEngine::Pgvector => "postgres",
        VirtualEngine::Mysql | VirtualEngine::Mariadb | VirtualEngine::Tidb => "mysql",
        VirtualEngine::Mongodb => "mongodb",
        VirtualEngine::Mssql => "sqlserver",
        VirtualEngine::Oracle => "oracle",
        VirtualEngine::Cassandra | VirtualEngine::Scylladb => "cql",
        VirtualEngine::Neo4j => {
            if spec.require_tls {
                "bolt+s"
            } else {
                "bolt"
            }
        }
        VirtualEngine::Valkey => {
            if spec.require_tls {
                "rediss"
            } else {
                "redis"
            }
        }
        VirtualEngine::Clickhouse => {
            if spec.require_tls {
                "https"
            } else {
                "clickhouse"
            }
        }
        VirtualEngine::Sqlite
        | VirtualEngine::Duckdb
        | VirtualEngine::Firestore
        | VirtualEngine::Dynamodb
        | VirtualEngine::Bigquery
        | VirtualEngine::Snowflake
        | VirtualEngine::Elasticsearch
        | VirtualEngine::Opensearch
        | VirtualEngine::Qdrant
        | VirtualEngine::Pinecone
        | VirtualEngine::Cosmosdb
        | VirtualEngine::Libsql
        | VirtualEngine::HttpProxy => {
            if spec.require_tls {
                "https"
            } else {
                "http"
            }
        }
    };

    // Embed role + alias in username (`<role>.<alias>`) using Supavisor/Neon SNI-safe convention.
    let virtual_user = format!("{}.{}", spec.agent_role.trim(), spec.alias.trim());
    let is_http_proxy_style = matches!(
        spec.engine,
        VirtualEngine::Sqlite
            | VirtualEngine::Duckdb
            | VirtualEngine::Firestore
            | VirtualEngine::Dynamodb
            | VirtualEngine::Bigquery
            | VirtualEngine::Snowflake
            | VirtualEngine::Elasticsearch
            | VirtualEngine::Opensearch
            | VirtualEngine::Qdrant
            | VirtualEngine::Pinecone
            | VirtualEngine::Cosmosdb
            | VirtualEngine::Libsql
            | VirtualEngine::HttpProxy
    );
    let base = if is_http_proxy_style {
        format!(
            "{scheme}://{}:{}/v1/proxy/{}",
            spec.proxy_host.trim(),
            spec.proxy_port,
            spec.alias.trim()
        )
    } else {
        format!(
            "{scheme}://{}:{}/{}",
            spec.proxy_host.trim(),
            spec.proxy_port,
            spec.branch.trim()
        )
    };

    let mut url = Url::parse(&base)?;
    if !is_http_proxy_style {
        url.set_username(&virtual_user)
            .map_err(|()| anyhow::anyhow!("failed to encode virtual username"))?;
        url.set_password(Some(spec.proxy_token.trim()))
            .map_err(|()| anyhow::anyhow!("failed to encode proxy token"))?;
    }

    {
        let mut q = url.query_pairs_mut();
        q.append_pair("bw_mode", spec.mode.as_str());
        q.append_pair("bw_alias", spec.alias.trim());
        q.append_pair("bw_branch", spec.branch.trim());
        q.append_pair("bw_role", spec.agent_role.trim());
        if !spec.ttl_label.trim().is_empty() {
            q.append_pair("bw_ttl", spec.ttl_label.trim());
        }
        match spec.engine {
            VirtualEngine::Postgres | VirtualEngine::Cockroachdb | VirtualEngine::Pgvector => {
                q.append_pair(
                    "sslmode",
                    if spec.require_tls {
                        "verify-full"
                    } else {
                        "disable"
                    },
                );
                q.append_pair("application_name", &format!("bw:{}", spec.agent_role.trim()));
            }
            VirtualEngine::Mysql | VirtualEngine::Mariadb | VirtualEngine::Tidb => {
                if spec.require_tls {
                    q.append_pair("ssl-mode", "VERIFY_IDENTITY");
                }
            }
            VirtualEngine::Mongodb => {
                if spec.require_tls {
                    q.append_pair("tls", "true");
                }
                q.append_pair("authSource", "admin");
            }
            VirtualEngine::Mssql => {
                if spec.require_tls {
                    q.append_pair("encrypt", "true");
                }
            }
            VirtualEngine::Clickhouse => {
                q.append_pair("database", spec.branch.trim());
            }
            _ => {}
        }
    }

    Ok(url.to_string())
}

/// Formats a virtual URI for common developer/agent/CI ecosystems.
pub fn export_virtual_uri(spec: &VirtualUriSpec, format: UriExportFormat) -> Result<String> {
    let uri = generate_virtual_uri(spec)?;
    let env_key = match spec.engine {
        VirtualEngine::Valkey => "REDIS_URL",
        VirtualEngine::Mongodb => "MONGODB_URI",
        VirtualEngine::Clickhouse => "CLICKHOUSE_URL",
        _ => "DATABASE_URL",
    };

    let rendered = match format {
        UriExportFormat::Raw => uri,
        UriExportFormat::Env => format!(
            "# Backwrite virtual URI (alias={}, mode={}, ttl={})\n{env_key}=\"{uri}\"\n",
            spec.alias,
            spec.mode.as_str(),
            spec.ttl_label
        ),
        UriExportFormat::DockerCompose => format!(
            "services:\n  app:\n    environment:\n      {env_key}: \"{uri}\"\n      BACKWRITE_ALIAS: \"{}\"\n      BACKWRITE_MODE: \"{}\"\n",
            spec.alias,
            spec.mode.as_str()
        ),
        UriExportFormat::Mcp => serde_json::to_string_pretty(&serde_json::json!({
            "mcpServers": {
                "backwrite": {
                    "command": "npx",
                    "args": ["-y", "@backwrite/mcp"],
                    "env": {
                        env_key: uri,
                        "BACKWRITE_ALIAS": spec.alias,
                        "BACKWRITE_BRANCH": spec.branch,
                        "BACKWRITE_MODE": spec.mode.as_str(),
                        "BACKWRITE_ROLE": spec.agent_role
                    }
                }
            }
        }))?,
        UriExportFormat::Prisma => {
            let provider = match spec.engine {
                VirtualEngine::Postgres => "postgresql",
                VirtualEngine::Mysql | VirtualEngine::Mariadb => "mysql",
                VirtualEngine::Mongodb => "mongodb",
                _ => "postgresql",
            };
            format!(
                "// .env: DATABASE_URL=\"{uri}\"\ndatasource db {{\n  provider = \"{provider}\"\n  url      = env(\"DATABASE_URL\")\n}}\n"
            )
        }
        UriExportFormat::Drizzle => format!(
            "// drizzle.config.ts\nexport default {{\n  dbCredentials: {{\n    url: process.env.{env_key} ?? \"{uri}\",\n  }},\n}};\n"
        ),
        UriExportFormat::Sqlalchemy => {
            let sa_uri = match spec.engine {
                VirtualEngine::Postgres => uri.replacen("postgres://", "postgresql+psycopg://", 1),
                VirtualEngine::Mysql | VirtualEngine::Mariadb => {
                    uri.replacen("mysql://", "mysql+pymysql://", 1)
                }
                _ => uri.clone(),
            };
            format!(
                "from sqlalchemy import create_engine\nengine = create_engine(\"{sa_uri}\", pool_pre_ping=True)\n"
            )
        }
        UriExportFormat::Gha => format!(
            "- name: Configure Backwrite Virtual Database URI\n  run: |\n    echo \"::add-mask::{}\"\n    echo \"{env_key}={uri}\" >> \"$GITHUB_ENV\"\n",
            spec.proxy_token
        ),
    };
    Ok(rendered)
}
