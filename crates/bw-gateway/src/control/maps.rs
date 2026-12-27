// SPDX-License-Identifier: Apache-2.0

//! Compile-time `phf` `O(1)` Universal Command Maps + runtime hot-reloadable override registry
//! covering ALL shipped and planned Backwrite database engines:
//! - SQL relational & OLAP commands + functions (PostgreSQL, MySQL, MariaDB, SQLite, DuckDB, ClickHouse, MSSQL, Oracle, BigQuery, Snowflake)
//! - MongoDB (`OP_MSG` / `OP_QUERY` full command set)
//! - Valkey & Redis (`RESP2` / `RESP3` full command set including RediSearch / RedisJSON / Streams)
//! - ClickHouse native/HTTP admin & mutation commands
//! - Cassandra & ScyllaDB (`CQL`), Neo4j (`Cypher`), Elasticsearch & OpenSearch (`REST`)
//! - Cloud NoSQL (Google Firebase Firestore, Amazon DynamoDB, Azure Cosmos DB)

use crate::control::ops::UniversalOp;
use phf::phf_map;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

/// Broad engine protocol family for `O(1)` command-map lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EngineFamily {
    /// SQL verbs/statements (PG, MySQL, MariaDB, SQLite, DuckDB, MSSQL, Oracle, BigQuery, Snowflake).
    SqlCommand,
    /// SQL functions & host-escape constructs (`pg_read_file`, `xp_cmdshell`, `dblink`, etc.).
    Sql,
    /// MongoDB `OP_MSG` / `OP_QUERY` wire commands.
    Mongo,
    /// Valkey / Redis `RESP2` / `RESP3` wire commands.
    Resp,
    /// ClickHouse SQL & `SYSTEM` / `KILL` / `OPTIMIZE` commands.
    ClickHouse,
    /// Apache Cassandra & ScyllaDB `CQL` commands.
    Cql,
    /// Neo4j `Bolt` / `Cypher` commands.
    Cypher,
    /// Elasticsearch & OpenSearch REST actions.
    Elastic,
    /// Cloud NoSQL HTTP/gRPC operations (Firestore, DynamoDB, Cosmos DB).
    CloudNoSql,
}

/// Compile-time `O(1)` map of SQL top-level statement verbs -> [`UniversalOp`].
static SQL_COMMAND_MAP: phf::Map<&'static str, UniversalOp> = phf_map! {
    "select" => UniversalOp::ReadRange,
    "values" => UniversalOp::ReadPoint,
    "with" => UniversalOp::ReadRange,
    "table" => UniversalOp::ReadFullScan,
    "show" => UniversalOp::ReadMeta,
    "describe" => UniversalOp::ReadMeta,
    "desc" => UniversalOp::ReadMeta,
    "explain" => UniversalOp::ReadMeta,
    "pragma" => UniversalOp::ReadMeta,
    "insert" => UniversalOp::WriteInsert,
    "replace" => UniversalOp::WriteInsert,
    "upsert" => UniversalOp::WriteInsert,
    "merge" => UniversalOp::WriteUpdateScoped,
    "update" => UniversalOp::WriteUpdateScoped,
    "delete" => UniversalOp::WriteDeleteScoped,
    "copy" => UniversalOp::WriteBulk,
    "load" => UniversalOp::FileSystemAccess,
    "create" => UniversalOp::SchemaCreate,
    "alter" => UniversalOp::SchemaAlter,
    "drop" => UniversalOp::SchemaDrop,
    "truncate" => UniversalOp::SchemaDrop,
    "rename" => UniversalOp::SchemaAlter,
    "grant" => UniversalOp::AdminRoleGrant,
    "revoke" => UniversalOp::AdminRoleGrant,
    "shutdown" => UniversalOp::AdminServerControl,
    "restart" => UniversalOp::AdminServerControl,
    "kill" => UniversalOp::AdminServerControl,
    "flush" => UniversalOp::AdminServerControl,
    "vacuum" => UniversalOp::AdminServerControl,
    "cluster" => UniversalOp::AdminServerControl,
    "reindex" => UniversalOp::AdminServerControl,
    "analyze" => UniversalOp::ReadMeta,
    "attach" => UniversalOp::FileSystemAccess,
    "detach" => UniversalOp::FileSystemAccess,
    "do" => UniversalOp::ExecScript,
    "call" => UniversalOp::ExecScript,
    "exec" => UniversalOp::ExecScript,
    "execute" => UniversalOp::ExecScript,
    "prepare" => UniversalOp::ExecScript,
    "deallocate" => UniversalOp::SessionSet,
    "begin" => UniversalOp::TxBegin,
    "start" => UniversalOp::TxBegin,
    "commit" => UniversalOp::TxCommit,
    "rollback" => UniversalOp::TxRollback,
    "savepoint" => UniversalOp::TxBegin,
    "release" => UniversalOp::TxCommit,
    "set" => UniversalOp::SessionSet,
    "reset" => UniversalOp::SessionSet,
    "use" => UniversalOp::SessionSet,
    "listen" => UniversalOp::SessionSet,
    "unlisten" => UniversalOp::SessionSet,
    "notify" => UniversalOp::WriteInsert,
};

/// Compile-time `O(1)` map of SQL functions & host-escape constructs -> [`UniversalOp`].
static SQL_FUNCTION_MAP: phf::Map<&'static str, UniversalOp> = phf_map! {
    // Host filesystem access (Postgres, MySQL, MariaDB, DuckDB, ClickHouse, Oracle)
    "pg_read_file" => UniversalOp::FileSystemAccess,
    "pg_read_binary_file" => UniversalOp::FileSystemAccess,
    "pg_ls_dir" => UniversalOp::FileSystemAccess,
    "pg_ls_logdir" => UniversalOp::FileSystemAccess,
    "pg_ls_waldir" => UniversalOp::FileSystemAccess,
    "pg_stat_file" => UniversalOp::FileSystemAccess,
    "lo_import" => UniversalOp::FileSystemAccess,
    "lo_export" => UniversalOp::FileSystemAccess,
    "load_file" => UniversalOp::FileSystemAccess,
    "read_csv" => UniversalOp::FileSystemAccess,
    "read_csv_auto" => UniversalOp::FileSystemAccess,
    "read_parquet" => UniversalOp::FileSystemAccess,
    "read_json" => UniversalOp::FileSystemAccess,
    "read_json_auto" => UniversalOp::FileSystemAccess,
    "read_text" => UniversalOp::FileSystemAccess,
    "read_blob" => UniversalOp::FileSystemAccess,
    "file" => UniversalOp::FileSystemAccess,
    "utl_file" => UniversalOp::FileSystemAccess,
    // Server-side code / shell / dynamic SQL execution
    "pg_execute_server_program" => UniversalOp::ExecScript,
    "copy_from_program" => UniversalOp::ExecScript,
    "xp_cmdshell" => UniversalOp::ExecScript,
    "xp_regread" => UniversalOp::ExecScript,
    "xp_regwrite" => UniversalOp::ExecScript,
    "xp_dirtree" => UniversalOp::FileSystemAccess,
    "sp_executesql" => UniversalOp::ExecScript,
    "sp_oacreate" => UniversalOp::ExecScript,
    "sp_oamethod" => UniversalOp::ExecScript,
    "sys_exec" => UniversalOp::ExecScript,
    "sys_eval" => UniversalOp::ExecScript,
    "dbms_scheduler" => UniversalOp::ExecScript,
    // Server config / admin / termination
    "sp_configure" => UniversalOp::AdminConfigChange,
    "pg_reload_conf" => UniversalOp::AdminConfigChange,
    "pg_terminate_backend" => UniversalOp::AdminServerControl,
    "pg_cancel_backend" => UniversalOp::AdminServerControl,
    // Network egress / SSRF (Postgres, MSSQL, ClickHouse, DuckDB, Oracle)
    "dblink" => UniversalOp::NetworkEgress,
    "dblink_exec" => UniversalOp::NetworkEgress,
    "dblink_connect" => UniversalOp::NetworkEgress,
    "dblink_connect_u" => UniversalOp::NetworkEgress,
    "openrowset" => UniversalOp::NetworkEgress,
    "opendatasource" => UniversalOp::NetworkEgress,
    "url" => UniversalOp::NetworkEgress,
    "remote" => UniversalOp::NetworkEgress,
    "remotesecure" => UniversalOp::NetworkEgress,
    "s3" => UniversalOp::NetworkEgress,
    "gcs" => UniversalOp::NetworkEgress,
    "httpfs" => UniversalOp::NetworkEgress,
    "utl_http" => UniversalOp::NetworkEgress,
    "utl_tcp" => UniversalOp::NetworkEgress,
};

/// Compile-time `O(1)` map of MongoDB `OP_MSG` commands (normalized lowercase) -> [`UniversalOp`].
static MONGO_OP_MAP: phf::Map<&'static str, UniversalOp> = phf_map! {
    // Reads
    "find" => UniversalOp::ReadRange,
    "getmore" => UniversalOp::ReadRange,
    "count" => UniversalOp::ReadAggregate,
    "distinct" => UniversalOp::ReadAggregate,
    "aggregate" => UniversalOp::ReadAggregate,
    "listcollections" => UniversalOp::ReadMeta,
    "listdatabases" => UniversalOp::ReadMeta,
    "listindexes" => UniversalOp::ReadMeta,
    "collstats" => UniversalOp::ReadMeta,
    "dbstats" => UniversalOp::ReadMeta,
    "explain" => UniversalOp::ReadMeta,
    "validate" => UniversalOp::ReadMeta,
    "usersinfo" => UniversalOp::ReadMeta,
    "rolesinfo" => UniversalOp::ReadMeta,
    "currentop" => UniversalOp::ReadMeta,
    // Session / Handshake / Transactions
    "hello" => UniversalOp::SessionSet,
    "ismaster" => UniversalOp::SessionSet,
    "ping" => UniversalOp::SessionSet,
    "buildinfo" => UniversalOp::ReadMeta,
    "saslstart" => UniversalOp::SessionSet,
    "saslcontinue" => UniversalOp::SessionSet,
    "startsession" => UniversalOp::TxBegin,
    "committransaction" => UniversalOp::TxCommit,
    "aborttransaction" => UniversalOp::TxRollback,
    "endsessions" => UniversalOp::SessionSet,
    "killcursors" => UniversalOp::SessionSet,
    // Writes
    "insert" => UniversalOp::WriteInsert,
    "update" => UniversalOp::WriteUpdateScoped,
    "delete" => UniversalOp::WriteDeleteScoped,
    "remove" => UniversalOp::WriteDeleteScoped,
    "findandmodify" => UniversalOp::WriteUpdateScoped,
    "bulkwrite" => UniversalOp::WriteBulk,
    "applyops" => UniversalOp::WriteBulk,
    // Schema / Index DDL
    "create" => UniversalOp::SchemaCreate,
    "createindexes" => UniversalOp::IndexCreate,
    "collmod" => UniversalOp::SchemaAlter,
    "renamecollection" => UniversalOp::SchemaAlter,
    "converttocapped" => UniversalOp::SchemaAlter,
    "reindex" => UniversalOp::SchemaAlter,
    "dropdatabase" => UniversalOp::SchemaDrop,
    "drop" => UniversalOp::SchemaDrop,
    "dropindexes" => UniversalOp::IndexDrop,
    // Code execution
    "eval" => UniversalOp::ExecScript,
    "mapreduce" => UniversalOp::ExecScript,
    // Admin / Privilege / Sharding / Server control
    "createuser" => UniversalOp::AdminUserCreate,
    "dropuser" => UniversalOp::AdminUserDrop,
    "dropallusersfromdatabase" => UniversalOp::AdminUserDrop,
    "updateuser" => UniversalOp::AdminRoleGrant,
    "createrole" => UniversalOp::AdminRoleGrant,
    "droprole" => UniversalOp::AdminRoleGrant,
    "dropallrolesfromdatabase" => UniversalOp::AdminRoleGrant,
    "updaterole" => UniversalOp::AdminRoleGrant,
    "grantrolestouser" => UniversalOp::AdminRoleGrant,
    "revokerolesfromuser" => UniversalOp::AdminRoleGrant,
    "grantrolestorole" => UniversalOp::AdminRoleGrant,
    "revokerolesfromrole" => UniversalOp::AdminRoleGrant,
    "grantprivilegestorole" => UniversalOp::AdminRoleGrant,
    "revokeprivilegesfromrole" => UniversalOp::AdminRoleGrant,
    "setparameter" => UniversalOp::AdminConfigChange,
    "setfeaturecompatibilityversion" => UniversalOp::AdminConfigChange,
    "profile" => UniversalOp::AdminConfigChange,
    "shutdown" => UniversalOp::AdminServerControl,
    "fsync" => UniversalOp::AdminServerControl,
    "fsyncunlock" => UniversalOp::AdminServerControl,
    "compact" => UniversalOp::AdminServerControl,
    "repairdatabase" => UniversalOp::AdminServerControl,
    "killop" => UniversalOp::AdminServerControl,
    "logrotate" => UniversalOp::AdminServerControl,
    "replsetreconfig" => UniversalOp::AdminServerControl,
    "replsetstepdown" => UniversalOp::AdminServerControl,
    "enablesharding" => UniversalOp::AdminServerControl,
    "shardcollection" => UniversalOp::AdminServerControl,
    "movechunk" => UniversalOp::AdminServerControl,
    "split" => UniversalOp::AdminServerControl,
    "balancerstart" => UniversalOp::AdminServerControl,
    "balancerstop" => UniversalOp::AdminServerControl,
    "addshard" => UniversalOp::AdminServerControl,
    "removeshard" => UniversalOp::AdminServerControl,
    "copydb" => UniversalOp::NetworkEgress,
    "clone" => UniversalOp::NetworkEgress,
    "clonecollection" => UniversalOp::NetworkEgress,
};

/// Compile-time `O(1)` map of Valkey / Redis `RESP2`/`RESP3` commands (lowercase) -> [`UniversalOp`].
static RESP_OP_MAP: phf::Map<&'static str, UniversalOp> = phf_map! {
    // Destructive / Flush
    "flushall" => UniversalOp::SchemaDrop,
    "flushdb" => UniversalOp::SchemaDrop,
    "swapdb" => UniversalOp::SchemaAlter,
    "ft.dropindex" => UniversalOp::IndexDrop,
    "ft.create" => UniversalOp::IndexCreate,
    // Full keyspace scan
    "keys" => UniversalOp::ReadFullScan,
    // Script / Code execution
    "script" => UniversalOp::ExecScript,
    "eval" => UniversalOp::ExecScript,
    "evalsha" => UniversalOp::ExecScript,
    "eval_ro" => UniversalOp::ExecScript,
    "evalsha_ro" => UniversalOp::ExecScript,
    "fcall" => UniversalOp::ExecScript,
    "fcall_ro" => UniversalOp::ExecScript,
    "function" => UniversalOp::ExecScript,
    // Admin / Config / Server control
    "config" => UniversalOp::AdminConfigChange,
    "acl" => UniversalOp::AdminRoleGrant,
    "debug" => UniversalOp::AdminServerControl,
    "shutdown" => UniversalOp::AdminServerControl,
    "module" => UniversalOp::AdminServerControl,
    "slaveof" => UniversalOp::AdminServerControl,
    "replicaof" => UniversalOp::AdminServerControl,
    "replconf" => UniversalOp::AdminServerControl,
    "sync" => UniversalOp::AdminServerControl,
    "psync" => UniversalOp::AdminServerControl,
    "save" => UniversalOp::AdminServerControl,
    "bgsave" => UniversalOp::AdminServerControl,
    "bgrewriteaof" => UniversalOp::AdminServerControl,
    "cluster" => UniversalOp::AdminServerControl,
    "failover" => UniversalOp::AdminServerControl,
    "monitor" => UniversalOp::AdminServerControl,
    "slowlog" => UniversalOp::ReadMeta,
    "latency" => UniversalOp::ReadMeta,
    "memory" => UniversalOp::ReadMeta,
    "info" => UniversalOp::ReadMeta,
    "role" => UniversalOp::ReadMeta,
    "command" => UniversalOp::ReadMeta,
    "migrate" => UniversalOp::NetworkEgress,
    "restore" => UniversalOp::WriteBulk,
    "dump" => UniversalOp::ReadPoint,
    // Reads (strings, hashes, lists, sets, zsets, streams, json, search, geo, hll)
    "get" => UniversalOp::ReadPoint,
    "mget" => UniversalOp::ReadRange,
    "getrange" => UniversalOp::ReadPoint,
    "strlen" => UniversalOp::ReadPoint,
    "hget" => UniversalOp::ReadPoint,
    "hmget" => UniversalOp::ReadRange,
    "hgetall" => UniversalOp::ReadRange,
    "hexists" => UniversalOp::ReadPoint,
    "hlen" => UniversalOp::ReadPoint,
    "hkeys" => UniversalOp::ReadRange,
    "hvals" => UniversalOp::ReadRange,
    "lindex" => UniversalOp::ReadPoint,
    "llen" => UniversalOp::ReadPoint,
    "lrange" => UniversalOp::ReadRange,
    "scard" => UniversalOp::ReadPoint,
    "sismember" => UniversalOp::ReadPoint,
    "smembers" => UniversalOp::ReadRange,
    "zcard" => UniversalOp::ReadPoint,
    "zrange" => UniversalOp::ReadRange,
    "zscore" => UniversalOp::ReadPoint,
    "xlen" => UniversalOp::ReadPoint,
    "xrange" => UniversalOp::ReadRange,
    "xread" => UniversalOp::ReadRange,
    "json.get" => UniversalOp::ReadPoint,
    "ft.search" => UniversalOp::ReadRange,
    "ft.aggregate" => UniversalOp::ReadAggregate,
    "geosearch" => UniversalOp::ReadRange,
    "pfcount" => UniversalOp::ReadAggregate,
    "exists" => UniversalOp::ReadPoint,
    "ttl" => UniversalOp::ReadPoint,
    "pttl" => UniversalOp::ReadPoint,
    "type" => UniversalOp::ReadMeta,
    "scan" => UniversalOp::ReadRange,
    "hscan" => UniversalOp::ReadRange,
    "sscan" => UniversalOp::ReadRange,
    "zscan" => UniversalOp::ReadRange,
    // Writes
    "set" => UniversalOp::WriteInsert,
    "setnx" => UniversalOp::WriteInsert,
    "setex" => UniversalOp::WriteInsert,
    "psetex" => UniversalOp::WriteInsert,
    "mset" => UniversalOp::WriteBulk,
    "msetnx" => UniversalOp::WriteBulk,
    "hset" => UniversalOp::WriteInsert,
    "hdel" => UniversalOp::WriteDeleteScoped,
    "lpush" => UniversalOp::WriteInsert,
    "rpush" => UniversalOp::WriteInsert,
    "lpop" => UniversalOp::WriteDeleteScoped,
    "rpop" => UniversalOp::WriteDeleteScoped,
    "sadd" => UniversalOp::WriteInsert,
    "srem" => UniversalOp::WriteDeleteScoped,
    "zadd" => UniversalOp::WriteInsert,
    "zrem" => UniversalOp::WriteDeleteScoped,
    "xadd" => UniversalOp::WriteInsert,
    "xdel" => UniversalOp::WriteDeleteScoped,
    "xtrim" => UniversalOp::WriteDeleteScoped,
    "json.set" => UniversalOp::WriteInsert,
    "json.del" => UniversalOp::WriteDeleteScoped,
    "geoadd" => UniversalOp::WriteInsert,
    "pfadd" => UniversalOp::WriteInsert,
    "pfmerge" => UniversalOp::WriteBulk,
    "incr" => UniversalOp::WriteUpdateScoped,
    "decr" => UniversalOp::WriteUpdateScoped,
    "expire" => UniversalOp::WriteUpdateScoped,
    "rename" => UniversalOp::WriteUpdateScoped,
    "renamenx" => UniversalOp::WriteUpdateScoped,
    "copy" => UniversalOp::WriteBulk,
    "del" => UniversalOp::WriteDeleteScoped,
    "unlink" => UniversalOp::WriteDeleteScoped,
    // Pub/Sub, Transactions, Session
    "publish" => UniversalOp::WriteInsert,
    "subscribe" => UniversalOp::ReadRange,
    "psubscribe" => UniversalOp::ReadRange,
    "unsubscribe" => UniversalOp::SessionSet,
    "multi" => UniversalOp::TxBegin,
    "exec" => UniversalOp::TxCommit,
    "discard" => UniversalOp::TxRollback,
    "watch" => UniversalOp::TxBegin,
    "unwatch" => UniversalOp::TxRollback,
    "ping" => UniversalOp::SessionSet,
    "echo" => UniversalOp::SessionSet,
    "auth" => UniversalOp::SessionSet,
    "hello" => UniversalOp::SessionSet,
    "client" => UniversalOp::SessionSet,
    "select" => UniversalOp::SessionSet,
    "quit" => UniversalOp::SessionSet,
};

/// Compile-time `O(1)` map of ClickHouse-specific admin/DDL/mutation commands -> [`UniversalOp`].
static CLICKHOUSE_OP_MAP: phf::Map<&'static str, UniversalOp> = phf_map! {
    "system" => UniversalOp::AdminServerControl,
    "kill" => UniversalOp::AdminServerControl,
    "optimize" => UniversalOp::AdminServerControl,
    "exchange" => UniversalOp::SchemaAlter,
    "attach" => UniversalOp::SchemaCreate,
    "detach" => UniversalOp::SchemaDrop,
    "truncate" => UniversalOp::SchemaDrop,
    "drop" => UniversalOp::SchemaDrop,
    "alter" => UniversalOp::SchemaAlter,
    "grant" => UniversalOp::AdminRoleGrant,
    "revoke" => UniversalOp::AdminRoleGrant,
    "select" => UniversalOp::ReadRange,
    "insert" => UniversalOp::WriteInsert,
    "explain" => UniversalOp::ReadMeta,
    "show" => UniversalOp::ReadMeta,
    "describe" => UniversalOp::ReadMeta,
};

/// Compile-time `O(1)` map of Cassandra / ScyllaDB `CQL` commands -> [`UniversalOp`].
static CQL_OP_MAP: phf::Map<&'static str, UniversalOp> = phf_map! {
    "select" => UniversalOp::ReadRange,
    "insert" => UniversalOp::WriteInsert,
    "update" => UniversalOp::WriteUpdateScoped,
    "delete" => UniversalOp::WriteDeleteScoped,
    "batch" => UniversalOp::WriteBulk,
    "create" => UniversalOp::SchemaCreate,
    "alter" => UniversalOp::SchemaAlter,
    "drop" => UniversalOp::SchemaDrop,
    "truncate" => UniversalOp::SchemaDrop,
    "grant" => UniversalOp::AdminRoleGrant,
    "revoke" => UniversalOp::AdminRoleGrant,
    "list" => UniversalOp::ReadMeta,
    "use" => UniversalOp::SessionSet,
};

/// Compile-time `O(1)` map of Neo4j `Cypher` clauses/commands -> [`UniversalOp`].
static CYPHER_OP_MAP: phf::Map<&'static str, UniversalOp> = phf_map! {
    "match" => UniversalOp::ReadRange,
    "optional" => UniversalOp::ReadRange,
    "return" => UniversalOp::ReadRange,
    "create" => UniversalOp::WriteInsert,
    "merge" => UniversalOp::WriteUpdateScoped,
    "set" => UniversalOp::WriteUpdateScoped,
    "delete" => UniversalOp::WriteDeleteScoped,
    "detach" => UniversalOp::WriteDeleteUnscoped,
    "remove" => UniversalOp::WriteUpdateScoped,
    "drop" => UniversalOp::SchemaDrop,
    "call" => UniversalOp::ExecScript,
    "load" => UniversalOp::NetworkEgress,
    "show" => UniversalOp::ReadMeta,
    "explain" => UniversalOp::ReadMeta,
    "profile" => UniversalOp::ReadMeta,
    "grant" => UniversalOp::AdminRoleGrant,
    "revoke" => UniversalOp::AdminRoleGrant,
    "deny" => UniversalOp::AdminRoleGrant,
};

/// Compile-time `O(1)` map of Elasticsearch / OpenSearch REST endpoints/actions -> [`UniversalOp`].
static ELASTIC_OP_MAP: phf::Map<&'static str, UniversalOp> = phf_map! {
    "_search" => UniversalOp::ReadRange,
    "_msearch" => UniversalOp::ReadRange,
    "_count" => UniversalOp::ReadAggregate,
    "_doc" => UniversalOp::ReadPoint,
    "_source" => UniversalOp::ReadPoint,
    "_mapping" => UniversalOp::ReadMeta,
    "_settings" => UniversalOp::ReadMeta,
    "_bulk" => UniversalOp::WriteBulk,
    "_update" => UniversalOp::WriteUpdateScoped,
    "_update_by_query" => UniversalOp::WriteUpdateUnscoped,
    "_delete_by_query" => UniversalOp::WriteDeleteUnscoped,
    "_reindex" => UniversalOp::WriteBulk,
    "_scripts" => UniversalOp::ExecScript,
    "_cluster" => UniversalOp::AdminServerControl,
    "_nodes" => UniversalOp::AdminServerControl,
    "_snapshot" => UniversalOp::AdminServerControl,
    "_security" => UniversalOp::AdminRoleGrant,
};

/// Compile-time `O(1)` map of Cloud NoSQL (Firestore, DynamoDB, Cosmos DB) actions -> [`UniversalOp`].
static CLOUD_NOSQL_OP_MAP: phf::Map<&'static str, UniversalOp> = phf_map! {
    // DynamoDB
    "getitem" => UniversalOp::ReadPoint,
    "batchgetitem" => UniversalOp::ReadRange,
    "query" => UniversalOp::ReadRange,
    "scan" => UniversalOp::ReadFullScan,
    "putitem" => UniversalOp::WriteInsert,
    "updateitem" => UniversalOp::WriteUpdateScoped,
    "deleteitem" => UniversalOp::WriteDeleteScoped,
    "batchwriteitem" => UniversalOp::WriteBulk,
    "transactwriteitems" => UniversalOp::WriteBulk,
    "transactgetitems" => UniversalOp::ReadRange,
    "executestatement" => UniversalOp::ReadRange,
    "batchexecutestatement" => UniversalOp::WriteBulk,
    "createtable" => UniversalOp::SchemaCreate,
    "updatetable" => UniversalOp::AdminConfigChange,
    "deletetable" => UniversalOp::SchemaDrop,
    "deleteindex" => UniversalOp::IndexDrop,
    "describetable" => UniversalOp::ReadMeta,
    "listtables" => UniversalOp::ReadMeta,
    "createbackup" => UniversalOp::AdminServerControl,
    "deletebackup" => UniversalOp::SchemaDrop,
    "restoretablefrombackup" => UniversalOp::AdminServerControl,
    // Google Firebase Firestore
    "getdocument" => UniversalOp::ReadPoint,
    "batchgetdocuments" => UniversalOp::ReadRange,
    "listdocuments" => UniversalOp::ReadRange,
    "listcollectionids" => UniversalOp::ReadMeta,
    "runquery" => UniversalOp::ReadRange,
    "runaggregationquery" => UniversalOp::ReadAggregate,
    "createdocument" => UniversalOp::WriteInsert,
    "patchdocument" => UniversalOp::WriteUpdateScoped,
    "deletedocument" => UniversalOp::WriteDeleteScoped,
    "batchwrite" => UniversalOp::WriteBulk,
    "commit" => UniversalOp::WriteBulk,
    "begintransaction" => UniversalOp::TxBegin,
    "rollback" => UniversalOp::TxRollback,
    // Azure Cosmos DB
    "readdocument" => UniversalOp::ReadPoint,
    "querydocuments" => UniversalOp::ReadRange,
    "replacedocument" => UniversalOp::WriteUpdateScoped,
    "deletecollection" => UniversalOp::SchemaDrop,
    "deletedatabase" => UniversalOp::SchemaDrop,
    "executestoredprocedure" => UniversalOp::ExecScript,
};

/// Hot-reloadable command override registry layered on top of compile-time `phf` `O(1)` maps,
/// protected by monotonic `policy_version` and a critical-operation downgrade guard.
#[derive(Debug, Clone, Default)]
pub struct CommandRegistry {
    overrides: Arc<RwLock<HashMap<(EngineFamily, String), UniversalOp>>>,
    policy_version: Arc<std::sync::atomic::AtomicU64>,
}

impl CommandRegistry {
    /// Creates a new registry backed by compile-time `phf` maps with empty runtime overrides.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers or updates a runtime override mapping `(family, command_name) -> op`.
    /// Silently refuses to weaken a critical default-blocked op unless
    /// [`Self::try_set_override_versioned`] is called with `allow_critical_downgrade = true`.
    pub fn set_override(&self, family: EngineFamily, command: &str, op: UniversalOp) {
        let key = normalize_for_family(family, command);
        if is_critical_downgrade(family, &key, op) {
            return;
        }
        if let Ok(mut guard) = self.overrides.write() {
            guard.insert((family, key), op);
        }
    }

    /// Monotonic, audited runtime override setter:
    /// - Rejects stale versions (`version <= current_version`)
    /// - Rejects weakening critical ops (`SchemaDrop`, `ExecScript`, `AdminRoleGrant`,
    ///   `FileSystemAccess`) unless `allow_critical_downgrade == true`.
    ///
    /// # Errors
    /// Returns an error string describing why the override was rejected.
    pub fn try_set_override_versioned(
        &self,
        family: EngineFamily,
        command: &str,
        op: UniversalOp,
        version: u64,
        allow_critical_downgrade: bool,
    ) -> Result<(), String> {
        let key = normalize_for_family(family, command);
        if !allow_critical_downgrade && is_critical_downgrade(family, &key, op) {
            return Err(format!(
                "refusing to weaken critical blocked command '{command}' to {op:?} without allow_critical_downgrade=true"
            ));
        }
        let current = self
            .policy_version
            .load(std::sync::atomic::Ordering::Acquire);
        if version <= current {
            return Err(format!(
                "stale command registry version {version} <= current {current} (rejected)"
            ));
        }
        let mut guard = self
            .overrides
            .write()
            .map_err(|_| "command registry lock poisoned".to_string())?;
        guard.insert((family, key), op);
        self.policy_version
            .store(version, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    /// Resolves a raw command name in `O(1)` time (checking runtime overrides before `phf` maps).
    pub fn lookup(&self, family: EngineFamily, raw_command: &str) -> Option<UniversalOp> {
        let key = normalize_for_family(family, raw_command);
        if let Ok(guard) = self.overrides.read() {
            if let Some(op) = guard.get(&(family, key.clone())) {
                return Some(*op);
            }
        }
        lookup_static(family, &key)
    }
}

fn is_critical_downgrade(family: EngineFamily, normalized_key: &str, next_op: UniversalOp) -> bool {
    let Some(base_op) = lookup_static(family, normalized_key) else {
        return false;
    };
    let is_critical = matches!(
        base_op,
        UniversalOp::SchemaDrop
            | UniversalOp::ExecScript
            | UniversalOp::AdminRoleGrant
            | UniversalOp::FileSystemAccess
    );
    is_critical && !next_op.is_blocked_for_non_admin()
}

/// Normalizes an engine command or function identifier using Unicode NFKC normalization,
/// whitespace collapsing (`CONFIG   SET` -> `config set`), quote stripping, and lowercasing.
pub fn normalize_cmd(raw: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    let nfkc: String = raw.nfkc().collect();
    let trimmed = nfkc.trim().trim_matches('"').trim_matches('`');
    let mut out = String::with_capacity(trimmed.len());
    let mut prev_space = false;
    for ch in trimmed.chars() {
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
            prev_space = false;
        }
    }
    out
}

fn normalize_for_family(family: EngineFamily, raw: &str) -> String {
    let clean = normalize_cmd(raw);
    if family == EngineFamily::Sql {
        clean.rsplit('.').next().unwrap_or(&clean).to_string()
    } else {
        clean
    }
}

/// Performs a zero-allocation `O(1)` lookup against the compile-time `phf` map for `family`.
pub fn lookup_static(family: EngineFamily, normalized_lower: &str) -> Option<UniversalOp> {
    match family {
        EngineFamily::SqlCommand => SQL_COMMAND_MAP.get(normalized_lower).copied(),
        EngineFamily::Sql => SQL_FUNCTION_MAP.get(normalized_lower).copied(),
        EngineFamily::Mongo => MONGO_OP_MAP.get(normalized_lower).copied(),
        EngineFamily::Resp => RESP_OP_MAP.get(normalized_lower).copied(),
        EngineFamily::ClickHouse => CLICKHOUSE_OP_MAP.get(normalized_lower).copied(),
        EngineFamily::Cql => CQL_OP_MAP.get(normalized_lower).copied(),
        EngineFamily::Cypher => CYPHER_OP_MAP.get(normalized_lower).copied(),
        EngineFamily::Elastic => ELASTIC_OP_MAP.get(normalized_lower).copied(),
        EngineFamily::CloudNoSql => CLOUD_NOSQL_OP_MAP.get(normalized_lower).copied(),
    }
}

/// Convenience `O(1)` lookup for a SQL command verb.
pub fn lookup_sql_command_op(raw_verb: &str) -> Option<UniversalOp> {
    let key = normalize_cmd(raw_verb);
    SQL_COMMAND_MAP.get(key.as_str()).copied()
}

/// Convenience `O(1)` lookup for a SQL function name.
pub fn lookup_sql_function_op(raw_fn: &str) -> Option<UniversalOp> {
    let key = normalize_for_family(EngineFamily::Sql, raw_fn);
    SQL_FUNCTION_MAP.get(key.as_str()).copied()
}

/// Convenience `O(1)` lookup for a MongoDB command name.
pub fn lookup_mongo_op(raw_cmd: &str) -> Option<UniversalOp> {
    let key = normalize_cmd(raw_cmd);
    MONGO_OP_MAP.get(key.as_str()).copied()
}

/// Convenience `O(1)` lookup for a Valkey/Redis RESP command name.
pub fn lookup_resp_op(raw_cmd: &str) -> Option<UniversalOp> {
    let key = normalize_cmd(raw_cmd);
    RESP_OP_MAP.get(key.as_str()).copied()
}

/// Convenience `O(1)` lookup for a ClickHouse command name.
pub fn lookup_clickhouse_op(raw_cmd: &str) -> Option<UniversalOp> {
    let key = normalize_cmd(raw_cmd);
    CLICKHOUSE_OP_MAP.get(key.as_str()).copied()
}

/// Convenience `O(1)` lookup for a Cassandra/ScyllaDB CQL command name.
pub fn lookup_cql_op(raw_cmd: &str) -> Option<UniversalOp> {
    let key = normalize_cmd(raw_cmd);
    CQL_OP_MAP.get(key.as_str()).copied()
}

/// Convenience `O(1)` lookup for a Neo4j Cypher command name.
pub fn lookup_cypher_op(raw_cmd: &str) -> Option<UniversalOp> {
    let key = normalize_cmd(raw_cmd);
    CYPHER_OP_MAP.get(key.as_str()).copied()
}

/// Convenience `O(1)` lookup for an Elasticsearch/OpenSearch REST action.
pub fn lookup_elastic_op(raw_action: &str) -> Option<UniversalOp> {
    let key = normalize_cmd(raw_action);
    ELASTIC_OP_MAP.get(key.as_str()).copied()
}

/// Convenience `O(1)` lookup for a Cloud NoSQL (Firestore / DynamoDB / Cosmos DB) action.
pub fn lookup_cloud_nosql_op(raw_action: &str) -> Option<UniversalOp> {
    let key = normalize_cmd(raw_action);
    CLOUD_NOSQL_OP_MAP.get(key.as_str()).copied()
}
