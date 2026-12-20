// SPDX-License-Identifier: Apache-2.0

//! `backwrite engine-path ...` commands for engine-specific operations.

use anyhow::Result;
use bw_engine::paths::{
    check_read_only_attach, clickhouse_freeze, clickhouse_on_cluster, keeper_get, keeper_ls,
    keeper_stat, mariadb_as_of, mariadb_flashback, mariadb_gtid_configure, mariadb_gtid_status,
    mariadb_wsrep_status, mongo_get_fcv, mongo_oplog_since, mongo_oplog_window, mongo_set_fcv,
    mongo_set_json_schema, mysql_alter_algorithm, mysql_clone_local, mysql_clone_notes,
    mysql_clone_remote, mysql_enable_gtid, postgres_create_logical_slot,
    postgres_create_physical_slot, postgres_create_vector_index, postgres_drop_slot,
    postgres_enable_rls, postgres_reindex, postgres_rls_probe, postgres_slots, postgres_vacuum,
    valkey_acl_delete_user, valkey_acl_list, valkey_acl_set_user, valkey_aof_rewrite,
    valkey_persistence_status, valkey_reshard_slot, valkey_save, valkey_set_appendonly,
    AttachEngine, ClickHouseClient, KeeperClient, MariaClient, MongoClient, PgClient, ValkeyAcl,
    ValkeyNode,
};
use clap::{Args, Subcommand};
use std::path::PathBuf;

/// Engine-specific operations.
#[derive(Subcommand, Debug)]
pub enum PathCommands {
    /// Run `REINDEX INDEX [CONCURRENTLY]`.
    PgReindex(PgReindexArgs),
    /// Create a physical or logical replication slot.
    PgSlotCreate(PgSlotCreateArgs),
    /// Drop a replication slot.
    PgSlotDrop(PgSlotDropArgs),
    /// List replication slots.
    PgSlotList(PgArgs),
    /// Write the flashback of one MariaDB binary log.
    MariaFlashback(MariaFlashbackArgs),
    /// Read `wsrep_*` status variables.
    MariaWsrep(MariaArgs),
    /// Move one Valkey hash slot to another node.
    ValkeyReshard(ValkeyReshardArgs),
    /// Run `ALTER TABLE ... FREEZE`.
    ClickhouseFreeze(ClickhouseFreezeArgs),
    /// Reject a writable ATTACH for SQLite or DuckDB.
    /// Run VACUUM [FULL] [ANALYZE].
    PgVacuum(PgVacuumArgs),
    /// Create the vector extension and a vector index.
    PgVector(PgVectorArgs),
    /// Enable row-level security with a policy.
    PgRls(PgRlsArgs),
    /// Enable GTID mode and read the executed set.
    MysqlGtid(MariaArgs),
    /// Clone a MySQL data directory locally or from a donor.
    MysqlClone(MysqlCloneArgs),
    /// Read a table with FOR SYSTEM_TIME AS OF.
    MariaAsOf(MariaAsOfArgs),
    /// Create, list or delete a Valkey ACL user.
    ValkeyAcl(ValkeyAclArgs),
    /// Read the MongoDB oplog window or recent entries.
    MongoOplog(MongoOplogArgs),
    /// Read or set the MongoDB feature compatibility version.
    MongoFcv(MongoFcvArgs),
    /// List, get or stat a ClickHouse Keeper path.
    ClickhouseKeeper(KeeperArgs),
    /// Run ALTER TABLE with ALGORITHM=INSTANT/INPLACE/COPY.
    MysqlAlter(MysqlAlterArgs),
    /// Read the InnoDB clone prerequisites.
    MysqlCloneCheck(MariaArgs),
    /// Read or set MariaDB GTID domain and strict mode.
    MariaGtid(MariaGtidArgs),
    /// Run RDB save, AOF rewrite or read persistence state.
    ValkeyPersistence(ValkeyPersistenceArgs),
    /// Add a MongoDB $jsonSchema validator.
    MongoJsonSchema(MongoJsonSchemaArgs),
    /// Run one ClickHouse DDL with ON CLUSTER.
    ClickhouseOnCluster(ClickhouseOnClusterArgs),
    AttachCheck(AttachCheckArgs),
}

/// PostgreSQL client settings.
#[derive(Args, Debug)]
pub struct PgArgs {
    /// `psql` path.
    #[arg(long, default_value = "psql")]
    pub psql: PathBuf,
    /// Host.
    #[arg(long, default_value = "127.0.0.1")]
    pub host: String,
    /// Port.
    #[arg(long, default_value_t = 5432)]
    pub port: u16,
    /// Role.
    #[arg(long, default_value = "postgres")]
    pub user: String,
    /// Database.
    #[arg(long, default_value = "postgres")]
    pub database: String,
    /// Password (passed as `PGPASSWORD`).
    #[arg(long)]
    pub password: Option<String>,
}

impl PgArgs {
    fn client(&self) -> PgClient {
        let mut client = PgClient::new(&self.host, self.port, &self.user, &self.database);
        client.program = self.psql.clone();
        client.password = self.password.clone();
        client
    }
}

/// REINDEX settings.
#[derive(Args, Debug)]
pub struct PgReindexArgs {
    #[command(flatten)]
    pub pg: PgArgs,
    /// Index name.
    #[arg(long)]
    pub index: String,
    /// Use CONCURRENTLY.
    #[arg(long)]
    pub concurrently: bool,
}

/// Slot creation settings.
#[derive(Args, Debug)]
pub struct PgSlotCreateArgs {
    #[command(flatten)]
    pub pg: PgArgs,
    /// Slot name.
    #[arg(long)]
    pub name: String,
    /// `physical` or `logical`.
    #[arg(long, default_value = "physical")]
    pub kind: String,
    /// Output plugin for a logical slot.
    #[arg(long, default_value = "pgoutput")]
    pub plugin: String,
    /// Reserve WAL immediately for a physical slot.
    #[arg(long)]
    pub immediate: bool,
}

/// Slot drop settings.
#[derive(Args, Debug)]
pub struct PgSlotDropArgs {
    #[command(flatten)]
    pub pg: PgArgs,
    /// Slot name.
    #[arg(long)]
    pub name: String,
    /// Wait until the slot is inactive.
    #[arg(long)]
    pub wait: bool,
    /// Maximum wait in seconds.
    #[arg(long, default_value_t = 60)]
    pub timeout_secs: u64,
}

/// MariaDB client settings.
#[derive(Args, Debug)]
pub struct MariaArgs {
    /// Client path.
    #[arg(long, default_value = "mariadb")]
    pub client: PathBuf,
    /// Host.
    #[arg(long, default_value = "127.0.0.1")]
    pub host: String,
    /// Port.
    #[arg(long, default_value_t = 3306)]
    pub port: u16,
    /// User.
    #[arg(long, default_value = "root")]
    pub user: String,
    /// Password (passed as `MYSQL_PWD`).
    #[arg(long)]
    pub password: Option<String>,
}

impl MariaArgs {
    fn client(&self) -> MariaClient {
        let mut client = MariaClient::new(&self.host, self.port, &self.user);
        client.program = self.client.clone();
        client.password = self.password.clone();
        client
    }
}

/// Flashback settings.
#[derive(Args, Debug)]
pub struct MariaFlashbackArgs {
    /// `mariadb-binlog` path.
    #[arg(long, default_value = "mariadb-binlog")]
    pub program: PathBuf,
    /// Binary log file.
    #[arg(long)]
    pub binlog: PathBuf,
    /// Output SQL file.
    #[arg(long)]
    pub output: PathBuf,
    /// Start time (`YYYY-MM-DD HH:MM:SS`).
    #[arg(long)]
    pub start: Option<String>,
    /// Stop time (`YYYY-MM-DD HH:MM:SS`).
    #[arg(long)]
    pub stop: Option<String>,
}

/// Valkey reshard settings.
#[derive(Args, Debug)]
pub struct ValkeyReshardArgs {
    /// Client path.
    #[arg(long, default_value = "valkey-cli")]
    pub client: PathBuf,
    /// Source host.
    #[arg(long, default_value = "127.0.0.1")]
    pub host: String,
    /// Source port.
    #[arg(long, default_value_t = 6379)]
    pub port: u16,
    /// Source password.
    #[arg(long)]
    pub password: Option<String>,
    /// Target host.
    #[arg(long)]
    pub target_host: String,
    /// Target port.
    #[arg(long)]
    pub target_port: u16,
    /// Target node id.
    #[arg(long)]
    pub target_id: String,
    /// Slot number (0-16383).
    #[arg(long)]
    pub slot: u16,
    /// `MIGRATE` timeout in milliseconds.
    #[arg(long, default_value_t = 5000)]
    pub timeout_ms: u64,
}

/// ClickHouse freeze settings.
#[derive(Args, Debug)]
pub struct ClickhouseFreezeArgs {
    /// `clickhouse-client` path.
    #[arg(long, default_value = "clickhouse-client")]
    pub client: PathBuf,
    /// Host.
    #[arg(long, default_value = "127.0.0.1")]
    pub host: String,
    /// Native port.
    #[arg(long, default_value_t = 9000)]
    pub port: u16,
    /// User.
    #[arg(long, default_value = "default")]
    pub user: String,
    /// Password.
    #[arg(long)]
    pub password: Option<String>,
    /// Database.
    #[arg(long, default_value = "default")]
    pub database: String,
    /// Table (`db.table` or `table`).
    #[arg(long)]
    pub table: String,
    /// Backup name for `FREEZE WITH NAME`.
    #[arg(long)]
    pub name: Option<String>,
}

/// ATTACH guard settings.
#[derive(Args, Debug)]
pub struct AttachCheckArgs {
    /// `sqlite` or `duckdb`.
    #[arg(long)]
    pub engine: String,
    /// Statement text.
    #[arg(long)]
    pub sql: String,
}

/// VACUUM settings.
#[derive(Args, Debug)]
pub struct PgVacuumArgs {
    #[command(flatten)]
    pub pg: PgArgs,
    /// Table name; omit for the whole database.
    #[arg(long)]
    pub table: Option<String>,
    /// Use FULL.
    #[arg(long)]
    pub full: bool,
    /// Use ANALYZE.
    #[arg(long)]
    pub analyze: bool,
}

/// pgvector index settings.
#[derive(Args, Debug)]
pub struct PgVectorArgs {
    #[command(flatten)]
    pub pg: PgArgs,
    /// Table name.
    #[arg(long)]
    pub table: String,
    /// Vector column.
    #[arg(long)]
    pub column: String,
    /// `hnsw` or `ivfflat`.
    #[arg(long, default_value = "hnsw")]
    pub method: String,
    /// Operator class.
    #[arg(long, default_value = "vector_l2_ops")]
    pub opclass: String,
}

/// Row-level security settings.
#[derive(Args, Debug)]
pub struct PgRlsArgs {
    #[command(flatten)]
    pub pg: PgArgs,
    /// Table name.
    #[arg(long)]
    pub table: String,
    /// Role that reads through the policy.
    #[arg(long)]
    pub role: String,
    /// Policy expression, for example `tenant_id = current_setting('app.tenant')::int`.
    #[arg(long)]
    pub predicate: String,
}

/// MySQL clone settings.
#[derive(Args, Debug)]
pub struct MysqlCloneArgs {
    #[command(flatten)]
    pub maria: MariaArgs,
    /// Clone into this directory on the local server.
    #[arg(long)]
    pub local_dir: Option<PathBuf>,
    /// Donor host for a remote clone.
    #[arg(long)]
    pub donor_host: Option<String>,
    /// Donor port.
    #[arg(long, default_value_t = 3306)]
    pub donor_port: u16,
    /// Donor user.
    #[arg(long)]
    pub donor_user: Option<String>,
    /// Donor password.
    #[arg(long)]
    pub donor_password: Option<String>,
    /// Destination directory for a remote clone.
    #[arg(long)]
    pub data_dir: Option<PathBuf>,
}

/// Historical query settings.
#[derive(Args, Debug)]
pub struct MariaAsOfArgs {
    #[command(flatten)]
    pub maria: MariaArgs,
    /// Table name.
    #[arg(long)]
    pub table: String,
    /// Timestamp (`YYYY-MM-DD HH:MM:SS`).
    #[arg(long)]
    pub timestamp: String,
    /// Comma-separated columns; default `*`.
    #[arg(long, default_value = "")]
    pub columns: String,
}

/// Valkey ACL settings.
#[derive(Args, Debug)]
pub struct ValkeyAclArgs {
    /// Client path.
    #[arg(long, default_value = "valkey-cli")]
    pub client: PathBuf,
    /// Host.
    #[arg(long, default_value = "127.0.0.1")]
    pub host: String,
    /// Port.
    #[arg(long, default_value_t = 6379)]
    pub port: u16,
    /// Admin password.
    #[arg(long)]
    pub password: Option<String>,
    /// User name.
    #[arg(long)]
    pub user: String,
    /// Password for the new user.
    #[arg(long)]
    pub acl_password: Option<String>,
    /// Key pattern for the new user.
    #[arg(long, default_value = "*")]
    pub keys: String,
    /// Command rules, for example `+get +set -@dangerous`.
    #[arg(long = "command")]
    pub commands: Vec<String>,
    /// Delete the user instead.
    #[arg(long)]
    pub delete: bool,
    /// List ACL users instead.
    #[arg(long)]
    pub list: bool,
}

/// MongoDB oplog settings.
#[derive(Args, Debug)]
pub struct MongoOplogArgs {
    /// `mongosh` path.
    #[arg(long, default_value = "mongosh")]
    pub mongosh: PathBuf,
    /// Host.
    #[arg(long, default_value = "127.0.0.1")]
    pub host: String,
    /// Port.
    #[arg(long, default_value_t = 27017)]
    pub port: u16,
    /// Read entries newer than this many seconds; 0 prints the window.
    #[arg(long, default_value_t = 0)]
    pub seconds: i64,
    /// Maximum entries.
    #[arg(long, default_value_t = 100)]
    pub limit: usize,
}

/// MongoDB FCV settings.
#[derive(Args, Debug)]
pub struct MongoFcvArgs {
    /// `mongosh` path.
    #[arg(long, default_value = "mongosh")]
    pub mongosh: PathBuf,
    /// Host.
    #[arg(long, default_value = "127.0.0.1")]
    pub host: String,
    /// Port.
    #[arg(long, default_value_t = 27017)]
    pub port: u16,
    /// New version (`major.minor`); omit to read.
    #[arg(long)]
    pub version: Option<String>,
}

/// Keeper settings.
#[derive(Args, Debug)]
pub struct KeeperArgs {
    /// `clickhouse-keeper-client` path.
    #[arg(long, default_value = "clickhouse-keeper-client")]
    pub client: PathBuf,
    /// Host.
    #[arg(long, default_value = "127.0.0.1")]
    pub host: String,
    /// Keeper client port.
    #[arg(long, default_value_t = 9181)]
    pub port: u16,
    /// `ls`, `get` or `stat`.
    #[arg(long, default_value = "ls")]
    pub action: String,
    /// Absolute path.
    #[arg(long)]
    pub path: String,
}

/// ALTER algorithm settings.
#[derive(Args, Debug)]
pub struct MysqlAlterArgs {
    #[command(flatten)]
    pub maria: MariaArgs,
    /// Table name.
    #[arg(long)]
    pub table: String,
    /// Clause after the table name, for example `ADD COLUMN note TEXT`.
    #[arg(long)]
    pub operation: String,
    /// `INSTANT`, `INPLACE`, `COPY` or `DEFAULT`.
    #[arg(long, default_value = "INSTANT")]
    pub algorithm: String,
}

/// MariaDB GTID settings.
#[derive(Args, Debug)]
pub struct MariaGtidArgs {
    #[command(flatten)]
    pub maria: MariaArgs,
    /// Set this GTID domain id.
    #[arg(long)]
    pub domain: Option<u32>,
    /// Enable strict GTID mode (default when --domain is given).
    #[arg(long)]
    pub strict: bool,
}

/// Valkey persistence settings.
#[derive(Args, Debug)]
pub struct ValkeyPersistenceArgs {
    /// Client path.
    #[arg(long, default_value = "valkey-cli")]
    pub client: PathBuf,
    /// Host.
    #[arg(long, default_value = "127.0.0.1")]
    pub host: String,
    /// Port.
    #[arg(long, default_value_t = 6379)]
    pub port: u16,
    /// Password.
    #[arg(long)]
    pub password: Option<String>,
    /// `status`, `save`, `bgsave`, `aof-rewrite`, `appendonly-on` or `appendonly-off`.
    #[arg(long, default_value = "status")]
    pub action: String,
}

/// MongoDB JSON schema settings.
#[derive(Args, Debug)]
pub struct MongoJsonSchemaArgs {
    /// `mongosh` path.
    #[arg(long, default_value = "mongosh")]
    pub mongosh: PathBuf,
    /// Host.
    #[arg(long, default_value = "127.0.0.1")]
    pub host: String,
    /// Port.
    #[arg(long, default_value_t = 27017)]
    pub port: u16,
    /// Database.
    #[arg(long)]
    pub database: String,
    /// Collection.
    #[arg(long)]
    pub collection: String,
    /// Schema JSON as text.
    #[arg(long)]
    pub schema: Option<String>,
    /// Schema JSON file.
    #[arg(long)]
    pub schema_file: Option<PathBuf>,
    /// `strict`, `moderate` or `off`.
    #[arg(long, default_value = "strict")]
    pub level: String,
    /// `error` or `warn`.
    #[arg(long, default_value = "error")]
    pub action: String,
}

/// ClickHouse ON CLUSTER settings.
#[derive(Args, Debug)]
pub struct ClickhouseOnClusterArgs {
    /// `clickhouse-client` path.
    #[arg(long, default_value = "clickhouse-client")]
    pub client: PathBuf,
    /// Host.
    #[arg(long, default_value = "127.0.0.1")]
    pub host: String,
    /// Native port.
    #[arg(long, default_value_t = 9000)]
    pub port: u16,
    /// User.
    #[arg(long, default_value = "default")]
    pub user: String,
    /// Password.
    #[arg(long)]
    pub password: Option<String>,
    /// Database.
    #[arg(long, default_value = "default")]
    pub database: String,
    /// Cluster name.
    #[arg(long)]
    pub cluster: String,
    /// One DDL statement without a semicolon.
    #[arg(long)]
    pub statement: String,
}

/// Runs one engine-specific operation.
///
/// # Errors
/// Returns an error when the engine rejects the operation or the input is not
/// safe.
pub fn handle_paths(json: bool, action: PathCommands) -> Result<()> {
    match action {
        PathCommands::PgReindex(args) => {
            let output = postgres_reindex(&args.pg.client(), &args.index, args.concurrently)?;
            println!("{output}");
        }
        PathCommands::PgSlotCreate(args) => {
            let output = if args.kind.eq_ignore_ascii_case("logical") {
                postgres_create_logical_slot(&args.pg.client(), &args.name, &args.plugin)?
            } else {
                postgres_create_physical_slot(&args.pg.client(), &args.name, args.immediate)?
            };
            println!("{output}");
        }
        PathCommands::PgSlotDrop(args) => {
            let output = postgres_drop_slot(
                &args.pg.client(),
                &args.name,
                args.wait,
                std::time::Duration::from_secs(args.timeout_secs),
            )?;
            println!("{output}");
        }
        PathCommands::PgSlotList(args) => {
            let rows = postgres_slots(&args.client())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &rows
                            .iter()
                            .map(|row| {
                                serde_json::json!({
                                    "name": row.name,
                                    "type": row.slot_type,
                                    "plugin": row.plugin,
                                    "active": row.active,
                                    "restart_lsn": row.restart_lsn,
                                })
                            })
                            .collect::<Vec<_>>()
                    )?
                );
            } else {
                for row in rows {
                    println!(
                        "{}\t{}\t{}\t{}\t{}",
                        row.name, row.slot_type, row.plugin, row.active, row.restart_lsn
                    );
                }
            }
        }
        PathCommands::MariaFlashback(args) => {
            let bytes = mariadb_flashback(
                &args.program,
                &args.binlog,
                &args.output,
                args.start.as_deref(),
                args.stop.as_deref(),
            )?;
            println!("wrote {bytes} bytes to {}", args.output.display());
        }
        PathCommands::MariaWsrep(args) => {
            let values = mariadb_wsrep_status(&args.client())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&values)?);
            } else {
                for (key, value) in values {
                    println!("{key}\t{value}");
                }
            }
        }
        PathCommands::ValkeyReshard(args) => {
            let mut source = ValkeyNode::new(&args.host, args.port);
            source.program = args.client;
            source.password = args.password;
            let target = ValkeyNode::new(&args.target_host, args.target_port);
            let moved = valkey_reshard_slot(
                &source,
                &target,
                &args.target_id,
                args.slot,
                args.timeout_ms,
            )?;
            println!("moved {moved} keys from slot {}", args.slot);
        }
        PathCommands::ClickhouseFreeze(args) => {
            let mut client = ClickHouseClient::new(&args.host, args.port, &args.database);
            client.program = args.client;
            client.user = args.user;
            client.password = args.password;
            let output = clickhouse_freeze(&client, &args.table, args.name.as_deref())?;
            println!("{output}");
        }
        PathCommands::PgVacuum(args) => {
            let output = postgres_vacuum(
                &args.pg.client(),
                args.table.as_deref(),
                args.full,
                args.analyze,
            )?;
            println!("{output}");
        }
        PathCommands::PgVector(args) => {
            let output = postgres_create_vector_index(
                &args.pg.client(),
                &args.table,
                &args.column,
                &args.method,
                &args.opclass,
            )?;
            println!("{output}");
        }
        PathCommands::PgRls(args) => {
            let output =
                postgres_enable_rls(&args.pg.client(), &args.table, &args.role, &args.predicate)?;
            println!("{output}");
            let visible = postgres_rls_probe(&args.pg.client(), &args.table, &args.role)?;
            println!("visible rows as {}: {visible}", args.role);
        }
        PathCommands::MysqlGtid(args) => {
            println!("{}", mysql_enable_gtid(&args.client())?);
        }
        PathCommands::MysqlClone(args) => {
            let client = args.maria.client();
            if let Some(dir) = args.local_dir {
                println!("{}", mysql_clone_local(&client, &dir)?);
            } else {
                let host = args
                    .donor_host
                    .ok_or_else(|| anyhow::anyhow!("--donor-host is required"))?;
                let user = args
                    .donor_user
                    .ok_or_else(|| anyhow::anyhow!("--donor-user is required"))?;
                let password = args
                    .donor_password
                    .ok_or_else(|| anyhow::anyhow!("--donor-password is required"))?;
                let data_dir = args
                    .data_dir
                    .ok_or_else(|| anyhow::anyhow!("--data-dir is required"))?;
                println!(
                    "{}",
                    mysql_clone_remote(
                        &client,
                        &host,
                        args.donor_port,
                        &user,
                        &password,
                        &data_dir
                    )?
                );
            }
        }
        PathCommands::MariaAsOf(args) => {
            println!(
                "{}",
                mariadb_as_of(
                    &args.maria.client(),
                    &args.table,
                    &args.timestamp,
                    &args.columns
                )?
            );
        }
        PathCommands::ValkeyAcl(args) => {
            let mut node = ValkeyNode::new(&args.host, args.port);
            node.program = args.client;
            node.password = args.password;
            if args.list {
                println!("{}", valkey_acl_list(&node)?);
            } else if args.delete {
                println!("{}", valkey_acl_delete_user(&node, &args.user)?);
            } else {
                let password = args
                    .acl_password
                    .ok_or_else(|| anyhow::anyhow!("--acl-password is required"))?;
                println!(
                    "{}",
                    valkey_acl_set_user(
                        &node,
                        &ValkeyAcl {
                            user: args.user,
                            password,
                            keys: args.keys,
                            commands: args.commands,
                        }
                    )?
                );
            }
        }
        PathCommands::MongoOplog(args) => {
            let mut client = MongoClient::new(&args.host, args.port, "admin");
            client.program = args.mongosh;
            if args.seconds > 0 {
                println!("{}", mongo_oplog_since(&client, args.seconds, args.limit)?);
            } else {
                println!("{}", mongo_oplog_window(&client)?);
            }
        }
        PathCommands::MongoFcv(args) => {
            let mut client = MongoClient::new(&args.host, args.port, "admin");
            client.program = args.mongosh;
            match args.version {
                Some(version) => println!("{}", mongo_set_fcv(&client, &version)?),
                None => println!("{}", mongo_get_fcv(&client)?),
            }
        }
        PathCommands::ClickhouseKeeper(args) => {
            let mut client = KeeperClient::new(&args.host, args.port);
            client.program = args.client;
            let output = match args.action.as_str() {
                "ls" => keeper_ls(&client, &args.path)?,
                "get" => keeper_get(&client, &args.path)?,
                "stat" => keeper_stat(&client, &args.path)?,
                other => anyhow::bail!("unknown Keeper action {other}"),
            };
            println!("{output}");
        }
        PathCommands::MysqlAlter(args) => {
            println!(
                "{}",
                mysql_alter_algorithm(
                    &args.maria.client(),
                    &args.table,
                    &args.operation,
                    &args.algorithm
                )?
            );
        }
        PathCommands::MysqlCloneCheck(args) => {
            let notes = mysql_clone_notes(&args.client())?;
            for line in notes.lines() {
                println!("{line}");
            }
        }
        PathCommands::MariaGtid(args) => {
            let client = args.maria.client();
            if let Some(domain) = args.domain {
                println!("{}", mariadb_gtid_configure(&client, domain, args.strict)?);
            }
            println!("{}", mariadb_gtid_status(&client)?);
        }
        PathCommands::ValkeyPersistence(args) => {
            let mut node = ValkeyNode::new(&args.host, args.port);
            node.program = args.client;
            node.password = args.password;
            let output = match args.action.as_str() {
                "status" => valkey_persistence_status(&node)?,
                "save" => valkey_save(&node, false)?,
                "bgsave" => valkey_save(&node, true)?,
                "aof-rewrite" => valkey_aof_rewrite(&node)?,
                "appendonly-on" => valkey_set_appendonly(&node, true)?,
                "appendonly-off" => valkey_set_appendonly(&node, false)?,
                other => anyhow::bail!("unknown persistence action {other}"),
            };
            println!("{output}");
        }
        PathCommands::MongoJsonSchema(args) => {
            let schema = match (args.schema, args.schema_file) {
                (Some(schema), _) => schema,
                (None, Some(path)) => std::fs::read_to_string(&path)
                    .map_err(|e| anyhow::anyhow!("read {}: {e}", path.display()))?,
                (None, None) => anyhow::bail!("--schema or --schema-file is required"),
            };
            let mut client = MongoClient::new(&args.host, args.port, &args.database);
            client.program = args.mongosh;
            println!(
                "{}",
                mongo_set_json_schema(
                    &client,
                    &args.collection,
                    &schema,
                    &args.level,
                    &args.action
                )?
            );
        }
        PathCommands::ClickhouseOnCluster(args) => {
            let mut client = ClickHouseClient::new(&args.host, args.port, &args.database);
            client.program = args.client;
            client.user = args.user;
            client.password = args.password;
            println!(
                "{}",
                clickhouse_on_cluster(&client, &args.cluster, &args.statement)?
            );
        }
        PathCommands::AttachCheck(args) => {
            let engine = AttachEngine::parse(&args.engine)
                .ok_or_else(|| anyhow::anyhow!("unknown engine {}", args.engine))?;
            check_read_only_attach(engine, &args.sql)?;
            println!("ok: ATTACH is read-only");
        }
    }
    Ok(())
}
