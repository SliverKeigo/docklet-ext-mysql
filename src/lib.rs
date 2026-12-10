//! MySQL / MariaDB driver for Docklet, backed by pure-Rust `mysql`.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use docklet_driver_api::{
    statement::{classify, StatementKind},
    ColumnInfo, ConnectionConfig, ConnectionId, ConnectionSummary, ConstraintInfo, ConstraintKind,
    DatabaseDriver, DatabaseError, DatabaseKind, ExportedDdl, ForeignKeyTarget, IndexColumn,
    IndexInfo, ObjectKind, QueryColumn, QueryId, QueryRequest, QueryResult, QueryRow,
    ReferencingKey, SchemaInfo, SchemaObject, Secret, SslMode, TableDescription, TableDetails, TableInfo,
    TableStats, TriggerInfo, Value,
};
use mysql::consts::ColumnType;
use mysql::prelude::*;
use mysql::{Conn, OptsBuilder, SslOpts, Value as MyValue};

struct Session {
    conn: Mutex<Conn>,
    opts: OptsBuilder,
    conn_id: u32,
    auto_commit: AtomicBool,
    in_tx: AtomicBool,
}

impl Session {
    fn open(
        host: &str,
        port: u16,
        database: Option<&str>,
        user: &str,
        password: Option<&str>,
        ssl_mode: SslMode,
    ) -> Result<Self, DatabaseError> {
        if host.trim().is_empty() {
            return Err(DatabaseError::InvalidConfig {
                message: "host is required".into(),
            });
        }
        if port == 0 {
            return Err(DatabaseError::InvalidConfig {
                message: "port is required".into(),
            });
        }
        if user.trim().is_empty() {
            return Err(DatabaseError::InvalidConfig {
                message: "user is required".into(),
            });
        }
        let mut base = OptsBuilder::new()
            .ip_or_hostname(Some(host.trim()))
            .tcp_port(port)
            .user(Some(user.trim()))
            .pass(password)
            .tcp_connect_timeout(Some(Duration::from_secs(15)));
        if let Some(db) = database.map(str::trim).filter(|s| !s.is_empty()) {
            base = base.db_name(Some(db));
        }
        let tls_opts = || SslOpts::default().with_danger_accept_invalid_certs(true);
        let (conn, opts) = match ssl_mode {
            SslMode::Disable => {
                let opts = base.ssl_opts(None);
                (Conn::new(opts.clone()).map_err(connect_error)?, opts)
            }
            SslMode::Require => {
                let opts = base.ssl_opts(Some(tls_opts()));
                (Conn::new(opts.clone()).map_err(connect_error)?, opts)
            }
            SslMode::Prefer => {
                let with_tls = base.clone().ssl_opts(Some(tls_opts()));
                match Conn::new(with_tls.clone()) {
                    Ok(c) => (c, with_tls),
                    Err(err) if matches!(err, mysql::Error::MySqlError(_)) => {
                        return Err(connect_error(err));
                    }
                    Err(_) => {
                        let plain = base.ssl_opts(None);
                        (Conn::new(plain.clone()).map_err(connect_error)?, plain)
                    }
                }
            }
        };
        let conn_id = conn.connection_id();
        Ok(Self {
            conn: Mutex::new(conn),
            opts,
            conn_id,
            auto_commit: AtomicBool::new(true),
            in_tx: AtomicBool::new(false),
        })
    }

    fn server_version(&self) -> Option<String> {
        let mut conn = self.conn.lock().ok()?;
        let ver: Option<String> = conn.query_first("SELECT VERSION()").ok().flatten();
        ver.map(|v| format!("MySQL {v}"))
    }

    fn begin_if_needed(&self, conn: &mut Conn) -> Result<(), DatabaseError> {
        if !self.auto_commit.load(Ordering::SeqCst) && !self.in_tx.load(Ordering::SeqCst) {
            conn.query_drop("START TRANSACTION").map_err(query_error)?;
            self.in_tx.store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    fn end_tx(&self, conn: &mut Conn, commit: bool) -> Result<(), DatabaseError> {
        if !self.in_tx.swap(false, Ordering::SeqCst) {
            return Ok(());
        }
        let sql = if commit { "COMMIT" } else { "ROLLBACK" };
        conn.query_drop(sql).map_err(query_error)
    }
}

pub struct MysqlDriver {
    sessions: Mutex<HashMap<ConnectionId, Arc<Session>>>,
    running: Mutex<HashMap<QueryId, ConnectionId>>,
    next: AtomicU64,
}

impl Default for MysqlDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl MysqlDriver {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            running: Mutex::new(HashMap::new()),
            next: AtomicU64::new(1),
        }
    }

    fn session(&self, id: &ConnectionId) -> Result<Arc<Session>, DatabaseError> {
        self.sessions
            .lock()
            .expect("mysql sessions lock")
            .get(id)
            .cloned()
            .ok_or_else(|| DatabaseError::UnknownConnection {
                connection: id.clone(),
            })
    }
}

fn connect_error(err: mysql::Error) -> DatabaseError {
    if let mysql::Error::MySqlError(ref me) = err {
        if me.code == 1045 || me.code == 1044 || me.code == 1698 {
            return DatabaseError::AuthenticationFailed;
        }
    }
    DatabaseError::ConnectionFailed {
        message: err.to_string(),
    }
}

fn query_error(err: mysql::Error) -> DatabaseError {
    let sql_state = match &err {
        mysql::Error::MySqlError(me) => Some(me.state.clone()),
        _ => None,
    };
    DatabaseError::Query {
        message: err.to_string(),
        sql_state,
    }
}

fn map_cancel_or_query(err: mysql::Error, query_id: &QueryId) -> DatabaseError {
    if let mysql::Error::MySqlError(ref me) = err {
        if me.code == 1317 {
            return DatabaseError::Cancelled {
                query: query_id.clone(),
            };
        }
    }
    query_error(err)
}

fn quote_ident(name: &str) -> String {
    format!("`{}`", name.replace('`', "``"))
}

fn strip_terminator(sql: &str) -> &str {
    sql.trim().trim_end_matches(';').trim()
}

fn transaction_control(sql: &str) -> Option<&'static str> {
    let first = sql
        .trim()
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    match first.as_str() {
        "COMMIT" => Some("commit"),
        "ROLLBACK" if !sql.to_ascii_uppercase().contains(" TO ") => Some("rollback"),
        _ => None,
    }
}

fn is_ddl(sql: &str) -> bool {
    let first = sql
        .trim()
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    matches!(first.as_str(), "CREATE" | "ALTER" | "DROP" | "TRUNCATE" | "RENAME")
}

fn column_type_name(ct: ColumnType) -> String {
    match ct {
        ColumnType::MYSQL_TYPE_TINY => "TINYINT",
        ColumnType::MYSQL_TYPE_SHORT => "SMALLINT",
        ColumnType::MYSQL_TYPE_INT24 => "MEDIUMINT",
        ColumnType::MYSQL_TYPE_LONG => "INT",
        ColumnType::MYSQL_TYPE_LONGLONG => "BIGINT",
        ColumnType::MYSQL_TYPE_FLOAT => "FLOAT",
        ColumnType::MYSQL_TYPE_DOUBLE => "DOUBLE",
        ColumnType::MYSQL_TYPE_DECIMAL | ColumnType::MYSQL_TYPE_NEWDECIMAL => "DECIMAL",
        ColumnType::MYSQL_TYPE_DATE => "DATE",
        ColumnType::MYSQL_TYPE_TIME | ColumnType::MYSQL_TYPE_TIME2 => "TIME",
        ColumnType::MYSQL_TYPE_DATETIME | ColumnType::MYSQL_TYPE_DATETIME2 => "DATETIME",
        ColumnType::MYSQL_TYPE_TIMESTAMP | ColumnType::MYSQL_TYPE_TIMESTAMP2 => "TIMESTAMP",
        ColumnType::MYSQL_TYPE_YEAR => "YEAR",
        ColumnType::MYSQL_TYPE_VARCHAR | ColumnType::MYSQL_TYPE_VAR_STRING => "VARCHAR",
        ColumnType::MYSQL_TYPE_STRING => "CHAR",
        ColumnType::MYSQL_TYPE_JSON => "JSON",
        ColumnType::MYSQL_TYPE_TINY_BLOB
        | ColumnType::MYSQL_TYPE_MEDIUM_BLOB
        | ColumnType::MYSQL_TYPE_LONG_BLOB
        | ColumnType::MYSQL_TYPE_BLOB => "BLOB",
        ColumnType::MYSQL_TYPE_BIT => "BIT",
        ColumnType::MYSQL_TYPE_ENUM => "ENUM",
        ColumnType::MYSQL_TYPE_SET => "SET",
        _ => "TEXT",
    }
    .to_owned()
}

fn is_binary_column(ct: ColumnType, flags: mysql::consts::ColumnFlags) -> bool {
    let binary_flag = flags.contains(mysql::consts::ColumnFlags::BINARY_FLAG);
    match ct {
        ColumnType::MYSQL_TYPE_BIT | ColumnType::MYSQL_TYPE_GEOMETRY => true,
        ColumnType::MYSQL_TYPE_TINY_BLOB
        | ColumnType::MYSQL_TYPE_MEDIUM_BLOB
        | ColumnType::MYSQL_TYPE_LONG_BLOB
        | ColumnType::MYSQL_TYPE_BLOB => binary_flag,
        _ => false,
    }
}

fn convert_value(val: MyValue, ct: ColumnType, binary: bool) -> Value {
    match val {
        MyValue::NULL => Value::Null,
        MyValue::Int(i) => Value::Int(i),
        MyValue::UInt(u) => {
            if u <= i64::MAX as u64 {
                Value::Int(u as i64)
            } else {
                Value::Text(u.to_string())
            }
        }
        MyValue::Float(f) => Value::Float(f as f64),
        MyValue::Double(d) => Value::Float(d),
        MyValue::Date(y, m, d, hh, mm, ss, us) => {
            if ct == ColumnType::MYSQL_TYPE_DATE {
                Value::Text(format!("{y:04}-{m:02}-{d:02}"))
            } else if us > 0 {
                Value::Text(format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}.{us:06}"))
            } else {
                Value::Text(format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}"))
            }
        }
        MyValue::Time(neg, days, hh, mm, ss, us) => {
            let sign = if neg { "-" } else { "" };
            let hours = days * 24 + hh as u32;
            if us > 0 {
                Value::Text(format!("{sign}{hours:02}:{mm:02}:{ss:02}.{us:06}"))
            } else {
                Value::Text(format!("{sign}{hours:02}:{mm:02}:{ss:02}"))
            }
        }
        MyValue::Bytes(bytes) => {
            if binary {
                return Value::Bytes(bytes);
            }
            let text = String::from_utf8_lossy(&bytes).into_owned();
            match ct {
                ColumnType::MYSQL_TYPE_TINY
                | ColumnType::MYSQL_TYPE_SHORT
                | ColumnType::MYSQL_TYPE_INT24
                | ColumnType::MYSQL_TYPE_LONG
                | ColumnType::MYSQL_TYPE_LONGLONG
                | ColumnType::MYSQL_TYPE_YEAR => text
                    .parse::<i64>()
                    .map(Value::Int)
                    .unwrap_or(Value::Text(text)),
                ColumnType::MYSQL_TYPE_FLOAT | ColumnType::MYSQL_TYPE_DOUBLE => text
                    .parse::<f64>()
                    .map(Value::Float)
                    .unwrap_or(Value::Text(text)),
                _ => Value::Text(text),
            }
        }
    }
}

#[async_trait]
impl DatabaseDriver for MysqlDriver {
    fn kind(&self) -> DatabaseKind {
        DatabaseKind::Mysql
    }

    async fn check(&self) -> Result<String, DatabaseError> {
        Ok("纯 Rust 实现（mysql），无需安装 libmysqlclient".into())
    }

    async fn connect(
        &self,
        config: ConnectionConfig,
        secret: Option<Secret>,
    ) -> Result<ConnectionSummary, DatabaseError> {
        let (host, port, database, user, ssl_mode) = match config {
            ConnectionConfig::Mysql {
                host,
                port,
                database,
                user,
                ssl_mode,
            } => (host, port, database, user, ssl_mode.unwrap_or_default()),
            other => {
                return Err(DatabaseError::InvalidConfig {
                    message: format!("expected a Mysql config, got {:?}", other.kind()),
                });
            }
        };
        let session = Arc::new(Session::open(
            &host,
            port,
            database.as_deref(),
            &user,
            secret.as_ref().map(|s| s.expose()),
            ssl_mode,
        )?);
        let server_version = session.server_version();
        let id = ConnectionId(format!("mysql-{}", self.next.fetch_add(1, Ordering::SeqCst)));
        self.sessions
            .lock()
            .expect("mysql sessions lock")
            .insert(id.clone(), session);
        Ok(ConnectionSummary {
            id,
            kind: DatabaseKind::Mysql,
            server_version,
        })
    }

    async fn test_connection(
        &self,
        config: ConnectionConfig,
        secret: Option<Secret>,
    ) -> Result<ConnectionSummary, DatabaseError> {
        let (host, port, database, user, ssl_mode) = match config {
            ConnectionConfig::Mysql {
                host,
                port,
                database,
                user,
                ssl_mode,
            } => (host, port, database, user, ssl_mode.unwrap_or_default()),
            other => {
                return Err(DatabaseError::InvalidConfig {
                    message: format!("expected a Mysql config, got {:?}", other.kind()),
                });
            }
        };
        let session = Session::open(
            &host,
            port,
            database.as_deref(),
            &user,
            secret.as_ref().map(|s| s.expose()),
            ssl_mode,
        )?;
        Ok(ConnectionSummary {
            id: ConnectionId("test".into()),
            kind: DatabaseKind::Mysql,
            server_version: session.server_version(),
        })
    }

    async fn disconnect(&self, connection: &ConnectionId) -> Result<(), DatabaseError> {
        let session = self
            .sessions
            .lock()
            .expect("mysql sessions lock")
            .remove(connection)
            .ok_or_else(|| DatabaseError::UnknownConnection {
                connection: connection.clone(),
            })?;
        if let Ok(mut conn) = session.conn.lock() {
            let _ = session.end_tx(&mut conn, false);
        }
        Ok(())
    }

    async fn list_schemas(
        &self,
        connection: &ConnectionId,
    ) -> Result<Vec<SchemaInfo>, DatabaseError> {
        let session = self.session(connection)?;
        let mut conn = session.conn.lock().expect("mysql conn lock");
        let names: Vec<String> = conn
            .query(
                "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA
                 WHERE SCHEMA_NAME NOT IN ('information_schema', 'mysql', 'performance_schema', 'sys')
                 ORDER BY SCHEMA_NAME",
            )
            .map_err(query_error)?;
        Ok(names.into_iter().map(|name| SchemaInfo { name }).collect())
    }

    async fn list_tables(
        &self,
        connection: &ConnectionId,
        schema: &str,
    ) -> Result<Vec<TableInfo>, DatabaseError> {
        let session = self.session(connection)?;
        let mut conn = session.conn.lock().expect("mysql conn lock");
        let names: Vec<String> = conn
            .exec(
                "SELECT TABLE_NAME FROM information_schema.TABLES
                 WHERE TABLE_SCHEMA = ? AND TABLE_TYPE = 'BASE TABLE'
                 ORDER BY TABLE_NAME",
                (schema,),
            )
            .map_err(query_error)?;
        Ok(names
            .into_iter()
            .map(|name| TableInfo {
                schema: schema.to_owned(),
                name,
                kind: ObjectKind::Table,
            })
            .collect())
    }

    async fn list_views(
        &self,
        connection: &ConnectionId,
        schema: &str,
    ) -> Result<Vec<TableInfo>, DatabaseError> {
        let session = self.session(connection)?;
        let mut conn = session.conn.lock().expect("mysql conn lock");
        let names: Vec<String> = conn
            .exec(
                "SELECT TABLE_NAME FROM information_schema.TABLES
                 WHERE TABLE_SCHEMA = ? AND TABLE_TYPE = 'VIEW'
                 ORDER BY TABLE_NAME",
                (schema,),
            )
            .map_err(query_error)?;
        Ok(names
            .into_iter()
            .map(|name| TableInfo {
                schema: schema.to_owned(),
                name,
                kind: ObjectKind::View,
            })
            .collect())
    }

    async fn describe_table(
        &self,
        connection: &ConnectionId,
        schema: &str,
        table: &str,
    ) -> Result<TableDescription, DatabaseError> {
        let session = self.session(connection)?;
        let mut conn = session.conn.lock().expect("mysql conn lock");
        let rows: Vec<(String, String, String, String, Option<String>, Option<String>)> = conn
            .exec(
                "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COLUMN_KEY, COLUMN_DEFAULT, NULLIF(COLUMN_COMMENT, '')
                 FROM information_schema.COLUMNS
                 WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?
                 ORDER BY ORDINAL_POSITION",
                (schema, table),
            )
            .map_err(query_error)?;
        if rows.is_empty() {
            return Err(DatabaseError::Query {
                message: format!("table or view {schema}.{table} not found"),
                sql_state: None,
            });
        }
        let table_type: Option<String> = conn
            .exec_first(
                "SELECT TABLE_TYPE FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?",
                (schema, table),
            )
            .map_err(query_error)?;
        let kind = if table_type.as_deref() == Some("VIEW") {
            ObjectKind::View
        } else {
            ObjectKind::Table
        };
        let columns = rows
            .into_iter()
            .map(|(name, data_type, nullable, key, default_value, comment)| ColumnInfo {
                name,
                data_type,
                nullable: nullable == "YES",
                primary_key: key == "PRI",
                default_value,
                comment,
            })
            .collect();
        Ok(TableDescription {
            table: TableInfo {
                schema: schema.to_owned(),
                name: table.to_owned(),
                kind,
            },
            columns,
        })
    }

    async fn describe_details(
        &self,
        connection: &ConnectionId,
        schema: &str,
        table: &str,
    ) -> Result<TableDetails, DatabaseError> {
        let session = self.session(connection)?;
        let mut conn = session.conn.lock().expect("mysql conn lock");
        let mut details = TableDetails::default();

        // Comment & stats
        let stat_row: Option<(Option<String>, Option<i64>, Option<i64>, Option<String>, Option<String>, Option<String>)> = conn
            .exec_first(
                "SELECT NULLIF(TABLE_COMMENT, ''),
                        CAST(TABLE_ROWS AS SIGNED),
                        CAST(COALESCE(DATA_LENGTH, 0) + COALESCE(INDEX_LENGTH, 0) AS SIGNED),
                        DATE_FORMAT(CREATE_TIME, '%Y-%m-%d %H:%i:%s'),
                        DATE_FORMAT(UPDATE_TIME, '%Y-%m-%d %H:%i:%s'),
                        ENGINE
                 FROM information_schema.TABLES
                 WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?",
                (schema, table),
            )
            .map_err(query_error)?;
        if let Some((comment, num_rows, size_bytes, created, last_ddl, engine)) = stat_row {
            details.comment = comment;
            details.stats = TableStats {
                num_rows,
                size_bytes,
                tablespace: engine,
                partitioned: false,
                temporary: false,
                created,
                last_ddl,
                last_analyzed: None,
            };
        }

        // View definition
        let view_def: Option<String> = conn
            .exec_first(
                "SELECT VIEW_DEFINITION FROM information_schema.VIEWS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?",
                (schema, table),
            )
            .map_err(query_error)?;
        details.view_query = view_def;

        // Indexes
        let idx_rows: Vec<(String, i64, String, String, Option<String>)> = conn
            .exec(
                "SELECT INDEX_NAME, NON_UNIQUE, COALESCE(COLUMN_NAME, ''), INDEX_TYPE, COLLATION
                 FROM information_schema.STATISTICS
                 WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?
                 ORDER BY INDEX_NAME, SEQ_IN_INDEX",
                (schema, table),
            )
            .map_err(query_error)?;
        let mut idx_map: BTreeMap<String, IndexInfo> = BTreeMap::new();
        for (name, non_unique, col, idx_type, collation) in idx_rows {
            let entry = idx_map.entry(name.clone()).or_insert_with(|| IndexInfo {
                name: name.clone(),
                columns: Vec::new(),
                unique: non_unique == 0,
                index_type: idx_type,
                status: "VALID".into(),
                constraint: if name == "PRIMARY" || non_unique == 0 {
                    Some(name.clone())
                } else {
                    None
                },
            });
            entry.columns.push(IndexColumn {
                name: col,
                descending: collation.as_deref() == Some("D"),
                expression: false,
            });
        }
        details.indexes = idx_map.into_values().collect();

        // Constraints (PK, UNIQUE, FK)
        let con_rows: Vec<(String, String)> = conn
            .exec(
                "SELECT CONSTRAINT_NAME, CONSTRAINT_TYPE
                 FROM information_schema.TABLE_CONSTRAINTS
                 WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?
                   AND CONSTRAINT_TYPE IN ('PRIMARY KEY', 'UNIQUE', 'FOREIGN KEY')
                 ORDER BY FIELD(CONSTRAINT_TYPE, 'PRIMARY KEY', 'UNIQUE', 'FOREIGN KEY'), CONSTRAINT_NAME",
                (schema, table),
            )
            .map_err(query_error)?;
        let kcu_rows: Vec<(String, String, Option<String>, Option<String>, Option<String>)> = conn
            .exec(
                "SELECT CONSTRAINT_NAME, COLUMN_NAME, REFERENCED_TABLE_SCHEMA, REFERENCED_TABLE_NAME, REFERENCED_COLUMN_NAME
                 FROM information_schema.KEY_COLUMN_USAGE
                 WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?
                 ORDER BY CONSTRAINT_NAME, ORDINAL_POSITION",
                (schema, table),
            )
            .map_err(query_error)?;
        let del_rules: HashMap<String, String> = conn
            .exec::<(String, String), _, _>(
                "SELECT CONSTRAINT_NAME, DELETE_RULE
                 FROM information_schema.REFERENTIAL_CONSTRAINTS
                 WHERE CONSTRAINT_SCHEMA = ? AND TABLE_NAME = ?",
                (schema, table),
            )
            .map_err(query_error)?
            .into_iter()
            .collect();

        for (cname, ctype) in con_rows {
            let kind = match ctype.as_str() {
                "PRIMARY KEY" => ConstraintKind::PrimaryKey,
                "UNIQUE" => ConstraintKind::Unique,
                _ => ConstraintKind::ForeignKey,
            };
            let cols: Vec<String> = kcu_rows
                .iter()
                .filter(|r| r.0 == cname)
                .map(|r| r.1.clone())
                .collect();
            let references = if kind == ConstraintKind::ForeignKey {
                let first = kcu_rows.iter().find(|r| r.0 == cname);
                let ref_cols: Vec<String> = kcu_rows
                    .iter()
                    .filter(|r| r.0 == cname)
                    .filter_map(|r| r.4.clone())
                    .collect();
                first.and_then(|f| match (&f.2, &f.3) {
                    (Some(rs), Some(rt)) => Some(ForeignKeyTarget {
                        schema: rs.clone(),
                        table: rt.clone(),
                        columns: ref_cols,
                        on_delete: del_rules
                            .get(&cname)
                            .cloned()
                            .unwrap_or_else(|| "RESTRICT".into()),
                    }),
                    _ => None,
                })
            } else {
                None
            };
            details.constraints.push(ConstraintInfo {
                name: cname,
                kind,
                columns: cols,
                enabled: true,
                validated: true,
                generated_name: false,
                condition: None,
                references,
            });
        }

        // Referenced by
        let ref_rows: Vec<(String, String, String, String, String, String)> = conn
            .exec(
                "SELECT k.CONSTRAINT_NAME, k.TABLE_SCHEMA, k.TABLE_NAME, k.COLUMN_NAME, k.REFERENCED_COLUMN_NAME, rc.DELETE_RULE
                 FROM information_schema.KEY_COLUMN_USAGE k
                 JOIN information_schema.REFERENTIAL_CONSTRAINTS rc
                   ON rc.CONSTRAINT_SCHEMA = k.TABLE_SCHEMA AND rc.CONSTRAINT_NAME = k.CONSTRAINT_NAME
                 WHERE k.REFERENCED_TABLE_SCHEMA = ? AND k.REFERENCED_TABLE_NAME = ?
                 ORDER BY k.TABLE_SCHEMA, k.TABLE_NAME, k.CONSTRAINT_NAME, k.ORDINAL_POSITION",
                (schema, table),
            )
            .map_err(query_error)?;
        let mut ref_map: BTreeMap<(String, String, String), ReferencingKey> = BTreeMap::new();
        for (cname, rschema, rtable, col, rcol, del) in ref_rows {
            let entry = ref_map
                .entry((rschema.clone(), rtable.clone(), cname.clone()))
                .or_insert_with(|| ReferencingKey {
                    name: cname,
                    schema: rschema,
                    table: rtable,
                    columns: Vec::new(),
                    referenced_columns: Vec::new(),
                    on_delete: del,
                    enabled: true,
                });
            entry.columns.push(col);
            entry.referenced_columns.push(rcol);
        }
        details.referenced_by = ref_map.into_values().collect();

        // Triggers
        let trg_rows: Vec<(String, String, String, String)> = conn
            .exec(
                "SELECT TRIGGER_NAME, ACTION_TIMING, EVENT_MANIPULATION, ACTION_STATEMENT
                 FROM information_schema.TRIGGERS
                 WHERE EVENT_OBJECT_SCHEMA = ? AND EVENT_OBJECT_TABLE = ?
                 ORDER BY TRIGGER_NAME",
                (schema, table),
            )
            .map_err(query_error)?;
        for (name, timing, event, body) in trg_rows {
            details.triggers.push(TriggerInfo {
                source: format!("CREATE TRIGGER {} {timing} {event} ON {} FOR EACH ROW\n{body}", quote_ident(&name), quote_ident(table)),
                name,
                timing,
                event,
                enabled: true,
            });
        }

        Ok(details)
    }

    async fn object_ddl(
        &self,
        connection: &ConnectionId,
        schema: &str,
        name: &str,
    ) -> Result<String, DatabaseError> {
        let session = self.session(connection)?;
        let mut conn = session.conn.lock().expect("mysql conn lock");
        let sql = format!("SHOW CREATE TABLE {}.{}", quote_ident(schema), quote_ident(name));
        let row: Option<mysql::Row> = conn.query_first(sql).map_err(query_error)?;
        let Some(row) = row else {
            return Err(DatabaseError::Query {
                message: format!("{schema}.{name} 不存在"),
                sql_state: None,
            });
        };
        let ddl: String = row.get(1).unwrap_or_default();
        Ok(format!("{};", ddl.trim().trim_end_matches(';')))
    }

    async fn list_objects(
        &self,
        connection: &ConnectionId,
        schema: &str,
    ) -> Result<Vec<SchemaObject>, DatabaseError> {
        let session = self.session(connection)?;
        let mut conn = session.conn.lock().expect("mysql conn lock");
        let tables: Vec<(String, String)> = conn
            .exec(
                "SELECT TABLE_TYPE, TABLE_NAME FROM information_schema.TABLES
                 WHERE TABLE_SCHEMA = ? AND TABLE_TYPE IN ('BASE TABLE', 'VIEW')
                 ORDER BY TABLE_TYPE, TABLE_NAME",
                (schema,),
            )
            .map_err(query_error)?;
        let ref_rows: Vec<(String, String)> = conn
            .exec(
                "SELECT DISTINCT TABLE_NAME, REFERENCED_TABLE_NAME
                 FROM information_schema.KEY_COLUMN_USAGE
                 WHERE TABLE_SCHEMA = ? AND REFERENCED_TABLE_SCHEMA = ? AND REFERENCED_TABLE_NAME IS NOT NULL",
                (schema, schema),
            )
            .map_err(query_error)?;
        let mut refs: HashMap<String, Vec<String>> = HashMap::new();
        for (t, r) in ref_rows {
            refs.entry(t).or_default().push(r);
        }
        let mut out = Vec::with_capacity(tables.len());
        for (ttype, name) in tables {
            let kind = if ttype == "VIEW" { "VIEW" } else { "TABLE" }.to_owned();
            let r = if kind == "TABLE" {
                refs.remove(&name).unwrap_or_default()
            } else {
                Vec::new()
            };
            out.push(SchemaObject {
                kind,
                name,
                references: r,
            });
        }
        Ok(out)
    }

    async fn export_ddl(
        &self,
        connection: &ConnectionId,
        schema: &str,
        _kind: &str,
        name: &str,
    ) -> Result<ExportedDdl, DatabaseError> {
        let ddl = self.object_ddl(connection, schema, name).await?;
        Ok(ExportedDdl {
            ddl,
            foreign_keys: String::new(),
        })
    }

    async fn execute_query(
        &self,
        connection: &ConnectionId,
        request: QueryRequest,
    ) -> Result<QueryResult, DatabaseError> {
        let sql = strip_terminator(&request.sql);
        let is_read = classify(sql) == StatementKind::Read;
        if !is_read && !request.allow_mutation && transaction_control(sql).is_none() {
            return Err(DatabaseError::MutationNotConfirmed);
        }
        let session = self.session(connection)?;
        self.running
            .lock()
            .expect("mysql running lock")
            .insert(request.query_id.clone(), connection.clone());

        struct Guard<'a>(&'a MysqlDriver, QueryId);
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                self.0
                    .running
                    .lock()
                    .expect("mysql running lock")
                    .remove(&self.1);
            }
        }
        let _guard = Guard(self, request.query_id.clone());

        let started = Instant::now();
        let mut conn = session.conn.lock().expect("mysql conn lock");

        if let Some(tx_cmd) = transaction_control(sql) {
            session.end_tx(&mut conn, tx_cmd == "commit")?;
            return Ok(QueryResult {
                query_id: request.query_id,
                columns: Vec::new(),
                rows: Vec::new(),
                rows_affected: None,
                truncated: false,
                elapsed_ms: started.elapsed().as_millis() as u64,
                in_transaction: session.in_tx.load(Ordering::SeqCst),
            });
        }

        if !is_read && !is_ddl(sql) {
            session.begin_if_needed(&mut conn)?;
        }

        let mut result_set = conn
            .query_iter(sql)
            .map_err(|e| map_cancel_or_query(e, &request.query_id))?;

        let raw_cols: Vec<(String, ColumnType, bool)> = result_set
            .columns()
            .as_ref()
            .iter()
            .map(|c| {
                (
                    c.name_str().into_owned(),
                    c.column_type(),
                    is_binary_column(c.column_type(), c.flags()),
                )
            })
            .collect();

        if raw_cols.is_empty() {
            let affected = result_set.affected_rows();
            drop(result_set);
            if is_ddl(sql) {
                session.in_tx.store(false, Ordering::SeqCst);
            }
            return Ok(QueryResult {
                query_id: request.query_id,
                columns: Vec::new(),
                rows: Vec::new(),
                rows_affected: Some(affected),
                truncated: false,
                elapsed_ms: started.elapsed().as_millis() as u64,
                in_transaction: session.in_tx.load(Ordering::SeqCst),
            });
        }

        let columns: Vec<QueryColumn> = raw_cols
            .iter()
            .map(|(name, ct, _)| QueryColumn {
                name: name.clone(),
                data_type: column_type_name(*ct),
            })
            .collect();

        let cap = (request.max_rows as usize).min(1024);
        let mut out_rows = Vec::with_capacity(cap);
        let mut truncated = false;

        for row_res in result_set.by_ref() {
            let row = row_res.map_err(|e| map_cancel_or_query(e, &request.query_id))?;
            if out_rows.len() as u32 >= request.max_rows {
                truncated = true;
                continue;
            }
            let raw_vals = row.unwrap();
            let mut vals = Vec::with_capacity(raw_cols.len());
            for (val, (_, ct, bin)) in raw_vals.into_iter().zip(raw_cols.iter()) {
                vals.push(convert_value(val, *ct, *bin));
            }
            out_rows.push(QueryRow(vals));
        }

        Ok(QueryResult {
            query_id: request.query_id,
            columns,
            rows: out_rows,
            rows_affected: None,
            truncated,
            elapsed_ms: started.elapsed().as_millis() as u64,
            in_transaction: session.in_tx.load(Ordering::SeqCst),
        })
    }

    async fn cancel_query(
        &self,
        connection: &ConnectionId,
        query: &QueryId,
    ) -> Result<(), DatabaseError> {
        let matches = self
            .running
            .lock()
            .expect("mysql running lock")
            .get(query)
            .is_some_and(|c| c == connection);
        if !matches {
            return Err(DatabaseError::UnknownQuery {
                query: query.clone(),
            });
        }
        let session = self.session(connection)?;
        let mut killer = Conn::new(session.opts.clone()).map_err(connect_error)?;
        killer
            .query_drop(format!("KILL QUERY {}", session.conn_id))
            .map_err(query_error)
    }

    async fn set_auto_commit(
        &self,
        connection: &ConnectionId,
        on: bool,
    ) -> Result<(), DatabaseError> {
        let session = self.session(connection)?;
        if on {
            let mut conn = session.conn.lock().expect("mysql conn lock");
            session.end_tx(&mut conn, true)?;
        }
        session.auto_commit.store(on, Ordering::SeqCst);
        Ok(())
    }

    async fn commit(&self, connection: &ConnectionId) -> Result<(), DatabaseError> {
        let session = self.session(connection)?;
        let mut conn = session.conn.lock().expect("mysql conn lock");
        session.end_tx(&mut conn, true)
    }

    async fn rollback(&self, connection: &ConnectionId) -> Result<(), DatabaseError> {
        let session = self.session(connection)?;
        let mut conn = session.conn.lock().expect("mysql conn lock");
        session.end_tx(&mut conn, false)
    }
}
