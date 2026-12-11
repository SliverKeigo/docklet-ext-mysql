//! MySQL / MariaDB driver for Docklet, backed by pure-Rust `mysql`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use docklet_driver_api::{
    ColumnInfo, ConnectionConfig, ConnectionId, ConnectionSummary, ConstraintInfo, ConstraintKind,
    DatabaseDriver, DatabaseError, DatabaseKind, ExportedDdl, ForeignKeyTarget, IndexColumn,
    IndexInfo, ObjectKind, QueryColumn, QueryId, QueryRequest, QueryResult, QueryRow,
    ReferencingKey, SchemaInfo, SchemaObject, Secret, SslMode, TableDescription, TableDetails,
    TableInfo, TableStats, TriggerInfo, Value,
};
use mysql::consts::ColumnType;
use mysql::prelude::*;
use mysql::{Conn, DriverError, OptsBuilder, SslOpts, Value as MyValue};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> { m.lock().unwrap_or_else(|e| e.into_inner()) }

struct Session {
    conn: Mutex<Conn>,
    opts: OptsBuilder,
    conn_id: u32,
    auto_commit: AtomicBool,
    in_tx: AtomicBool,
    active: Mutex<(Option<QueryId>, HashSet<QueryId>)>,
}

impl Session {
    fn open(host: &str, port: u16, db: Option<&str>, user: &str, pass: Option<&str>, ssl: SslMode) -> Result<Self, DatabaseError> {
        if host.trim().is_empty() { return Err(DatabaseError::InvalidConfig { message: "host is required".into() }); }
        if port == 0 { return Err(DatabaseError::InvalidConfig { message: "port is required".into() }); }
        if user.trim().is_empty() { return Err(DatabaseError::InvalidConfig { message: "user is required".into() }); }
        let mut base = OptsBuilder::new().ip_or_hostname(Some(host.trim())).tcp_port(port).user(Some(user.trim())).pass(pass).tcp_connect_timeout(Some(Duration::from_secs(15)));
        if let Some(d) = db.map(str::trim).filter(|s| !s.is_empty()) { base = base.db_name(Some(d)); }
        let tls = || SslOpts::default().with_danger_accept_invalid_certs(true);
        let (conn, opts) = match ssl {
            SslMode::Disable => { let o = base.ssl_opts(None); (Conn::new(o.clone()).map_err(connect_error)?, o) }
            SslMode::Require => { let o = base.ssl_opts(Some(tls())); (Conn::new(o.clone()).map_err(connect_error)?, o) }
            SslMode::Prefer => {
                let with_tls = base.clone().ssl_opts(Some(tls()));
                match Conn::new(with_tls.clone()) {
                    Ok(c) => (c, with_tls),
                    Err(mysql::Error::DriverError(DriverError::TlsNotSupported)) => {
                        let plain = base.ssl_opts(None);
                        (Conn::new(plain.clone()).map_err(connect_error)?, plain)
                    }
                    Err(e) => return Err(connect_error(e)),
                }
            }
        };
        let conn_id = conn.connection_id();
        Ok(Self { conn: Mutex::new(conn), opts, conn_id, auto_commit: AtomicBool::new(true), in_tx: AtomicBool::new(false), active: Mutex::new((None, HashSet::new())) })
    }

    fn server_version(&self) -> Option<String> {
        let ver: Option<String> = self.conn.lock().ok()?.query_first("SELECT VERSION()").ok().flatten();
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
        if !self.in_tx.load(Ordering::SeqCst) { return Ok(()); }
        conn.query_drop(if commit { "COMMIT" } else { "ROLLBACK" }).map_err(query_error)?;
        self.in_tx.store(false, Ordering::SeqCst);
        Ok(())
    }
}

pub struct MysqlDriver {
    sessions: Mutex<HashMap<ConnectionId, Arc<Session>>>,
    running: Mutex<HashMap<(ConnectionId, QueryId), Arc<Session>>>,
    next: AtomicU64,
}

impl Default for MysqlDriver { fn default() -> Self { Self::new() } }

impl MysqlDriver {
    pub fn new() -> Self {
        Self { sessions: Mutex::default(), running: Mutex::default(), next: AtomicU64::new(1) }
    }

    fn session(&self, id: &ConnectionId) -> Result<Arc<Session>, DatabaseError> {
        lock(&self.sessions).get(id).cloned().ok_or_else(|| DatabaseError::UnknownConnection { connection: id.clone() })
    }

    fn with_conn<T>(&self, id: &ConnectionId, f: impl FnOnce(&mut Conn) -> Result<T, DatabaseError>) -> Result<T, DatabaseError> {
        let session = self.session(id)?;
        let mut conn = lock(&session.conn);
        f(&mut conn)
    }
}

fn open_mysql(config: ConnectionConfig, secret: Option<Secret>) -> Result<Session, DatabaseError> {
    match config {
        ConnectionConfig::Mysql { host, port, database, user, ssl_mode } => {
            Session::open(&host, port, database.as_deref(), &user, secret.as_ref().map(Secret::expose), ssl_mode.unwrap_or_default())
        }
        other => Err(DatabaseError::InvalidConfig { message: format!("expected a Mysql config, got {:?}", other.kind()) }),
    }
}

fn connect_error(err: mysql::Error) -> DatabaseError {
    if matches!(&err, mysql::Error::MySqlError(me) if matches!(me.code, 1045 | 1044 | 1698)) {
        DatabaseError::AuthenticationFailed
    } else {
        DatabaseError::ConnectionFailed { message: err.to_string() }
    }
}

fn query_error(err: mysql::Error) -> DatabaseError {
    let sql_state = match &err { mysql::Error::MySqlError(me) => Some(me.state.clone()), _ => None };
    DatabaseError::Query { message: err.to_string(), sql_state }
}

fn map_cancel_or_query(err: mysql::Error, qid: &QueryId) -> DatabaseError {
    if matches!(&err, mysql::Error::MySqlError(me) if me.code == 1317) { DatabaseError::Cancelled { query: qid.clone() } } else { query_error(err) }
}

pub fn quote_ident(name: &str) -> String { format!("`{}`", name.replace('`', "``")) }
fn strip_terminator(sql: &str) -> &str { sql.strip_prefix('\u{FEFF}').unwrap_or(sql).trim().trim_end_matches(';').trim() }

fn scan_mysql_words(sql: &str) -> (Vec<String>, bool, bool) {
    let s = sql.strip_prefix('\u{FEFF}').unwrap_or(sql);
    let (b, len) = (s.as_bytes(), s.len());
    let (mut i, mut words, mut exec_c, mut saw_semi, mut multi) = (0, Vec::new(), false, false, false);
    while i < len {
        let c = b[i];
        if c.is_ascii_whitespace() { i += 1; }
        else if (c == b'-' && i + 1 < len && b[i + 1] == b'-') || c == b'#' { i += 1; while i < len && b[i] != b'\n' { i += 1; } }
        else if c == b'/' && i + 1 < len && b[i + 1] == b'*' {
            if i + 2 < len && b[i + 2] == b'!' { exec_c = true; break; }
            i += 2;
            while i + 1 < len && !(b[i] == b'*' && b[i + 1] == b'/') { i += 1; }
            i = (i + 2).min(len);
        } else if matches!(c, b'\'' | b'"' | b'`') {
            if saw_semi { multi = true; }
            i += 1;
            while i < len {
                if c == b'\'' && b[i] == b'\\' && i + 1 < len { i += 2; }
                else if b[i] == c { if i + 1 < len && b[i + 1] == c { i += 2; } else { i += 1; break; } }
                else { i += 1; }
            }
        } else if c == b';' { saw_semi = true; i += 1; }
        else {
            if saw_semi { multi = true; }
            if c.is_ascii_alphabetic() || c == b'_' {
                let start = i;
                i += 1;
                while i < len && (b[i].is_ascii_alphanumeric() || b[i] == b'_') { i += 1; }
                words.push(s[start..i].to_ascii_uppercase());
            } else { i += 1; }
        }
    }
    (words, exec_c, multi)
}

pub fn is_read_sql(sql: &str) -> bool {
    let (words, exec_c, multi) = scan_mysql_words(sql);
    if exec_c || multi || words.is_empty() { return false; }
    let has_mod = |ws: &[String]| ws.iter().any(|w| matches!(w.as_str(), "INSERT" | "UPDATE" | "DELETE" | "REPLACE" | "CREATE" | "ALTER" | "DROP" | "TRUNCATE" | "RENAME" | "GRANT" | "REVOKE" | "CALL" | "LOAD" | "LOCK" | "SET" | "INTO"));
    match words[0].as_str() {
        "SHOW" | "DESCRIBE" | "DESC" | "VALUES" => true,
        "SELECT" => !words.iter().any(|w| w == "INTO") && !words.windows(2).any(|w| w[0] == "FOR" && matches!(w[1].as_str(), "UPDATE" | "SHARE")),
        "WITH" => !has_mod(&words[1..]),
        "EXPLAIN" => !words[1..].iter().any(|w| w == "ANALYZE") && !has_mod(&words[1..]),
        _ => false,
    }
}

pub fn transaction_control(sql: &str) -> Option<&'static str> {
    let (words, exec_c, multi) = scan_mysql_words(sql);
    if exec_c || multi { return None; }
    match words.as_slice() {
        [w] | [w, _] if w == "COMMIT" && words.get(1).is_none_or(|x| x == "WORK") => Some("commit"),
        [w] | [w, _] if w == "ROLLBACK" && words.get(1).is_none_or(|x| x == "WORK") => Some("rollback"),
        _ => None,
    }
}

pub fn is_implicit_commit(sql: &str) -> bool {
    matches!(scan_mysql_words(sql).0.first().map(String::as_str), Some("CREATE" | "ALTER" | "DROP" | "TRUNCATE" | "RENAME" | "LOCK" | "UNLOCK" | "GRANT" | "REVOKE" | "LOAD" | "FLUSH" | "OPTIMIZE" | "ANALYZE" | "BEGIN" | "START"))
}

const BINARY_CHARSET: u16 = 63;

pub fn is_binary_column(ct: ColumnType, charset: u16) -> bool {
    match ct {
        ColumnType::MYSQL_TYPE_BIT | ColumnType::MYSQL_TYPE_GEOMETRY => true,
        ColumnType::MYSQL_TYPE_TINY_BLOB | ColumnType::MYSQL_TYPE_MEDIUM_BLOB | ColumnType::MYSQL_TYPE_LONG_BLOB
        | ColumnType::MYSQL_TYPE_BLOB | ColumnType::MYSQL_TYPE_VAR_STRING | ColumnType::MYSQL_TYPE_VARCHAR
        | ColumnType::MYSQL_TYPE_STRING => charset == BINARY_CHARSET,
        _ => false,
    }
}

pub fn column_type_name(ct: ColumnType, charset: u16) -> String {
    let bin = charset == BINARY_CHARSET;
    match ct {
        ColumnType::MYSQL_TYPE_TINY => "TINYINT", ColumnType::MYSQL_TYPE_SHORT => "SMALLINT",
        ColumnType::MYSQL_TYPE_INT24 => "MEDIUMINT", ColumnType::MYSQL_TYPE_LONG => "INT",
        ColumnType::MYSQL_TYPE_LONGLONG => "BIGINT", ColumnType::MYSQL_TYPE_FLOAT => "FLOAT",
        ColumnType::MYSQL_TYPE_DOUBLE => "DOUBLE", ColumnType::MYSQL_TYPE_DATE => "DATE",
        ColumnType::MYSQL_TYPE_DECIMAL | ColumnType::MYSQL_TYPE_NEWDECIMAL => "DECIMAL",
        ColumnType::MYSQL_TYPE_TIME | ColumnType::MYSQL_TYPE_TIME2 => "TIME",
        ColumnType::MYSQL_TYPE_DATETIME | ColumnType::MYSQL_TYPE_DATETIME2 => "DATETIME",
        ColumnType::MYSQL_TYPE_TIMESTAMP | ColumnType::MYSQL_TYPE_TIMESTAMP2 => "TIMESTAMP",
        ColumnType::MYSQL_TYPE_YEAR => "YEAR", ColumnType::MYSQL_TYPE_JSON => "JSON",
        ColumnType::MYSQL_TYPE_BIT => "BIT", ColumnType::MYSQL_TYPE_GEOMETRY => "GEOMETRY",
        ColumnType::MYSQL_TYPE_ENUM => "ENUM", ColumnType::MYSQL_TYPE_SET => "SET",
        ColumnType::MYSQL_TYPE_VARCHAR | ColumnType::MYSQL_TYPE_VAR_STRING => if bin { "VARBINARY" } else { "VARCHAR" },
        ColumnType::MYSQL_TYPE_STRING => if bin { "BINARY" } else { "CHAR" },
        ColumnType::MYSQL_TYPE_TINY_BLOB => if bin { "TINYBLOB" } else { "TINYTEXT" },
        ColumnType::MYSQL_TYPE_MEDIUM_BLOB => if bin { "MEDIUMBLOB" } else { "MEDIUMTEXT" },
        ColumnType::MYSQL_TYPE_LONG_BLOB => if bin { "LONGBLOB" } else { "LONGTEXT" },
        ColumnType::MYSQL_TYPE_BLOB => if bin { "BLOB" } else { "TEXT" },
        _ => "TEXT",
    }.into()
}

pub fn convert_value(val: MyValue, ct: ColumnType, binary: bool) -> Value {
    let MyValue::Bytes(bytes) = val else { return Value::Null };
    if binary { return Value::Bytes(bytes); }
    if let Ok(s) = std::str::from_utf8(&bytes) {
        match ct {
            ColumnType::MYSQL_TYPE_TINY | ColumnType::MYSQL_TYPE_SHORT | ColumnType::MYSQL_TYPE_INT24
            | ColumnType::MYSQL_TYPE_LONG | ColumnType::MYSQL_TYPE_LONGLONG | ColumnType::MYSQL_TYPE_YEAR => {
                if let Ok(i) = s.parse::<i64>() { return Value::Int(i); }
            }
            ColumnType::MYSQL_TYPE_FLOAT | ColumnType::MYSQL_TYPE_DOUBLE => {
                if let Ok(f) = s.parse::<f64>() { if f.is_finite() { return Value::Float(f); } }
            }
            _ => {}
        }
    }
    match String::from_utf8(bytes) {
        Ok(text) => Value::Text(text),
        Err(e) => Value::Text(String::from_utf8_lossy(e.as_bytes()).into_owned()),
    }
}

pub fn split_mysql_foreign_keys(schema: &str, table: &str, create_ddl: &str) -> ExportedDdl {
    let (mut kept, mut fks) = (Vec::new(), Vec::new());
    let qname = format!("{}.{}", quote_ident(schema), quote_ident(table));
    for line in create_ddl.lines() {
        let t = line.trim();
        let u = t.to_ascii_uppercase();
        if u.starts_with("CONSTRAINT ") && u.contains(" FOREIGN KEY ") {
            fks.push(format!("ALTER TABLE {qname} ADD {};", t.trim_end_matches(',').trim()));
        } else { kept.push(line.to_owned()); }
    }
    for i in 0..kept.len().saturating_sub(1) {
        if kept[i + 1].trim_start().starts_with(')') && kept[i].trim_end().ends_with(',') {
            let trimmed = kept[i].trim_end();
            kept[i] = trimmed[..trimmed.len() - 1].to_owned();
        }
    }
    ExportedDdl { ddl: format!("{};", kept.join("\n").trim().trim_end_matches(';')), foreign_keys: fks.join("\n") }
}

fn list_by_type(conn: &mut Conn, schema: &str, table_type: &str, kind: ObjectKind) -> Result<Vec<TableInfo>, DatabaseError> {
    let names: Vec<String> = conn.exec("SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_TYPE = ? ORDER BY TABLE_NAME", (schema, table_type)).map_err(query_error)?;
    Ok(names.into_iter().map(|name| TableInfo { schema: schema.into(), name, kind }).collect())
}

fn empty_result(query_id: QueryId, rows_affected: Option<u64>, started: Instant, in_transaction: bool) -> QueryResult {
    QueryResult { query_id, columns: Vec::new(), rows: Vec::new(), rows_affected, truncated: false, elapsed_ms: started.elapsed().as_millis() as u64, in_transaction }
}

#[async_trait]
impl DatabaseDriver for MysqlDriver {
    fn kind(&self) -> DatabaseKind { DatabaseKind::Mysql }
    async fn check(&self) -> Result<String, DatabaseError> { Ok("纯 Rust 实现（mysql），无需安装 libmysqlclient".into()) }

    async fn connect(&self, config: ConnectionConfig, secret: Option<Secret>) -> Result<ConnectionSummary, DatabaseError> {
        let session = Arc::new(open_mysql(config, secret)?);
        let server_version = session.server_version();
        let id = ConnectionId(format!("mysql-{}", self.next.fetch_add(1, Ordering::SeqCst)));
        lock(&self.sessions).insert(id.clone(), session);
        Ok(ConnectionSummary { id, kind: DatabaseKind::Mysql, server_version })
    }

    async fn test_connection(&self, config: ConnectionConfig, secret: Option<Secret>) -> Result<ConnectionSummary, DatabaseError> {
        let session = open_mysql(config, secret)?;
        Ok(ConnectionSummary { id: ConnectionId("test".into()), kind: DatabaseKind::Mysql, server_version: session.server_version() })
    }

    async fn disconnect(&self, id: &ConnectionId) -> Result<(), DatabaseError> {
        let session = lock(&self.sessions).remove(id).ok_or_else(|| DatabaseError::UnknownConnection { connection: id.clone() })?;
        if let Ok(mut conn) = session.conn.lock() { let _ = session.end_tx(&mut conn, false); }
        Ok(())
    }

    async fn list_schemas(&self, id: &ConnectionId) -> Result<Vec<SchemaInfo>, DatabaseError> {
        self.with_conn(id, |conn| {
            let names: Vec<String> = conn.query("SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME NOT IN ('information_schema', 'mysql', 'performance_schema', 'sys') ORDER BY SCHEMA_NAME").map_err(query_error)?;
            Ok(names.into_iter().map(|name| SchemaInfo { name }).collect())
        })
    }

    async fn list_tables(&self, id: &ConnectionId, schema: &str) -> Result<Vec<TableInfo>, DatabaseError> {
        self.with_conn(id, |c| list_by_type(c, schema, "BASE TABLE", ObjectKind::Table))
    }

    async fn list_views(&self, id: &ConnectionId, schema: &str) -> Result<Vec<TableInfo>, DatabaseError> {
        self.with_conn(id, |c| list_by_type(c, schema, "VIEW", ObjectKind::View))
    }

    async fn describe_table(&self, id: &ConnectionId, schema: &str, table: &str) -> Result<TableDescription, DatabaseError> {
        self.with_conn(id, |conn| {
            let rows: Vec<(String, String, String, i64, Option<String>, Option<String>, String)> = conn.exec(
                "SELECT c.COLUMN_NAME, c.COLUMN_TYPE, c.IS_NULLABLE, IF(k.COLUMN_NAME IS NOT NULL, 1, 0), c.COLUMN_DEFAULT, NULLIF(c.COLUMN_COMMENT, ''), t.TABLE_TYPE \
                 FROM information_schema.COLUMNS c \
                 JOIN information_schema.TABLES t ON t.TABLE_SCHEMA = c.TABLE_SCHEMA AND t.TABLE_NAME = c.TABLE_NAME \
                 LEFT JOIN information_schema.KEY_COLUMN_USAGE k ON k.TABLE_SCHEMA = c.TABLE_SCHEMA AND k.TABLE_NAME = c.TABLE_NAME AND k.COLUMN_NAME = c.COLUMN_NAME AND k.CONSTRAINT_NAME = 'PRIMARY' \
                 WHERE c.TABLE_SCHEMA = ? AND c.TABLE_NAME = ? ORDER BY c.ORDINAL_POSITION",
                (schema, table),
            ).map_err(query_error)?;
            if rows.is_empty() { return Err(DatabaseError::Query { message: format!("table or view {schema}.{table} not found"), sql_state: None }); }
            let kind = if rows[0].6 == "VIEW" { ObjectKind::View } else { ObjectKind::Table };
            let columns = rows.into_iter().map(|(name, data_type, nullable, is_pk, default_value, comment, _)| {
                ColumnInfo { name, data_type, nullable: nullable == "YES", primary_key: is_pk != 0, default_value, comment }
            }).collect();
            Ok(TableDescription { table: TableInfo { schema: schema.into(), name: table.into(), kind }, columns })
        })
    }

    async fn describe_details(&self, id: &ConnectionId, schema: &str, table: &str) -> Result<TableDetails, DatabaseError> {
        self.with_conn(id, |conn| {
            let stat: Option<(String, Option<String>, Option<i64>, Option<i64>, Option<String>, Option<String>, Option<String>, Option<String>)> = conn.exec_first(
                "SELECT TABLE_TYPE, NULLIF(TABLE_COMMENT, ''), CAST(TABLE_ROWS AS SIGNED), CAST(COALESCE(DATA_LENGTH, 0) + COALESCE(INDEX_LENGTH, 0) AS SIGNED), \
                 DATE_FORMAT(CREATE_TIME, '%Y-%m-%d %H:%i:%s'), DATE_FORMAT(UPDATE_TIME, '%Y-%m-%d %H:%i:%s'), ENGINE, CREATE_OPTIONS \
                 FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?",
                (schema, table),
            ).map_err(query_error)?;
            let Some((ttype, comment, num_rows, size_bytes, created, last_ddl, tablespace, opts)) = stat else {
                return Err(DatabaseError::Query { message: format!("{schema}.{table} 不存在"), sql_state: None });
            };
            let mut details = TableDetails {
                comment,
                stats: TableStats { num_rows, size_bytes, tablespace, partitioned: opts.as_deref().is_some_and(|o| o.to_ascii_lowercase().contains("partitioned")), temporary: false, created, last_ddl, last_analyzed: None },
                ..TableDetails::default()
            };
            if ttype == "VIEW" {
                details.view_query = conn.exec_first("SELECT VIEW_DEFINITION FROM information_schema.VIEWS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?", (schema, table)).map_err(query_error)?;
                return Ok(details);
            }
            let idx_rows: Vec<(String, i64, String, String, Option<String>)> = conn.exec(
                "SELECT INDEX_NAME, NON_UNIQUE, COALESCE(COLUMN_NAME, ''), INDEX_TYPE, COLLATION FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? ORDER BY INDEX_NAME, SEQ_IN_INDEX",
                (schema, table),
            ).map_err(query_error)?;
            let mut idx_map: BTreeMap<String, IndexInfo> = BTreeMap::new();
            for (name, non_u, col, idx_type, coll) in idx_rows {
                idx_map.entry(name.clone()).or_insert_with(|| IndexInfo {
                    constraint: (name == "PRIMARY" || non_u == 0).then(|| name.clone()),
                    name, columns: Vec::new(), unique: non_u == 0, index_type: idx_type, status: "VALID".into(),
                }).columns.push(IndexColumn { expression: col.is_empty(), name: if col.is_empty() { "<expr>".into() } else { col }, descending: coll.as_deref() == Some("D") });
            }
            details.indexes = idx_map.into_values().collect();

            let con_rows: Vec<(String, String)> = conn.exec(
                "SELECT CONSTRAINT_NAME, CONSTRAINT_TYPE FROM information_schema.TABLE_CONSTRAINTS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND CONSTRAINT_TYPE IN ('PRIMARY KEY', 'UNIQUE', 'FOREIGN KEY') ORDER BY FIELD(CONSTRAINT_TYPE, 'PRIMARY KEY', 'UNIQUE', 'FOREIGN KEY'), CONSTRAINT_NAME",
                (schema, table),
            ).map_err(query_error)?;
            let kcu_rows: Vec<(String, String, Option<String>, Option<String>, Option<String>)> = conn.exec(
                "SELECT CONSTRAINT_NAME, COLUMN_NAME, REFERENCED_TABLE_SCHEMA, REFERENCED_TABLE_NAME, REFERENCED_COLUMN_NAME FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? ORDER BY CONSTRAINT_NAME, ORDINAL_POSITION",
                (schema, table),
            ).map_err(query_error)?;
            let del_rules: HashMap<String, String> = conn.exec::<(String, String), _, _>("SELECT CONSTRAINT_NAME, DELETE_RULE FROM information_schema.REFERENTIAL_CONSTRAINTS WHERE CONSTRAINT_SCHEMA = ? AND TABLE_NAME = ?", (schema, table)).map_err(query_error)?.into_iter().collect();
            let mut kcu_map: HashMap<(String, bool), Vec<(String, Option<String>, Option<String>, Option<String>)>> = HashMap::new();
            for (cn, col, rs, rt, rc) in kcu_rows { kcu_map.entry((cn, rt.is_some())).or_default().push((col, rs, rt, rc)); }
            for (cname, ctype) in con_rows {
                let kind = match ctype.as_str() { "PRIMARY KEY" => ConstraintKind::PrimaryKey, "UNIQUE" => ConstraintKind::Unique, _ => ConstraintKind::ForeignKey };
                let is_fk = kind == ConstraintKind::ForeignKey;
                let entries = kcu_map.remove(&(cname.clone(), is_fk)).unwrap_or_default();
                let references = is_fk.then(|| entries.first().and_then(|f| Some(ForeignKeyTarget {
                    schema: f.1.clone()?, table: f.2.clone()?, columns: entries.iter().filter_map(|e| e.3.clone()).collect(),
                    on_delete: del_rules.get(&cname).cloned().unwrap_or_else(|| "RESTRICT".into()),
                }))).flatten();
                details.constraints.push(ConstraintInfo {
                    name: cname, kind, columns: entries.into_iter().map(|e| e.0).collect(),
                    enabled: true, validated: true, generated_name: false, condition: None, references,
                });
            }

            let ref_rows: Vec<(String, String, String, String, String, String)> = conn.exec(
                "SELECT k.CONSTRAINT_NAME, k.TABLE_SCHEMA, k.TABLE_NAME, k.COLUMN_NAME, k.REFERENCED_COLUMN_NAME, rc.DELETE_RULE \
                 FROM information_schema.KEY_COLUMN_USAGE k JOIN information_schema.REFERENTIAL_CONSTRAINTS rc ON rc.CONSTRAINT_SCHEMA = k.TABLE_SCHEMA AND rc.CONSTRAINT_NAME = k.CONSTRAINT_NAME \
                 WHERE k.REFERENCED_TABLE_SCHEMA = ? AND k.REFERENCED_TABLE_NAME = ? ORDER BY k.TABLE_SCHEMA, k.TABLE_NAME, k.CONSTRAINT_NAME, k.ORDINAL_POSITION",
                (schema, table),
            ).map_err(query_error)?;
            let mut ref_map: BTreeMap<(String, String, String), ReferencingKey> = BTreeMap::new();
            for (cn, rs, rt, col, rcol, del) in ref_rows {
                let e = ref_map.entry((rs.clone(), rt.clone(), cn.clone())).or_insert_with(|| ReferencingKey { name: cn, schema: rs, table: rt, columns: Vec::new(), referenced_columns: Vec::new(), on_delete: del, enabled: true });
                e.columns.push(col);
                e.referenced_columns.push(rcol);
            }
            details.referenced_by = ref_map.into_values().collect();

            let trg_rows: Vec<(String, String, String, String)> = conn.exec("SELECT TRIGGER_NAME, ACTION_TIMING, EVENT_MANIPULATION, ACTION_STATEMENT FROM information_schema.TRIGGERS WHERE EVENT_OBJECT_SCHEMA = ? AND EVENT_OBJECT_TABLE = ? ORDER BY TRIGGER_NAME", (schema, table)).map_err(query_error)?;
            for (name, timing, event, body) in trg_rows {
                details.triggers.push(TriggerInfo { source: format!("CREATE TRIGGER {} {timing} {event} ON {} FOR EACH ROW\n{body}", quote_ident(&name), quote_ident(table)), name, timing, event, enabled: true });
            }
            Ok(details)
        })
    }

    async fn object_ddl(&self, id: &ConnectionId, schema: &str, name: &str) -> Result<String, DatabaseError> {
        self.with_conn(id, |conn| {
            let row: Option<mysql::Row> = conn.query_first(format!("SHOW CREATE TABLE {}.{}", quote_ident(schema), quote_ident(name))).map_err(query_error)?;
            let Some(row) = row else { return Err(DatabaseError::Query { message: format!("{schema}.{name} 不存在"), sql_state: None }); };
            let ddl: String = row.get(1).ok_or_else(|| DatabaseError::Internal { message: "SHOW CREATE TABLE 返回格式无效".into() })?;
            Ok(format!("{};", ddl.trim().trim_end_matches(';')))
        })
    }

    async fn list_objects(&self, id: &ConnectionId, schema: &str) -> Result<Vec<SchemaObject>, DatabaseError> {
        self.with_conn(id, |conn| {
            let tables: Vec<(String, String)> = conn.exec("SELECT TABLE_TYPE, TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_TYPE IN ('BASE TABLE', 'VIEW') ORDER BY TABLE_TYPE, TABLE_NAME", (schema,)).map_err(query_error)?;
            let ref_rows: Vec<(String, String)> = conn.exec("SELECT DISTINCT TABLE_NAME, REFERENCED_TABLE_NAME FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA = ? AND REFERENCED_TABLE_SCHEMA = ? AND REFERENCED_TABLE_NAME IS NOT NULL", (schema, schema)).map_err(query_error)?;
            let mut refs: HashMap<String, Vec<String>> = HashMap::new();
            for (t, r) in ref_rows { refs.entry(t).or_default().push(r); }
            Ok(tables.into_iter().map(|(tt, name)| {
                let kind = if tt == "VIEW" { "VIEW" } else { "TABLE" }.to_owned();
                let references = if kind == "TABLE" { refs.remove(&name).unwrap_or_default() } else { Vec::new() };
                SchemaObject { kind, name, references }
            }).collect())
        })
    }

    async fn export_ddl(&self, id: &ConnectionId, schema: &str, kind: &str, name: &str) -> Result<ExportedDdl, DatabaseError> {
        let raw = self.object_ddl(id, schema, name).await?;
        Ok(if kind.eq_ignore_ascii_case("VIEW") { ExportedDdl { ddl: raw, foreign_keys: String::new() } } else { split_mysql_foreign_keys(schema, name, &raw) })
    }

    async fn execute_query(&self, id: &ConnectionId, request: QueryRequest) -> Result<QueryResult, DatabaseError> {
        let sql = strip_terminator(&request.sql);
        let (is_read, tx_cmd) = (is_read_sql(sql), transaction_control(sql));
        if !is_read && !request.allow_mutation && tx_cmd.is_none() { return Err(DatabaseError::MutationNotConfirmed); }
        let session = self.session(id)?;
        let key = (id.clone(), request.query_id.clone());
        lock(&self.running).insert(key.clone(), session.clone());
        struct RunGuard<'a>(&'a MysqlDriver, (ConnectionId, QueryId), Arc<Session>);
        impl Drop for RunGuard<'_> {
            fn drop(&mut self) {
                lock(&self.0.running).remove(&self.1);
                let mut st = lock(&self.2.active);
                if st.0.as_ref() == Some(&self.1.1) { st.0 = None; }
                st.1.remove(&self.1.1);
            }
        }
        let _guard = RunGuard(self, key, session.clone());
        let started = Instant::now();
        let mut conn = lock(&session.conn);
        {
            let mut st = lock(&session.active);
            if st.1.remove(&request.query_id) { return Err(DatabaseError::Cancelled { query: request.query_id }); }
            st.0 = Some(request.query_id.clone());
        }
        if let Some(cmd) = tx_cmd {
            session.end_tx(&mut conn, cmd == "commit")?;
            return Ok(empty_result(request.query_id, None, started, session.in_tx.load(Ordering::SeqCst)));
        }
        let implicit_commit = is_implicit_commit(sql);
        if !is_read && !implicit_commit { session.begin_if_needed(&mut conn)?; }
        let query_res = conn.query_iter(sql);
        if implicit_commit { session.in_tx.store(false, Ordering::SeqCst); }
        let mut rs = query_res.map_err(|e| map_cancel_or_query(e, &request.query_id))?;

        let (mut columns, mut col_meta) = {
            let raw_cols = rs.columns();
            let (mut c, mut m) = (Vec::with_capacity(raw_cols.as_ref().len()), Vec::with_capacity(raw_cols.as_ref().len()));
            for col in raw_cols.as_ref() {
                let (ct, cs) = (col.column_type(), col.character_set());
                c.push(QueryColumn { name: col.name_str().into_owned(), data_type: column_type_name(ct, cs) });
                m.push((ct, is_binary_column(ct, cs)));
            }
            (c, m)
        };
        if columns.is_empty() {
            let affected = rs.affected_rows();
            drop(rs);
            return Ok(empty_result(request.query_id, Some(affected), started, session.in_tx.load(Ordering::SeqCst)));
        }
        let mut out_rows = Vec::with_capacity((request.max_rows as usize).min(1024));
        let mut truncated = false;
        for row_res in rs.by_ref() {
            let row = row_res.map_err(|e| map_cancel_or_query(e, &request.query_id))?;
            if out_rows.len() as u32 >= request.max_rows { truncated = true; break; }
            out_rows.push(QueryRow(row.unwrap().into_iter().zip(col_meta.iter()).map(|(v, &(ct, bin))| convert_value(v, ct, bin)).collect()));
        }
        let _ = (&mut columns, &mut col_meta);
        Ok(QueryResult { query_id: request.query_id, columns, rows: out_rows, rows_affected: None, truncated, elapsed_ms: started.elapsed().as_millis() as u64, in_transaction: session.in_tx.load(Ordering::SeqCst) })
    }

    async fn cancel_query(&self, id: &ConnectionId, query: &QueryId) -> Result<(), DatabaseError> {
        let session = lock(&self.running).get(&(id.clone(), query.clone())).cloned().ok_or_else(|| DatabaseError::UnknownQuery { query: query.clone() })?;
        let is_active = {
            let mut st = lock(&session.active);
            if st.0.as_ref() == Some(query) { true } else { st.1.insert(query.clone()); false }
        };
        if is_active {
            let mut killer = Conn::new(session.opts.clone()).map_err(connect_error)?;
            killer.query_drop(format!("KILL QUERY {}", session.conn_id)).map_err(query_error)?;
        }
        Ok(())
    }

    async fn set_auto_commit(&self, id: &ConnectionId, on: bool) -> Result<(), DatabaseError> {
        let session = self.session(id)?;
        let mut conn = lock(&session.conn);
        if on { session.end_tx(&mut conn, true)?; }
        session.auto_commit.store(on, Ordering::SeqCst);
        Ok(())
    }

    async fn commit(&self, id: &ConnectionId) -> Result<(), DatabaseError> { let s = self.session(id)?; let mut c = lock(&s.conn); s.end_tx(&mut c, true) }
    async fn rollback(&self, id: &ConnectionId) -> Result<(), DatabaseError> { let s = self.session(id)?; let mut c = lock(&s.conn); s.end_tx(&mut c, false) }
}
