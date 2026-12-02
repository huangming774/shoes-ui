use anyhow::{anyhow, bail, Context, Result};
use parking_lot::Mutex;
use rusqlite::{Connection, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{mpsc, Arc};
use std::time::Duration;
use tokio_postgres::types::{ToSql, Type};
use tokio_postgres::Client as PgClient;
use tokio_postgres_rustls::MakeRustlsConnect;

const MAX_PG_STMT_CACHE: usize = 256;
const MAX_CACHED_SQL_LEN: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DbKind {
    Sqlite,
    Postgres,
}

impl DbKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            DbKind::Sqlite => "sqlite",
            DbKind::Postgres => "postgres",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbConfig {
    pub driver: String, // "sqlite" | "postgres"
    #[serde(default)]
    pub url: String,
}

impl Default for DbConfig {
    fn default() -> Self {
        Self {
            driver: "sqlite".to_string(),
            url: String::new(),
        }
    }
}

impl DbConfig {
    pub fn sqlite() -> Self {
        Self::default()
    }

    pub fn postgres(url: impl Into<String>) -> Self {
        Self {
            driver: "postgres".to_string(),
            url: url.into().trim().to_string(),
        }
    }

    pub fn kind(&self) -> Result<DbKind> {
        let d = self.driver.trim().to_ascii_lowercase();
        match d.as_str() {
            "sqlite" => Ok(DbKind::Sqlite),
            "postgres" | "postgresql" => {
                if self.url.trim().is_empty() {
                    bail!("database.json specifies postgres driver but url is empty");
                }
                let mode = pg_ssl_mode(&self.url);
                let effective = normalize_pg_url_sslmode(&self.url, &mode);
                let _cfg: tokio_postgres::Config = effective.parse().with_context(|| {
                    format!(
                        "invalid PostgreSQL connection string in database config ({})",
                        mask_db_url(&self.url)
                    )
                })?;
                Ok(DbKind::Postgres)
            }
            other => bail!(
                "Unsupported database driver '{other}' in database.json (expected 'sqlite' or 'postgres')"
            ),
        }
    }
}

pub fn db_config_path(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join("database.json")
}

/// Resolves database backend configuration with priority:
/// 1. Explicit CLI `--db-url`
/// 2. Environment variable `SHOES_PANEL_DB_URL` or `DATABASE_URL`
/// 3. Persistent `<data_dir>/database.json`
/// 4. Default SQLite (`<data_dir>/panel.db`)
pub fn resolve_db_config(data_dir: &Path, cli_db_url: Option<&str>) -> Result<DbConfig> {
    if let Some(raw) = cli_db_url.map(str::trim).filter(|s| !s.is_empty()) {
        return parse_db_url_to_config(raw);
    }
    for env_key in ["SHOES_PANEL_DB_URL", "DATABASE_URL"] {
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return parse_db_url_to_config(trimmed);
            }
        }
    }
    let cfg_path = db_config_path(data_dir);
    if cfg_path.is_file() {
        let txt = std::fs::read_to_string(&cfg_path)
            .with_context(|| format!("failed to read {}", cfg_path.display()))?;
        let cfg: DbConfig = serde_json::from_str(&txt)
            .with_context(|| format!("invalid JSON in {}", cfg_path.display()))?;
        let _ = cfg.kind()?;
        return Ok(cfg);
    }
    Ok(DbConfig::sqlite())
}

pub fn parse_db_url_to_config(raw: &str) -> Result<DbConfig> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("sqlite") || trimmed.starts_with("sqlite:") {
        return Ok(DbConfig::sqlite());
    }
    if trimmed.starts_with("postgres://")
        || trimmed.starts_with("postgresql://")
        || trimmed.contains("host=")
    {
        let cfg = DbConfig::postgres(trimmed);
        let _ = cfg.kind()?;
        return Ok(cfg);
    }
    bail!(
        "Unsupported database URL. Expected postgres://user:pass@host:5432/dbname or sqlite"
    )
}

pub fn save_db_config(data_dir: &Path, cfg: &DbConfig) -> Result<()> {
    let _ = cfg.kind()?;
    std::fs::create_dir_all(data_dir)?;
    let path = db_config_path(data_dir);
    let json = serde_json::to_string_pretty(cfg)?;
    let tmp = data_dir.join(".database.json.tmp");
    std::fs::write(&tmp, json.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

/// Returns canonical `(hosts_ports, dbname)` for safe display and duplicate-target comparison.
/// Never includes credentials, query strings, or unparsed key-value parameters.
fn extract_pg_target_identity(raw: &str) -> Option<(Vec<(String, u16)>, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mode = pg_ssl_mode(trimmed);
    let effective = normalize_pg_url_sslmode(trimmed, &mode);
    let cfg: tokio_postgres::Config = effective.parse().ok()?;
    let hosts = cfg.get_hosts();
    let ports = cfg.get_ports();
    let mut endpoints = Vec::new();
    for (idx, h) in hosts.iter().enumerate() {
        let host_str = match h {
            tokio_postgres::config::Host::Tcp(s) => s.to_ascii_lowercase(),
            #[cfg(unix)]
            tokio_postgres::config::Host::Unix(p) => p.to_string_lossy().into_owned(),
        };
        let port = ports
            .get(idx)
            .or_else(|| ports.first())
            .copied()
            .unwrap_or(5432);
        endpoints.push((host_str, port));
    }
    if endpoints.is_empty() {
        endpoints.push(("localhost".to_string(), 5432));
    }
    let dbname = cfg
        .get_dbname()
        .or_else(|| cfg.get_user())
        .unwrap_or("postgres")
        .to_string();
    Some((endpoints, dbname))
}

/// Returns true if two PostgreSQL connection strings refer to the same host/port/database target.
pub fn pg_urls_same_target(a: &str, b: &str) -> bool {
    match (extract_pg_target_identity(a), extract_pg_target_identity(b)) {
        (Some(ia), Some(ib)) => ia == ib,
        _ => a.trim() == b.trim(),
    }
}

/// Formats a PostgreSQL connection target safely for logs, CLI status, and Web UI
/// using ONLY host, port, and database name — never exposing credentials, query params,
/// or key-value passwords (even those containing spaces).
pub fn mask_db_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some((endpoints, dbname)) = extract_pg_target_identity(trimmed) {
        let authority = endpoints
            .into_iter()
            .map(|(h, p)| {
                if h.contains(':') && !h.starts_with('[') && !h.starts_with('/') {
                    format!("[{h}]:{p}")
                } else {
                    format!("{h}:{p}")
                }
            })
            .collect::<Vec<_>>()
            .join(",");
        return format!("postgres://{authority}/{dbname}");
    }
    "postgres://<redacted>".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlVal {
    Int(i64),
    OptInt(Option<i64>),
    Text(String),
    OptText(Option<String>),
}

impl From<i64> for SqlVal {
    fn from(v: i64) -> Self {
        SqlVal::Int(v)
    }
}
impl From<i32> for SqlVal {
    fn from(v: i32) -> Self {
        SqlVal::Int(i64::from(v))
    }
}
impl From<u16> for SqlVal {
    fn from(v: u16) -> Self {
        SqlVal::Int(i64::from(v))
    }
}
impl From<u32> for SqlVal {
    fn from(v: u32) -> Self {
        SqlVal::Int(i64::from(v))
    }
}
impl From<u64> for SqlVal {
    fn from(v: u64) -> Self {
        SqlVal::Int(i64::try_from(v).unwrap_or(i64::MAX))
    }
}
impl From<usize> for SqlVal {
    fn from(v: usize) -> Self {
        SqlVal::Int(i64::try_from(v).unwrap_or(i64::MAX))
    }
}
impl From<bool> for SqlVal {
    fn from(v: bool) -> Self {
        SqlVal::Int(if v { 1 } else { 0 })
    }
}
impl From<Option<i64>> for SqlVal {
    fn from(v: Option<i64>) -> Self {
        SqlVal::OptInt(v)
    }
}
impl From<String> for SqlVal {
    fn from(v: String) -> Self {
        SqlVal::Text(v)
    }
}
impl From<&str> for SqlVal {
    fn from(v: &str) -> Self {
        SqlVal::Text(v.to_string())
    }
}
impl From<&String> for SqlVal {
    fn from(v: &String) -> Self {
        SqlVal::Text(v.clone())
    }
}
impl From<Option<String>> for SqlVal {
    fn from(v: Option<String>) -> Self {
        SqlVal::OptText(v)
    }
}

impl SqlVal {
    fn to_rusqlite(&self) -> rusqlite::types::Value {
        match self {
            SqlVal::Int(v) => rusqlite::types::Value::Integer(*v),
            SqlVal::OptInt(Some(v)) => rusqlite::types::Value::Integer(*v),
            SqlVal::OptInt(None) => rusqlite::types::Value::Null,
            SqlVal::Text(s) => rusqlite::types::Value::Text(s.clone()),
            SqlVal::OptText(Some(s)) => rusqlite::types::Value::Text(s.clone()),
            SqlVal::OptText(None) => rusqlite::types::Value::Null,
        }
    }

    fn as_pg_param(&self) -> &(dyn ToSql + Sync) {
        self
    }
}

impl ToSql for SqlVal {
    fn to_sql(
        &self,
        ty: &Type,
        out: &mut tokio_postgres::types::private::BytesMut,
    ) -> std::result::Result<
        tokio_postgres::types::IsNull,
        Box<dyn std::error::Error + Sync + Send>,
    > {
        match self {
            SqlVal::Int(v) => match *ty {
                Type::INT8 => v.to_sql(ty, out),
                Type::INT4 => i32::try_from(*v)?.to_sql(ty, out),
                Type::INT2 => i16::try_from(*v)?.to_sql(ty, out),
                Type::BOOL => (*v != 0).to_sql(ty, out),
                _ => Err(format!("cannot serialize SqlVal::Int({v}) as Postgres type {ty}").into()),
            },
            SqlVal::OptInt(None) => Ok(tokio_postgres::types::IsNull::Yes),
            SqlVal::OptInt(Some(v)) => SqlVal::Int(*v).to_sql(ty, out),
            SqlVal::Text(s) => s.to_sql(ty, out),
            SqlVal::OptText(None) => Ok(tokio_postgres::types::IsNull::Yes),
            SqlVal::OptText(Some(s)) => s.to_sql(ty, out),
        }
    }

    fn accepts(ty: &Type) -> bool {
        matches!(
            *ty,
            Type::INT8
                | Type::INT4
                | Type::INT2
                | Type::BOOL
                | Type::TEXT
                | Type::VARCHAR
                | Type::BPCHAR
                | Type::NAME
                | Type::UNKNOWN
        )
    }

    tokio_postgres::types::to_sql_checked!();
}

#[macro_export]
macro_rules! sql_params {
    () => {
        &[] as &[$crate::sql_backend::SqlVal]
    };
    ($($x:expr),+ $(,)?) => {
        &[$($crate::sql_backend::SqlVal::from($x)),+] as &[$crate::sql_backend::SqlVal]
    };
}

#[derive(Debug, Clone)]
pub struct SqlRow {
    cols: Vec<SqlVal>,
}

impl SqlRow {
    pub fn into_values(self) -> Vec<SqlVal> {
        self.cols
    }

    pub fn get_i64(&self, idx: usize) -> Result<i64> {
        match self.cols.get(idx) {
            Some(SqlVal::Int(v)) | Some(SqlVal::OptInt(Some(v))) => Ok(*v),
            Some(SqlVal::Text(s)) | Some(SqlVal::OptText(Some(s))) => s
                .trim()
                .parse::<i64>()
                .with_context(|| format!("column {idx} text '{s}' is not an i64")),
            other => Err(anyhow!("column {idx} expected i64, found {other:?}")),
        }
    }

    #[allow(dead_code)]
    pub fn get_opt_i64(&self, idx: usize) -> Result<Option<i64>> {
        match self.cols.get(idx) {
            Some(SqlVal::OptInt(None)) | Some(SqlVal::OptText(None)) => Ok(None),
            Some(SqlVal::Int(v)) | Some(SqlVal::OptInt(Some(v))) => Ok(Some(*v)),
            Some(SqlVal::Text(s)) | Some(SqlVal::OptText(Some(s))) => {
                Ok(Some(s.trim().parse::<i64>()?))
            }
            other => Err(anyhow!("column {idx} expected Option<i64>, found {other:?}")),
        }
    }

    pub fn get_u16(&self, idx: usize) -> Result<u16> {
        let v = self.get_i64(idx)?;
        u16::try_from(v).with_context(|| format!("column {idx} value {v} out of u16 range"))
    }

    pub fn get_bool(&self, idx: usize) -> Result<bool> {
        Ok(self.get_i64(idx)? != 0)
    }

    pub fn get_string(&self, idx: usize) -> Result<String> {
        match self.cols.get(idx) {
            Some(SqlVal::Text(s)) | Some(SqlVal::OptText(Some(s))) => Ok(s.clone()),
            Some(SqlVal::Int(v)) | Some(SqlVal::OptInt(Some(v))) => Ok(v.to_string()),
            Some(SqlVal::OptInt(None)) | Some(SqlVal::OptText(None)) => Ok(String::new()),
            None => Err(anyhow!("column {idx} out of bounds")),
        }
    }

    #[allow(dead_code)]
    pub fn get_opt_string(&self, idx: usize) -> Result<Option<String>> {
        match self.cols.get(idx) {
            Some(SqlVal::OptInt(None)) | Some(SqlVal::OptText(None)) => Ok(None),
            Some(SqlVal::Text(s)) | Some(SqlVal::OptText(Some(s))) => Ok(Some(s.clone())),
            Some(SqlVal::Int(v)) | Some(SqlVal::OptInt(Some(v))) => Ok(Some(v.to_string())),
            None => Err(anyhow!("column {idx} out of bounds")),
        }
    }

    fn from_rusqlite(row: &rusqlite::Row<'_>, col_count: usize) -> rusqlite::Result<Self> {
        let mut cols = Vec::with_capacity(col_count);
        for i in 0..col_count {
            let val = match row.get_ref(i)? {
                rusqlite::types::ValueRef::Null => SqlVal::OptText(None),
                rusqlite::types::ValueRef::Integer(v) => SqlVal::Int(v),
                rusqlite::types::ValueRef::Real(f) => SqlVal::Text(f.to_string()),
                rusqlite::types::ValueRef::Text(b) => {
                    SqlVal::Text(String::from_utf8_lossy(b).into_owned())
                }
                rusqlite::types::ValueRef::Blob(b) => {
                    SqlVal::Text(String::from_utf8_lossy(b).into_owned())
                }
            };
            cols.push(val);
        }
        Ok(Self { cols })
    }

    fn from_postgres(row: &tokio_postgres::Row) -> Result<Self> {
        let mut cols = Vec::with_capacity(row.len());
        for (i, col) in row.columns().iter().enumerate() {
            let val = match *col.type_() {
                Type::INT8 => match row.try_get::<_, Option<i64>>(i)? {
                    Some(v) => SqlVal::Int(v),
                    None => SqlVal::OptInt(None),
                },
                Type::INT4 => match row.try_get::<_, Option<i32>>(i)? {
                    Some(v) => SqlVal::Int(i64::from(v)),
                    None => SqlVal::OptInt(None),
                },
                Type::INT2 => match row.try_get::<_, Option<i16>>(i)? {
                    Some(v) => SqlVal::Int(i64::from(v)),
                    None => SqlVal::OptInt(None),
                },
                Type::BOOL => match row.try_get::<_, Option<bool>>(i)? {
                    Some(b) => SqlVal::Int(if b { 1 } else { 0 }),
                    None => SqlVal::OptInt(None),
                },
                _ => match row.try_get::<_, Option<String>>(i)? {
                    Some(s) => SqlVal::Text(s),
                    None => SqlVal::OptText(None),
                },
            };
            cols.push(val);
        }
        Ok(Self { cols })
    }
}

/// Rewrites SQLite-style numbered placeholders (`?1`, `?2`, ...) into PostgreSQL (`$1`, `$2`, ...),
/// ignoring single-quoted string literals and double-quoted identifiers.
pub fn rewrite_placeholders_for_pg(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len() + 8);
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_line_comment {
            if let Some(ch) = sql[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
                if ch == '\n' {
                    in_line_comment = false;
                }
            } else {
                break;
            }
            continue;
        }
        if in_block_comment {
            if b == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                out.push_str("*/");
                i += 2;
                in_block_comment = false;
                continue;
            }
            if let Some(ch) = sql[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
            continue;
        }
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    out.push_str("''");
                    i += 2;
                    continue;
                }
                out.push('\'');
                i += 1;
                in_single = false;
                continue;
            }
            if let Some(ch) = sql[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
            continue;
        }
        if in_double {
            if b == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    out.push_str("\"\"");
                    i += 2;
                    continue;
                }
                out.push('"');
                i += 1;
                in_double = false;
                continue;
            }
            if let Some(ch) = sql[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
            continue;
        }
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            in_line_comment = true;
            out.push_str("--");
            i += 2;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            in_block_comment = true;
            out.push_str("/*");
            i += 2;
            continue;
        }
        if b == b'\'' {
            in_single = true;
            out.push('\'');
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = true;
            out.push('"');
            i += 1;
            continue;
        }
        if b == b'?' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
            out.push('$');
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                out.push(bytes[i] as char);
                i += 1;
            }
            continue;
        }
        // Preserve multi-byte UTF-8 safely
        if let Some(ch) = sql[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Custom rustls verifier matching PostgreSQL `libpq` `sslmode=prefer` / `sslmode=require` semantics
/// (encrypts the TCP stream without rejecting Debian/Ubuntu's default self-signed snakeoil cert).
#[derive(Debug)]
struct PgEncryptWithoutCaVerifier;

impl rustls::client::danger::ServerCertVerifier for PgEncryptWithoutCaVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn pg_ssl_mode(url: &str) -> String {
    if let Ok(parsed) = url::Url::parse(url) {
        for (k, v) in parsed.query_pairs() {
            if k.eq_ignore_ascii_case("sslmode") {
                return v.trim().to_ascii_lowercase();
            }
        }
    }
    for tok in url.split_whitespace() {
        if let Some(val) = tok
            .strip_prefix("sslmode=")
            .or_else(|| tok.strip_prefix("SSLMODE="))
        {
            return val.trim().to_ascii_lowercase();
        }
    }
    "prefer".to_string()
}

fn build_pg_tls_connector(strict_ca: bool) -> MakeRustlsConnect {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = if strict_ca {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid TLS versions")
            .with_root_certificates(root_store)
            .with_no_client_auth()
    } else {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid TLS versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PgEncryptWithoutCaVerifier))
            .with_no_client_auth()
    };
    MakeRustlsConnect::new(cfg)
}

fn normalize_pg_url_sslmode(url: &str, mode: &str) -> String {
    if !matches!(mode, "verify-ca" | "verify-full") {
        return url.to_string();
    }
    if let Ok(mut parsed) = url::Url::parse(url) {
        let pairs: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| {
                if k.eq_ignore_ascii_case("sslmode") {
                    (k.into_owned(), "require".to_string())
                } else {
                    (k.into_owned(), v.into_owned())
                }
            })
            .collect();
        parsed.query_pairs_mut().clear().extend_pairs(pairs);
        return parsed.to_string();
    }
    url.split_whitespace()
        .map(|tok| {
            if tok.to_ascii_lowercase().starts_with("sslmode=") {
                "sslmode=require"
            } else {
                tok
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn pg_url_has_param(url: &str, name: &str) -> bool {
    if let Ok(parsed) = url::Url::parse(url) {
        if parsed
            .query_pairs()
            .any(|(k, _)| k.eq_ignore_ascii_case(name))
        {
            return true;
        }
    }
    for tok in url.split_whitespace() {
        if let Some((k, _)) = tok.split_once('=') {
            if k.eq_ignore_ascii_case(name) {
                return true;
            }
        }
    }
    false
}

/// Returns `true` only if `sql` is a strictly read-only SELECT / WITH...SELECT statement
/// (contains no data-modifying keywords outside quoted literals), so auto-retry on a
/// dropped connection can never duplicate a committed write.
fn is_strictly_readonly_select(sql: &str) -> bool {
    let trimmed = sql.trim_start();
    let upper_prefix: String = trimmed.chars().take(8).collect::<String>().to_ascii_uppercase();
    if !(upper_prefix.starts_with("SELECT") || upper_prefix.starts_with("WITH")) {
        return false;
    }
    // Strip single/double quoted literals and scan uppercase SQL tokens for write keywords
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut word = String::new();
    let is_write_kw = |w: &str| {
        matches!(
            w,
            "INSERT" | "UPDATE" | "DELETE" | "MERGE" | "CREATE" | "DROP" | "ALTER" | "TRUNCATE"
        )
    };
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }
        if b == b'\'' {
            if is_write_kw(&word) {
                return false;
            }
            word.clear();
            in_single = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            if is_write_kw(&word) {
                return false;
            }
            word.clear();
            in_double = true;
            i += 1;
            continue;
        }
        if b.is_ascii_alphanumeric() || b == b'_' {
            word.push((b as char).to_ascii_uppercase());
        } else {
            if is_write_kw(&word) {
                return false;
            }
            word.clear();
        }
        i += 1;
    }
    !is_write_kw(&word)
}

async fn connect_pg_async(url: &str) -> Result<PgClient> {
    let mode = pg_ssl_mode(url);
    let effective_url = normalize_pg_url_sslmode(url, &mode);
    let mut cfg: tokio_postgres::Config = effective_url
        .parse()
        .with_context(|| format!("invalid PostgreSQL URL ({})", mask_db_url(url)))?;
    if cfg.get_connect_timeout().is_none() {
        cfg.connect_timeout(Duration::from_secs(10));
    }
    if !pg_url_has_param(url, "keepalives") {
        cfg.keepalives(true);
    }
    if !pg_url_has_param(url, "keepalives_idle") {
        cfg.keepalives_idle(Duration::from_secs(30));
    }
    if cfg.get_application_name().is_none() {
        cfg.application_name("shoes-panel");
    }

    if mode == "disable" {
        let (client, connection) = cfg
            .connect(tokio_postgres::NoTls)
            .await
            .with_context(|| format!("failed to connect to PostgreSQL ({})", mask_db_url(url)))?;
        tokio::spawn(async move {
            if let Err(e) = connection.await {
                tracing::warn!("PostgreSQL connection loop ended: {e}");
            }
        });
        return Ok(client);
    }

    let strict = matches!(mode.as_str(), "verify-ca" | "verify-full");
    let tls = build_pg_tls_connector(strict);
    let (client, connection) = cfg
        .connect(tls)
        .await
        .with_context(|| format!("failed to connect to PostgreSQL ({})", mask_db_url(url)))?;
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            tracing::warn!("PostgreSQL TLS connection loop ended: {e}");
        }
    });
    Ok(client)
}

fn is_pg_conn_broken(err: &tokio_postgres::Error, client: &PgClient) -> bool {
    if err.is_closed() || client.is_closed() {
        return true;
    }
    if let Some(code) = err.code() {
        let c = code.code();
        if c.starts_with("08") || matches!(c, "57P01" | "57P02" | "57P03") {
            return true;
        }
    }
    false
}

fn prepare_cached_client(
    client: &PgClient,
    rt: &tokio::runtime::Runtime,
    cache: &mut HashMap<String, tokio_postgres::Statement>,
    raw_sql: &str,
) -> std::result::Result<tokio_postgres::Statement, tokio_postgres::Error> {
    if let Some(stmt) = cache.get(raw_sql) {
        return Ok(stmt.clone());
    }
    let pg_sql = rewrite_placeholders_for_pg(raw_sql);
    let stmt = rt.block_on(client.prepare(&pg_sql))?;
    if raw_sql.len() <= MAX_CACHED_SQL_LEN {
        if cache.len() >= MAX_PG_STMT_CACHE {
            cache.clear();
        }
        cache.insert(raw_sql.to_string(), stmt.clone());
    }
    Ok(stmt)
}

fn prepare_cached_tx(
    tx: &tokio_postgres::Transaction<'_>,
    rt: &tokio::runtime::Runtime,
    cache: &mut HashMap<String, tokio_postgres::Statement>,
    raw_sql: &str,
) -> std::result::Result<tokio_postgres::Statement, tokio_postgres::Error> {
    if let Some(stmt) = cache.get(raw_sql) {
        return Ok(stmt.clone());
    }
    let pg_sql = rewrite_placeholders_for_pg(raw_sql);
    let stmt = rt.block_on(tx.prepare(&pg_sql))?;
    if raw_sql.len() <= MAX_CACHED_SQL_LEN {
        if cache.len() >= MAX_PG_STMT_CACHE {
            cache.clear();
        }
        cache.insert(raw_sql.to_string(), stmt.clone());
    }
    Ok(stmt)
}

struct PgConnState {
    url: String,
    rt: tokio::runtime::Runtime,
    client: PgClient,
    stmt_cache: HashMap<String, tokio_postgres::Statement>,
}

impl PgConnState {
    fn reconnect(&mut self) -> Result<()> {
        tracing::info!("PostgreSQL connection closed or reset; reconnecting...");
        self.stmt_cache.clear();
        self.client = self.rt.block_on(connect_pg_async(&self.url))?;
        Ok(())
    }

    fn ensure_connected(&mut self) -> Result<()> {
        if self.client.is_closed() {
            self.reconnect()?;
        }
        Ok(())
    }
}

type PgJob = Box<dyn FnOnce(&mut PgConnState) + Send + 'static>;

pub struct PgWorker {
    tx: Mutex<mpsc::Sender<PgJob>>,
    raw_url: String,
    pub masked_url: String,
}

impl PgWorker {
    pub fn connect(url: &str) -> Result<Self> {
        let url_owned = url.trim().to_string();
        let raw_url = url_owned.clone();
        let masked_url = mask_db_url(&url_owned);
        let (init_tx, init_rx) = mpsc::sync_channel::<Result<mpsc::Sender<PgJob>>>(1);

        std::thread::Builder::new()
            .name("shoes-pg-worker".to_string())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = init_tx.send(Err(anyhow!("failed to build PG runtime: {e}")));
                        return;
                    }
                };
                let client = match rt.block_on(connect_pg_async(&url_owned)) {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = init_tx.send(Err(e));
                        return;
                    }
                };
                let (job_tx, job_rx) = mpsc::channel::<PgJob>();
                let _ = init_tx.send(Ok(job_tx));

                let mut state = PgConnState {
                    url: url_owned,
                    rt,
                    client,
                    stmt_cache: HashMap::with_capacity(64),
                };
                while let Ok(job) = job_rx.recv() {
                    job(&mut state);
                }
            })
            .context("failed to spawn PostgreSQL worker thread")?;

        let tx = init_rx
            .recv()
            .context("PostgreSQL worker terminated during initialization")??;
        Ok(Self {
            tx: Mutex::new(tx),
            raw_url,
            masked_url,
        })
    }

    fn run<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut PgConnState) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        let (rtx, rrx) = mpsc::sync_channel(1);
        let job: PgJob = Box::new(move |st| {
            let res = st.ensure_connected().and_then(|_| f(st));
            let _ = rtx.send(res);
        });
        self.tx
            .lock()
            .send(job)
            .map_err(|_| anyhow!("PostgreSQL worker channel closed"))?;
        rrx.recv()
            .map_err(|_| anyhow!("PostgreSQL worker dropped response"))?
    }
}

pub enum SqlTx<'a> {
    Sqlite(rusqlite::Transaction<'a>),
    Postgres {
        tx: tokio_postgres::Transaction<'a>,
        rt: &'a tokio::runtime::Runtime,
        stmt_cache: &'a mut HashMap<String, tokio_postgres::Statement>,
    },
}

impl<'a> SqlTx<'a> {
    pub fn kind(&self) -> DbKind {
        match self {
            SqlTx::Sqlite(_) => DbKind::Sqlite,
            SqlTx::Postgres { .. } => DbKind::Postgres,
        }
    }

    pub fn execute(&mut self, sql: &str, params: &[SqlVal]) -> Result<usize> {
        match self {
            SqlTx::Sqlite(tx) => {
                let vals: Vec<rusqlite::types::Value> =
                    params.iter().map(SqlVal::to_rusqlite).collect();
                let mut stmt = tx.prepare_cached(sql)?;
                Ok(stmt.execute(rusqlite::params_from_iter(vals))?)
            }
            SqlTx::Postgres { tx, rt, stmt_cache } => {
                let stmt = prepare_cached_tx(tx, rt, stmt_cache, sql)?;
                let pg_params: Vec<&(dyn ToSql + Sync)> =
                    params.iter().map(SqlVal::as_pg_param).collect();
                let n = rt.block_on(tx.execute(&stmt, &pg_params))?;
                Ok(n as usize)
            }
        }
    }

    pub fn execute_batch(&mut self, sql: &str) -> Result<()> {
        match self {
            SqlTx::Sqlite(tx) => Ok(tx.execute_batch(sql)?),
            SqlTx::Postgres { tx, rt, stmt_cache } => {
                rt.block_on(tx.batch_execute(sql))?;
                stmt_cache.clear();
                Ok(())
            }
        }
    }

    pub fn query_all(&mut self, sql: &str, params: &[SqlVal]) -> Result<Vec<SqlRow>> {
        match self {
            SqlTx::Sqlite(tx) => {
                let vals: Vec<rusqlite::types::Value> =
                    params.iter().map(SqlVal::to_rusqlite).collect();
                let mut stmt = tx.prepare_cached(sql)?;
                let col_count = stmt.column_count();
                let mut rows = stmt.query(rusqlite::params_from_iter(vals))?;
                let mut out = Vec::new();
                while let Some(r) = rows.next()? {
                    out.push(SqlRow::from_rusqlite(r, col_count)?);
                }
                Ok(out)
            }
            SqlTx::Postgres { tx, rt, stmt_cache } => {
                let stmt = prepare_cached_tx(tx, rt, stmt_cache, sql)?;
                let pg_params: Vec<&(dyn ToSql + Sync)> =
                    params.iter().map(SqlVal::as_pg_param).collect();
                let rows = rt.block_on(tx.query(&stmt, &pg_params))?;
                rows.iter().map(SqlRow::from_postgres).collect()
            }
        }
    }

    pub fn query_opt(&mut self, sql: &str, params: &[SqlVal]) -> Result<Option<SqlRow>> {
        Ok(self.query_all(sql, params)?.into_iter().next())
    }

    pub fn query_one(&mut self, sql: &str, params: &[SqlVal]) -> Result<SqlRow> {
        self.query_opt(sql, params)?
            .ok_or_else(|| anyhow!("expected 1 row from query, got 0"))
    }

    /// Streams rows of `table` in batches using a server-side PostgreSQL cursor within this
    /// already-open transaction (e.g. while holding table locks during atomic pre-restore backup).
    pub fn stream_pg_table_batches(
        &mut self,
        table: &'static str,
        cols: &'static [&'static str],
        mut on_batch: impl FnMut(&[Vec<SqlVal>]) -> Result<()>,
    ) -> Result<()> {
        let SqlTx::Postgres { tx, rt, .. } = self else {
            bail!("stream_pg_table_batches called on non-PostgreSQL transaction");
        };
        let cols_sql = cols.join(", ");
        let fetch_size = (800 / cols.len()).clamp(1, 100);
        rt.block_on(tx.execute(
            &format!(
                "DECLARE shoes_prerestore_cur NO SCROLL CURSOR FOR SELECT {cols_sql} FROM {table}"
            ),
            &[],
        ))?;
        let fetch_sql = format!("FETCH {fetch_size} FROM shoes_prerestore_cur");
        let stream_res: Result<()> = (|| {
            loop {
                let pg_rows = rt.block_on(tx.query(&fetch_sql, &[]))?;
                if pg_rows.is_empty() {
                    break;
                }
                let mut batch = Vec::with_capacity(pg_rows.len());
                for r in &pg_rows {
                    batch.push(SqlRow::from_postgres(r)?.into_values());
                }
                on_batch(&batch)?;
            }
            Ok(())
        })();
        let close_res = rt.block_on(tx.execute("CLOSE shoes_prerestore_cur", &[]));
        stream_res?;
        close_res?;
        Ok(())
    }
}

pub enum SqlBackend {
    Sqlite {
        conn: Mutex<Connection>,
        path_display: String,
    },
    Postgres(PgWorker),
}

impl SqlBackend {
    pub fn open_sqlite(db_path: &Path) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(db_path)
            .with_context(|| format!("failed to open sqlite db at {}", db_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600));
        }
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        Ok(Self::Sqlite {
            conn: Mutex::new(conn),
            path_display: db_path.to_string_lossy().replace('\\', "/"),
        })
    }

    /// Opens an existing SQLite database without changing journal_mode or creating new files.
    pub fn open_sqlite_existing(db_path: &Path) -> Result<Self> {
        if !db_path.is_file() {
            bail!("SQLite database {} does not exist yet", db_path.display());
        }
        let conn = Connection::open(db_path)
            .with_context(|| format!("failed to open sqlite db at {}", db_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600));
        }
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        Ok(Self::Sqlite {
            conn: Mutex::new(conn),
            path_display: db_path.to_string_lossy().replace('\\', "/"),
        })
    }

    pub fn open_postgres(url: &str) -> Result<Self> {
        Ok(Self::Postgres(PgWorker::connect(url)?))
    }

    pub fn kind(&self) -> DbKind {
        match self {
            SqlBackend::Sqlite { .. } => DbKind::Sqlite,
            SqlBackend::Postgres(_) => DbKind::Postgres,
        }
    }

    pub fn display_target(&self) -> String {
        match self {
            SqlBackend::Sqlite { path_display, .. } => path_display.clone(),
            SqlBackend::Postgres(w) => w.masked_url.clone(),
        }
    }

    /// Executes a write statement. Never auto-retries after sending to PostgreSQL so a
    /// committed write whose acknowledgement was lost on a broken socket cannot be duplicated.
    pub fn execute(&self, sql: &str, params: &[SqlVal]) -> Result<usize> {
        match self {
            SqlBackend::Sqlite { conn, .. } => {
                let guard = conn.lock();
                let vals: Vec<rusqlite::types::Value> =
                    params.iter().map(SqlVal::to_rusqlite).collect();
                let mut stmt = guard.prepare_cached(sql)?;
                Ok(stmt.execute(rusqlite::params_from_iter(vals))?)
            }
            SqlBackend::Postgres(worker) => {
                let raw_sql = sql.to_string();
                let owned_params = params.to_vec();
                worker.run(move |st| {
                    let refs: Vec<&(dyn ToSql + Sync)> =
                        owned_params.iter().map(SqlVal::as_pg_param).collect();
                    let stmt = prepare_cached_client(
                        &st.client,
                        &st.rt,
                        &mut st.stmt_cache,
                        &raw_sql,
                    )?;
                    let n = st.rt.block_on(st.client.execute(&stmt, &refs))?;
                    Ok(n as usize)
                })
            }
        }
    }

    /// Executes a data-modifying statement that returns a row (e.g. `INSERT ... RETURNING id`).
    /// Never auto-retries after sending so committed writes can never be duplicated.
    pub fn mutate_query_one(&self, sql: &str, params: &[SqlVal]) -> Result<SqlRow> {
        match self {
            SqlBackend::Sqlite { conn, .. } => {
                let guard = conn.lock();
                let vals: Vec<rusqlite::types::Value> =
                    params.iter().map(SqlVal::to_rusqlite).collect();
                let mut stmt = guard.prepare_cached(sql)?;
                let col_count = stmt.column_count();
                let mut rows = stmt.query(rusqlite::params_from_iter(vals))?;
                let first = rows
                    .next()?
                    .map(|r| SqlRow::from_rusqlite(r, col_count))
                    .transpose()?;
                first.ok_or_else(|| anyhow!("expected 1 row from mutating query, got 0"))
            }
            SqlBackend::Postgres(worker) => {
                let raw_sql = sql.to_string();
                let owned_params = params.to_vec();
                worker.run(move |st| {
                    let refs: Vec<&(dyn ToSql + Sync)> =
                        owned_params.iter().map(SqlVal::as_pg_param).collect();
                    let stmt = prepare_cached_client(
                        &st.client,
                        &st.rt,
                        &mut st.stmt_cache,
                        &raw_sql,
                    )?;
                    let rows = st.rt.block_on(st.client.query(&stmt, &refs))?;
                    rows.first()
                        .map(SqlRow::from_postgres)
                        .transpose()?
                        .ok_or_else(|| anyhow!("expected 1 row from mutating query, got 0"))
                })
            }
        }
    }

    #[cfg(test)]
    pub fn execute_batch(&self, sql: &str) -> Result<()> {
        match self {
            SqlBackend::Sqlite { conn, .. } => Ok(conn.lock().execute_batch(sql)?),
            SqlBackend::Postgres(worker) => {
                let owned = sql.to_string();
                worker.run(move |st| {
                    st.rt.block_on(st.client.batch_execute(&owned))?;
                    st.stmt_cache.clear();
                    Ok(())
                })
            }
        }
    }

    pub fn query_all(&self, sql: &str, params: &[SqlVal]) -> Result<Vec<SqlRow>> {
        match self {
            SqlBackend::Sqlite { conn, .. } => {
                let guard = conn.lock();
                let vals: Vec<rusqlite::types::Value> =
                    params.iter().map(SqlVal::to_rusqlite).collect();
                let mut stmt = guard.prepare_cached(sql)?;
                let col_count = stmt.column_count();
                let mut rows = stmt.query(rusqlite::params_from_iter(vals))?;
                let mut out = Vec::new();
                while let Some(r) = rows.next()? {
                    out.push(SqlRow::from_rusqlite(r, col_count)?);
                }
                Ok(out)
            }
            SqlBackend::Postgres(worker) => {
                let raw_sql = sql.to_string();
                let owned_params = params.to_vec();
                let retryable = is_strictly_readonly_select(&raw_sql);
                worker.run(move |st| {
                    let refs: Vec<&(dyn ToSql + Sync)> =
                        owned_params.iter().map(SqlVal::as_pg_param).collect();
                    let max_attempts = if retryable { 2 } else { 1 };
                    for attempt in 0..max_attempts {
                        let res = prepare_cached_client(
                            &st.client,
                            &st.rt,
                            &mut st.stmt_cache,
                            &raw_sql,
                        )
                        .and_then(|stmt| st.rt.block_on(st.client.query(&stmt, &refs)));
                        match res {
                            Ok(rows) => return rows.iter().map(SqlRow::from_postgres).collect(),
                            Err(e)
                                if retryable
                                    && attempt == 0
                                    && is_pg_conn_broken(&e, &st.client) =>
                            {
                                st.reconnect()?;
                            }
                            Err(e) => return Err(e.into()),
                        }
                    }
                    unreachable!()
                })
            }
        }
    }

    pub fn query_opt(&self, sql: &str, params: &[SqlVal]) -> Result<Option<SqlRow>> {
        Ok(self.query_all(sql, params)?.into_iter().next())
    }

    pub fn query_one(&self, sql: &str, params: &[SqlVal]) -> Result<SqlRow> {
        self.query_opt(sql, params)?
            .ok_or_else(|| anyhow!("expected 1 row from query, got 0"))
    }

    pub fn transaction<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut SqlTx<'_>) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        self.run_tx(false, f)
    }

    /// Opens a consistent snapshot read-only transaction:
    /// SQLite `DEFERRED` (no write lock); PostgreSQL `REPEATABLE READ READ ONLY`
    /// so multi-table reads always share a single MVCC snapshot.
    pub fn read_transaction<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut SqlTx<'_>) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        self.run_tx(true, f)
    }

    /// Streams a point-in-time consistent snapshot of PostgreSQL tables over a **dedicated**
    /// short-lived connection (`REPEATABLE READ READ ONLY` + server-side cursor `FETCH`),
    /// so large backups never block normal panel requests on the main worker connection and
    /// never buffer the entire database in memory.
    pub fn stream_postgres_snapshot(
        &self,
        tables: &[(&'static str, &'static [&'static str])],
        mut on_batch: impl FnMut(&'static str, &'static [&'static str], &[Vec<SqlVal>]) -> Result<()>,
    ) -> Result<()> {
        let SqlBackend::Postgres(worker) = self else {
            bail!("stream_postgres_snapshot called on non-PostgreSQL backend");
        };
        let url = worker.raw_url.clone();
        // Run on a dedicated short-lived thread with its own Tokio current_thread runtime
        // so it works safely whether invoked from inside an async Axum handler or sync CLI.
        let (done_tx, done_rx) = mpsc::sync_channel::<Result<()>>(1);
        let (batch_tx, batch_rx) =
            mpsc::sync_channel::<(&'static str, &'static [&'static str], Vec<Vec<SqlVal>>)>(4);
        let tables_owned: Vec<(&'static str, &'static [&'static str])> = tables.to_vec();

        std::thread::Builder::new()
            .name("shoes-pg-backup".to_string())
            .spawn(move || {
                let res: Result<()> = (|| {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .context("failed to build PG backup runtime")?;
                    let mut client = rt.block_on(connect_pg_async(&url))?;
                    let tx = rt.block_on(
                        client
                            .build_transaction()
                            .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
                            .read_only(true)
                            .start(),
                    )?;
                    for (table, cols) in tables_owned {
                        let cols_sql = cols.join(", ");
                        let fetch_size = (800 / cols.len()).clamp(1, 100);
                        rt.block_on(tx.execute(
                            &format!(
                                "DECLARE shoes_bak_cur NO SCROLL CURSOR FOR SELECT {cols_sql} FROM {table}"
                            ),
                            &[],
                        ))?;
                        let fetch_sql = format!("FETCH {fetch_size} FROM shoes_bak_cur");
                        loop {
                            let pg_rows = rt.block_on(tx.query(&fetch_sql, &[]))?;
                            if pg_rows.is_empty() {
                                break;
                            }
                            let mut batch = Vec::with_capacity(pg_rows.len());
                            for r in &pg_rows {
                                batch.push(SqlRow::from_postgres(r)?.into_values());
                            }
                            if batch_tx.send((table, cols, batch)).is_err() {
                                let _ = rt.block_on(tx.rollback());
                                return Ok(());
                            }
                        }
                        rt.block_on(tx.execute("CLOSE shoes_bak_cur", &[]))?;
                    }
                    rt.block_on(tx.commit())?;
                    Ok(())
                })();
                drop(batch_tx);
                let _ = done_tx.send(res);
            })
            .context("failed to spawn PostgreSQL backup reader thread")?;

        let mut consumer_err: Option<anyhow::Error> = None;
        for (table, cols, batch) in batch_rx {
            if let Err(e) = on_batch(table, cols, &batch) {
                consumer_err = Some(e);
                break;
            }
        }
        let producer_res = done_rx
            .recv()
            .map_err(|_| anyhow!("PostgreSQL backup reader thread terminated unexpectedly"))?;
        if let Some(e) = consumer_err {
            return Err(e);
        }
        producer_res
    }

    fn run_tx<R: Send + 'static>(
        &self,
        read_only: bool,
        f: impl FnOnce(&mut SqlTx<'_>) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        match self {
            SqlBackend::Sqlite { conn, .. } => {
                let mut guard = conn.lock();
                let behavior = if read_only {
                    TransactionBehavior::Deferred
                } else {
                    TransactionBehavior::Immediate
                };
                let tx = guard.transaction_with_behavior(behavior)?;
                let mut wrapped = SqlTx::Sqlite(tx);
                let res = f(&mut wrapped)?;
                if let SqlTx::Sqlite(tx) = wrapped {
                    tx.commit()?;
                }
                Ok(res)
            }
            SqlBackend::Postgres(worker) => worker.run(move |st| {
                fn start_pg_tx<'c>(
                    client: &'c mut PgClient,
                    rt: &tokio::runtime::Runtime,
                    read_only: bool,
                ) -> std::result::Result<tokio_postgres::Transaction<'c>, tokio_postgres::Error> {
                    let mut b = client.build_transaction().read_only(read_only);
                    if read_only {
                        b = b.isolation_level(tokio_postgres::IsolationLevel::RepeatableRead);
                    }
                    rt.block_on(b.start())
                }
                // Retry BEGIN once if an idle TCP connection was dropped before any statement ran.
                let first_err = match start_pg_tx(&mut st.client, &st.rt, read_only) {
                    Ok(tx) => {
                        let mut wrapped = SqlTx::Postgres {
                            tx,
                            rt: &st.rt,
                            stmt_cache: &mut st.stmt_cache,
                        };
                        let res = f(&mut wrapped);
                        if let SqlTx::Postgres { tx, rt, .. } = wrapped {
                            return match res {
                                Ok(val) => {
                                    rt.block_on(tx.commit())?;
                                    Ok(val)
                                }
                                Err(err) => {
                                    let _ = rt.block_on(tx.rollback());
                                    Err(err)
                                }
                            };
                        }
                        return res;
                    }
                    Err(e) => e,
                };
                if !is_pg_conn_broken(&first_err, &st.client) {
                    return Err(first_err.into());
                }
                st.reconnect()?;
                let tx = start_pg_tx(&mut st.client, &st.rt, read_only)?;
                let mut wrapped = SqlTx::Postgres {
                    tx,
                    rt: &st.rt,
                    stmt_cache: &mut st.stmt_cache,
                };
                let res = f(&mut wrapped);
                if let SqlTx::Postgres { tx, rt, .. } = wrapped {
                    return match res {
                        Ok(val) => {
                            rt.block_on(tx.commit())?;
                            Ok(val)
                        }
                        Err(err) => {
                            let _ = rt.block_on(tx.rollback());
                            Err(err)
                        }
                    };
                }
                res
            }),
        }
    }

    #[cfg(test)]
    pub fn pg_stmt_cache_len(&self) -> usize {
        match self {
            SqlBackend::Sqlite { .. } => 0,
            SqlBackend::Postgres(worker) => worker.run(|st| Ok(st.stmt_cache.len())).unwrap_or(0),
        }
    }

    /// Direct mutable access to the underlying SQLite connection (returns `None` on PostgreSQL).
    pub fn with_sqlite_conn<R>(&self, f: impl FnOnce(&mut Connection) -> Result<R>) -> Option<Result<R>> {
        match self {
            SqlBackend::Sqlite { conn, .. } => Some(f(&mut conn.lock())),
            SqlBackend::Postgres(_) => None,
        }
    }

    pub fn into_sqlite_conn(self) -> Option<Connection> {
        match self {
            SqlBackend::Sqlite { conn, .. } => Some(conn.into_inner()),
            SqlBackend::Postgres(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_rewriter_skips_literals_and_masks_urls() {
        assert_eq!(
            rewrite_placeholders_for_pg(
                "SELECT '?1', \"col?2\" FROM t WHERE a = ?1 AND b = ?12 AND c = 'it''s ?3'"
            ),
            "SELECT '?1', \"col?2\" FROM t WHERE a = $1 AND b = $12 AND c = 'it''s ?3'"
        );
        // UTF-8 multi-byte chars inside single/double quotes and SQL comments must stay intact
        assert_eq!(
            rewrite_placeholders_for_pg(
                "SELECT '🇭🇰 香港节点 ?1', \"中文列名?2\" -- ?3 注释\nFROM t /* 块注释 ?4 */ WHERE x = ?1"
            ),
            "SELECT '🇭🇰 香港节点 ?1', \"中文列名?2\" -- ?3 注释\nFROM t /* 块注释 ?4 */ WHERE x = $1"
        );
        assert_eq!(
            mask_db_url("postgres://postgres:123@127.0.0.1:5432/shoesui"),
            "postgres://127.0.0.1:5432/shoesui"
        );
        assert_eq!(
            mask_db_url("postgres://postgres@127.0.0.1:5432/shoesui?password=secret123&sslmode=require"),
            "postgres://127.0.0.1:5432/shoesui"
        );
        assert_eq!(
            mask_db_url("host=127.0.0.1 port=5432 user=postgres password='my secret pass' dbname=shoesui"),
            "postgres://127.0.0.1:5432/shoesui"
        );
        assert!(!mask_db_url("postgres://u:secret@127.0.0.1/db?password=leak").contains("secret"));
        assert!(!mask_db_url("postgres://u:secret@127.0.0.1/db?password=leak").contains("leak"));
        assert_eq!(mask_db_url("not a valid pg dsn password=secret"), "postgres://<redacted>");
        assert!(pg_urls_same_target(
            "postgres://postgres:123@127.0.0.1:5432/shoesui?sslmode=disable",
            "host=127.0.0.1 port=5432 dbname=shoesui user=other password=abc"
        ));
        assert!(!pg_urls_same_target(
            "postgres://postgres:123@127.0.0.1:5432/shoesui",
            "postgres://postgres:123@127.0.0.1:5432/otherdb"
        ));
        assert!(DbConfig {
            driver: "postgress".into(),
            url: "postgres://postgres:123@127.0.0.1:5432/shoesui".into()
        }
        .kind()
        .is_err());
        assert!(is_strictly_readonly_select("SELECT * FROM settings WHERE key = 'delete'"));
        assert!(is_strictly_readonly_select("WITH counts AS (SELECT id FROM inbounds) SELECT * FROM counts"));
        assert!(!is_strictly_readonly_select("INSERT INTO routing_rules (priority) VALUES (?1) RETURNING id"));
        assert!(!is_strictly_readonly_select("UPDATE inbounds SET enable = 0 RETURNING tag"));
        assert!(!is_strictly_readonly_select("DELETE FROM inbounds WHERE id = ?1 RETURNING *"));
        assert!(!is_strictly_readonly_select("WITH d AS (DELETE FROM inbounds RETURNING id) SELECT * FROM d"));
        assert!(pg_url_has_param("postgres://u:p@h/db?keepalives_idle=120", "keepalives_idle"));
        assert!(pg_url_has_param("host=127.0.0.1 keepalives_idle=90", "keepalives_idle"));
        assert!(!pg_url_has_param("postgres://u:p@h/db?sslmode=require", "keepalives_idle"));
    }
}
