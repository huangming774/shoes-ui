use anyhow::{anyhow, Context, Result};
use chrono::{Datelike, NaiveDate, Utc};
use rusqlite::Connection;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::crypto_util::{
    generate_random_alnum, generate_uuid, hash_password, verify_password, verify_password_dummy,
};
use crate::models::{
    CertificateRecord, ClientRecord, ClusterLocalConfig, ClusterNodeRecord, CoreGlobalSettings,
    DnsGroupRecord, Inbound, InboundTotals, OutboundGroupRecord, PanelSettings, RoutingRuleRecord,
    RuleSourceGroupRecord, RuleSourceItem, StreamSettings, SubscriptionRecord,
    SubscriptionTemplateConfig, TelegramBotConfig,
};
use crate::sql_backend::{DbConfig, DbKind, SqlBackend, SqlRow, SqlTx, SqlVal};
use crate::sql_params;
use crate::totp::{
    build_otpauth_uri, consume_recovery_code, generate_recovery_codes, generate_totp_secret,
    validate_totp_secret_nonempty, verify_totp_code_with_window, TotpVerifyOutcome,
};

pub struct Database {
    pub(crate) backend: SqlBackend,
    pub data_dir: PathBuf,
}

const BATCH_ID_CHUNK: usize = 200;
const CURRENT_SCHEMA_VERSION: &str = "2";
const ALL_TABLES_LOCK_SQL: &str = "LOCK TABLE users, core_minutes, core_events, daily_traffic, settings, inbounds, clients, certificates, outbound_groups, routing_rules, dns_groups, rule_source_groups, subscriptions, cluster_nodes IN EXCLUSIVE MODE";

#[derive(Debug, Clone, Default)]
pub struct QuotaEnforcementOutcome {
    pub disabled_tags: Vec<String>,
    pub reenabled_tags: Vec<String>,
}

const MAX_BACKUP_ASSET_BYTES: u64 = 512 * 1024;
const MAX_BACKUP_ASSETS_TOTAL_BYTES: u64 = 10 * 1024 * 1024;
const BACKUP_ASSET_DIRS: &[&str] = &["certs", "acme", "acme-ip"];

fn collect_cert_assets(data_dir: &Path) -> Vec<(String, Vec<u8>)> {
    fn walk(
        base: &Path,
        dir: &Path,
        out: &mut Vec<(String, Vec<u8>)>,
        total_bytes: &mut u64,
    ) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                walk(base, &path, out, total_bytes);
            } else if meta.is_file() {
                let len = meta.len();
                if len == 0
                    || len > MAX_BACKUP_ASSET_BYTES
                    || total_bytes.saturating_add(len) > MAX_BACKUP_ASSETS_TOTAL_BYTES
                {
                    continue;
                }
                if let (Ok(rel), Ok(bytes)) = (path.strip_prefix(base), std::fs::read(&path)) {
                    let rel_str = rel.to_string_lossy().replace('\\', "/");
                    *total_bytes = total_bytes.saturating_add(bytes.len() as u64);
                    out.push((rel_str, bytes));
                }
            }
        }
    }

    let mut out = Vec::new();
    let mut total_bytes = 0u64;
    for sub in BACKUP_ASSET_DIRS {
        let dir = data_dir.join(sub);
        if dir.is_dir() {
            walk(data_dir, &dir, &mut out, &mut total_bytes);
        }
    }
    out
}

fn embed_cert_assets_into_sqlite(sqlite_path: &Path, data_dir: &Path) -> Result<()> {
    let assets = collect_cert_assets(data_dir);
    if assets.is_empty() {
        return Ok(());
    }
    let mut conn = Connection::open(sqlite_path)?;
    let tx = conn.transaction()?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS backup_cert_assets (
            rel_path TEXT PRIMARY KEY,
            content BLOB NOT NULL
        );
        DELETE FROM backup_cert_assets;",
    )?;
    {
        let mut stmt = tx.prepare(
            "INSERT OR REPLACE INTO backup_cert_assets (rel_path, content) VALUES (?1, ?2)",
        )?;
        for (rel_path, content) in assets {
            stmt.execute(rusqlite::params![rel_path, content])?;
        }
    }
    tx.commit()?;
    conn.execute_batch("PRAGMA journal_mode = DELETE;")?;
    Ok(())
}

fn is_safe_asset_rel_path(rel_path: &str) -> bool {
    if rel_path.is_empty() || rel_path.contains('\\') || rel_path.starts_with('/') {
        return false;
    }
    let Some(first) = rel_path.split('/').next() else {
        return false;
    };
    if !BACKUP_ASSET_DIRS.contains(&first) {
        return false;
    }
    rel_path
        .split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != ".." && !seg.contains(':'))
}

fn restore_cert_assets_from_sqlite(src_conn: &Connection, data_dir: &Path) -> Result<usize> {
    let table_exists: i64 = src_conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='backup_cert_assets'",
        [],
        |r| r.get(0),
    )?;
    if table_exists == 0 {
        return Ok(0);
    }
    let mut stmt =
        src_conn.prepare("SELECT rel_path, content FROM backup_cert_assets")?;
    let mut rows = stmt.query([])?;
    let mut restored = 0usize;
    let mut total_bytes = 0u64;
    while let Some(row) = rows.next()? {
        let rel_path: String = row.get(0)?;
        let content: Vec<u8> = row.get(1)?;
        if !is_safe_asset_rel_path(&rel_path) {
            continue;
        }
        let len = content.len() as u64;
        if len > MAX_BACKUP_ASSET_BYTES
            || total_bytes.saturating_add(len) > MAX_BACKUP_ASSETS_TOTAL_BYTES
        {
            continue;
        }
        total_bytes = total_bytes.saturating_add(len);
        let dest = data_dir.join(&rel_path);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&dest, &content)?;
        crate::acme_util::set_private_file_permissions(&dest);
        restored += 1;
    }
    Ok(restored)
}

#[derive(Debug, Clone, Default)]
pub struct SubUsageSummary {
    pub matched_nodes: usize,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub total_quota_bytes: u64,
    pub min_expiry_ms: i64,
}

#[derive(Debug, Clone)]
pub struct ClientUsageSummary {
    pub client_name: String,
    pub active: bool,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub quota_bytes: u64,
    pub expiry_ms: i64,
}

const HAS_PORT_RANGE_SQLITE: &str = "CASE WHEN json_valid(protocol_settings)
    THEN coalesce(json_extract(protocol_settings, '$.port_range'), '') <> '' ELSE 0 END";

const HAS_PORT_RANGE_PG: &str = "CASE WHEN LEFT(LTRIM(protocol_settings), 1) = '{'
    THEN COALESCE(protocol_settings::jsonb ->> 'port_range', '') <> '' ELSE FALSE END";

fn build_settings_batch_sql(pair_count: usize, update_on_conflict: bool) -> String {
    let mut values = Vec::with_capacity(pair_count);
    for i in 0..pair_count {
        values.push(format!("(?{}, ?{})", i * 2 + 1, i * 2 + 2));
    }
    let conflict = if update_on_conflict {
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value"
    } else {
        "ON CONFLICT(key) DO NOTHING"
    };
    format!(
        "INSERT INTO settings (key, value) VALUES {} {}",
        values.join(", "),
        conflict
    )
}

fn build_in_placeholders(start_idx: usize, count: usize) -> String {
    (start_idx..start_idx + count)
        .map(|i| format!("?{i}"))
        .collect::<Vec<_>>()
        .join(", ")
}

const SERIAL_TABLES: &[&str] = &[
    "users",
    "inbounds",
    "clients",
    "certificates",
    "outbound_groups",
    "routing_rules",
    "dns_groups",
    "rule_source_groups",
    "subscriptions",
    "cluster_nodes",
];

/// Canonical table & column list in foreign-key parent-before-child order,
/// used for cross-engine `.db` backup, restore, and SQLite <-> PostgreSQL migration.
const ALL_TABLES_COLUMNS: &[(&str, &[&str])] = &[
    ("users", &["id", "username", "password_hash", "updated_at"]),
    ("core_minutes", &["time", "metrics"]),
    ("core_events", &["time", "kind"]),
    ("daily_traffic", &["day", "up_bytes", "down_bytes"]),
    ("settings", &["key", "value"]),
    (
        "inbounds",
        &[
            "id",
            "tag",
            "remark",
            "enable",
            "listen",
            "port",
            "protocol",
            "protocol_settings",
            "stream_settings",
            "up_bytes",
            "down_bytes",
            "total_quota_bytes",
            "expiry_time",
            "auto_reset_day",
            "last_reset_month",
            "created_at",
            "updated_at",
        ],
    ),
    (
        "clients",
        &[
            "id",
            "inbound_id",
            "name",
            "enable",
            "uuid",
            "password",
            "username",
            "flow",
            "sub_id",
            "up_bytes",
            "down_bytes",
            "total_quota_bytes",
            "expiry_time",
            "comment",
            "created_at",
            "wg_private_key",
            "wg_public_key",
            "wg_preshared_key",
            "wg_allowed_ips",
            "wg_keepalive",
        ],
    ),
    (
        "certificates",
        &[
            "id",
            "name",
            "cert_type",
            "cert_file",
            "key_file",
            "domains_json",
            "email",
            "directory_url",
            "terms_of_service",
            "challenge_type",
            "http01_listen",
            "remark",
            "created_at",
        ],
    ),
    (
        "outbound_groups",
        &[
            "id",
            "name",
            "enable",
            "group_type",
            "default_member",
            "test_url",
            "interval_secs",
            "timeout_ms",
            "tolerance_ms",
            "members_json",
            "raw_chains_yaml",
            "remark",
        ],
    ),
    (
        "routing_rules",
        &[
            "id",
            "priority",
            "enable",
            "remark",
            "match_type",
            "match_value",
            "action",
            "outbound",
            "no_resolve",
            "override_address",
        ],
    ),
    (
        "dns_groups",
        &[
            "id",
            "name",
            "enable",
            "servers_json",
            "hosts_json",
            "remark",
            "created_at",
        ],
    ),
    (
        "rule_source_groups",
        &[
            "id",
            "name",
            "enable",
            "items_json",
            "remark",
            "created_at",
        ],
    ),
    (
        "subscriptions",
        &[
            "id",
            "sub_id",
            "token",
            "name",
            "enable",
            "template",
            "include_cluster",
            "created_at",
        ],
    ),
    (
        "cluster_nodes",
        &[
            "id",
            "name",
            "region",
            "region_flag",
            "api_url",
            "api_token",
            "share_host_override",
            "allow_insecure",
            "enable",
            "include_in_sub",
            "node_prefix",
            "remark",
            "sort_order",
            "created_at",
            "updated_at",
        ],
    ),
];

#[derive(Clone, Copy)]
pub enum ConfigTable {
    Inbounds,
    OutboundGroups,
    RoutingRules,
    DnsGroups,
    RuleSourceGroups,
}

struct DeletedRows {
    table: &'static str,
    rows: Vec<Vec<SqlVal>>,
}

pub struct ConfigDeletion {
    tables: Vec<DeletedRows>,
    pub affected: usize,
}

impl Database {
    fn ensure_data_dirs(data_dir: &Path) -> Result<()> {
        std::fs::create_dir_all(data_dir)?;
        std::fs::create_dir_all(data_dir.join("certs"))?;
        std::fs::create_dir_all(data_dir.join("acme"))?;
        Ok(())
    }

    pub fn open(db_path: &Path, data_dir: &Path) -> Result<Self> {
        Self::ensure_data_dirs(data_dir)?;
        let backend = SqlBackend::open_sqlite(db_path)?;
        let db = Self {
            backend,
            data_dir: data_dir.to_path_buf(),
        };
        db.init_schema()?;
        Ok(db)
    }

    pub fn open_postgres(url: &str, data_dir: &Path) -> Result<Self> {
        Self::ensure_data_dirs(data_dir)?;
        let backend = SqlBackend::open_postgres(url)?;
        let db = Self {
            backend,
            data_dir: data_dir.to_path_buf(),
        };
        db.init_schema()?;
        Ok(db)
    }

    pub fn open_with_config(data_dir: &Path, cfg: &DbConfig) -> Result<Self> {
        match cfg.kind()? {
            DbKind::Postgres => Self::open_postgres(&cfg.url, data_dir),
            DbKind::Sqlite => Self::open(&data_dir.join("panel.db"), data_dir),
        }
    }

    /// Opens the configured database backend WITHOUT running DDL or schema migrations.
    /// Used by read-only CLI commands (`db status`, `backup`) so they never acquire
    /// `ACCESS EXCLUSIVE` locks behind active readers on PostgreSQL or mutate SQLite files.
    pub fn open_readonly_with_config(data_dir: &Path, cfg: &DbConfig) -> Result<Self> {
        match cfg.kind()? {
            DbKind::Postgres => {
                let backend = SqlBackend::open_postgres(&cfg.url)?;
                Ok(Self {
                    backend,
                    data_dir: data_dir.to_path_buf(),
                })
            }
            DbKind::Sqlite => {
                let backend = SqlBackend::open_sqlite_existing(&data_dir.join("panel.db"))?;
                Ok(Self {
                    backend,
                    data_dir: data_dir.to_path_buf(),
                })
            }
        }
    }

    /// Probes a PostgreSQL database read-only (zero DDL / zero writes) to check whether it
    /// already contains an initialized shoes-panel `users` table with at least one admin account.
    pub fn has_existing_panel_data_postgres(url: &str) -> Result<bool> {
        let backend = SqlBackend::open_postgres(url)?;
        let table_exists = backend
            .query_one(
                "SELECT CASE WHEN to_regclass('users') IS NULL THEN 0 ELSE 1 END",
                sql_params![],
            )?
            .get_i64(0)?;
        if table_exists == 0 {
            return Ok(false);
        }
        let user_count = backend
            .query_one("SELECT COUNT(*) FROM users", sql_params![])?
            .get_i64(0)?;
        Ok(user_count > 0)
    }

    pub fn kind(&self) -> DbKind {
        self.backend.kind()
    }

    pub fn display_target(&self) -> String {
        self.backend.display_target()
    }

    /// Monotonically advances a PostgreSQL BIGSERIAL sequence after an incremental explicit-ID
    /// restore (`restore_inbound`, `restore_certificate`, `undo_config_deletion`).
    /// Using `GREATEST(MAX(id), nextval(seq))` guarantees the sequence is NEVER wound backward
    /// behind an uncommitted concurrent transaction's allocated ID.
    fn sync_pg_sequence_monotonic(tx: &mut SqlTx<'_>, table: &str) -> Result<()> {
        if tx.kind() != DbKind::Postgres || !SERIAL_TABLES.contains(&table) {
            return Ok(());
        }
        let sql = format!(
            "SELECT setval(
                 pg_get_serial_sequence('{table}', 'id'),
                 GREATEST(
                     COALESCE((SELECT MAX(id) FROM {table}), 1),
                     nextval(pg_get_serial_sequence('{table}', 'id'))
                 ),
                 true
             )"
        );
        let _ = tx.query_one(&sql, sql_params![])?;
        Ok(())
    }

    /// Resets a PostgreSQL BIGSERIAL sequence to exact table state after a full database restore.
    fn reset_pg_sequence_full(tx: &mut SqlTx<'_>, table: &str) -> Result<()> {
        if tx.kind() != DbKind::Postgres || !SERIAL_TABLES.contains(&table) {
            return Ok(());
        }
        let sql = format!(
            "SELECT setval(
                 pg_get_serial_sequence('{table}', 'id'),
                 COALESCE((SELECT MAX(id) FROM {table}), 1),
                 (SELECT COUNT(*) > 0 FROM {table})
             )"
        );
        let _ = tx.query_one(&sql, sql_params![])?;
        Ok(())
    }

    fn seed_missing_defaults_tx(
        tx: &mut SqlTx<'_>,
        port: &str,
        bin: &str,
        config: &str,
        secret: &str,
        instance_id: &str,
    ) -> Result<()> {
        // Seed default admin user (`admin` / `admin`) if users table is empty
        let user_count = tx
            .query_one("SELECT COUNT(*) FROM users", sql_params![])?
            .get_i64(0)?;
        if user_count == 0 {
            let hash = hash_password("admin")?;
            let now = Utc::now().timestamp_millis();
            tx.execute(
                "INSERT INTO users (username, password_hash, updated_at) VALUES (?1, ?2, ?3)",
                sql_params!["admin", hash, now],
            )?;
        }

        // Seed default subscription (`default`) if subscriptions table is empty
        let sub_count = tx
            .query_one("SELECT COUNT(*) FROM subscriptions", sql_params![])?
            .get_i64(0)?;
        if sub_count == 0 {
            let now = Utc::now().timestamp_millis();
            tx.execute(
                "INSERT INTO subscriptions (sub_id, token, name, enable, created_at) VALUES (?1, ?2, ?3, 1, ?4)",
                sql_params!["default", generate_random_alnum(22), "默认订阅 / Default", now],
            )?;
        }

        // Seed missing keys in a single multi-row statement on first startup or older DB open.
        let defaults = [
            ("panel_listen", "0.0.0.0"),
            ("panel_port", port),
            ("panel_base_path", "/"),
            ("panel_cert_file", ""),
            ("panel_key_file", ""),
            ("public_host", ""),
            ("sub_public_url", ""),
            ("shoes_bin_path", bin),
            ("shoes_config_path", config),
            ("clash_api_addr", "127.0.0.1:19090"),
            ("clash_api_secret", secret),
            ("shoes_auto_start", "true"),
            ("shoes_extra_yaml", ""),
            ("session_ttl_hours", "168"),
            ("auto_backup_enabled", "false"),
            ("auto_backup_interval_hours", "24"),
            ("auto_backup_retain_count", "7"),
            ("tg_bot_token", ""),
            ("tg_chat_id", ""),
            ("tg_backup_enabled", "false"),
            ("tg_bot_config_json", "{}"),
            ("totp_enabled", "false"),
            ("totp_secret", ""),
            ("totp_pending_secret", ""),
            ("totp_recovery_hashes", "[]"),
            ("totp_last_used_step", ""),
            ("core_global_settings", "{}"),
            ("cluster_instance_id", instance_id),
            ("cluster_local_name", ""),
            ("cluster_local_region", ""),
            ("cluster_local_region_flag", ""),
            ("cluster_api_token", ""),
        ];
        let sql = build_settings_batch_sql(defaults.len(), false);
        let mut vals = Vec::with_capacity(defaults.len() * 2);
        for (k, v) in defaults {
            vals.push(SqlVal::from(k));
            vals.push(SqlVal::from(v));
        }
        tx.execute(&sql, &vals)?;
        Ok(())
    }

    fn init_schema(&self) -> Result<()> {
        self.init_schema_inner(false)
    }

    fn init_schema_inner(&self, force_migrate: bool) -> Result<()> {
        const REQUIRED_SETTING_KEYS: &[&str] = &[
            "panel_listen",
            "panel_port",
            "panel_base_path",
            "panel_cert_file",
            "panel_key_file",
            "public_host",
            "sub_public_url",
            "shoes_bin_path",
            "shoes_config_path",
            "clash_api_addr",
            "clash_api_secret",
            "shoes_auto_start",
            "shoes_extra_yaml",
            "session_ttl_hours",
            "auto_backup_enabled",
            "auto_backup_interval_hours",
            "auto_backup_retain_count",
            "tg_bot_token",
            "tg_chat_id",
            "tg_backup_enabled",
            "tg_bot_config_json",
            "totp_enabled",
            "totp_secret",
            "totp_pending_secret",
            "totp_recovery_hashes",
            "totp_last_used_step",
            "core_global_settings",
            "cluster_instance_id",
            "cluster_local_name",
            "cluster_local_region",
            "cluster_local_region_flag",
            "cluster_api_token",
        ];

        let port = std::env::var("PANEL_PORT").unwrap_or_else(|_| "54321".into());
        let bin = Self::default_shoes_bin_path(&self.data_dir);
        let config = self
            .data_dir
            .join("shoes.config.yaml")
            .to_string_lossy()
            .into_owned();
        let secret = generate_random_alnum(32);
        let instance_id = generate_uuid();

        // Fast lock-free read-only version check: if the schema is already at CURRENT_SCHEMA_VERSION,
        // skip ALL DDL (zero `ALTER TABLE` / `ACCESS EXCLUSIVE` locks on PostgreSQL!).
        let settings_table_exists = if force_migrate {
            false
        } else {
            match self.backend.kind() {
                DbKind::Sqlite => self
                    .backend
                    .query_one(
                        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'settings'",
                        sql_params![],
                    )?
                    .get_i64(0)?
                    > 0,
                DbKind::Postgres => self
                    .backend
                    .query_one(
                        "SELECT CASE WHEN to_regclass('settings') IS NULL THEN 0 ELSE 1 END",
                        sql_params![],
                    )?
                    .get_i64(0)?
                    > 0,
            }
        };

        if settings_table_exists {
            let current_ver = self
                .backend
                .query_opt(
                    "SELECT value FROM settings WHERE key = 'schema_version'",
                    sql_params![],
                )?
                .map(|r| r.get_string(0))
                .transpose()?;
            if current_ver.as_deref() == Some(CURRENT_SCHEMA_VERSION) {
                let user_count = self
                    .backend
                    .query_one("SELECT COUNT(*) FROM users", sql_params![])?
                    .get_i64(0)?;
                let sub_count = self
                    .backend
                    .query_one("SELECT COUNT(*) FROM subscriptions", sql_params![])?
                    .get_i64(0)?;
                let existing_keys: HashSet<String> = self
                    .backend
                    .query_all("SELECT key FROM settings", sql_params![])?
                    .into_iter()
                    .map(|r| r.get_string(0))
                    .collect::<Result<_>>()?;
                let all_keys_present = REQUIRED_SETTING_KEYS
                    .iter()
                    .all(|k| existing_keys.contains(*k));
                if user_count > 0 && sub_count > 0 && all_keys_present {
                    return Ok(());
                }
                return self.backend.transaction(move |tx| {
                    Self::seed_missing_defaults_tx(
                        tx,
                        &port,
                        &bin,
                        &config,
                        &secret,
                        &instance_id,
                    )
                });
            }
        }

        self.backend.transaction(move |tx| {
            match tx.kind() {
                DbKind::Sqlite => {
                    tx.execute_batch(
                        "CREATE TABLE IF NOT EXISTS users (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            username TEXT UNIQUE NOT NULL,
                            password_hash TEXT NOT NULL,
                            updated_at INTEGER NOT NULL
                        );

                        CREATE TABLE IF NOT EXISTS core_minutes (time INTEGER PRIMARY KEY, metrics TEXT NOT NULL);
                        CREATE TABLE IF NOT EXISTS core_events (time INTEGER NOT NULL, kind TEXT NOT NULL);
                        CREATE INDEX IF NOT EXISTS core_events_time ON core_events(time);
                        CREATE TABLE IF NOT EXISTS daily_traffic (
                            day TEXT PRIMARY KEY,
                            up_bytes INTEGER NOT NULL,
                            down_bytes INTEGER NOT NULL
                        );

                        CREATE TABLE IF NOT EXISTS settings (
                            key TEXT PRIMARY KEY,
                            value TEXT NOT NULL
                        );

                        CREATE TABLE IF NOT EXISTS inbounds (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            tag TEXT UNIQUE NOT NULL,
                            remark TEXT NOT NULL,
                            enable INTEGER NOT NULL DEFAULT 1,
                            listen TEXT NOT NULL DEFAULT '0.0.0.0',
                            port INTEGER NOT NULL,
                            protocol TEXT NOT NULL,
                            protocol_settings TEXT NOT NULL,
                            stream_settings TEXT NOT NULL,
                            up_bytes INTEGER NOT NULL DEFAULT 0,
                            down_bytes INTEGER NOT NULL DEFAULT 0,
                            total_quota_bytes INTEGER NOT NULL DEFAULT 0,
                            expiry_time INTEGER NOT NULL DEFAULT 0,
                            auto_reset_day INTEGER NOT NULL DEFAULT 0,
                            last_reset_month TEXT NOT NULL DEFAULT '',
                            created_at INTEGER NOT NULL,
                            updated_at INTEGER NOT NULL
                        );

                        CREATE INDEX IF NOT EXISTS idx_inbounds_port ON inbounds(port);
                        CREATE INDEX IF NOT EXISTS idx_inbounds_reset ON inbounds(auto_reset_day)
                            WHERE auto_reset_day > 0;
                        CREATE INDEX IF NOT EXISTS idx_inbounds_expiry ON inbounds(expiry_time)
                            WHERE enable = 1 AND expiry_time > 0;
                        CREATE INDEX IF NOT EXISTS idx_inbounds_quota ON inbounds(id)
                            WHERE enable = 1 AND total_quota_bytes > 0;
                        DROP INDEX IF EXISTS idx_inbounds_range;
                        CREATE INDEX IF NOT EXISTS idx_inbounds_port_range ON inbounds(id)
                            WHERE CASE WHEN json_valid(protocol_settings)
                                THEN coalesce(json_extract(protocol_settings, '$.port_range'), '') <> '' ELSE 0 END;

                        CREATE TABLE IF NOT EXISTS clients (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            inbound_id INTEGER NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
                            name TEXT NOT NULL,
                            enable INTEGER NOT NULL DEFAULT 1,
                            uuid TEXT NOT NULL DEFAULT '',
                            password TEXT NOT NULL DEFAULT '',
                            username TEXT NOT NULL DEFAULT '',
                            flow TEXT NOT NULL DEFAULT '',
                            sub_id TEXT NOT NULL DEFAULT 'default',
                            up_bytes INTEGER NOT NULL DEFAULT 0,
                            down_bytes INTEGER NOT NULL DEFAULT 0,
                            total_quota_bytes INTEGER NOT NULL DEFAULT 0,
                            expiry_time INTEGER NOT NULL DEFAULT 0,
                            comment TEXT NOT NULL DEFAULT '',
                            created_at INTEGER NOT NULL,
                            wg_private_key TEXT NOT NULL DEFAULT '',
                            wg_public_key TEXT NOT NULL DEFAULT '',
                            wg_preshared_key TEXT NOT NULL DEFAULT '',
                            wg_allowed_ips TEXT NOT NULL DEFAULT '',
                            wg_keepalive INTEGER NOT NULL DEFAULT 25
                        );
                        CREATE INDEX IF NOT EXISTS idx_clients_inbound ON clients(inbound_id);
                        CREATE INDEX IF NOT EXISTS idx_clients_sub ON clients(sub_id);
                        CREATE INDEX IF NOT EXISTS idx_clients_uuid_lower ON clients(LOWER(uuid)) WHERE uuid <> '';
                        CREATE INDEX IF NOT EXISTS idx_clients_password ON clients(password) WHERE password <> '';

                        CREATE TABLE IF NOT EXISTS certificates (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            name TEXT UNIQUE NOT NULL,
                            cert_type TEXT NOT NULL,
                            cert_file TEXT NOT NULL DEFAULT '',
                            key_file TEXT NOT NULL DEFAULT '',
                            domains_json TEXT NOT NULL DEFAULT '[]',
                            email TEXT NOT NULL DEFAULT '',
                            directory_url TEXT NOT NULL DEFAULT '',
                            terms_of_service TEXT NOT NULL DEFAULT '',
                            challenge_type TEXT NOT NULL DEFAULT 'http01',
                            http01_listen TEXT NOT NULL DEFAULT '0.0.0.0:80',
                            remark TEXT NOT NULL DEFAULT '',
                            created_at INTEGER NOT NULL
                        );

                        CREATE TABLE IF NOT EXISTS outbound_groups (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            name TEXT UNIQUE NOT NULL,
                            enable INTEGER NOT NULL DEFAULT 1,
                            group_type TEXT NOT NULL DEFAULT 'selector',
                            default_member TEXT NOT NULL DEFAULT '',
                            test_url TEXT NOT NULL DEFAULT 'https://www.gstatic.com/generate_204',
                            interval_secs INTEGER NOT NULL DEFAULT 300,
                            timeout_ms INTEGER NOT NULL DEFAULT 5000,
                            tolerance_ms INTEGER NOT NULL DEFAULT 50,
                            members_json TEXT NOT NULL DEFAULT '[]',
                            raw_chains_yaml TEXT NOT NULL DEFAULT '',
                            remark TEXT NOT NULL DEFAULT ''
                        );

                        CREATE TABLE IF NOT EXISTS routing_rules (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            priority INTEGER NOT NULL DEFAULT 100,
                            enable INTEGER NOT NULL DEFAULT 1,
                            remark TEXT NOT NULL DEFAULT '',
                            match_type TEXT NOT NULL,
                            match_value TEXT NOT NULL DEFAULT '',
                            action TEXT NOT NULL DEFAULT 'allow',
                            outbound TEXT NOT NULL DEFAULT 'direct',
                            no_resolve INTEGER NOT NULL DEFAULT 0,
                            override_address TEXT NOT NULL DEFAULT ''
                        );

                        CREATE TABLE IF NOT EXISTS dns_groups (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            name TEXT UNIQUE NOT NULL,
                            enable INTEGER NOT NULL DEFAULT 1,
                            servers_json TEXT NOT NULL DEFAULT '[]',
                            hosts_json TEXT NOT NULL DEFAULT '{}',
                            remark TEXT NOT NULL DEFAULT '',
                            created_at INTEGER NOT NULL
                        );

                        CREATE TABLE IF NOT EXISTS rule_source_groups (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            name TEXT UNIQUE NOT NULL,
                            enable INTEGER NOT NULL DEFAULT 1,
                            items_json TEXT NOT NULL DEFAULT '[]',
                            remark TEXT NOT NULL DEFAULT '',
                            created_at INTEGER NOT NULL
                        );

                        CREATE TABLE IF NOT EXISTS subscriptions (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            sub_id TEXT UNIQUE NOT NULL,
                            token TEXT UNIQUE NOT NULL,
                            name TEXT NOT NULL,
                            enable INTEGER NOT NULL DEFAULT 1,
                            template TEXT NOT NULL DEFAULT '',
                            include_cluster INTEGER NOT NULL DEFAULT 1,
                            created_at INTEGER NOT NULL
                        );

                        CREATE TABLE IF NOT EXISTS cluster_nodes (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            name TEXT UNIQUE NOT NULL,
                            region TEXT NOT NULL DEFAULT '',
                            region_flag TEXT NOT NULL DEFAULT '',
                            api_url TEXT NOT NULL,
                            api_token TEXT NOT NULL DEFAULT '',
                            share_host_override TEXT NOT NULL DEFAULT '',
                            allow_insecure INTEGER NOT NULL DEFAULT 0,
                            enable INTEGER NOT NULL DEFAULT 1,
                            include_in_sub INTEGER NOT NULL DEFAULT 1,
                            node_prefix TEXT NOT NULL DEFAULT '',
                            remark TEXT NOT NULL DEFAULT '',
                            sort_order INTEGER NOT NULL DEFAULT 100,
                            created_at INTEGER NOT NULL,
                            updated_at INTEGER NOT NULL
                        );",
                    )?;

                    // Lightweight column migrations for older SQLite databases
                    {
                        let cols: HashSet<String> = tx
                            .query_all("PRAGMA table_info(routing_rules)", sql_params![])?
                            .into_iter()
                            .map(|r| r.get_string(1))
                            .collect::<Result<_>>()?;
                        if !cols.contains("no_resolve") {
                            tx.execute(
                                "ALTER TABLE routing_rules ADD COLUMN no_resolve INTEGER NOT NULL DEFAULT 0",
                                sql_params![],
                            )?;
                        }
                        if !cols.contains("override_address") {
                            tx.execute(
                                "ALTER TABLE routing_rules ADD COLUMN override_address TEXT NOT NULL DEFAULT ''",
                                sql_params![],
                            )?;
                        }
                    }
                    {
                        let cols: HashSet<String> = tx
                            .query_all("PRAGMA table_info(clients)", sql_params![])?
                            .into_iter()
                            .map(|r| r.get_string(1))
                            .collect::<Result<_>>()?;
                        for (col, ddl) in [
                            ("wg_private_key", "ALTER TABLE clients ADD COLUMN wg_private_key TEXT NOT NULL DEFAULT ''"),
                            ("wg_public_key", "ALTER TABLE clients ADD COLUMN wg_public_key TEXT NOT NULL DEFAULT ''"),
                            ("wg_preshared_key", "ALTER TABLE clients ADD COLUMN wg_preshared_key TEXT NOT NULL DEFAULT ''"),
                            ("wg_allowed_ips", "ALTER TABLE clients ADD COLUMN wg_allowed_ips TEXT NOT NULL DEFAULT ''"),
                            ("wg_keepalive", "ALTER TABLE clients ADD COLUMN wg_keepalive INTEGER NOT NULL DEFAULT 25"),
                        ] {
                            if !cols.contains(col) {
                                tx.execute(ddl, sql_params![])?;
                            }
                        }
                    }
                    {
                        let cols: HashSet<String> = tx
                            .query_all("PRAGMA table_info(subscriptions)", sql_params![])?
                            .into_iter()
                            .map(|r| r.get_string(1))
                            .collect::<Result<_>>()?;
                        if !cols.contains("template") {
                            tx.execute(
                                "ALTER TABLE subscriptions ADD COLUMN template TEXT NOT NULL DEFAULT ''",
                                sql_params![],
                            )?;
                        }
                        if !cols.contains("include_cluster") {
                            tx.execute(
                                "ALTER TABLE subscriptions ADD COLUMN include_cluster INTEGER NOT NULL DEFAULT 1",
                                sql_params![],
                            )?;
                        }
                    }
                }
                DbKind::Postgres => {
                    tx.execute_batch(
                        "CREATE TABLE IF NOT EXISTS users (
                            id BIGSERIAL PRIMARY KEY,
                            username TEXT UNIQUE NOT NULL,
                            password_hash TEXT NOT NULL,
                            updated_at BIGINT NOT NULL
                        );

                        CREATE TABLE IF NOT EXISTS core_minutes (time BIGINT PRIMARY KEY, metrics TEXT NOT NULL);
                        CREATE TABLE IF NOT EXISTS core_events (time BIGINT NOT NULL, kind TEXT NOT NULL);
                        CREATE INDEX IF NOT EXISTS core_events_time ON core_events(time);
                        CREATE TABLE IF NOT EXISTS daily_traffic (
                            day TEXT PRIMARY KEY,
                            up_bytes BIGINT NOT NULL,
                            down_bytes BIGINT NOT NULL
                        );

                        CREATE TABLE IF NOT EXISTS settings (
                            key TEXT PRIMARY KEY,
                            value TEXT NOT NULL
                        );

                        CREATE TABLE IF NOT EXISTS inbounds (
                            id BIGSERIAL PRIMARY KEY,
                            tag TEXT UNIQUE NOT NULL,
                            remark TEXT NOT NULL,
                            enable BIGINT NOT NULL DEFAULT 1,
                            listen TEXT NOT NULL DEFAULT '0.0.0.0',
                            port BIGINT NOT NULL,
                            protocol TEXT NOT NULL,
                            protocol_settings TEXT NOT NULL,
                            stream_settings TEXT NOT NULL,
                            up_bytes BIGINT NOT NULL DEFAULT 0,
                            down_bytes BIGINT NOT NULL DEFAULT 0,
                            total_quota_bytes BIGINT NOT NULL DEFAULT 0,
                            expiry_time BIGINT NOT NULL DEFAULT 0,
                            auto_reset_day BIGINT NOT NULL DEFAULT 0,
                            last_reset_month TEXT NOT NULL DEFAULT '',
                            created_at BIGINT NOT NULL,
                            updated_at BIGINT NOT NULL
                        );

                        CREATE INDEX IF NOT EXISTS idx_inbounds_port ON inbounds(port);
                        CREATE INDEX IF NOT EXISTS idx_inbounds_reset ON inbounds(auto_reset_day)
                            WHERE auto_reset_day > 0;
                        CREATE INDEX IF NOT EXISTS idx_inbounds_expiry ON inbounds(expiry_time)
                            WHERE enable = 1 AND expiry_time > 0;
                        CREATE INDEX IF NOT EXISTS idx_inbounds_quota ON inbounds(id)
                            WHERE enable = 1 AND total_quota_bytes > 0;
                        CREATE INDEX IF NOT EXISTS idx_inbounds_port_range ON inbounds(id)
                            WHERE CASE WHEN LEFT(LTRIM(protocol_settings), 1) = '{' THEN COALESCE(protocol_settings::jsonb ->> 'port_range', '') <> '' ELSE FALSE END;

                        CREATE TABLE IF NOT EXISTS clients (
                            id BIGSERIAL PRIMARY KEY,
                            inbound_id BIGINT NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
                            name TEXT NOT NULL,
                            enable BIGINT NOT NULL DEFAULT 1,
                            uuid TEXT NOT NULL DEFAULT '',
                            password TEXT NOT NULL DEFAULT '',
                            username TEXT NOT NULL DEFAULT '',
                            flow TEXT NOT NULL DEFAULT '',
                            sub_id TEXT NOT NULL DEFAULT 'default',
                            up_bytes BIGINT NOT NULL DEFAULT 0,
                            down_bytes BIGINT NOT NULL DEFAULT 0,
                            total_quota_bytes BIGINT NOT NULL DEFAULT 0,
                            expiry_time BIGINT NOT NULL DEFAULT 0,
                            comment TEXT NOT NULL DEFAULT '',
                            created_at BIGINT NOT NULL,
                            wg_private_key TEXT NOT NULL DEFAULT '',
                            wg_public_key TEXT NOT NULL DEFAULT '',
                            wg_preshared_key TEXT NOT NULL DEFAULT '',
                            wg_allowed_ips TEXT NOT NULL DEFAULT '',
                            wg_keepalive BIGINT NOT NULL DEFAULT 25
                        );
                        CREATE INDEX IF NOT EXISTS idx_clients_inbound ON clients(inbound_id);
                        CREATE INDEX IF NOT EXISTS idx_clients_sub ON clients(sub_id);
                        CREATE INDEX IF NOT EXISTS idx_clients_uuid_lower ON clients(LOWER(uuid)) WHERE uuid <> '';
                        CREATE INDEX IF NOT EXISTS idx_clients_password ON clients(password) WHERE password <> '';

                        CREATE TABLE IF NOT EXISTS certificates (
                            id BIGSERIAL PRIMARY KEY,
                            name TEXT UNIQUE NOT NULL,
                            cert_type TEXT NOT NULL,
                            cert_file TEXT NOT NULL DEFAULT '',
                            key_file TEXT NOT NULL DEFAULT '',
                            domains_json TEXT NOT NULL DEFAULT '[]',
                            email TEXT NOT NULL DEFAULT '',
                            directory_url TEXT NOT NULL DEFAULT '',
                            terms_of_service TEXT NOT NULL DEFAULT '',
                            challenge_type TEXT NOT NULL DEFAULT 'http01',
                            http01_listen TEXT NOT NULL DEFAULT '0.0.0.0:80',
                            remark TEXT NOT NULL DEFAULT '',
                            created_at BIGINT NOT NULL
                        );

                        CREATE TABLE IF NOT EXISTS outbound_groups (
                            id BIGSERIAL PRIMARY KEY,
                            name TEXT UNIQUE NOT NULL,
                            enable BIGINT NOT NULL DEFAULT 1,
                            group_type TEXT NOT NULL DEFAULT 'selector',
                            default_member TEXT NOT NULL DEFAULT '',
                            test_url TEXT NOT NULL DEFAULT 'https://www.gstatic.com/generate_204',
                            interval_secs BIGINT NOT NULL DEFAULT 300,
                            timeout_ms BIGINT NOT NULL DEFAULT 5000,
                            tolerance_ms BIGINT NOT NULL DEFAULT 50,
                            members_json TEXT NOT NULL DEFAULT '[]',
                            raw_chains_yaml TEXT NOT NULL DEFAULT '',
                            remark TEXT NOT NULL DEFAULT ''
                        );

                        CREATE TABLE IF NOT EXISTS routing_rules (
                            id BIGSERIAL PRIMARY KEY,
                            priority BIGINT NOT NULL DEFAULT 100,
                            enable BIGINT NOT NULL DEFAULT 1,
                            remark TEXT NOT NULL DEFAULT '',
                            match_type TEXT NOT NULL,
                            match_value TEXT NOT NULL DEFAULT '',
                            action TEXT NOT NULL DEFAULT 'allow',
                            outbound TEXT NOT NULL DEFAULT 'direct',
                            no_resolve BIGINT NOT NULL DEFAULT 0,
                            override_address TEXT NOT NULL DEFAULT ''
                        );

                        CREATE TABLE IF NOT EXISTS dns_groups (
                            id BIGSERIAL PRIMARY KEY,
                            name TEXT UNIQUE NOT NULL,
                            enable BIGINT NOT NULL DEFAULT 1,
                            servers_json TEXT NOT NULL DEFAULT '[]',
                            hosts_json TEXT NOT NULL DEFAULT '{}',
                            remark TEXT NOT NULL DEFAULT '',
                            created_at BIGINT NOT NULL
                        );

                        CREATE TABLE IF NOT EXISTS rule_source_groups (
                            id BIGSERIAL PRIMARY KEY,
                            name TEXT UNIQUE NOT NULL,
                            enable BIGINT NOT NULL DEFAULT 1,
                            items_json TEXT NOT NULL DEFAULT '[]',
                            remark TEXT NOT NULL DEFAULT '',
                            created_at BIGINT NOT NULL
                        );

                        CREATE TABLE IF NOT EXISTS subscriptions (
                            id BIGSERIAL PRIMARY KEY,
                            sub_id TEXT UNIQUE NOT NULL,
                            token TEXT UNIQUE NOT NULL,
                            name TEXT NOT NULL,
                            enable BIGINT NOT NULL DEFAULT 1,
                            template TEXT NOT NULL DEFAULT '',
                            include_cluster BIGINT NOT NULL DEFAULT 1,
                            created_at BIGINT NOT NULL
                        );

                        CREATE TABLE IF NOT EXISTS cluster_nodes (
                            id BIGSERIAL PRIMARY KEY,
                            name TEXT UNIQUE NOT NULL,
                            region TEXT NOT NULL DEFAULT '',
                            region_flag TEXT NOT NULL DEFAULT '',
                            api_url TEXT NOT NULL,
                            api_token TEXT NOT NULL DEFAULT '',
                            share_host_override TEXT NOT NULL DEFAULT '',
                            allow_insecure BIGINT NOT NULL DEFAULT 0,
                            enable BIGINT NOT NULL DEFAULT 1,
                            include_in_sub BIGINT NOT NULL DEFAULT 1,
                            node_prefix TEXT NOT NULL DEFAULT '',
                            remark TEXT NOT NULL DEFAULT '',
                            sort_order BIGINT NOT NULL DEFAULT 100,
                            created_at BIGINT NOT NULL,
                            updated_at BIGINT NOT NULL
                        );",
                    )?;

                    // Drop obsolete idx_inbounds_range ONLY if it actually exists (avoids taking
                    // unnecessary ACCESS EXCLUSIVE lock on inbounds during upgrades).
                    let legacy_idx = tx
                        .query_one(
                            "SELECT COUNT(*) FROM pg_indexes WHERE schemaname = current_schema() AND indexname = 'idx_inbounds_range'",
                            sql_params![],
                        )?
                        .get_i64(0)?;
                    if legacy_idx > 0 {
                        tx.execute("DROP INDEX IF EXISTS idx_inbounds_range", sql_params![])?;
                    }

                    // Only issue ALTER TABLE when a legacy column is actually missing, avoiding
                    // unconditional ACCESS EXCLUSIVE locks on up-to-date tables.
                    let existing_cols: HashSet<(String, String)> = tx
                        .query_all(
                            "SELECT table_name, column_name FROM information_schema.columns
                             WHERE table_schema = current_schema()
                               AND table_name IN ('routing_rules', 'clients', 'subscriptions')",
                            sql_params![],
                        )?
                        .into_iter()
                        .map(|r| Ok((r.get_string(0)?, r.get_string(1)?)))
                        .collect::<Result<_>>()?;
                    for (tbl, col, ddl) in [
                        ("routing_rules", "no_resolve", "ALTER TABLE routing_rules ADD COLUMN no_resolve BIGINT NOT NULL DEFAULT 0"),
                        ("routing_rules", "override_address", "ALTER TABLE routing_rules ADD COLUMN override_address TEXT NOT NULL DEFAULT ''"),
                        ("clients", "wg_private_key", "ALTER TABLE clients ADD COLUMN wg_private_key TEXT NOT NULL DEFAULT ''"),
                        ("clients", "wg_public_key", "ALTER TABLE clients ADD COLUMN wg_public_key TEXT NOT NULL DEFAULT ''"),
                        ("clients", "wg_preshared_key", "ALTER TABLE clients ADD COLUMN wg_preshared_key TEXT NOT NULL DEFAULT ''"),
                        ("clients", "wg_allowed_ips", "ALTER TABLE clients ADD COLUMN wg_allowed_ips TEXT NOT NULL DEFAULT ''"),
                        ("clients", "wg_keepalive", "ALTER TABLE clients ADD COLUMN wg_keepalive BIGINT NOT NULL DEFAULT 25"),
                        ("subscriptions", "template", "ALTER TABLE subscriptions ADD COLUMN template TEXT NOT NULL DEFAULT ''"),
                        ("subscriptions", "include_cluster", "ALTER TABLE subscriptions ADD COLUMN include_cluster BIGINT NOT NULL DEFAULT 1"),
                    ] {
                        if !existing_cols.contains(&(tbl.to_string(), col.to_string())) {
                            tx.execute(ddl, sql_params![])?;
                        }
                    }
                }
            }

            Self::seed_missing_defaults_tx(tx, &port, &bin, &config, &secret, &instance_id)?;
            tx.execute(
                "INSERT INTO settings (key, value) VALUES ('schema_version', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                sql_params![CURRENT_SCHEMA_VERSION],
            )?;

            Ok(())
        })
    }

    pub fn default_shoes_bin_path(data_dir: &Path) -> String {
        let exe_name = if cfg!(windows) { "shoes.exe" } else { "shoes" };
        // Check common relative/system locations
        let candidates = [
            data_dir.join(exe_name),
            PathBuf::from(exe_name),
            PathBuf::from("./shoes/target/release").join(exe_name),
            PathBuf::from("./shoes/target/debug").join(exe_name),
            PathBuf::from("../shoes/target/release").join(exe_name),
            PathBuf::from("../shoes/target/debug").join(exe_name),
            PathBuf::from("/usr/local/bin/shoes"),
            PathBuf::from("/usr/bin/shoes"),
        ];
        for c in &candidates {
            if c.is_file() {
                if let Ok(abs) = std::fs::canonicalize(c) {
                    let s = abs.to_string_lossy().to_string();
                    return s.strip_prefix(r"\\?\").unwrap_or(&s).to_string();
                }
                return c.to_string_lossy().to_string();
            }
        }
        if cfg!(windows) {
            "shoes.exe".to_string()
        } else {
            "/usr/local/bin/shoes".to_string()
        }
    }

    // ==================== Auth & Users ====================

    pub fn verify_user(&self, username: &str, password: &str) -> Result<bool> {
        if password.len() > 1024 {
            return Ok(false);
        }
        let hash = self
            .backend
            .query_opt(
                "SELECT password_hash FROM users WHERE username = ?1",
                sql_params![username],
            )?
            .map(|r| r.get_string(0))
            .transpose()?;
        Ok(match hash {
            Some(h) => verify_password(password, &h),
            None => {
                verify_password_dummy(password);
                false
            }
        })
    }

    pub fn get_admin_username(&self) -> Result<String> {
        self.backend
            .query_one("SELECT username FROM users ORDER BY id ASC LIMIT 1", sql_params![])?
            .get_string(0)
    }

    pub fn is_default_credentials(&self) -> bool {
        let row = match self.backend.query_opt(
            "SELECT username, password_hash FROM users ORDER BY id ASC LIMIT 1",
            sql_params![],
        ) {
            Ok(Some(r)) => r,
            _ => return false,
        };
        let Ok(u) = row.get_string(0) else {
            return false;
        };
        let Ok(h) = row.get_string(1) else {
            return false;
        };
        u == "admin" && verify_password("admin", &h)
    }

    pub fn update_credentials(
        &self,
        current_password: Option<&str>,
        new_username: &str,
        new_password: &str,
    ) -> Result<()> {
        let new_username = new_username.trim().to_string();
        if new_username.is_empty() {
            return Err(anyhow!("Username must not be empty"));
        }
        let changing_password = !new_password.is_empty();
        if !changing_password && current_password.is_none() {
            return Err(anyhow!("Password must be at least 4 characters"));
        }
        if changing_password && new_password.len() < 4 {
            return Err(anyhow!("Password must be at least 4 characters"));
        }
        if changing_password && new_password.len() > 1024 {
            return Err(anyhow!("Password must be at most 1024 characters"));
        }
        let row = self.backend.query_one(
            "SELECT id, username, password_hash FROM users ORDER BY id ASC LIMIT 1",
            sql_params![],
        )?;
        let id = row.get_i64(0)?;
        let existing_user = row.get_string(1)?;
        let existing_hash = row.get_string(2)?;

        if let Some(curr) = current_password {
            if !verify_password(curr, &existing_hash) {
                return Err(anyhow!("Current password is incorrect"));
            }
        }
        if !changing_password && new_username == existing_user {
            return Err(anyhow!("Please enter a new username or a new password"));
        }
        let final_hash = if changing_password {
            hash_password(new_password)?
        } else {
            existing_hash
        };
        let now = Utc::now().timestamp_millis();
        self.backend.execute(
            "UPDATE users SET username = ?1, password_hash = ?2, updated_at = ?3 WHERE id = ?4",
            sql_params![new_username, final_hash, now, id],
        )?;
        Ok(())
    }

    // ==================== Panel Settings ====================

    pub fn get_settings(&self) -> Result<PanelSettings> {
        let rows = self
            .backend
            .query_all("SELECT key, value FROM settings", sql_params![])?;
        let mut map = HashMap::with_capacity(rows.len());
        for row in rows {
            map.insert(row.get_string(0)?, row.get_string(1)?);
        }

        let mut get = |key: &str| {
            map.remove(key)
                .with_context(|| format!("Missing panel setting '{key}'"))
        };
        let settings = PanelSettings {
            panel_listen: get("panel_listen")?,
            panel_port: get("panel_port")?.parse().unwrap_or(54321),
            panel_base_path: normalize_base_path(&get("panel_base_path")?),
            panel_cert_file: get("panel_cert_file")?,
            panel_key_file: get("panel_key_file")?,
            public_host: get("public_host")?,
            sub_public_url: get("sub_public_url")?,
            shoes_bin_path: get("shoes_bin_path")?,
            shoes_config_path: get("shoes_config_path")?,
            clash_api_addr: get("clash_api_addr")?,
            clash_api_secret: get("clash_api_secret")?,
            shoes_auto_start: get("shoes_auto_start")? == "true",
            shoes_extra_yaml: get("shoes_extra_yaml")?,
            session_ttl_hours: get("session_ttl_hours")?.parse().unwrap_or(168),
            auto_backup_enabled: map.remove("auto_backup_enabled").as_deref() == Some("true"),
            auto_backup_interval_hours: map
                .remove("auto_backup_interval_hours")
                .and_then(|v| v.parse().ok())
                .unwrap_or(24)
                .clamp(1, 720),
            auto_backup_retain_count: map
                .remove("auto_backup_retain_count")
                .and_then(|v| v.parse().ok())
                .unwrap_or(7)
                .clamp(1, 100),
            tg_bot_token: map.remove("tg_bot_token").unwrap_or_default(),
            tg_chat_id: map.remove("tg_chat_id").unwrap_or_default(),
            tg_backup_enabled: map.remove("tg_backup_enabled").as_deref() == Some("true"),
            tg_bot: map
                .remove("tg_bot_config_json")
                .and_then(|raw| serde_json::from_str::<TelegramBotConfig>(&raw).ok())
                .unwrap_or_default(),
            core_global: map
                .remove("core_global_settings")
                .and_then(|raw| serde_json::from_str::<CoreGlobalSettings>(&raw).ok())
                .unwrap_or_default(),
            sub_template: map
                .remove("sub_template_json")
                .and_then(|raw| serde_json::from_str::<SubscriptionTemplateConfig>(&raw).ok())
                .unwrap_or_default(),
        };
        Ok(settings)
    }

    pub fn clash_api_settings(&self) -> Result<(String, String)> {
        let row = self.backend.query_one(
            "SELECT addr.value, secret.value FROM settings AS addr, settings AS secret
             WHERE addr.key = 'clash_api_addr' AND secret.key = 'clash_api_secret'",
            sql_params![],
        )?;
        Ok((row.get_string(0)?, row.get_string(1)?))
    }

    fn insert_batch_tx(
        tx: &mut SqlTx<'_>,
        table: &str,
        cols: &[&str],
        rows: &[Vec<SqlVal>],
    ) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let ncols = cols.len();
        let cols_sql = cols.join(", ");
        let batch_rows = (800 / ncols).clamp(1, 100);
        for chunk in rows.chunks(batch_rows) {
            let mut groups = Vec::with_capacity(chunk.len());
            let mut flat_params = Vec::with_capacity(chunk.len() * ncols);
            for (r_idx, row) in chunk.iter().enumerate() {
                let base = r_idx * ncols;
                let group = (1..=ncols)
                    .map(|c| format!("?{}", base + c))
                    .collect::<Vec<_>>()
                    .join(", ");
                groups.push(format!("({group})"));
                flat_params.extend(row.iter().cloned());
            }
            let sql = format!(
                "INSERT INTO {table} ({cols_sql}) VALUES {}",
                groups.join(", ")
            );
            tx.execute(&sql, &flat_params)?;
        }
        Ok(())
    }

    /// Streams a consistent point-in-time portable SQLite `.db` backup directly to `dest_path`
    /// with O(batch_size) memory usage (never buffering the entire database in RAM).
    /// - SQLite: uses SQLite's online Backup API directly into a staged file + atomic rename.
    /// - PostgreSQL: streams a `REPEATABLE READ READ ONLY` snapshot over a dedicated short-lived
    ///   connection directly into a staged SQLite file, checkpoints WAL to `DELETE`, and atomically renames.
    pub fn backup_to_file(&self, dest_path: &Path) -> Result<u64> {
        let parent = dest_path
            .parent()
            .ok_or_else(|| anyhow!("invalid backup destination path {}", dest_path.display()))?;
        std::fs::create_dir_all(parent)?;
        let staging = tempfile::tempdir_in(parent)?;
        let stage_path = staging.path().join("snapshot.db");

        match self.backend.kind() {
            DbKind::Sqlite => {
                self.backend
                    .with_sqlite_conn(|src_conn| {
                        let mut dst_conn = Connection::open(&stage_path)?;
                        dst_conn.execute_batch("PRAGMA journal_mode = DELETE;")?;
                        let backup = rusqlite::backup::Backup::new(src_conn, &mut dst_conn)
                            .context("Failed to initialize SQLite backup handle")?;
                        backup
                            .run_to_completion(128, std::time::Duration::from_millis(5), None)
                            .context("SQLite online backup failed")?;
                        Ok(())
                    })
                    .transpose()?;
            }
            DbKind::Postgres => {
                let temp_db = Database::open(&stage_path, &self.data_dir)?;
                temp_db
                    .backend
                    .with_sqlite_conn(|conn| {
                        {
                            let tx = conn
                                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                            let mut wrapped = SqlTx::Sqlite(tx);
                            for &(table, _) in ALL_TABLES_COLUMNS.iter().rev() {
                                wrapped.execute(&format!("DELETE FROM {table}"), sql_params![])?;
                            }
                            self.backend
                                .stream_postgres_snapshot(ALL_TABLES_COLUMNS, |table, cols, batch| {
                                    Self::insert_batch_tx(&mut wrapped, table, cols, batch)
                                })?;
                            if let SqlTx::Sqlite(tx) = wrapped {
                                tx.commit()?;
                            }
                        }
                        conn.execute_batch(
                            "PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode = DELETE;",
                        )?;
                        Ok(())
                    })
                    .transpose()?;
                drop(temp_db);
            }
        }

        embed_cert_assets_into_sqlite(&stage_path, &self.data_dir)?;

        crate::acme_util::set_private_file_permissions(&stage_path);
        let size = std::fs::metadata(&stage_path)?.len();
        std::fs::rename(&stage_path, dest_path).with_context(|| {
            format!("failed to persist backup snapshot to {}", dest_path.display())
        })?;
        crate::acme_util::set_private_file_permissions(dest_path);
        Ok(size)
    }

    pub fn backup_snapshot(&self) -> Result<Vec<u8>> {
        let staging = tempfile::tempdir_in(&self.data_dir)?;
        let temp_path = staging.path().join("snapshot-export.db");
        self.backup_to_file(&temp_path)?;
        std::fs::read(&temp_path).context("failed to read streamed backup snapshot")
    }

    /// Validates an uploaded SQLite backup image, creates a safety pre-restore snapshot,
    /// restores atomically (via SQLite's online Backup API on SQLite, or a single locked
    /// transaction capturing pre-restore snapshot + replacement + sequence sync on PostgreSQL),
    /// ensuring ZERO window where a committed write can vanish from both live DB and safety backup.
    pub fn restore_from_bytes(&self, raw_bytes: &[u8]) -> Result<String> {
        use std::io::Write;

        if raw_bytes.len() < 100 || !raw_bytes.starts_with(b"SQLite format 3\0") {
            return Err(anyhow!(
                "Uploaded file is not a valid SQLite 3 database (.db)"
            ));
        }

        // Write candidate database to a temp file and verify integrity + expected panel tables
        let staging = tempfile::tempdir_in(&self.data_dir)?;
        let mut staged_file = tempfile::NamedTempFile::new_in(staging.path())?;
        staged_file.write_all(raw_bytes)?;
        let candidate_path = staged_file.into_temp_path();
        let src_conn = Connection::open(&candidate_path)
            .context("Failed to open uploaded SQLite database")?;
        src_conn.pragma_update(None, "foreign_keys", true)?;

        let integrity: String = src_conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .context("Failed to run SQLite integrity_check")?;
        if !integrity.eq_ignore_ascii_case("ok") {
            return Err(anyhow!(
                "Uploaded SQLite database failed integrity check: {integrity}"
            ));
        }

        for required in ["users", "settings", "inbounds"] {
            let exists: i64 = src_conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
                rusqlite::params![required],
                |r| r.get(0),
            )?;
            if exists == 0 {
                return Err(anyhow!(
                    "Uploaded database is missing required shoes-panel table '{required}'"
                ));
            }
        }
        let user_count: i64 =
            src_conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
        if user_count == 0 {
            return Err(anyhow!("Uploaded database has no admin user account"));
        }

        // Run migrations and exercise the panel's read paths on the private copy.
        // A structurally valid SQLite file can still have an incompatible panel schema.
        let candidate = Self {
            backend: SqlBackend::Sqlite {
                conn: parking_lot::Mutex::new(src_conn),
                path_display: candidate_path.to_string_lossy().into_owned(),
            },
            data_dir: self.data_dir.clone(),
        };
        candidate.init_schema_inner(true)?;
        candidate.get_settings()?;
        candidate.list_inbounds()?;
        candidate.list_subscriptions()?;
        candidate.list_certificates()?;
        candidate.list_outbound_groups()?;
        candidate.list_routing_rules()?;
        candidate.list_dns_groups()?;
        candidate.list_rule_source_groups()?;
        candidate.list_cluster_nodes()?;
        candidate.core_history()?;
        candidate.daily_traffic()?;

        // Verify users table and foreign key integrity on the validated SQLite candidate
        let src_conn = candidate
            .backend
            .into_sqlite_conn()
            .ok_or_else(|| anyhow!("internal error: expected SQLite candidate"))?;
        src_conn.query_row(
            "SELECT id, username, password_hash, updated_at FROM users ORDER BY id LIMIT 1",
            [],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            },
        )?;
        anyhow::ensure!(
            !src_conn.prepare("PRAGMA foreign_key_check")?.exists([])?,
            "Uploaded database contains broken foreign key references"
        );

        // Prepare destination path for pre-restore safety backup (.db)
        let backup_dir = self.data_dir.join("backups");
        std::fs::create_dir_all(&backup_dir)?;
        let pre_name = format!(
            "pre-restore-{}-{}.db",
            Utc::now().format("%Y%m%d-%H%M%S"),
            generate_uuid()
        );
        let pre_path = backup_dir.join(&pre_name);

        match self.backend.kind() {
            DbKind::Sqlite => {
                self.backend
                    .with_sqlite_conn(|dst_conn| {
                        let pre_staging = tempfile::tempdir_in(&backup_dir)?;
                        let pre_stage_path = pre_staging.path().join("pre.db");
                        {
                            let mut pre_conn = Connection::open(&pre_stage_path)?;
                            pre_conn.execute_batch("PRAGMA journal_mode = DELETE;")?;
                            let pre_bkp = rusqlite::backup::Backup::new(dst_conn, &mut pre_conn)
                                .context("Failed to initialize SQLite pre-restore backup")?;
                            pre_bkp
                                .run_to_completion(128, std::time::Duration::from_millis(5), None)
                                .context("SQLite pre-restore backup failed")?;
                        }
                        crate::acme_util::set_private_file_permissions(&pre_stage_path);
                        std::fs::rename(&pre_stage_path, &pre_path)?;
                        crate::acme_util::set_private_file_permissions(&pre_path);

                        {
                            let backup = rusqlite::backup::Backup::new(&src_conn, dst_conn)
                                .context("Failed to initialize SQLite restore backup handle")?;
                            backup
                                .run_to_completion(128, std::time::Duration::from_millis(5), None)
                                .context("SQLite restore failed")?;
                        }
                        let _ = dst_conn.execute_batch("DROP TABLE IF EXISTS backup_cert_assets;");
                        Ok(())
                    })
                    .transpose()?;
                let _ = restore_cert_assets_from_sqlite(&src_conn, &self.data_dir)?;
                Ok(pre_name)
            }
            DbKind::Postgres => {
                // Single atomic PostgreSQL transaction:
                // 1. Acquire `EXCLUSIVE` lock on ALL 14 tables first, waiting for any in-flight
                //    writers to commit and blocking ALL new writers until restore commits.
                // 2. Stream the quiesced live PG state directly from THIS locked transaction into
                //    `pre-restore-*.db` (O(batch_size) RAM, zero gap between snapshot and wipe!).
                // 3. Delete all 14 tables, stream validated SQLite candidate rows in batches,
                //    reset BIGSERIAL sequences, persist `pre-restore-*.db`, and commit.
                let data_dir_owned = self.data_dir.clone();
                let backup_dir_owned = backup_dir.clone();
                let pre_path_owned = pre_path.clone();

                let restored_assets_result = self.backend
                    .transaction(move |tx| {
                        tx.execute(ALL_TABLES_LOCK_SQL, sql_params![])?;

                        let pre_staging = tempfile::tempdir_in(&backup_dir_owned)?;
                        let pre_stage_path = pre_staging.path().join("pre-restore.db");
                        let pre_db = Database::open(&pre_stage_path, &data_dir_owned)?;
                        pre_db
                            .backend
                            .with_sqlite_conn(|pre_conn| {
                                {
                                    let ptx = pre_conn.transaction_with_behavior(
                                        rusqlite::TransactionBehavior::Immediate,
                                    )?;
                                    let mut wrapped = SqlTx::Sqlite(ptx);
                                    for &(table, _) in ALL_TABLES_COLUMNS.iter().rev() {
                                        wrapped.execute(
                                            &format!("DELETE FROM {table}"),
                                            sql_params![],
                                        )?;
                                    }
                                    for &(table, cols) in ALL_TABLES_COLUMNS {
                                        tx.stream_pg_table_batches(table, cols, |batch| {
                                            Self::insert_batch_tx(&mut wrapped, table, cols, batch)
                                        })?;
                                    }
                                    if let SqlTx::Sqlite(ptx) = wrapped {
                                        ptx.commit()?;
                                    }
                                }
                                pre_conn.execute_batch(
                                    "PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode = DELETE;",
                                )?;
                                Ok(())
                            })
                            .transpose()?;
                        drop(pre_db);

                        for &(table, _) in ALL_TABLES_COLUMNS.iter().rev() {
                            tx.execute(&format!("DELETE FROM {table}"), sql_params![])?;
                        }
                        for &(table, cols) in ALL_TABLES_COLUMNS {
                            let cols_sql = cols.join(", ");
                            let batch_rows = (800 / cols.len()).clamp(1, 100);
                            let mut stmt =
                                src_conn.prepare(&format!("SELECT {cols_sql} FROM {table}"))?;
                            let col_count = stmt.column_count();
                            let mut rows_cursor = stmt.query([])?;
                            let mut batch: Vec<Vec<SqlVal>> = Vec::with_capacity(batch_rows);
                            while let Some(r) = rows_cursor.next()? {
                                let mut vals = Vec::with_capacity(col_count);
                                for i in 0..col_count {
                                    let val = match r.get_ref(i)? {
                                        rusqlite::types::ValueRef::Null => SqlVal::OptText(None),
                                        rusqlite::types::ValueRef::Integer(v) => SqlVal::Int(v),
                                        rusqlite::types::ValueRef::Real(f) => {
                                            SqlVal::Text(f.to_string())
                                        }
                                        rusqlite::types::ValueRef::Text(b)
                                        | rusqlite::types::ValueRef::Blob(b) => {
                                            SqlVal::Text(String::from_utf8_lossy(b).into_owned())
                                        }
                                    };
                                    vals.push(val);
                                }
                                batch.push(vals);
                                if batch.len() >= batch_rows {
                                    Self::insert_batch_tx(tx, table, cols, &batch)?;
                                    batch.clear();
                                }
                            }
                            if !batch.is_empty() {
                                Self::insert_batch_tx(tx, table, cols, &batch)?;
                            }
                        }
                        for &table in SERIAL_TABLES {
                            Self::reset_pg_sequence_full(tx, table)?;
                        }

                        crate::acme_util::set_private_file_permissions(&pre_stage_path);
                        std::fs::rename(&pre_stage_path, &pre_path_owned)?;
                        crate::acme_util::set_private_file_permissions(&pre_path_owned);
                        let _ = restore_cert_assets_from_sqlite(&src_conn, &data_dir_owned)?;
                        Ok(())
                    })
                    .context("PostgreSQL restore transaction failed");
                restored_assets_result?;
                Ok(pre_name)
            }
        }
    }

    pub fn save_settings(&self, s: &PanelSettings) -> Result<()> {
        let pairs: Vec<(&'static str, String)> = vec![
            ("panel_listen", s.panel_listen.trim().to_string()),
            ("panel_port", s.panel_port.to_string()),
            ("panel_base_path", normalize_base_path(&s.panel_base_path)),
            ("panel_cert_file", s.panel_cert_file.trim().to_string()),
            ("panel_key_file", s.panel_key_file.trim().to_string()),
            ("public_host", s.public_host.trim().to_string()),
            ("sub_public_url", s.sub_public_url.trim().to_string()),
            ("shoes_bin_path", s.shoes_bin_path.trim().to_string()),
            ("shoes_config_path", s.shoes_config_path.trim().to_string()),
            ("clash_api_addr", s.clash_api_addr.trim().to_string()),
            ("clash_api_secret", s.clash_api_secret.trim().to_string()),
            (
                "shoes_auto_start",
                if s.shoes_auto_start { "true" } else { "false" }.to_string(),
            ),
            ("shoes_extra_yaml", s.shoes_extra_yaml.clone()),
            ("session_ttl_hours", s.session_ttl_hours.max(1).to_string()),
            (
                "auto_backup_enabled",
                if s.auto_backup_enabled { "true" } else { "false" }.to_string(),
            ),
            (
                "auto_backup_interval_hours",
                s.auto_backup_interval_hours.clamp(1, 720).to_string(),
            ),
            (
                "auto_backup_retain_count",
                s.auto_backup_retain_count.clamp(1, 100).to_string(),
            ),
            ("tg_bot_token", s.tg_bot_token.trim().to_string()),
            ("tg_chat_id", s.tg_chat_id.trim().to_string()),
            (
                "tg_backup_enabled",
                if s.tg_backup_enabled { "true" } else { "false" }.to_string(),
            ),
            (
                "tg_bot_config_json",
                serde_json::to_string(&s.tg_bot).unwrap_or_else(|_| "{}".to_string()),
            ),
            (
                "core_global_settings",
                serde_json::to_string(&s.core_global).unwrap_or_else(|_| "{}".to_string()),
            ),
            (
                "sub_template_json",
                serde_json::to_string(&s.sub_template).unwrap_or_else(|_| "{}".to_string()),
            ),
        ];
        let sql = build_settings_batch_sql(pairs.len(), true);
        let mut vals = Vec::with_capacity(pairs.len() * 2);
        for (k, v) in pairs {
            vals.push(SqlVal::from(k));
            vals.push(SqlVal::from(v));
        }
        self.backend.execute(&sql, &vals)?;
        Ok(())
    }

    // ==================== 2FA (TOTP + Recovery Codes) ====================

    fn verify_admin_password_tx(tx: &mut SqlTx<'_>, password: &str) -> Result<String> {
        let row = tx.query_one(
            "SELECT username, password_hash FROM users ORDER BY id ASC LIMIT 1",
            sql_params![],
        )?;
        let username = row.get_string(0)?;
        let hash = row.get_string(1)?;
        if !verify_password(password, &hash) {
            return Err(anyhow!("Current password is incorrect"));
        }
        Ok(username)
    }

    /// Returns `(totp_enabled, recovery_codes_remaining)` in a single query.
    pub fn get_totp_status(&self) -> Result<(bool, usize)> {
        let rows = self.backend.query_all(
            "SELECT key, value FROM settings WHERE key IN ('totp_enabled', 'totp_recovery_hashes')",
            sql_params![],
        )?;
        let mut enabled = false;
        let mut remaining = 0usize;
        for row in rows {
            let k = row.get_string(0)?;
            let v = row.get_string(1)?;
            match k.as_str() {
                "totp_enabled" => enabled = v.trim() == "true",
                "totp_recovery_hashes" => {
                    remaining = serde_json::from_str::<Vec<String>>(&v)
                        .map(|v| v.len())
                        .unwrap_or(0);
                }
                _ => {}
            }
        }
        Ok((enabled, if enabled { remaining } else { 0 }))
    }

    /// Generates a new pending Base32 TOTP secret and returns `(secret_b32, otpauth_uri, account)`.
    /// Does not activate 2FA until `enable_totp` confirms a valid 6-digit code.
    /// Rejects re-configuration if 2FA is already enabled (must disable with existing 2FA first).
    pub fn begin_totp_setup(&self) -> Result<(String, String, String)> {
        let (already_enabled, _) = self.get_totp_status()?;
        if already_enabled {
            return Err(anyhow!(
                "2FA is already enabled; disable existing 2FA before configuring a new secret"
            ));
        }
        let secret = generate_totp_secret();
        let username = self.get_admin_username()?;
        self.backend.execute(
            "INSERT INTO settings (key, value) VALUES ('totp_pending_secret', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            sql_params![secret.clone()],
        )?;
        let uri = build_otpauth_uri("ShoesPanel", &username, &secret);
        Ok((secret, uri, username))
    }

    /// Activates 2FA after verifying `current_password` and a valid 6-digit `code` against the pending secret.
    /// Returns 8 plaintext single-use recovery codes (only returned once; SHA-256 hashes are stored).
    pub fn enable_totp(&self, current_password: &str, code: &str) -> Result<Vec<String>> {
        let current_password = current_password.to_string();
        let code = code.to_string();
        self.backend.transaction(move |tx| {
            Self::verify_admin_password_tx(tx, &current_password)?;

            let already_enabled = tx
                .query_opt(
                    "SELECT value FROM settings WHERE key = 'totp_enabled'",
                    sql_params![],
                )?
                .map(|r| r.get_string(0))
                .transpose()?
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            if already_enabled {
                return Err(anyhow!(
                    "2FA is already enabled; disable existing 2FA before re-enabling"
                ));
            }

            let pending = tx
                .query_opt(
                    "SELECT value FROM settings WHERE key = 'totp_pending_secret'",
                    sql_params![],
                )?
                .map(|r| r.get_string(0))
                .transpose()?
                .unwrap_or_default();
            if pending.trim().is_empty() {
                return Err(anyhow!(
                    "No pending 2FA setup found; generate a QR code first"
                ));
            }
            validate_totp_secret_nonempty(&pending)?;

            let now_secs = Utc::now().timestamp();
            let Some(matched_step) = verify_totp_code_with_window(&pending, &code, now_secs, None)?
            else {
                return Err(anyhow!("Invalid 6-digit verification code"));
            };

            let (plain_codes, hashes) = generate_recovery_codes();
            let hashes_json = serde_json::to_string(&hashes)?;
            let step_str = matched_step.to_string();

            let pairs = [
                ("totp_enabled", "true"),
                ("totp_secret", pending.trim()),
                ("totp_pending_secret", ""),
                ("totp_recovery_hashes", hashes_json.as_str()),
                ("totp_last_used_step", step_str.as_str()),
            ];
            let sql = build_settings_batch_sql(pairs.len(), true);
            let mut vals = Vec::with_capacity(pairs.len() * 2);
            for (k, v) in pairs {
                vals.push(SqlVal::from(k));
                vals.push(SqlVal::from(v));
            }
            tx.execute(&sql, &vals)?;
            Ok(plain_codes)
        })
    }

    /// Atomically verifies a login 2FA code (6-digit TOTP with replay guard, or 8-char recovery code).
    pub fn verify_login_totp(&self, candidate: &str) -> Result<TotpVerifyOutcome> {
        let candidate = candidate.to_string();
        self.backend
            .transaction(move |tx| Self::verify_totp_or_recovery_tx(tx, &candidate, true))
    }

    fn verify_totp_or_recovery_tx(
        tx: &mut SqlTx<'_>,
        candidate: &str,
        allow_recovery: bool,
    ) -> Result<TotpVerifyOutcome> {
        // Ensure state rows exist so row-level locking and conditional CAS updates always target
        // an existing row even if the DB was manually edited.
        tx.execute(
            "INSERT INTO settings (key, value) VALUES ('totp_last_used_step', ''), ('totp_recovery_hashes', '[]')
             ON CONFLICT(key) DO NOTHING",
            sql_params![],
        )?;

        let select_sql = match tx.kind() {
            DbKind::Postgres => {
                "SELECT key, value FROM settings WHERE key IN (
                    'totp_enabled', 'totp_secret', 'totp_recovery_hashes', 'totp_last_used_step'
                ) ORDER BY key FOR UPDATE"
            }
            DbKind::Sqlite => {
                "SELECT key, value FROM settings WHERE key IN (
                    'totp_enabled', 'totp_secret', 'totp_recovery_hashes', 'totp_last_used_step'
                ) ORDER BY key"
            }
        };

        let mut enabled = false;
        let mut secret = String::new();
        let mut recovery_raw = "[]".to_string();
        let mut last_step_raw = String::new();
        let mut last_step: Option<i64> = None;

        let rows = tx.query_all(select_sql, sql_params![])?;
        for row in rows {
            let k = row.get_string(0)?;
            let v = row.get_string(1)?;
            match k.as_str() {
                "totp_enabled" => enabled = v.trim() == "true",
                "totp_secret" => secret = v,
                "totp_recovery_hashes" => recovery_raw = v,
                "totp_last_used_step" => {
                    last_step = v.trim().parse::<i64>().ok();
                    last_step_raw = v;
                }
                _ => {}
            }
        }

        if !enabled || secret.trim().is_empty() {
            return Ok(TotpVerifyOutcome::NotEnabled);
        }

        let cand = candidate.trim();
        if cand.is_empty() {
            return Ok(TotpVerifyOutcome::Invalid);
        }

        let now_secs = Utc::now().timestamp();
        if let Some(step) = verify_totp_code_with_window(&secret, cand, now_secs, last_step)? {
            let new_last = last_step.map_or(step, |prev| prev.max(step)).to_string();
            // Conditional CAS update combined with `FOR UPDATE` guarantees strictly single-use
            // consumption even across multiple panel instances sharing one PostgreSQL server.
            let affected = tx.execute(
                "UPDATE settings SET value = ?1 WHERE key = 'totp_last_used_step' AND value = ?2",
                sql_params![new_last, last_step_raw],
            )?;
            if affected == 1 {
                return Ok(TotpVerifyOutcome::ValidTotp);
            }
            return Ok(TotpVerifyOutcome::Invalid);
        }

        if allow_recovery {
            let hashes: Vec<String> = serde_json::from_str(&recovery_raw).unwrap_or_default();
            if let Some(remaining) = consume_recovery_code(cand, &hashes) {
                let rem_len = remaining.len();
                let updated_json = serde_json::to_string(&remaining)?;
                let affected = tx.execute(
                    "UPDATE settings SET value = ?1 WHERE key = 'totp_recovery_hashes' AND value = ?2",
                    sql_params![updated_json, recovery_raw],
                )?;
                if affected == 1 {
                    return Ok(TotpVerifyOutcome::ValidRecovery { remaining: rem_len });
                }
                return Ok(TotpVerifyOutcome::Invalid);
            }
        }

        Ok(TotpVerifyOutcome::Invalid)
    }

    /// Disables 2FA from the web UI (requires both current password and a valid TOTP or recovery code).
    pub fn disable_totp_authenticated(&self, current_password: &str, code: &str) -> Result<()> {
        let current_password = current_password.to_string();
        let code = code.to_string();
        self.backend.transaction(move |tx| {
            Self::verify_admin_password_tx(tx, &current_password)?;
            match Self::verify_totp_or_recovery_tx(tx, &code, true)? {
                TotpVerifyOutcome::NotEnabled => return Ok(()),
                TotpVerifyOutcome::ValidTotp | TotpVerifyOutcome::ValidRecovery { .. } => {}
                TotpVerifyOutcome::Invalid => {
                    return Err(anyhow!("Invalid 2FA code or recovery code"));
                }
            }
            Self::clear_totp_fields_tx(tx)?;
            Ok(())
        })
    }

    /// Regenerates 8 fresh recovery codes (requires current password + valid 6-digit TOTP code).
    pub fn regenerate_totp_recovery_codes(
        &self,
        current_password: &str,
        code: &str,
    ) -> Result<Vec<String>> {
        let current_password = current_password.to_string();
        let code = code.to_string();
        self.backend.transaction(move |tx| {
            Self::verify_admin_password_tx(tx, &current_password)?;
            match Self::verify_totp_or_recovery_tx(tx, &code, false)? {
                TotpVerifyOutcome::NotEnabled => {
                    return Err(anyhow!("2FA (TOTP) is not enabled"));
                }
                TotpVerifyOutcome::ValidTotp => {}
                _ => return Err(anyhow!("Invalid 6-digit TOTP code")),
            }
            let (plain_codes, hashes) = generate_recovery_codes();
            let hashes_json = serde_json::to_string(&hashes)?;
            tx.execute(
                "INSERT INTO settings (key, value) VALUES ('totp_recovery_hashes', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                sql_params![hashes_json],
            )?;
            Ok(plain_codes)
        })
    }

    /// Emergency CLI-only disable (`shoes-panel totp disable` / `s-ui` option 18).
    pub fn disable_totp_force_cli(&self) -> Result<bool> {
        let (was_enabled, _) = self.get_totp_status()?;
        self.backend.transaction(Self::clear_totp_fields_tx)?;
        Ok(was_enabled)
    }

    fn clear_totp_fields_tx(tx: &mut SqlTx<'_>) -> Result<()> {
        let pairs = [
            ("totp_enabled", "false"),
            ("totp_secret", ""),
            ("totp_pending_secret", ""),
            ("totp_recovery_hashes", "[]"),
            ("totp_last_used_step", ""),
        ];
        let sql = build_settings_batch_sql(pairs.len(), true);
        let mut vals = Vec::with_capacity(pairs.len() * 2);
        for (k, v) in pairs {
            vals.push(SqlVal::from(k));
            vals.push(SqlVal::from(v));
        }
        tx.execute(&sql, &vals)?;
        Ok(())
    }

    pub fn set_setting_kv(&self, key: &str, value: &str) -> Result<()> {
        self.backend.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            sql_params![key, value],
        )?;
        Ok(())
    }

    pub fn save_sub_template(
        &self,
        tpl: &SubscriptionTemplateConfig,
    ) -> Result<SubscriptionTemplateConfig> {
        let mut norm = tpl.clone();
        norm.preset = match norm.preset.trim().to_ascii_lowercase().as_str() {
            "global_direct" | "bypass_cn" | "streaming" => norm.preset.trim().to_ascii_lowercase(),
            _ => "minimal".to_string(),
        };
        let encoded = serde_json::to_string(&norm)?;
        self.set_setting_kv("sub_template_json", &encoded)?;
        Ok(norm)
    }

    // ==================== Inbounds & Clients (Two-Layer Model) ====================

    pub fn inbound_totals(&self) -> Result<InboundTotals> {
        let r = self.backend.query_one(
            "SELECT CAST(COALESCE(SUM(up_bytes), 0) AS BIGINT),
                    CAST(COALESCE(SUM(down_bytes), 0) AS BIGINT),
                    COUNT(*),
                    COUNT(CASE WHEN enable <> 0 THEN 1 END),
                    (SELECT COUNT(*) FROM clients)
             FROM inbounds",
            sql_params![],
        )?;
        Ok(InboundTotals {
            up_bytes: r.get_i64(0)?,
            down_bytes: r.get_i64(1)?,
            inbounds_total: r.get_i64(2)?,
            inbounds_enabled: r.get_i64(3)?,
            clients_total: r.get_i64(4)?,
        })
    }

    pub fn list_inbounds(&self) -> Result<Vec<Inbound>> {
        self.read_inbounds(None)
    }

    pub fn get_inbound(&self, id: i64) -> Result<Option<Inbound>> {
        Ok(self.read_inbounds(Some(id))?.pop())
    }

    fn read_inbounds(&self, id: Option<i64>) -> Result<Vec<Inbound>> {
        self.backend
            .read_transaction(move |tx| Self::select_inbounds_tx(tx, id))
    }

    fn require_inbound_tx(tx: &mut SqlTx<'_>, id: i64) -> Result<Inbound> {
        Self::select_inbounds_tx(tx, Some(id))?
            .pop()
            .ok_or_else(|| anyhow!("Inbound #{id} not found"))
    }

    fn select_inbounds_tx(tx: &mut SqlTx<'_>, id: Option<i64>) -> Result<Vec<Inbound>> {
        let (inbound_filter, client_filter, params_vec): (&str, &str, Vec<SqlVal>) =
            if let Some(i) = id {
                ("WHERE id = ?1", "WHERE inbound_id = ?1", vec![SqlVal::Int(i)])
            } else {
                ("", "", Vec::new())
            };

        let ib_rows = tx.query_all(
            &format!(
                "SELECT id, tag, remark, enable, listen, port, protocol, protocol_settings,
                        stream_settings, up_bytes, down_bytes, total_quota_bytes, expiry_time,
                        auto_reset_day, last_reset_month, created_at, updated_at
                 FROM inbounds {inbound_filter} ORDER BY id ASC"
            ),
            &params_vec,
        )?;

        let mut inbounds = Vec::with_capacity(ib_rows.len());
        for r in ib_rows {
            let ps_str = r.get_string(7)?;
            let ss_str = r.get_string(8)?;
            inbounds.push(Inbound {
                id: r.get_i64(0)?,
                tag: r.get_string(1)?,
                remark: r.get_string(2)?,
                enable: r.get_bool(3)?,
                listen: r.get_string(4)?,
                port: r.get_u16(5)?,
                protocol: r.get_string(6)?,
                protocol_settings: serde_json::from_str(&ps_str).unwrap_or_default(),
                stream_settings: serde_json::from_str(&ss_str).unwrap_or_default(),
                up_bytes: r.get_i64(9)?,
                down_bytes: r.get_i64(10)?,
                total_quota_bytes: r.get_i64(11)?,
                expiry_time: r.get_i64(12)?,
                auto_reset_day: r.get_i64(13)?,
                last_reset_month: r.get_string(14)?,
                created_at: r.get_i64(15)?,
                updated_at: r.get_i64(16)?,
                clients: Vec::new(),
            });
        }

        let client_rows = tx.query_all(
            &format!(
                "SELECT id, inbound_id, name, enable, uuid, password, username, flow, sub_id,
                        up_bytes, down_bytes, total_quota_bytes, expiry_time, comment, created_at,
                        wg_private_key, wg_public_key, wg_preshared_key, wg_allowed_ips, wg_keepalive
                 FROM clients {client_filter} ORDER BY id ASC"
            ),
            &params_vec,
        )?;

        let mut by_inbound: HashMap<i64, Vec<ClientRecord>> = HashMap::new();
        for r in client_rows {
            let c = ClientRecord {
                id: r.get_i64(0)?,
                inbound_id: r.get_i64(1)?,
                name: r.get_string(2)?,
                enable: r.get_bool(3)?,
                uuid: r.get_string(4)?,
                password: r.get_string(5)?,
                username: r.get_string(6)?,
                flow: r.get_string(7)?,
                sub_id: r.get_string(8)?,
                up_bytes: r.get_i64(9)?,
                down_bytes: r.get_i64(10)?,
                total_quota_bytes: r.get_i64(11)?,
                expiry_time: r.get_i64(12)?,
                comment: r.get_string(13)?,
                created_at: r.get_i64(14)?,
                wg_private_key: r.get_string(15)?,
                wg_public_key: r.get_string(16)?,
                wg_preshared_key: r.get_string(17)?,
                wg_allowed_ips: r.get_string(18)?,
                wg_keepalive: r.get_u16(19).unwrap_or(25),
            };
            by_inbound.entry(c.inbound_id).or_default().push(c);
        }

        for ib in &mut inbounds {
            let is_single = !ib.supports_multi_user();
            let mut list = by_inbound.remove(&ib.id).unwrap_or_default();
            if is_single {
                // Keep 1-port-1-client layer synced with authoritative inbound stats/quota/expiry
                for c in &mut list {
                    c.up_bytes = ib.up_bytes;
                    c.down_bytes = ib.down_bytes;
                    c.total_quota_bytes = ib.total_quota_bytes;
                    c.expiry_time = ib.expiry_time;
                }
            }
            ib.clients = list;
        }
        Ok(inbounds)
    }

    fn ensure_subscription_for_sub_id_tx(tx: &mut SqlTx<'_>, sub_id: &str) -> Result<()> {
        let sub_id = sub_id.trim();
        if sub_id.is_empty() {
            return Ok(());
        }
        let exists = tx.query_opt(
            "SELECT id FROM subscriptions WHERE sub_id = ?1",
            sql_params![sub_id],
        )?;
        if exists.is_none() {
            let now = Utc::now().timestamp_millis();
            tx.execute(
                "INSERT INTO subscriptions (sub_id, token, name, enable, created_at) VALUES (?1, ?2, ?3, 1, ?4)",
                sql_params![sub_id, generate_random_alnum(22), sub_id, now],
            )?;
        }
        Ok(())
    }

    fn normalize_wireguard_inbound(ib: &mut Inbound) -> Result<()> {
        if ib.protocol != "wireguard" {
            return Ok(());
        }
        let ps = &mut ib.protocol_settings;
        if ps.wg_server_private_key.trim().is_empty() {
            let (priv_k, pub_k, _) = crate::crypto_util::generate_wireguard_keypair();
            ps.wg_server_private_key = priv_k;
            ps.wg_server_public_key = pub_k;
        } else if ps.wg_server_public_key.trim().is_empty() {
            ps.wg_server_public_key =
                crate::crypto_util::derive_wireguard_public_key(&ps.wg_server_private_key)?;
        }
        if ps.wg_server_addresses.is_empty() {
            ps.wg_server_addresses = vec!["10.77.0.1/32".to_string(), "fd77::1/128".to_string()];
        }
        if ps.wg_mtu == 0 {
            ps.wg_mtu = 1408;
        }
        Ok(())
    }

    fn normalize_wireguard_client(
        ib: &Inbound,
        c: &mut ClientRecord,
        existing_peers: &[ClientRecord],
    ) -> Result<()> {
        if ib.protocol != "wireguard" {
            return Ok(());
        }
        if c.wg_private_key.trim().is_empty() && c.wg_public_key.trim().is_empty() {
            let (priv_k, pub_k, psk) = crate::crypto_util::generate_wireguard_keypair();
            c.wg_private_key = priv_k;
            c.wg_public_key = pub_k;
            if c.wg_preshared_key.trim().is_empty() {
                c.wg_preshared_key = psk;
            }
        } else if !c.wg_private_key.trim().is_empty() && c.wg_public_key.trim().is_empty() {
            c.wg_public_key =
                crate::crypto_util::derive_wireguard_public_key(&c.wg_private_key)?;
        }
        if c.wg_allowed_ips.trim().is_empty() {
            c.wg_allowed_ips = next_wg_peer_ips(ib, existing_peers)?;
        }
        Ok(())
    }

    fn check_port_conflict_tx(
        tx: &mut SqlTx<'_>,
        exclude_id: Option<i64>,
        ib: &Inbound,
    ) -> Result<()> {
        let port = ib.port;
        if port == 0 {
            return Err(anyhow!("Port must be between 1 and 65535"));
        }
        let listen = if ib.listen.trim().is_empty() {
            "0.0.0.0"
        } else {
            ib.listen.trim()
        };
        let is_udp = ib.is_udp_transport();
        let can_sni_share = ib.can_share_sni_port();
        let my_sni = ib.sni_mux_key();
        let mut ranges =
            crate::yaml_gen::parse_port_ranges(port, &ib.protocol_settings.port_range)?;
        if ranges.is_empty() {
            ranges.push((port, port));
        }
        let low = ranges.iter().map(|r| r.0).min().unwrap();
        let high = ranges.iter().map(|r| r.1).max().unwrap();

        let range_pred = match tx.kind() {
            DbKind::Sqlite => HAS_PORT_RANGE_SQLITE,
            DbKind::Postgres => HAS_PORT_RANGE_PG,
        };
        let rows = tx.query_all(
            &format!(
                "SELECT id, remark, listen, protocol, protocol_settings, stream_settings, port
                 FROM inbounds
                 WHERE port BETWEEN ?1 AND ?2
                 UNION
                 SELECT id, remark, listen, protocol, protocol_settings, stream_settings, port
                 FROM inbounds
                 WHERE {range_pred}"
            ),
            sql_params![low, high],
        )?;
        for r in rows {
            let other_id = r.get_i64(0)?;
            let remark = r.get_string(1)?;
            let other_listen_raw = r.get_string(2)?;
            let other_proto = r.get_string(3)?;
            let ps_json = r.get_string(4)?;
            let ss_json = r.get_string(5)?;
            let other_port = r.get_u16(6)?;

            if exclude_id == Some(other_id) {
                continue;
            }
            let other_listen = if other_listen_raw.trim().is_empty() {
                "0.0.0.0"
            } else {
                other_listen_raw.trim()
            };
            let other_ps: crate::models::ProtocolSettings =
                serde_json::from_str(&ps_json).unwrap_or_default();
            let Some(port) = overlapping_port(&ranges, other_port, &other_ps.port_range) else {
                continue;
            };
            let other_ss: StreamSettings = serde_json::from_str(&ss_json).unwrap_or_default();
            let other_ib = Inbound {
                id: other_id,
                tag: String::new(),
                remark: remark.clone(),
                enable: true,
                listen: other_listen.to_string(),
                port: other_port,
                protocol: other_proto,
                protocol_settings: other_ps,
                stream_settings: other_ss,
                up_bytes: 0,
                down_bytes: 0,
                total_quota_bytes: 0,
                expiry_time: 0,
                auto_reset_day: 0,
                last_reset_month: String::new(),
                created_at: 0,
                updated_at: 0,
                clients: Vec::new(),
            };
            let other_is_udp = other_ib.is_udp_transport();
            // TCP and UDP (QUIC / WireGuard) CAN share the same port (e.g., TCP 443 + QUIC 443)!
            if is_udp != other_is_udp {
                continue;
            }
            let listen_overlaps = listen == "0.0.0.0"
                || other_listen == "0.0.0.0"
                || listen == "::"
                || other_listen == "::"
                || listen == other_listen;
            if !listen_overlaps {
                continue;
            }
            // Same TCP (listen, port) with outer TLS / REALITY / ShadowTLS can share via SNI multiplexing!
            if !is_udp && can_sni_share && other_ib.can_share_sni_port() {
                if listen != other_listen {
                    return Err(anyhow!(
                        "To share TCP port {port} via SNI multiplexing, both inbounds must use the same listen address ('{other_listen}' vs '{listen}')"
                    ));
                }
                let other_sni = other_ib.sni_mux_key();
                if my_sni == other_sni {
                    let sni_desc = my_sni.as_deref().unwrap_or("(default / empty SNI)");
                    return Err(anyhow!(
                        "Port {port} SNI '{sni_desc}' is already used by inbound '{remark}' (#{other_id}). Use a distinct SNI to share port {port}."
                    ));
                }
                continue;
            }
            let proto_label = if is_udp { "UDP/QUIC" } else { "TCP" };
            return Err(anyhow!(
                "Port {} ({}) is already used by inbound '{}' (#{})",
                port,
                proto_label,
                remark,
                other_id
            ));
        }
        Ok(())
    }

    pub fn create_inbound(&self, mut ib: Inbound) -> Result<Inbound> {
        let created = Utc::now();
        let now = created.timestamp_millis();
        ib.protocol = ib.protocol.trim().to_lowercase();
        Self::normalize_wireguard_inbound(&mut ib)?;

        self.backend.transaction(move |tx| {
            Self::check_port_conflict_tx(tx, None, &ib)?;
            let temp_tag = format!("inbound-tmp-{}", generate_random_alnum(8));
            let ps_json = serde_json::to_string(&ib.protocol_settings)?;
            let ss_json = serde_json::to_string(&ib.stream_settings)?;
            let listen = if ib.listen.trim().is_empty() {
                "0.0.0.0"
            } else {
                ib.listen.trim()
            };

            let inbound_id = tx
                .query_one(
                    "INSERT INTO inbounds (
                        tag, remark, enable, listen, port, protocol, protocol_settings, stream_settings,
                        up_bytes, down_bytes, total_quota_bytes, expiry_time, auto_reset_day,
                        last_reset_month, created_at, updated_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, 0, ?9, ?10, ?11, ?12, ?13, ?13)
                     RETURNING id",
                    sql_params![
                        temp_tag,
                        ib.remark.trim(),
                        ib.enable,
                        listen,
                        ib.port,
                        ib.protocol.as_str(),
                        ps_json,
                        ss_json,
                        ib.total_quota_bytes.max(0),
                        ib.expiry_time.max(0),
                        ib.auto_reset_day.clamp(0, 31),
                        reset_cycle(created.date_naive(), ib.auto_reset_day),
                        now
                    ],
                )?
                .get_i64(0)?;
            let final_tag = format!("inbound-{inbound_id}");
            tx.execute(
                "UPDATE inbounds SET tag = ?1 WHERE id = ?2",
                sql_params![final_tag, inbound_id],
            )?;

            // Ensure at least 1 client exists in `clients` table (except portforward); for single-user protocols cap at 1.
            if ib.clients.is_empty() && ib.protocol != "portforward" {
                ib.clients.push(default_client_for_inbound(&ib, 1));
            } else if !ib.supports_multi_user() && ib.clients.len() > 1 {
                ib.clients.truncate(1);
            }

            for c in &mut ib.clients {
                c.id = 0;
            }
            Self::replace_inbound_clients_tx(tx, inbound_id, &mut ib, false, now)?;
            Self::require_inbound_tx(tx, inbound_id)
        })
    }

    pub fn update_inbound(&self, id: i64, ib: Inbound) -> Result<Inbound> {
        self.update_inbound_record(id, ib, false)
    }

    pub fn restore_inbound(&self, ib: Inbound) -> Result<Inbound> {
        self.update_inbound_record(ib.id, ib, true)
    }

    fn update_inbound_record(&self, id: i64, mut ib: Inbound, restoring: bool) -> Result<Inbound> {
        let updated = Utc::now();
        let now = updated.timestamp_millis();
        ib.protocol = ib.protocol.trim().to_lowercase();
        Self::normalize_wireguard_inbound(&mut ib)?;

        self.backend.transaction(move |tx| {
            Self::check_port_conflict_tx(tx, Some(id), &ib)?;
            let tag = if restoring {
                ib.tag.clone()
            } else {
                format!("inbound-{id}")
            };
            let ps_json = serde_json::to_string(&ib.protocol_settings)?;
            let ss_json = serde_json::to_string(&ib.stream_settings)?;
            let listen = if ib.listen.trim().is_empty() {
                "0.0.0.0"
            } else {
                ib.listen.trim()
            };
            let reset_month = if restoring {
                ib.last_reset_month.clone()
            } else {
                reset_cycle(updated.date_naive(), ib.auto_reset_day)
            };

            let affected = tx.execute(
                "UPDATE inbounds SET
                    tag = ?1, remark = ?2, enable = ?3, listen = ?4, port = ?5, protocol = ?6,
                    protocol_settings = ?7, stream_settings = ?8, total_quota_bytes = ?9,
                    expiry_time = ?10, auto_reset_day = ?11, updated_at = ?12,
                    last_reset_month = CASE WHEN ?14 <> 0 OR auto_reset_day <> ?11 THEN ?15 ELSE last_reset_month END
                 WHERE id = ?13",
                sql_params![
                    tag,
                    ib.remark.trim(),
                    ib.enable,
                    listen,
                    ib.port,
                    ib.protocol.as_str(),
                    ps_json,
                    ss_json,
                    ib.total_quota_bytes.max(0),
                    ib.expiry_time.max(0),
                    ib.auto_reset_day.clamp(0, 31),
                    if restoring { ib.updated_at } else { now },
                    id,
                    restoring,
                    reset_month
                ],
            )?;
            if affected == 0 {
                return Err(anyhow!("Inbound #{id} not found"));
            }

            if restoring || !ib.clients.is_empty() {
                if !ib.supports_multi_user() {
                    ib.clients.truncate(1);
                }
                Self::replace_inbound_clients_tx(tx, id, &mut ib, restoring, now)?;
            }
            Self::require_inbound_tx(tx, id)
        })
    }

    fn replace_inbound_clients_tx(
        tx: &mut SqlTx<'_>,
        id: i64,
        ib: &mut Inbound,
        restoring: bool,
        now: i64,
    ) -> Result<()> {
        let mut remaining: HashSet<i64> = tx
            .query_all("SELECT id FROM clients WHERE inbound_id = ?1", sql_params![id])?
            .into_iter()
            .map(|r| r.get_i64(0))
            .collect::<Result<_>>()?;
        // Reserve explicit peer addresses before assigning addresses to new peers.
        let clients = std::mem::take(&mut ib.clients);
        let mut peers: Vec<_> = clients
            .iter()
            .filter(|c| !c.wg_allowed_ips.trim().is_empty())
            .cloned()
            .collect();
        let mut inserted_explicit_id = false;
        for mut c in clients {
            if c.id > 0 {
                let owned = remaining.remove(&c.id);
                anyhow::ensure!(
                    owned || restoring,
                    "Client #{} is stale or does not belong to this inbound",
                    c.id
                );
                // Only advance the PG sequence when explicitly restoring a previously deleted ID,
                // never on ordinary edits of existing clients.
                if restoring && !owned {
                    inserted_explicit_id = true;
                }
            }
            let needs_address = ib.protocol == "wireguard" && c.wg_allowed_ips.trim().is_empty();
            Self::normalize_wireguard_client(ib, &mut c, &peers)?;
            if c.name.trim().is_empty() {
                c.name = ib.remark.trim().to_owned();
            }
            if !ib.supports_multi_user() {
                c.total_quota_bytes = ib.total_quota_bytes;
                c.expiry_time = ib.expiry_time;
            }
            if !restoring {
                c.up_bytes = 0;
                c.down_bytes = 0;
            }
            let created_at = if restoring && c.created_at > 0 {
                c.created_at
            } else {
                now
            };
            Self::write_client_tx(tx, id, &c, created_at)?;
            if needs_address {
                peers.push(c);
            }
        }
        if inserted_explicit_id {
            Self::sync_pg_sequence_monotonic(tx, "clients")?;
        }
        for old_id in remaining {
            tx.execute("DELETE FROM clients WHERE id = ?1", sql_params![old_id])?;
        }
        Ok(())
    }

    fn write_client_tx(
        tx: &mut SqlTx<'_>,
        inbound_id: i64,
        c: &ClientRecord,
        created_at: i64,
    ) -> Result<()> {
        let sub_id = c.sub_id.trim();
        let sub_id = if sub_id.is_empty() { "default" } else { sub_id };
        Self::ensure_subscription_for_sub_id_tx(tx, sub_id)?;

        let affected = if c.id > 0 {
            tx.execute(
                "INSERT INTO clients (id, inbound_id, name, enable, uuid, password, username, flow, sub_id,
                     up_bytes, down_bytes, total_quota_bytes, expiry_time, comment, created_at,
                     wg_private_key, wg_public_key, wg_preshared_key, wg_allowed_ips, wg_keepalive)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20)
                 ON CONFLICT(id) DO UPDATE SET name=excluded.name, enable=excluded.enable,
                     uuid=excluded.uuid, password=excluded.password, username=excluded.username,
                     flow=excluded.flow, sub_id=excluded.sub_id, total_quota_bytes=excluded.total_quota_bytes,
                     expiry_time=excluded.expiry_time, comment=excluded.comment,
                     wg_private_key=excluded.wg_private_key, wg_public_key=excluded.wg_public_key,
                     wg_preshared_key=excluded.wg_preshared_key, wg_allowed_ips=excluded.wg_allowed_ips,
                     wg_keepalive=excluded.wg_keepalive
                 WHERE clients.inbound_id = excluded.inbound_id",
                sql_params![
                    c.id,
                    inbound_id,
                    c.name.trim(),
                    c.enable,
                    c.uuid.trim(),
                    c.password.trim(),
                    c.username.trim(),
                    c.flow.trim(),
                    sub_id,
                    c.up_bytes,
                    c.down_bytes,
                    c.total_quota_bytes.max(0),
                    c.expiry_time.max(0),
                    c.comment.trim(),
                    created_at,
                    c.wg_private_key.trim(),
                    c.wg_public_key.trim(),
                    c.wg_preshared_key.trim(),
                    c.wg_allowed_ips.trim(),
                    c.wg_keepalive,
                ],
            )?
        } else {
            tx.execute(
                "INSERT INTO clients (inbound_id, name, enable, uuid, password, username, flow, sub_id,
                     up_bytes, down_bytes, total_quota_bytes, expiry_time, comment, created_at,
                     wg_private_key, wg_public_key, wg_preshared_key, wg_allowed_ips, wg_keepalive)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)",
                sql_params![
                    inbound_id,
                    c.name.trim(),
                    c.enable,
                    c.uuid.trim(),
                    c.password.trim(),
                    c.username.trim(),
                    c.flow.trim(),
                    sub_id,
                    c.up_bytes,
                    c.down_bytes,
                    c.total_quota_bytes.max(0),
                    c.expiry_time.max(0),
                    c.comment.trim(),
                    created_at,
                    c.wg_private_key.trim(),
                    c.wg_public_key.trim(),
                    c.wg_preshared_key.trim(),
                    c.wg_allowed_ips.trim(),
                    c.wg_keepalive,
                ],
            )?
        };
        anyhow::ensure!(affected == 1, "Client belongs to a different inbound");
        Ok(())
    }

    pub fn set_inbound_enable(&self, id: i64, enable: bool) -> Result<()> {
        let now = Utc::now().timestamp_millis();
        self.backend.execute(
            "UPDATE inbounds SET enable = ?1, updated_at = ?2 WHERE id = ?3",
            sql_params![enable, now, id],
        )?;
        Ok(())
    }

    pub fn delete_inbound(&self, id: i64) -> Result<()> {
        self.backend
            .execute("DELETE FROM inbounds WHERE id = ?1", sql_params![id])?;
        Ok(())
    }

    /// Keep the exact rows until Shoes has accepted the deletion.
    pub fn delete_config_rows(&self, table: ConfigTable, ids: &[i64]) -> Result<ConfigDeletion> {
        let tables: &'static [(&'static str, &'static str)] = match table {
            ConfigTable::Inbounds => &[("clients", "inbound_id"), ("inbounds", "id")],
            ConfigTable::OutboundGroups => &[("outbound_groups", "id")],
            ConfigTable::RoutingRules => &[("routing_rules", "id")],
            ConfigTable::DnsGroups => &[("dns_groups", "id")],
            ConfigTable::RuleSourceGroups => &[("rule_source_groups", "id")],
        };
        let ids_vec = ids.to_vec();
        self.backend.transaction(move |tx| {
            let mut deleted = ConfigDeletion {
                tables: Vec::new(),
                affected: 0,
            };
            for &(table, key) in tables {
                let sql = format!("DELETE FROM {table} WHERE {key} = ?1 RETURNING *");
                let mut rows = Vec::new();
                for &id in &ids_vec {
                    let returned = tx.query_all(&sql, sql_params![id])?;
                    for r in returned {
                        rows.push(r.into_values());
                    }
                }
                deleted.affected = rows.len();
                deleted.tables.push(DeletedRows { table, rows });
            }
            Ok(deleted)
        })
    }

    pub fn undo_config_deletion(&self, deleted: ConfigDeletion) -> Result<()> {
        self.backend.transaction(move |tx| {
            // Restore parent rows before rows that reference them.
            for DeletedRows { table, rows } in deleted.tables.into_iter().rev() {
                if let Some(first) = rows.first() {
                    let params = (1..=first.len())
                        .map(|i| format!("?{i}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    let sql = format!("INSERT INTO {table} VALUES ({params})");
                    for row in rows {
                        tx.execute(&sql, &row)?;
                    }
                    Self::sync_pg_sequence_monotonic(tx, table)?;
                }
            }
            Ok(())
        })
    }

    pub fn batch_set_inbounds_enable(&self, ids: &[i64], enable: bool) -> Result<usize> {
        if ids.is_empty() {
            return Ok(0);
        }
        let ids_vec = ids.to_vec();
        self.backend.transaction(move |tx| {
            let now = Utc::now().timestamp_millis();
            let mut affected = 0usize;
            for chunk in ids_vec.chunks(BATCH_ID_CHUNK) {
                let in_clause = build_in_placeholders(3, chunk.len());
                let sql = format!(
                    "UPDATE inbounds SET enable = ?1, updated_at = ?2 WHERE id IN ({in_clause})"
                );
                let mut params = Vec::with_capacity(2 + chunk.len());
                params.push(SqlVal::from(enable));
                params.push(SqlVal::from(now));
                params.extend(chunk.iter().copied().map(SqlVal::Int));
                affected += tx.execute(&sql, &params)?;
            }
            Ok(affected)
        })
    }

    pub fn batch_extend_inbounds_expiry(
        &self,
        ids: &[i64],
        extend_days: Option<i64>,
        set_expiry_time: Option<i64>,
        apply_to_clients: bool,
        re_enable_expired: bool,
    ) -> Result<usize> {
        if ids.is_empty() {
            return Ok(0);
        }
        let ids_vec = ids.to_vec();
        self.backend.transaction(move |tx| {
            let now = Utc::now().timestamp_millis();
            let mut affected = 0usize;

            for id in ids_vec {
                let cur = tx.query_opt(
                    "SELECT expiry_time, enable FROM inbounds WHERE id = ?1",
                    sql_params![id],
                )?;
                let Some(row) = cur else {
                    continue;
                };
                let cur_exp = row.get_i64(0)?;
                let cur_en = row.get_i64(1)?;

                let new_exp = if let Some(exact) = set_expiry_time {
                    exact.max(0)
                } else if let Some(days) = extend_days {
                    if days <= 0 {
                        return Err(anyhow!("extend_days must be greater than 0"));
                    }
                    let base = if cur_exp > now { cur_exp } else { now };
                    base.saturating_add(days.saturating_mul(86_400_000))
                } else {
                    return Err(anyhow!("Either extend_days or set_expiry_time is required"));
                };

                let should_enable = if re_enable_expired
                    && cur_en == 0
                    && cur_exp > 0
                    && cur_exp <= now
                    && (new_exp == 0 || new_exp > now)
                {
                    1i64
                } else {
                    cur_en
                };

                affected += tx.execute(
                    "UPDATE inbounds SET expiry_time = ?1, enable = ?2, updated_at = ?3 WHERE id = ?4",
                    sql_params![new_exp, should_enable, now, id],
                )?;

                if apply_to_clients {
                    if let Some(exact) = set_expiry_time {
                        tx.execute(
                            "UPDATE clients SET expiry_time = ?1 WHERE inbound_id = ?2",
                            sql_params![exact.max(0), id],
                        )?;
                    } else if let Some(days) = extend_days {
                        let delta = days.saturating_mul(86_400_000);
                        let cap = i64::MAX - delta;
                        tx.execute(
                            "UPDATE clients
                             SET expiry_time = (
                                 CASE
                                     WHEN (CASE WHEN expiry_time > ?1 THEN expiry_time ELSE ?1 END) > ?2
                                     THEN ?2
                                     ELSE (CASE WHEN expiry_time > ?1 THEN expiry_time ELSE ?1 END)
                                 END
                             ) + ?3
                             WHERE inbound_id = ?4",
                            sql_params![now, cap, delta, id],
                        )?;
                    }
                }
            }
            Ok(affected)
        })
    }

    pub fn batch_reset_inbounds_traffic(&self, ids: &[i64]) -> Result<usize> {
        if ids.is_empty() {
            return Ok(0);
        }
        let ids_vec = ids.to_vec();
        self.backend.transaction(move |tx| {
            let now = Utc::now().timestamp_millis();
            let mut affected = 0usize;
            for chunk in ids_vec.chunks(BATCH_ID_CHUNK) {
                let ib_in = build_in_placeholders(2, chunk.len());
                let ib_sql = format!(
                    "UPDATE inbounds SET up_bytes = 0, down_bytes = 0, updated_at = ?1 WHERE id IN ({ib_in})"
                );
                let mut ib_params = Vec::with_capacity(1 + chunk.len());
                ib_params.push(SqlVal::from(now));
                ib_params.extend(chunk.iter().copied().map(SqlVal::Int));
                affected += tx.execute(&ib_sql, &ib_params)?;

                let cl_in = build_in_placeholders(1, chunk.len());
                let cl_sql = format!(
                    "UPDATE clients SET up_bytes = 0, down_bytes = 0 WHERE inbound_id IN ({cl_in})"
                );
                let cl_params: Vec<SqlVal> = chunk.iter().copied().map(SqlVal::Int).collect();
                tx.execute(&cl_sql, &cl_params)?;
            }
            Ok(affected)
        })
    }

    pub fn batch_delete_inbounds(&self, ids: &[i64]) -> Result<usize> {
        if ids.is_empty() {
            return Ok(0);
        }
        let ids_vec = ids.to_vec();
        self.backend.transaction(move |tx| {
            let mut affected = 0usize;
            for chunk in ids_vec.chunks(BATCH_ID_CHUNK) {
                let in_clause = build_in_placeholders(1, chunk.len());
                let sql = format!("DELETE FROM inbounds WHERE id IN ({in_clause})");
                let params: Vec<SqlVal> = chunk.iter().copied().map(SqlVal::Int).collect();
                affected += tx.execute(&sql, &params)?;
            }
            Ok(affected)
        })
    }

    pub fn reset_inbound_traffic(&self, id: i64) -> Result<()> {
        anyhow::ensure!(
            self.batch_reset_inbounds_traffic(&[id])? == 1,
            "Inbound #{id} not found"
        );
        Ok(())
    }

    pub fn reset_all_traffic(&self) -> Result<()> {
        self.backend.transaction(|tx| {
            tx.execute("UPDATE inbounds SET up_bytes = 0, down_bytes = 0", sql_params![])?;
            tx.execute("UPDATE clients SET up_bytes = 0, down_bytes = 0", sql_params![])?;
            Ok(())
        })
    }

    /// Adds a client to an inbound (for AnyTLS / NaiveProxy / WireGuard multi-user inbounds).
    pub fn add_client(&self, inbound_id: i64, mut c: ClientRecord) -> Result<Inbound> {
        self.backend.transaction(move |tx| {
            let inbound = Self::require_inbound_tx(tx, inbound_id)?;
            if !inbound.supports_multi_user() && !inbound.clients.is_empty() {
                return Err(anyhow!(
                    "Protocol '{}' only supports 1 credential per port in shoes. Use Clone Inbound to allocate a dedicated port for a new client.",
                    inbound.protocol
                ));
            }
            Self::normalize_wireguard_client(&inbound, &mut c, &inbound.clients)?;
            c.id = 0;
            c.up_bytes = 0;
            c.down_bytes = 0;
            Self::write_client_tx(tx, inbound_id, &c, Utc::now().timestamp_millis())?;
            Self::require_inbound_tx(tx, inbound_id)
        })
    }

    fn client_inbound_id_tx(tx: &mut SqlTx<'_>, client_id: i64) -> Result<i64> {
        tx.query_opt(
            "SELECT inbound_id FROM clients WHERE id = ?1",
            sql_params![client_id],
        )?
        .ok_or_else(|| anyhow!("Client #{client_id} not found"))?
        .get_i64(0)
    }

    pub fn inbound_for_client(&self, client_id: i64) -> Result<Inbound> {
        self.backend.read_transaction(move |tx| {
            let id = Self::client_inbound_id_tx(tx, client_id)?;
            Self::require_inbound_tx(tx, id)
        })
    }

    pub fn update_client(&self, client_id: i64, mut c: ClientRecord) -> Result<Inbound> {
        self.backend.transaction(move |tx| {
            let inbound_id = Self::client_inbound_id_tx(tx, client_id)?;
            let mut inbound = Self::require_inbound_tx(tx, inbound_id)?;
            let pos = inbound
                .clients
                .iter()
                .position(|client| client.id == client_id)
                .context("Client missing from its inbound")?;
            let existing = inbound.clients.remove(pos);
            Self::normalize_wireguard_client(&inbound, &mut c, &inbound.clients)?;
            c.id = client_id;
            c.total_quota_bytes = c.total_quota_bytes.max(0);
            c.expiry_time = c.expiry_time.max(0);
            Self::write_client_tx(tx, inbound_id, &c, existing.created_at)?;
            Self::require_inbound_tx(tx, inbound_id)
        })
    }

    pub fn delete_client(&self, client_id: i64) -> Result<Inbound> {
        self.backend.transaction(move |tx| {
            let inbound_id = Self::client_inbound_id_tx(tx, client_id)?;
            let count = tx
                .query_one(
                    "SELECT COUNT(*) FROM clients WHERE inbound_id = ?1",
                    sql_params![inbound_id],
                )?
                .get_i64(0)?;
            anyhow::ensure!(
                count > 1,
                "An inbound must retain at least 1 client credential. Delete the inbound instead."
            );
            tx.execute("DELETE FROM clients WHERE id = ?1", sql_params![client_id])?;
            Self::require_inbound_tx(tx, inbound_id)
        })
    }

    fn reserved_range_ports(&self) -> Result<std::collections::BTreeSet<u16>> {
        let mut reserved = std::collections::BTreeSet::new();
        let sql = match self.backend.kind() {
            DbKind::Sqlite => format!(
                "SELECT port, json_extract(protocol_settings, '$.port_range') FROM inbounds WHERE {HAS_PORT_RANGE_SQLITE}"
            ),
            DbKind::Postgres => format!(
                "SELECT port, COALESCE(NULLIF(protocol_settings, '')::jsonb ->> 'port_range', '') FROM inbounds WHERE {HAS_PORT_RANGE_PG}"
            ),
        };
        let rows = self.backend.query_all(&sql, sql_params![])?;
        for r in rows {
            let port = r.get_u16(0)?;
            let raw = r.get_string(1)?;
            if raw.trim().is_empty() {
                continue;
            }
            for (lo, hi) in crate::yaml_gen::parse_port_ranges(port, &raw).unwrap_or_default() {
                reserved.extend(lo..=hi);
            }
        }
        Ok(reserved)
    }

    pub fn next_available_port(&self, start_port: u16) -> Result<u16> {
        let reserved = self.reserved_range_ports()?;
        let mut candidates = (start_port.max(1024)..=u16::MAX).filter(|p| !reserved.contains(p));
        let exhausted = || anyhow!("No available port at or above {}", start_port.max(1024));
        let mut candidate = candidates.next().ok_or_else(exhausted)?;
        let used_rows = self.backend.query_all(
            "SELECT DISTINCT port FROM inbounds WHERE port >= ?1 ORDER BY port",
            sql_params![candidate],
        )?;
        for r in used_rows {
            let used = r.get_u16(0)?;
            match used.cmp(&candidate) {
                std::cmp::Ordering::Less => continue,
                std::cmp::Ordering::Equal => {
                    candidate = candidates.next().ok_or_else(exhausted)?
                }
                std::cmp::Ordering::Greater => break,
            }
        }
        Ok(candidate)
    }

    /// Move every port in a hopping range by the same offset as its primary port.
    pub fn assign_inbound_port(&self, ib: &mut Inbound, start: u16, exact: bool) -> Result<()> {
        let ranges =
            crate::yaml_gen::parse_port_ranges(ib.port, &ib.protocol_settings.port_range)?;
        if ranges.is_empty() {
            ib.port = if exact {
                start
            } else {
                self.next_available_port(start)?
            };
            return Ok(());
        }
        let mut occupied = std::collections::BTreeSet::new();
        if !exact {
            occupied = self.reserved_range_ports()?;
            let rows = self
                .backend
                .query_all("SELECT DISTINCT port FROM inbounds", sql_params![])?;
            for r in rows {
                occupied.insert(r.get_u16(0)?);
            }
        }
        let mut candidate = i32::from(if exact { start } else { start.max(1024) });
        loop {
            let shift = candidate - i32::from(ib.port);
            let mut next = candidate;
            let mut parts = Vec::new();
            for &(lo, hi) in &ranges {
                let low = i32::from(lo) + shift;
                let high = i32::from(hi) + shift;
                if low < 1 && !exact {
                    next = next.max(candidate + 1 - low);
                    continue;
                }
                anyhow::ensure!(
                    low >= 1 && high <= i32::from(u16::MAX),
                    "Port range cannot fit at or above the requested port"
                );
                if let Some(&blocked) = occupied.range(low as u16..=high as u16).next_back() {
                    next = next.max(candidate + i32::from(blocked) - low + 1);
                }
                parts.push(if low == high {
                    low.to_string()
                } else {
                    format!("{low}-{high}")
                });
            }
            if next == candidate {
                ib.port = candidate as u16;
                ib.protocol_settings.port_range = parts.join(",");
                return Ok(());
            }
            candidate = next;
        }
    }

    /// Missing days remain null so a monitoring gap is distinct from an idle day.
    pub fn save_core_minute(&self, time: i64, metrics: serde_json::Value) -> Result<()> {
        let metrics_str = metrics.to_string();
        self.backend.transaction(move |tx| {
            tx.execute(
                "INSERT INTO core_minutes (time, metrics) VALUES (?1, ?2)
                 ON CONFLICT(time) DO UPDATE SET metrics = excluded.metrics",
                sql_params![time, metrics_str],
            )?;
            let cutoff = time - 86_400_000;
            tx.execute(
                "DELETE FROM core_minutes WHERE time <= ?1",
                sql_params![cutoff],
            )?;
            tx.execute(
                "DELETE FROM core_events WHERE time < ?1",
                sql_params![cutoff],
            )?;
            Ok(())
        })
    }

    pub fn record_core_event(&self, kind: &str) {
        if let Err(err) = self.backend.execute(
            "INSERT INTO core_events (time, kind) VALUES (?1, ?2)",
            sql_params![Utc::now().timestamp_millis(), kind],
        ) {
            tracing::warn!("Could not record core event: {err}");
        }
    }

    pub fn core_history(&self) -> Result<serde_json::Value> {
        let end = Utc::now().timestamp_millis() / 60_000 * 60_000;
        let start = end - 1439 * 60_000;
        let minute_rows = self.backend.query_all(
            "SELECT metrics FROM core_minutes WHERE time BETWEEN ?1 AND ?2 ORDER BY time",
            sql_params![start, end],
        )?;
        let mut minutes = Vec::with_capacity(minute_rows.len());
        for r in minute_rows {
            minutes.push(serde_json::from_str::<serde_json::Value>(&r.get_string(0)?)?);
        }
        let event_rows = self.backend.query_all(
            "SELECT time, kind FROM core_events WHERE time >= ?1 ORDER BY time",
            sql_params![start],
        )?;
        let mut events = Vec::with_capacity(event_rows.len());
        for r in event_rows {
            events.push(serde_json::json!({
                "time": r.get_i64(0)?,
                "kind": r.get_string(1)?
            }));
        }
        Ok(serde_json::json!({"start": start, "minutes": minutes, "events": events}))
    }

    pub fn daily_traffic(&self) -> Result<Vec<serde_json::Value>> {
        let today = chrono::Local::now().date_naive();
        let start = today - chrono::Duration::days(29);
        let start_str = start.format("%Y-%m-%d").to_string();
        let rows = self.backend.query_all(
            "SELECT day, up_bytes, down_bytes FROM daily_traffic WHERE day >= ?1",
            sql_params![start_str],
        )?;
        let mut map: HashMap<String, (i64, i64)> = HashMap::with_capacity(rows.len());
        for r in rows {
            map.insert(r.get_string(0)?, (r.get_i64(1)?, r.get_i64(2)?));
        }
        let mut out = Vec::with_capacity(30);
        for offset in 0..30 {
            let day = (start + chrono::Duration::days(offset))
                .format("%Y-%m-%d")
                .to_string();
            if let Some(&(up, down)) = map.get(&day) {
                out.push(serde_json::json!({
                    "day": day,
                    "up": up,
                    "down": down,
                }));
            } else {
                out.push(serde_json::json!({
                    "day": day,
                    "up": serde_json::Value::Null,
                    "down": serde_json::Value::Null,
                }));
            }
        }
        Ok(out)
    }

    /// Record the controller-wide daily delta alongside any per-inbound accounting.
    pub fn add_traffic_deltas(
        &self,
        deltas: &HashMap<String, (u64, u64)>,
        daily: Option<(&str, u64, u64)>,
    ) -> Result<()> {
        if deltas.is_empty() && daily.is_none() {
            return Ok(());
        }
        let deltas_vec: Vec<(String, u64, u64)> = deltas
            .iter()
            .filter(|(_, (up, down))| *up > 0 || *down > 0)
            .map(|(tag, (up, down))| (tag.clone(), *up, *down))
            .collect();
        let daily_owned = daily.map(|(d, u, dn)| (d.to_string(), u, dn));

        self.backend.transaction(move |tx| {
            if let Some((day, up, down)) = daily_owned {
                tx.execute(
                    "INSERT INTO daily_traffic (day, up_bytes, down_bytes) VALUES (?1, ?2, ?3)
                     ON CONFLICT(day) DO UPDATE SET
                         up_bytes = daily_traffic.up_bytes + excluded.up_bytes,
                         down_bytes = daily_traffic.down_bytes + excluded.down_bytes",
                    sql_params![day, up, down],
                )?;
            }
            if tx.kind() == DbKind::Postgres {
                // Batch all active inbound traffic deltas into 1 UPDATE ... FROM (VALUES ...) per 200 tags
                for chunk in deltas_vec.chunks(BATCH_ID_CHUNK) {
                    let mut tuples = Vec::with_capacity(chunk.len());
                    let mut params = Vec::with_capacity(chunk.len() * 3);
                    for (idx, (tag, up, down)) in chunk.iter().enumerate() {
                        let base = idx * 3;
                        tuples.push(format!(
                            "(?{}::text, ?{}::bigint, ?{}::bigint)",
                            base + 1,
                            base + 2,
                            base + 3
                        ));
                        params.push(SqlVal::Text(tag.clone()));
                        params.push(SqlVal::from(*up));
                        params.push(SqlVal::from(*down));
                    }
                    let sql = format!(
                        "UPDATE inbounds AS i
                         SET up_bytes = i.up_bytes + v.up_delta,
                             down_bytes = i.down_bytes + v.down_delta
                         FROM (VALUES {}) AS v(tag, up_delta, down_delta)
                         WHERE i.tag = v.tag",
                        tuples.join(", ")
                    );
                    tx.execute(&sql, &params)?;
                }
            } else {
                for (tag, up, down) in deltas_vec {
                    tx.execute(
                        "UPDATE inbounds SET up_bytes = up_bytes + ?1, down_bytes = down_bytes + ?2 WHERE tag = ?3",
                        sql_params![up, down, tag],
                    )?;
                }
            }
            Ok(())
        })
    }

    /// Checks monthly traffic reset, expiry timestamps, and traffic quotas (inbound & client level).
    /// Returns tags of any inbounds that were newly auto-disabled so caller can trigger hot-reload.
    #[allow(dead_code)]
    pub fn enforce_quotas_and_expiry(&self) -> Result<Vec<String>> {
        Ok(self.enforce_quotas_detailed()?.disabled_tags)
    }

    pub fn enforce_quotas_detailed(&self) -> Result<QuotaEnforcementOutcome> {
        self.enforce_quotas_at_detailed(Utc::now())
    }

    #[cfg(test)]
    fn enforce_quotas_at(&self, now_dt: chrono::DateTime<Utc>) -> Result<Vec<String>> {
        Ok(self.enforce_quotas_at_detailed(now_dt)?.disabled_tags)
    }

    fn enforce_quotas_at_detailed(
        &self,
        now_dt: chrono::DateTime<Utc>,
    ) -> Result<QuotaEnforcementOutcome> {
        let now_ms = now_dt.timestamp_millis();
        let current_month = now_dt.format("%Y-%m").to_string();
        let today = now_dt.date_naive();
        let cutoff_day = if today.succ_opt().unwrap().day() == 1 {
            31u32
        } else {
            today.day()
        };
        let previous_month = today
            .with_day(1)
            .unwrap()
            .pred_opt()
            .unwrap()
            .format("%Y-%m")
            .to_string();

        self.backend.transaction(move |tx| {
            // 1. Identify inbounds undergoing an actual monthly traffic reset (non-empty last_reset_month)
            //    so we also reset their client traffic counters and re-enable quota-exhausted (non-expired) ones.
            let reset_rows = tx.query_all(
                "SELECT id, tag, enable, total_quota_bytes, up_bytes, down_bytes, expiry_time
                 FROM inbounds
                 WHERE auto_reset_day > 0
                   AND last_reset_month <> ''
                   AND last_reset_month < CASE WHEN auto_reset_day <= ?1 THEN ?2 ELSE ?3 END",
                sql_params![cutoff_day, current_month.clone(), previous_month.clone()],
            )?;
            let mut reset_ids: Vec<i64> = Vec::with_capacity(reset_rows.len());
            let mut reenabled_tags: Vec<String> = Vec::new();
            let mut reenable_ids: Vec<i64> = Vec::new();
            for r in &reset_rows {
                let id = r.get_i64(0)?;
                let tag = r.get_string(1)?;
                let enable = r.get_i64(2)?;
                let quota = r.get_i64(3)?;
                let up = r.get_i64(4)?;
                let down = r.get_i64(5)?;
                let expiry = r.get_i64(6)?;
                reset_ids.push(id);
                let not_expired = expiry == 0 || expiry > now_ms;
                if enable == 0 && quota > 0 && up.saturating_add(down) >= quota && not_expired {
                    reenable_ids.push(id);
                    reenabled_tags.push(tag);
                }
            }

            // Catch up after downtime. An empty legacy marker establishes a baseline without zeroing.
            tx.execute(
                "UPDATE inbounds SET
                     up_bytes = CASE WHEN last_reset_month = '' THEN up_bytes ELSE 0 END,
                     down_bytes = CASE WHEN last_reset_month = '' THEN down_bytes ELSE 0 END,
                     last_reset_month = CASE WHEN auto_reset_day <= ?1 THEN ?2 ELSE ?3 END
                 WHERE auto_reset_day > 0
                   AND last_reset_month < CASE WHEN auto_reset_day <= ?1 THEN ?2 ELSE ?3 END",
                sql_params![cutoff_day, current_month, previous_month],
            )?;

            if !reset_ids.is_empty() {
                for chunk in reset_ids.chunks(BATCH_ID_CHUNK) {
                    let ph = build_in_placeholders(1, chunk.len());
                    let vals: Vec<SqlVal> = chunk.iter().copied().map(SqlVal::Int).collect();
                    tx.execute(
                        &format!("UPDATE clients SET up_bytes = 0, down_bytes = 0 WHERE inbound_id IN ({ph})"),
                        &vals,
                    )?;
                }
            }
            if !reenable_ids.is_empty() {
                for chunk in reenable_ids.chunks(BATCH_ID_CHUNK) {
                    let ph = build_in_placeholders(2, chunk.len());
                    let mut vals = Vec::with_capacity(chunk.len() + 1);
                    vals.push(SqlVal::Int(now_ms));
                    vals.extend(chunk.iter().copied().map(SqlVal::Int));
                    tx.execute(
                        &format!("UPDATE inbounds SET enable = 1, updated_at = ?1 WHERE id IN ({ph})"),
                        &vals,
                    )?;
                }
            }

            // 2. Disable expired or over-quota inbounds
            let disabled_inbound_rows = tx.query_all(
                "UPDATE inbounds SET enable = 0, updated_at = ?1 WHERE id IN (
                    SELECT id FROM inbounds WHERE enable = 1 AND expiry_time > 0 AND expiry_time <= ?1
                    UNION ALL
                    SELECT id FROM inbounds WHERE enable = 1 AND total_quota_bytes > 0
                        AND up_bytes + down_bytes >= total_quota_bytes
                 ) RETURNING tag",
                sql_params![now_ms],
            )?;
            let mut disabled_set: HashSet<String> = HashSet::new();
            let mut disabled_tags: Vec<String> = Vec::new();
            for r in disabled_inbound_rows {
                let tag = r.get_string(0)?;
                if disabled_set.insert(tag.clone()) {
                    disabled_tags.push(tag);
                }
            }

            // 3. Disable expired or over-quota individual clients and mark their parent inbound for reload
            let disabled_client_rows = tx.query_all(
                "UPDATE clients SET enable = 0 WHERE id IN (
                    SELECT id FROM clients WHERE enable = 1 AND expiry_time > 0 AND expiry_time <= ?1
                    UNION ALL
                    SELECT id FROM clients WHERE enable = 1 AND total_quota_bytes > 0
                        AND up_bytes + down_bytes >= total_quota_bytes
                 ) RETURNING inbound_id",
                sql_params![now_ms],
            )?;
            let mut affected_ib_ids: Vec<i64> = Vec::new();
            for r in disabled_client_rows {
                let iid = r.get_i64(0)?;
                if !affected_ib_ids.contains(&iid) {
                    affected_ib_ids.push(iid);
                }
            }
            if !affected_ib_ids.is_empty() {
                for chunk in affected_ib_ids.chunks(BATCH_ID_CHUNK) {
                    let ph = build_in_placeholders(1, chunk.len());
                    let vals: Vec<SqlVal> = chunk.iter().copied().map(SqlVal::Int).collect();
                    let tag_rows = tx.query_all(
                        &format!("SELECT tag FROM inbounds WHERE enable = 1 AND id IN ({ph})"),
                        &vals,
                    )?;
                    for r in tag_rows {
                        let tag = r.get_string(0)?;
                        if disabled_set.insert(tag.clone()) {
                            disabled_tags.push(tag);
                        }
                    }
                }
            }

            Ok(QuotaEnforcementOutcome {
                disabled_tags,
                reenabled_tags,
            })
        })
    }

    // ==================== Certificates ====================

    fn query_records<T>(
        &self,
        select: &str,
        order: &str,
        id: Option<i64>,
        mut decode: impl FnMut(&SqlRow) -> Result<T>,
    ) -> Result<Vec<T>> {
        let (sql, params): (String, Vec<SqlVal>) = match id {
            Some(i) => (format!("{select} WHERE id = ?1"), vec![SqlVal::Int(i)]),
            None => (format!("{select} ORDER BY {order}"), Vec::new()),
        };
        let rows = self.backend.query_all(&sql, &params)?;
        rows.iter().map(&mut decode).collect()
    }

    pub fn list_certificates(&self) -> Result<Vec<CertificateRecord>> {
        self.read_certificates(None)
    }

    pub fn get_certificate(&self, id: i64) -> Result<Option<CertificateRecord>> {
        Ok(self.read_certificates(Some(id))?.pop())
    }

    fn read_certificates(&self, id: Option<i64>) -> Result<Vec<CertificateRecord>> {
        self.query_records(
            "SELECT id, name, cert_type, cert_file, key_file, domains_json, email,
                    directory_url, terms_of_service, challenge_type, http01_listen, remark, created_at
             FROM certificates",
            "id ASC",
            id,
            |r| {
                let domains_str = r.get_string(5)?;
                Ok(CertificateRecord {
                    id: r.get_i64(0)?,
                    name: r.get_string(1)?,
                    cert_type: r.get_string(2)?,
                    cert_file: r.get_string(3)?,
                    key_file: r.get_string(4)?,
                    domains: serde_json::from_str(&domains_str).unwrap_or_default(),
                    email: r.get_string(6)?,
                    directory_url: r.get_string(7)?,
                    terms_of_service: r.get_string(8)?,
                    challenge_type: r.get_string(9)?,
                    http01_listen: r.get_string(10)?,
                    remark: r.get_string(11)?,
                    created_at: r.get_i64(12)?,
                })
            },
        )
    }

    pub fn save_certificate(&self, c: CertificateRecord) -> Result<CertificateRecord> {
        let name = c.name.trim();
        if name.is_empty() {
            return Err(anyhow!("Certificate source name must not be empty"));
        }
        let domains_json = serde_json::to_string(&c.domains)?;
        let now = Utc::now().timestamp_millis();
        let id = if c.id > 0 {
            self.backend.execute(
                "UPDATE certificates SET
                    name = ?1, cert_type = ?2, cert_file = ?3, key_file = ?4, domains_json = ?5,
                    email = ?6, directory_url = ?7, terms_of_service = ?8, challenge_type = ?9,
                    http01_listen = ?10, remark = ?11
                 WHERE id = ?12",
                sql_params![
                    name,
                    c.cert_type.trim(),
                    c.cert_file.trim(),
                    c.key_file.trim(),
                    domains_json,
                    c.email.trim(),
                    c.directory_url.trim(),
                    c.terms_of_service.trim(),
                    c.challenge_type.trim(),
                    c.http01_listen.trim(),
                    c.remark.trim(),
                    c.id
                ],
            )?;
            c.id
        } else {
            self.backend
                .mutate_query_one(
                    "INSERT INTO certificates (
                        name, cert_type, cert_file, key_file, domains_json, email,
                        directory_url, terms_of_service, challenge_type, http01_listen, remark, created_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                     RETURNING id",
                    sql_params![
                        name,
                        c.cert_type.trim(),
                        c.cert_file.trim(),
                        c.key_file.trim(),
                        domains_json,
                        c.email.trim(),
                        c.directory_url.trim(),
                        c.terms_of_service.trim(),
                        c.challenge_type.trim(),
                        c.http01_listen.trim(),
                        c.remark.trim(),
                        now
                    ],
                )?
                .get_i64(0)?
        };
        self.get_certificate(id)?
            .ok_or_else(|| anyhow!("failed to reload certificate"))
    }

    pub fn restore_certificate(&self, c: &CertificateRecord) -> Result<()> {
        let domains_json = serde_json::to_string(&c.domains)?;
        let c = c.clone();
        self.backend.transaction(move |tx| {
            tx.execute(
                "INSERT INTO certificates (
                    id, name, cert_type, cert_file, key_file, domains_json, email,
                    directory_url, terms_of_service, challenge_type, http01_listen, remark, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                 ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    cert_type = excluded.cert_type,
                    cert_file = excluded.cert_file,
                    key_file = excluded.key_file,
                    domains_json = excluded.domains_json,
                    email = excluded.email,
                    directory_url = excluded.directory_url,
                    terms_of_service = excluded.terms_of_service,
                    challenge_type = excluded.challenge_type,
                    http01_listen = excluded.http01_listen,
                    remark = excluded.remark,
                    created_at = excluded.created_at",
                sql_params![
                    c.id,
                    c.name.trim(),
                    c.cert_type.trim(),
                    c.cert_file.trim(),
                    c.key_file.trim(),
                    domains_json,
                    c.email.trim(),
                    c.directory_url.trim(),
                    c.terms_of_service.trim(),
                    c.challenge_type.trim(),
                    c.http01_listen.trim(),
                    c.remark.trim(),
                    c.created_at
                ],
            )?;
            Self::sync_pg_sequence_monotonic(tx, "certificates")?;
            Ok(())
        })
    }

    pub fn delete_certificate(&self, id: i64) -> Result<()> {
        self.backend
            .execute("DELETE FROM certificates WHERE id = ?1", sql_params![id])?;
        Ok(())
    }

    // ==================== Outbound Groups & Routing Rules ====================

    pub fn list_outbound_groups(&self) -> Result<Vec<OutboundGroupRecord>> {
        self.read_outbound_groups(None)
    }

    pub fn get_outbound_group(&self, id: i64) -> Result<Option<OutboundGroupRecord>> {
        Ok(self.read_outbound_groups(Some(id))?.pop())
    }

    fn read_outbound_groups(&self, id: Option<i64>) -> Result<Vec<OutboundGroupRecord>> {
        self.query_records(
            "SELECT id, name, enable, group_type, default_member, test_url, interval_secs,
                    timeout_ms, tolerance_ms, members_json, raw_chains_yaml, remark
             FROM outbound_groups",
            "id ASC",
            id,
            |r| {
                let m_str = r.get_string(9)?;
                Ok(OutboundGroupRecord {
                    id: r.get_i64(0)?,
                    name: r.get_string(1)?,
                    enable: r.get_bool(2)?,
                    group_type: r.get_string(3)?,
                    default_member: r.get_string(4)?,
                    test_url: r.get_string(5)?,
                    interval_secs: r.get_i64(6)?.max(1) as u64,
                    timeout_ms: r.get_i64(7)?.max(100) as u64,
                    tolerance_ms: r.get_i64(8)?.max(0) as u64,
                    members: serde_json::from_str(&m_str).unwrap_or_default(),
                    raw_chains_yaml: r.get_string(10)?,
                    remark: r.get_string(11)?,
                })
            },
        )
    }

    pub fn save_outbound_group(&self, g: OutboundGroupRecord) -> Result<OutboundGroupRecord> {
        let name = g.name.trim();
        if name.is_empty() || matches!(name.to_uppercase().as_str(), "DIRECT" | "REJECT" | "GLOBAL")
        {
            return Err(anyhow!(
                "Outbound group name must be non-empty and cannot be DIRECT, REJECT, or GLOBAL"
            ));
        }
        let m_json = serde_json::to_string(&g.members)?;
        let id = if g.id > 0 {
            self.backend.execute(
                "UPDATE outbound_groups SET
                    name = ?1, enable = ?2, group_type = ?3, default_member = ?4, test_url = ?5,
                    interval_secs = ?6, timeout_ms = ?7, tolerance_ms = ?8, members_json = ?9,
                    raw_chains_yaml = ?10, remark = ?11
                 WHERE id = ?12",
                sql_params![
                    name,
                    g.enable,
                    g.group_type.trim(),
                    g.default_member.trim(),
                    g.test_url.trim(),
                    g.interval_secs as i64,
                    g.timeout_ms as i64,
                    g.tolerance_ms as i64,
                    m_json,
                    g.raw_chains_yaml,
                    g.remark.trim(),
                    g.id
                ],
            )?;
            g.id
        } else {
            self.backend
                .mutate_query_one(
                    "INSERT INTO outbound_groups (
                        name, enable, group_type, default_member, test_url, interval_secs,
                        timeout_ms, tolerance_ms, members_json, raw_chains_yaml, remark
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                     RETURNING id",
                    sql_params![
                        name,
                        g.enable,
                        g.group_type.trim(),
                        g.default_member.trim(),
                        g.test_url.trim(),
                        g.interval_secs as i64,
                        g.timeout_ms as i64,
                        g.tolerance_ms as i64,
                        m_json,
                        g.raw_chains_yaml,
                        g.remark.trim(),
                    ],
                )?
                .get_i64(0)?
        };
        self.get_outbound_group(id)?
            .ok_or_else(|| anyhow!("failed to reload outbound group"))
    }

    pub fn delete_outbound_group(&self, id: i64) -> Result<()> {
        self.backend
            .execute("DELETE FROM outbound_groups WHERE id = ?1", sql_params![id])?;
        Ok(())
    }

    pub fn list_routing_rules(&self) -> Result<Vec<RoutingRuleRecord>> {
        self.read_routing_rules(None)
    }

    pub fn get_routing_rule(&self, id: i64) -> Result<Option<RoutingRuleRecord>> {
        Ok(self.read_routing_rules(Some(id))?.pop())
    }

    fn read_routing_rules(&self, id: Option<i64>) -> Result<Vec<RoutingRuleRecord>> {
        self.query_records(
            "SELECT id, priority, enable, remark, match_type, match_value, action, outbound,
                    no_resolve, override_address
             FROM routing_rules",
            "priority ASC, id ASC",
            id,
            |r| {
                Ok(RoutingRuleRecord {
                    id: r.get_i64(0)?,
                    priority: r.get_i64(1)?,
                    enable: r.get_bool(2)?,
                    remark: r.get_string(3)?,
                    match_type: r.get_string(4)?,
                    match_value: r.get_string(5)?,
                    action: r.get_string(6)?,
                    outbound: r.get_string(7)?,
                    no_resolve: r.get_bool(8)?,
                    override_address: r.get_string(9)?,
                })
            },
        )
    }

    pub fn save_routing_rule(&self, r: RoutingRuleRecord) -> Result<RoutingRuleRecord> {
        let id = if r.id > 0 {
            self.backend.execute(
                "UPDATE routing_rules SET
                    priority = ?1, enable = ?2, remark = ?3, match_type = ?4,
                    match_value = ?5, action = ?6, outbound = ?7, no_resolve = ?8,
                    override_address = ?9
                 WHERE id = ?10",
                sql_params![
                    r.priority,
                    r.enable,
                    r.remark.trim(),
                    r.match_type.trim(),
                    r.match_value.trim(),
                    r.action.trim(),
                    r.outbound.trim(),
                    r.no_resolve,
                    r.override_address.trim(),
                    r.id
                ],
            )?;
            r.id
        } else {
            self.backend
                .mutate_query_one(
                    "INSERT INTO routing_rules (
                        priority, enable, remark, match_type, match_value, action, outbound,
                        no_resolve, override_address
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                     RETURNING id",
                    sql_params![
                        r.priority,
                        r.enable,
                        r.remark.trim(),
                        r.match_type.trim(),
                        r.match_value.trim(),
                        r.action.trim(),
                        r.outbound.trim(),
                        r.no_resolve,
                        r.override_address.trim()
                    ],
                )?
                .get_i64(0)?
        };
        self.get_routing_rule(id)?
            .ok_or_else(|| anyhow!("failed to reload routing rule"))
    }

    pub fn delete_routing_rule(&self, id: i64) -> Result<()> {
        self.backend
            .execute("DELETE FROM routing_rules WHERE id = ?1", sql_params![id])?;
        Ok(())
    }

    // ==================== DNS Groups ====================

    pub fn list_dns_groups(&self) -> Result<Vec<DnsGroupRecord>> {
        self.read_dns_groups(None)
    }

    pub fn get_dns_group(&self, id: i64) -> Result<Option<DnsGroupRecord>> {
        Ok(self.read_dns_groups(Some(id))?.pop())
    }

    fn read_dns_groups(&self, id: Option<i64>) -> Result<Vec<DnsGroupRecord>> {
        self.query_records(
            "SELECT id, name, enable, servers_json, hosts_json, remark, created_at
             FROM dns_groups",
            "id ASC",
            id,
            |r| {
                let s_str = r.get_string(3)?;
                let h_str = r.get_string(4)?;
                Ok(DnsGroupRecord {
                    id: r.get_i64(0)?,
                    name: r.get_string(1)?,
                    enable: r.get_bool(2)?,
                    servers: serde_json::from_str(&s_str).unwrap_or_default(),
                    hosts: serde_json::from_str(&h_str).unwrap_or_default(),
                    remark: r.get_string(5)?,
                    created_at: r.get_i64(6)?,
                })
            },
        )
    }

    pub fn save_dns_group(&self, g: DnsGroupRecord) -> Result<DnsGroupRecord> {
        let name = g.name.trim();
        if name.is_empty() || name.eq_ignore_ascii_case("system") {
            return Err(anyhow!(
                "DNS group name must be non-empty and cannot be reserved name 'system'"
            ));
        }
        let s_json = serde_json::to_string(&g.servers)?;
        let h_json = serde_json::to_string(&g.hosts)?;
        let now = Utc::now().timestamp_millis();
        let id = if g.id > 0 {
            self.backend.execute(
                "UPDATE dns_groups SET name = ?1, enable = ?2, servers_json = ?3, hosts_json = ?4, remark = ?5
                 WHERE id = ?6",
                sql_params![name, g.enable, s_json, h_json, g.remark.trim(), g.id],
            )?;
            g.id
        } else {
            self.backend
                .mutate_query_one(
                    "INSERT INTO dns_groups (name, enable, servers_json, hosts_json, remark, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     RETURNING id",
                    sql_params![name, g.enable, s_json, h_json, g.remark.trim(), now],
                )?
                .get_i64(0)?
        };
        self.get_dns_group(id)?
            .ok_or_else(|| anyhow!("failed to reload DNS group"))
    }

    pub fn delete_dns_group(&self, id: i64) -> Result<()> {
        self.backend
            .execute("DELETE FROM dns_groups WHERE id = ?1", sql_params![id])?;
        Ok(())
    }

    // ==================== Rule Source Groups (GeoIP / GeoSite / SRS / MRS) ====================

    pub fn list_rule_source_groups(&self) -> Result<Vec<RuleSourceGroupRecord>> {
        self.read_rule_source_groups(None)
    }

    pub fn get_rule_source_group(&self, id: i64) -> Result<Option<RuleSourceGroupRecord>> {
        Ok(self.read_rule_source_groups(Some(id))?.pop())
    }

    fn read_rule_source_groups(&self, id: Option<i64>) -> Result<Vec<RuleSourceGroupRecord>> {
        self.query_records(
            "SELECT id, name, enable, items_json, remark, created_at
             FROM rule_source_groups",
            "id ASC",
            id,
            |r| {
                let items_str = r.get_string(3)?;
                Ok(RuleSourceGroupRecord {
                    id: r.get_i64(0)?,
                    name: r.get_string(1)?,
                    enable: r.get_bool(2)?,
                    items: serde_json::from_str(&items_str).unwrap_or_default(),
                    remark: r.get_string(4)?,
                    created_at: r.get_i64(5)?,
                })
            },
        )
    }

    pub fn save_rule_source_group(
        &self,
        g: RuleSourceGroupRecord,
    ) -> Result<RuleSourceGroupRecord> {
        let name = g.name.trim();
        if name.is_empty() {
            return Err(anyhow!("Rule source group name must not be empty"));
        }
        let items_json = serde_json::to_string(&g.items)?;
        let now = Utc::now().timestamp_millis();
        let id = if g.id > 0 {
            self.backend.execute(
                "UPDATE rule_source_groups SET name = ?1, enable = ?2, items_json = ?3, remark = ?4
                 WHERE id = ?5",
                sql_params![name, g.enable, items_json, g.remark.trim(), g.id],
            )?;
            g.id
        } else {
            self.backend
                .mutate_query_one(
                    "INSERT INTO rule_source_groups (name, enable, items_json, remark, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     RETURNING id",
                    sql_params![name, g.enable, items_json, g.remark.trim(), now],
                )?
                .get_i64(0)?
        };
        self.get_rule_source_group(id)?
            .ok_or_else(|| anyhow!("failed to reload rule source group"))
    }

    pub fn update_rule_source_items(&self, id: i64, items: &[RuleSourceItem]) -> Result<()> {
        let items_json = serde_json::to_string(items)?;
        self.backend.execute(
            "UPDATE rule_source_groups SET items_json = ?1 WHERE id = ?2",
            sql_params![items_json, id],
        )?;
        Ok(())
    }

    pub fn delete_rule_source_group(&self, id: i64) -> Result<()> {
        self.backend.execute(
            "DELETE FROM rule_source_groups WHERE id = ?1",
            sql_params![id],
        )?;
        Ok(())
    }

    // ==================== Subscriptions ====================

    fn subscription_from_row(r: &SqlRow) -> Result<SubscriptionRecord> {
        Ok(SubscriptionRecord {
            id: r.get_i64(0)?,
            sub_id: r.get_string(1)?,
            token: r.get_string(2)?,
            name: r.get_string(3)?,
            enable: r.get_bool(4)?,
            template: r.get_string(5)?,
            include_cluster: r.get_bool(6)?,
            created_at: r.get_i64(7)?,
        })
    }

    pub fn list_subscriptions(&self) -> Result<Vec<SubscriptionRecord>> {
        self.read_subscriptions(None)
    }

    pub fn get_subscription(&self, id: i64) -> Result<Option<SubscriptionRecord>> {
        Ok(self.read_subscriptions(Some(id))?.pop())
    }

    fn read_subscriptions(&self, id: Option<i64>) -> Result<Vec<SubscriptionRecord>> {
        self.query_records(
            "SELECT id, sub_id, token, name, enable, template, include_cluster, created_at FROM subscriptions",
            "id ASC",
            id,
            Self::subscription_from_row,
        )
    }

    pub fn find_subscription_by_token(&self, token: &str) -> Result<Option<SubscriptionRecord>> {
        self.backend
            .query_opt(
                "SELECT id, sub_id, token, name, enable, template, include_cluster, created_at
                 FROM subscriptions WHERE token = ?1 AND enable = 1",
                sql_params![token],
            )?
            .map(|r| Self::subscription_from_row(&r))
            .transpose()
    }

    /// Aggregates local traffic, quota, earliest expiry, and enabled node count for a subscription
    /// using indexed SQL without loading all inbounds/clients into memory.
    pub fn local_subscription_usage(&self, sub_id: &str) -> Result<SubUsageSummary> {
        let trimmed = sub_id.trim();
        let match_all = trimmed.eq_ignore_ascii_case("all") || trimmed == "*";
        let row = if match_all {
            self.backend.query_one(
                "SELECT
                    COUNT(*),
                    CAST(COALESCE(SUM(CASE WHEN i.up_bytes > 0 THEN i.up_bytes ELSE 0 END), 0) AS BIGINT),
                    CAST(COALESCE(SUM(CASE WHEN i.down_bytes > 0 THEN i.down_bytes ELSE 0 END), 0) AS BIGINT),
                    CAST(COALESCE(SUM(CASE WHEN i.total_quota_bytes > 0 THEN i.total_quota_bytes ELSE 0 END), 0) AS BIGINT),
                    COALESCE(MIN(CASE WHEN i.expiry_time > 0 THEN i.expiry_time END), 0)
                 FROM inbounds i
                 WHERE i.enable <> 0 AND i.protocol <> 'portforward'
                   AND EXISTS (
                       SELECT 1 FROM clients c
                       WHERE c.inbound_id = i.id AND c.enable <> 0
                   )",
                sql_params![],
            )?
        } else {
            self.backend.query_one(
                "SELECT
                    COUNT(*),
                    CAST(COALESCE(SUM(CASE WHEN i.up_bytes > 0 THEN i.up_bytes ELSE 0 END), 0) AS BIGINT),
                    CAST(COALESCE(SUM(CASE WHEN i.down_bytes > 0 THEN i.down_bytes ELSE 0 END), 0) AS BIGINT),
                    CAST(COALESCE(SUM(CASE WHEN i.total_quota_bytes > 0 THEN i.total_quota_bytes ELSE 0 END), 0) AS BIGINT),
                    COALESCE(MIN(CASE WHEN i.expiry_time > 0 THEN i.expiry_time END), 0)
                 FROM inbounds i
                 WHERE i.enable <> 0 AND i.protocol <> 'portforward'
                   AND EXISTS (
                       SELECT 1 FROM clients c
                       WHERE c.inbound_id = i.id AND c.enable <> 0 AND c.sub_id = ?1
                   )",
                sql_params![trimmed],
            )?
        };
        Ok(SubUsageSummary {
            matched_nodes: row.get_i64(0)?.max(0) as usize,
            up_bytes: row.get_i64(1)?.max(0) as u64,
            down_bytes: row.get_i64(2)?.max(0) as u64,
            total_quota_bytes: row.get_i64(3)?.max(0) as u64,
            min_expiry_ms: row.get_i64(4)?,
        })
    }

    /// Point-lookup for a single client's usage summary by exact UUID (case-insensitive) or
    /// password, backed by `idx_clients_uuid_lower` and `idx_clients_password`.
    pub fn find_client_usage_by_credential(
        &self,
        credential: &str,
    ) -> Result<Option<ClientUsageSummary>> {
        let q = credential.trim();
        if q.len() < 8 {
            return Ok(None);
        }
        let q_lower = q.to_ascii_lowercase();
        let row = self
            .backend
            .query_opt(
                "SELECT c.name, c.enable, c.total_quota_bytes, c.expiry_time,
                        i.enable, i.up_bytes, i.down_bytes, i.total_quota_bytes, i.expiry_time
                 FROM clients c
                 JOIN inbounds i ON i.id = c.inbound_id
                 WHERE c.uuid <> '' AND LOWER(c.uuid) = ?1
                 ORDER BY i.id ASC, c.id ASC
                 LIMIT 1",
                sql_params![q_lower],
            )?
            .or(self.backend.query_opt(
                "SELECT c.name, c.enable, c.total_quota_bytes, c.expiry_time,
                        i.enable, i.up_bytes, i.down_bytes, i.total_quota_bytes, i.expiry_time
                 FROM clients c
                 JOIN inbounds i ON i.id = c.inbound_id
                 WHERE c.password <> '' AND c.password = ?1
                 ORDER BY i.id ASC, c.id ASC
                 LIMIT 1",
                sql_params![q],
            )?);

        let Some(r) = row else {
            return Ok(None);
        };
        let c_name = r.get_string(0)?;
        let c_enable = r.get_bool(1)?;
        let c_quota = r.get_i64(2)?;
        let c_expiry = r.get_i64(3)?;
        let i_enable = r.get_bool(4)?;
        let i_up = r.get_i64(5)?.max(0) as u64;
        let i_down = r.get_i64(6)?.max(0) as u64;
        let i_quota = r.get_i64(7)?;
        let i_expiry = r.get_i64(8)?;

        let quota_bytes = if c_quota > 0 {
            c_quota as u64
        } else if i_quota > 0 {
            i_quota as u64
        } else {
            0
        };
        let expiry_ms = if c_expiry > 0 { c_expiry } else { i_expiry };

        Ok(Some(ClientUsageSummary {
            client_name: c_name,
            active: i_enable && c_enable,
            up_bytes: i_up,
            down_bytes: i_down,
            quota_bytes,
            expiry_ms,
        }))
    }

    pub fn subscriptions_with_counts(&self) -> Result<Vec<(SubscriptionRecord, i64)>> {
        let rows = self.backend.query_all(
            "WITH counts AS (
                 SELECT c.sub_id, COUNT(*) AS nodes
                 FROM clients c JOIN inbounds i ON i.id = c.inbound_id
                 WHERE c.enable <> 0 AND i.enable <> 0 AND i.protocol <> 'portforward'
                 GROUP BY c.sub_id
             )
             SELECT s.id, s.sub_id, s.token, s.name, s.enable, s.template, s.include_cluster, s.created_at,
                    CASE WHEN LOWER(s.sub_id) = 'all' OR s.sub_id = '*'
                         THEN (SELECT CAST(COALESCE(SUM(nodes), 0) AS BIGINT) FROM counts)
                         ELSE COALESCE(counts.nodes, 0) END
             FROM subscriptions s LEFT JOIN counts ON counts.sub_id = s.sub_id
             ORDER BY s.id",
            sql_params![],
        )?;
        rows.iter()
            .map(|r| Ok((Self::subscription_from_row(r)?, r.get_i64(8)?)))
            .collect()
    }

    pub fn save_subscription(&self, s: SubscriptionRecord) -> Result<SubscriptionRecord> {
        let sub_id = s.sub_id.trim();
        if sub_id.is_empty() {
            return Err(anyhow!("sub_id must not be empty"));
        }
        let token = if s.token.trim().is_empty() {
            generate_random_alnum(22)
        } else {
            s.token.trim().to_string()
        };
        let name = if s.name.trim().is_empty() {
            sub_id
        } else {
            s.name.trim()
        };
        let template = match s.template.trim().to_ascii_lowercase().as_str() {
            "minimal" | "global_direct" | "bypass_cn" | "streaming" => {
                s.template.trim().to_ascii_lowercase()
            }
            _ => String::new(),
        };
        let now = Utc::now().timestamp_millis();
        let id = if s.id > 0 {
            self.backend.execute(
                "UPDATE subscriptions SET sub_id = ?1, token = ?2, name = ?3, enable = ?4, template = ?5, include_cluster = ?6 WHERE id = ?7",
                sql_params![sub_id, token, name, s.enable, template, s.include_cluster, s.id],
            )?;
            s.id
        } else {
            self.backend
                .mutate_query_one(
                    "INSERT INTO subscriptions (sub_id, token, name, enable, template, include_cluster, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     RETURNING id",
                    sql_params![sub_id, token, name, s.enable, template, s.include_cluster, now],
                )?
                .get_i64(0)?
        };
        self.get_subscription(id)?
            .ok_or_else(|| anyhow!("failed to reload subscription"))
    }

    pub fn rotate_subscription_token(&self, id: i64) -> Result<SubscriptionRecord> {
        let new_tok = generate_random_alnum(22);
        self.backend.execute(
            "UPDATE subscriptions SET token = ?1 WHERE id = ?2",
            sql_params![new_tok, id],
        )?;
        self.get_subscription(id)?
            .ok_or_else(|| anyhow!("subscription not found"))
    }

    pub fn delete_subscription(&self, id: i64) -> Result<()> {
        self.backend
            .execute("DELETE FROM subscriptions WHERE id = ?1", sql_params![id])?;
        Ok(())
    }

    // ==================== Cluster Nodes & Local Federation Identity ====================

    fn cluster_node_from_row(r: &SqlRow) -> Result<ClusterNodeRecord> {
        Ok(ClusterNodeRecord {
            id: r.get_i64(0)?,
            name: r.get_string(1)?,
            region: r.get_string(2)?,
            region_flag: r.get_string(3)?,
            api_url: r.get_string(4)?,
            api_token: r.get_string(5)?,
            share_host_override: r.get_string(6)?,
            allow_insecure: r.get_bool(7)?,
            enable: r.get_bool(8)?,
            include_in_sub: r.get_bool(9)?,
            node_prefix: r.get_string(10)?,
            remark: r.get_string(11)?,
            sort_order: r.get_i64(12)?,
            created_at: r.get_i64(13)?,
            updated_at: r.get_i64(14)?,
        })
    }

    pub fn list_cluster_nodes(&self) -> Result<Vec<ClusterNodeRecord>> {
        self.read_cluster_nodes(None)
    }

    pub fn get_cluster_node(&self, id: i64) -> Result<Option<ClusterNodeRecord>> {
        Ok(self.read_cluster_nodes(Some(id))?.pop())
    }

    fn read_cluster_nodes(&self, id: Option<i64>) -> Result<Vec<ClusterNodeRecord>> {
        self.query_records(
            "SELECT id, name, region, region_flag, api_url, api_token, share_host_override,
                    allow_insecure, enable, include_in_sub, node_prefix, remark, sort_order,
                    created_at, updated_at
             FROM cluster_nodes",
            "sort_order ASC, id ASC",
            id,
            Self::cluster_node_from_row,
        )
    }

    pub fn save_cluster_node(&self, mut n: ClusterNodeRecord) -> Result<ClusterNodeRecord> {
        n.name = n.name.trim().to_string();
        if n.name.is_empty() {
            return Err(anyhow!("Cluster node name must not be empty"));
        }
        let normalized_url = normalize_cluster_api_url(&n.api_url)?;
        n.api_url = normalized_url;
        n.region = n.region.trim().to_string();
        n.region_flag = n.region_flag.trim().to_string();
        n.api_token = n.api_token.trim().to_string();
        n.share_host_override = n.share_host_override.trim().to_string();
        n.node_prefix = n.node_prefix.trim().to_string();
        n.remark = n.remark.trim().to_string();

        let now = Utc::now().timestamp_millis();
        let id = if n.id > 0 {
            let existing_token = self
                .backend
                .query_opt(
                    "SELECT api_token FROM cluster_nodes WHERE id = ?1",
                    sql_params![n.id],
                )?
                .map(|r| r.get_string(0))
                .transpose()?;
            let Some(prev_tok) = existing_token else {
                return Err(anyhow!("Cluster node #{} not found", n.id));
            };
            let final_token = if n.api_token.is_empty() {
                prev_tok
            } else {
                n.api_token.clone()
            };
            if final_token.is_empty() {
                return Err(anyhow!("Remote node API token must not be empty"));
            }
            self.backend.execute(
                "UPDATE cluster_nodes SET
                    name = ?1, region = ?2, region_flag = ?3, api_url = ?4, api_token = ?5,
                    share_host_override = ?6, allow_insecure = ?7, enable = ?8,
                    include_in_sub = ?9, node_prefix = ?10, remark = ?11, sort_order = ?12,
                    updated_at = ?13
                 WHERE id = ?14",
                sql_params![
                    n.name,
                    n.region,
                    n.region_flag,
                    n.api_url,
                    final_token,
                    n.share_host_override,
                    n.allow_insecure,
                    n.enable,
                    n.include_in_sub,
                    n.node_prefix,
                    n.remark,
                    n.sort_order,
                    now,
                    n.id
                ],
            )?;
            n.id
        } else {
            if n.api_token.is_empty() {
                return Err(anyhow!("Remote node API token must not be empty"));
            }
            self.backend
                .mutate_query_one(
                    "INSERT INTO cluster_nodes (
                        name, region, region_flag, api_url, api_token, share_host_override,
                        allow_insecure, enable, include_in_sub, node_prefix, remark, sort_order,
                        created_at, updated_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13)
                     RETURNING id",
                    sql_params![
                        n.name,
                        n.region,
                        n.region_flag,
                        n.api_url,
                        n.api_token,
                        n.share_host_override,
                        n.allow_insecure,
                        n.enable,
                        n.include_in_sub,
                        n.node_prefix,
                        n.remark,
                        n.sort_order,
                        now
                    ],
                )?
                .get_i64(0)?
        };
        self.get_cluster_node(id)?
            .ok_or_else(|| anyhow!("failed to reload cluster node"))
    }

    pub fn delete_cluster_node(&self, id: i64) -> Result<()> {
        self.backend
            .execute("DELETE FROM cluster_nodes WHERE id = ?1", sql_params![id])?;
        Ok(())
    }

    pub fn get_cluster_local_config(&self) -> Result<ClusterLocalConfig> {
        let rows = self.backend.query_all(
            "SELECT key, value FROM settings WHERE key IN (
                'cluster_instance_id',
                'cluster_local_name',
                'cluster_local_region',
                'cluster_local_region_flag',
                'cluster_api_token'
            )",
            sql_params![],
        )?;
        let mut cfg = ClusterLocalConfig::default();
        for row in rows {
            let k = row.get_string(0)?;
            let v = row.get_string(1)?;
            match k.as_str() {
                "cluster_instance_id" => cfg.instance_id = v,
                "cluster_local_name" => cfg.local_name = v,
                "cluster_local_region" => cfg.local_region = v,
                "cluster_local_region_flag" => cfg.local_region_flag = v,
                "cluster_api_token" => cfg.api_token = v,
                _ => {}
            }
        }

        if cfg.instance_id.trim().is_empty() {
            cfg.instance_id = generate_uuid();
            self.backend.execute(
                "INSERT INTO settings (key, value) VALUES ('cluster_instance_id', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                sql_params![cfg.instance_id.clone()],
            )?;
        }
        Ok(cfg)
    }

    pub fn get_cluster_api_token(&self) -> Result<Option<String>> {
        self.backend
            .query_opt(
                "SELECT value FROM settings WHERE key = 'cluster_api_token'",
                sql_params![],
            )?
            .map(|r| r.get_string(0))
            .transpose()
    }

    pub fn save_cluster_local_identity(
        &self,
        local_name: &str,
        local_region: &str,
        local_region_flag: &str,
    ) -> Result<ClusterLocalConfig> {
        let pairs = [
            ("cluster_local_name", local_name.trim().to_string()),
            ("cluster_local_region", local_region.trim().to_string()),
            (
                "cluster_local_region_flag",
                local_region_flag.trim().to_string(),
            ),
        ];
        let sql = build_settings_batch_sql(pairs.len(), true);
        let mut vals = Vec::with_capacity(pairs.len() * 2);
        for (k, v) in pairs {
            vals.push(SqlVal::from(k));
            vals.push(SqlVal::from(v));
        }
        self.backend.execute(&sql, &vals)?;
        self.get_cluster_local_config()
    }

    pub fn rotate_cluster_api_token(&self) -> Result<String> {
        let token = format!("sp_{}", generate_random_alnum(40));
        self.set_setting_kv("cluster_api_token", &token)?;
        Ok(token)
    }

    pub fn revoke_cluster_api_token(&self) -> Result<()> {
        self.set_setting_kv("cluster_api_token", "")
    }

    pub fn get_cluster_instance_id(&self) -> Result<Option<String>> {
        self.backend
            .query_opt(
                "SELECT value FROM settings WHERE key = 'cluster_instance_id'",
                sql_params![],
            )?
            .map(|r| r.get_string(0))
            .transpose()
    }

    pub fn verify_cluster_api_token(&self, candidate: &str) -> bool {
        let cand = candidate.trim();
        if cand.is_empty() {
            return false;
        }
        let stored_opt = match self.get_cluster_api_token() {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("failed to read cluster_api_token from database: {e:#}");
                return false;
            }
        };
        let Some(raw) = stored_opt else {
            return false;
        };
        let stored = raw.trim();
        if stored.is_empty() {
            return false;
        }
        let d_stored = ring::digest::digest(&ring::digest::SHA256, stored.as_bytes());
        let d_cand = ring::digest::digest(&ring::digest::SHA256, cand.as_bytes());
        let diff = d_stored
            .as_ref()
            .iter()
            .zip(d_cand.as_ref().iter())
            .fold(0u8, |acc, (&a, &b)| acc | (a ^ b));
        diff == 0 && stored.len() == cand.len()
    }
}

pub fn is_blocked_metadata_host(host: &str) -> bool {
    let h = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if h == "metadata.google.internal" || h == "metadata.goog" || h == "instance-data" {
        return true;
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => v4.is_link_local() || v4.is_unspecified(),
            std::net::IpAddr::V6(v6) => {
                let segs = v6.segments();
                // Link-local fe80::/10, unspecified ::, or AWS IPv6 IMDS fd00:ec2::254
                v6.is_unspecified()
                    || (segs[0] & 0xffc0) == 0xfe80
                    || v6.to_string().eq_ignore_ascii_case("fd00:ec2::254")
            }
        };
    }
    false
}

pub fn normalize_cluster_api_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(anyhow!("Remote panel API URL must not be empty"));
    }
    let mut parsed = url::Url::parse(trimmed)
        .with_context(|| format!("Invalid remote panel URL '{trimmed}'"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(anyhow!("Remote panel URL must use http:// or https://"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(anyhow!(
            "Remote panel URL must not contain embedded credentials"
        ));
    }
    let Some(host) = parsed.host_str() else {
        return Err(anyhow!("Remote panel URL must include a host"));
    };
    if is_blocked_metadata_host(host) {
        return Err(anyhow!(
            "Remote panel URL cannot target link-local or cloud metadata hosts"
        ));
    }
    parsed.set_query(None);
    parsed.set_fragment(None);
    let mut s = parsed.to_string().trim_end_matches('/').to_string();
    for suffix in ["/api/cluster/export", "/api/status", "/api"] {
        if let Some(stripped) = s.strip_suffix(suffix) {
            s = stripped.trim_end_matches('/').to_string();
            break;
        }
    }
    Ok(s)
}

pub fn normalize_base_path(p: &str) -> String {
    let trimmed = p.trim().trim_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        format!("/{trimmed}")
    }
}

pub(crate) fn overlapping_port(ranges: &[(u16, u16)], other: u16, spec: &str) -> Option<u16> {
    if ranges.iter().any(|&(lo, hi)| (lo..=hi).contains(&other)) {
        return Some(other);
    }
    let others = crate::yaml_gen::parse_port_ranges(other, spec).ok()?;
    ranges.iter().find_map(|&(lo, hi)| {
        others
            .iter()
            .find_map(|&(a, b)| (lo <= b && a <= hi).then(|| lo.max(a)))
    })
}

// Month containing the most recent scheduled reset, using UTC as the accounting clock.
fn reset_cycle(date: NaiveDate, reset_day: i64) -> String {
    if reset_day <= 0 {
        return String::new();
    }
    let month = if i64::from(date.day()) >= reset_day || date.succ_opt().unwrap().day() == 1 {
        date
    } else {
        date.with_day(1).unwrap().pred_opt().unwrap()
    };
    month.format("%Y-%m").to_string()
}

pub fn validated_base_path(path: &str) -> Result<String> {
    let path = normalize_base_path(path);
    if path == "/sub" || path.starts_with("/sub/") {
        anyhow::bail!("The /sub path is reserved for public subscriptions");
    }
    let url = url::Url::parse(&format!("http://localhost{path}"))?;
    if url.path() != path || url.query().is_some() || url.fragment().is_some() {
        anyhow::bail!(
            "Panel base path must be a URL path without dot segments, query or fragment"
        );
    }
    Ok(path)
}

fn next_wg_peer_ips(ib: &Inbound, existing: &[ClientRecord]) -> Result<String> {
    let mut v4_prefix: Option<[u8; 3]> = None;
    let mut v6_prefix = None;
    let mut used_host: std::collections::HashSet<u8> = std::collections::HashSet::new();
    used_host.insert(0);

    let addrs = if ib.protocol_settings.wg_server_addresses.is_empty() {
        vec!["10.77.0.1/32".to_string(), "fd77::1/128".to_string()]
    } else {
        ib.protocol_settings.wg_server_addresses.clone()
    };
    for a in &addrs {
        let ip_part = a.split('/').next().unwrap_or("").trim();
        if let Ok(std::net::IpAddr::V4(v4)) = ip_part.parse::<std::net::IpAddr>() {
            let o = v4.octets();
            v4_prefix = Some([o[0], o[1], o[2]]);
            used_host.insert(o[3]);
        } else if let Ok(std::net::IpAddr::V6(v6)) = ip_part.parse::<std::net::IpAddr>() {
            let segs = v6.segments();
            v6_prefix = Some(segs);
            if segs[7] <= 254 {
                used_host.insert(segs[7] as u8);
            }
        }
    }
    for peer in existing {
        for tok in peer.wg_allowed_ips.split([',', ';', ' ', '\n']) {
            let ip_part = tok.split('/').next().unwrap_or("").trim();
            if let Ok(std::net::IpAddr::V4(v4)) = ip_part.parse::<std::net::IpAddr>() {
                used_host.insert(v4.octets()[3]);
            } else if let Ok(std::net::IpAddr::V6(v6)) = ip_part.parse::<std::net::IpAddr>() {
                let last = v6.segments()[7];
                if last <= 254 {
                    used_host.insert(last as u8);
                }
            }
        }
    }
    let host_id = (2u8..=254u8)
        .find(|n| !used_host.contains(n))
        .context("No free WireGuard peer address in the automatic allocation range")?;
    let mut out = Vec::new();
    if let Some([a, b, c]) = v4_prefix {
        out.push(format!("{a}.{b}.{c}.{host_id}/32"));
    }
    if let Some(mut segments) = v6_prefix {
        segments[7] = u16::from(host_id);
        out.push(format!("{}/128", std::net::Ipv6Addr::from(segments)));
    }
    if out.is_empty() {
        out.push(format!("10.77.0.{host_id}/32"));
    }
    Ok(out.join(", "))
}

pub fn default_client_for_inbound(ib: &Inbound, idx: usize) -> ClientRecord {
    let vision = (ib.stream_settings.security == "reality" && ib.stream_settings.reality.vision)
        || (ib.stream_settings.security == "tls" && ib.stream_settings.tls.vision);
    let cipher = if ib.protocol_settings.cipher.is_empty() {
        "2022-blake3-aes-256-gcm"
    } else {
        ib.protocol_settings.cipher.as_str()
    };
    let password = if ib.protocol == "shadowsocks" && cipher.starts_with("2022-blake3-") {
        crate::crypto_util::generate_ss2022_password(cipher)
            .unwrap_or_else(|_| generate_random_alnum(24))
    } else {
        generate_random_alnum(20)
    };
    let (wg_private_key, wg_public_key, wg_preshared_key, wg_allowed_ips) =
        if ib.protocol == "wireguard" {
            let (priv_k, pub_k, psk) = crate::crypto_util::generate_wireguard_keypair();
            // Allocate the address under the same transaction that inserts the peer.
            (priv_k, pub_k, psk, String::new())
        } else {
            (String::new(), String::new(), String::new(), String::new())
        };
    ClientRecord {
        id: 0,
        inbound_id: ib.id,
        name: if ib.remark.trim().is_empty() {
            format!("client-{idx}")
        } else {
            ib.remark.trim().to_string()
        },
        enable: true,
        uuid: generate_uuid(),
        password,
        username: format!("user{idx}"),
        flow: if ib.protocol == "vless" && vision {
            "xtls-rprx-vision".to_string()
        } else {
            String::new()
        },
        sub_id: "default".to_string(),
        up_bytes: 0,
        down_bytes: 0,
        total_quota_bytes: ib.total_quota_bytes,
        expiry_time: ib.expiry_time,
        comment: String::new(),
        created_at: Utc::now().timestamp_millis(),
        wg_private_key,
        wg_public_key,
        wg_preshared_key,
        wg_allowed_ips,
        wg_keepalive: 25,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, to_value};

    #[test]
    fn inbound_edits_keep_client_ids_accounting_and_rollback_rows() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Database::open(&dir.path().join("panel.db"), dir.path())?;
        let mut ib = db.create_inbound(serde_json::from_value(json!({
            "protocol":"anytls", "remark":"test", "port":23456,
            "clients":[{"name":"one","total_quota_bytes":999},{"name":"two","expiry_time":123}]
        }))?)?;
        let first_id = ib.clients[0].id;
        db.backend.execute(
            "UPDATE clients SET up_bytes=70,down_bytes=40 WHERE id=?1",
            sql_params![first_id],
        )?;
        ib.remark = "renamed".into();
        let saved = db.update_inbound(ib.id, ib)?;
        let c = &saved.clients[0];
        assert_eq!(
            (c.id, c.up_bytes, c.down_bytes, c.total_quota_bytes),
            (first_id, 70, 40, 999)
        );
        assert_eq!(saved.clients[1].expiry_time, 123);
        let mut changed = saved.clone();
        changed.clients.remove(0);
        db.update_inbound(saved.id, changed)?;
        let restored = db.restore_inbound(saved.clone())?;
        assert_eq!(to_value(&restored.clients)?, to_value(&saved.clients)?);
        let deleted = db.delete_config_rows(ConfigTable::Inbounds, &[saved.id, saved.id])?;
        assert_eq!(deleted.affected, 1);
        assert!(db.get_inbound(saved.id)?.is_none());
        db.undo_config_deletion(deleted)?;
        assert_eq!(to_value(db.get_inbound(saved.id)?)?, to_value(restored)?);
        Ok(())
    }

    #[test]
    fn port_search_uses_the_full_range_and_detects_exhaustion() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Database::open(&dir.path().join("panel.db"), dir.path())?;
        for port in [65529, 65530, 65532, 65533, 65534] {
            db.create_inbound(serde_json::from_value(
                json!({"protocol":"socks","remark":"p","port":port}),
            )?)?;
        }
        assert_eq!(db.next_available_port(65529)?, 65531);
        assert_eq!(db.next_available_port(65532)?, 65535);
        db.create_inbound(serde_json::from_value(
            json!({"protocol":"socks","remark":"last","port":65535}),
        )?)?;
        assert!(db.next_available_port(65532).is_err());
        Ok(())
    }

    #[test]
    fn ranged_inbounds_reserve_secondary_ports_and_reassign_the_whole_range() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Database::open(&dir.path().join("panel.db"), dir.path())?;
        let mut ib = db.create_inbound(serde_json::from_value(json!({
            "protocol":"hysteria2","remark":"hop","port":22000,
            "protocol_settings":{"port_range":"22000-22004,22010"}
        }))?)?;
        assert_eq!(db.next_available_port(22002)?, 22005);
        let conflict: Inbound = serde_json::from_value(json!({
            "protocol":"hysteria2","remark":"overlap","port":21999,
            "protocol_settings":{"port_range":"21999,22003"}
        }))?;
        assert!(db.create_inbound(conflict).is_err());
        db.assign_inbound_port(&mut ib, 22001, false)?;
        assert_eq!(ib.port, 22005);
        assert_eq!(ib.protocol_settings.port_range, "22005-22009,22015");
        db.create_inbound(ib)?;
        assert_eq!(db.next_available_port(22002)?, 22011);
        Ok(())
    }

    #[test]
    fn incompatible_restore_preserves_live_data_and_older_backup_migrates() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Database::open(&dir.path().join("live.db"), dir.path())?;
        db.set_setting_kv("public_host", "live.example")?;
        let other = Database::open(&dir.path().join("old.db"), dir.path())?;
        other.set_setting_kv("public_host", "old.example")?;
        other
            .backend
            .execute_batch("ALTER TABLE subscriptions DROP COLUMN template")?;
        let old = other.backup_snapshot()?;
        other
            .backend
            .execute_batch("ALTER TABLE clients RENAME COLUMN name TO legacy_name")?;
        assert!(db.restore_from_bytes(&other.backup_snapshot()?).is_err());
        assert_eq!(db.get_settings()?.public_host, "live.example");
        let before = db.restore_from_bytes(&old)?;
        assert_eq!(db.get_settings()?.public_host, "old.example");
        assert_eq!(db.list_subscriptions()?[0].template, "");
        let safety = std::fs::read(dir.path().join("backups").join(before))?;
        db.restore_from_bytes(&safety)?;
        assert_eq!(db.get_settings()?.public_host, "live.example");
        Ok(())
    }

    #[test]
    fn failed_client_reset_rolls_back_inbound_totals() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Database::open(&dir.path().join("panel.db"), dir.path())?;
        let ib = db.create_inbound(serde_json::from_value(
            json!({"protocol":"anytls","remark":"q","port":23456}),
        )?)?;
        db.add_traffic_deltas(&HashMap::from([(ib.tag, (13, 21))]), None)?;
        db.backend.execute_batch(
            "CREATE TRIGGER reject_reset BEFORE UPDATE OF up_bytes ON clients
             BEGIN SELECT RAISE(ABORT, 'reset failure'); END;",
        )?;
        assert!(db.reset_inbound_traffic(ib.id).is_err());
        assert!(db.reset_all_traffic().is_err());
        let totals = db.inbound_totals()?;
        assert_eq!((totals.up_bytes, totals.down_bytes), (13, 21));
        Ok(())
    }

    #[test]
    fn monthly_reset_on_31st_runs_once_in_short_months_and_catches_up() -> Result<()> {
        use chrono::TimeZone;
        let dir = tempfile::tempdir()?;
        let db = Database::open(&dir.path().join("panel.db"), dir.path())?;
        let ib = db.create_inbound(serde_json::from_value(json!({
            "protocol":"socks","remark":"quota","port":24000,"auto_reset_day":31
        }))?)?;
        db.backend.execute(
            "UPDATE inbounds SET last_reset_month='2024-01', up_bytes=5",
            sql_params![],
        )?;
        let run = |month, day| {
            db.enforce_quotas_at(Utc.with_ymd_and_hms(2024, month, day, 12, 0, 0).unwrap())
        };
        run(2, 28)?;
        assert_eq!(db.inbound_totals()?.up_bytes, 5);
        run(2, 29)?;
        assert_eq!(db.inbound_totals()?.up_bytes, 0);
        db.add_traffic_deltas(&HashMap::from([(ib.tag, (7, 0))]), None)?;
        run(2, 29)?;
        run(3, 1)?;
        assert_eq!(db.inbound_totals()?.up_bytes, 7);
        run(4, 2)?;
        assert_eq!(db.inbound_totals()?.up_bytes, 0);
        assert_eq!(db.get_inbound(ib.id)?.unwrap().last_reset_month, "2024-03");
        Ok(())
    }

    #[test]
    fn wireguard_ipv6_only_auto_allocation_has_no_duplicates() -> Result<()> {
        let mut ib: Inbound =
            serde_json::from_value(json!({"protocol":"wireguard","port":51820,"remark":"v6"}))?;
        ib.protocol_settings.wg_server_addresses = vec!["fd77:1::beef:1/128".into()];
        let mut peers = Vec::new();
        for host in 2..=254 {
            let ips = next_wg_peer_ips(&ib, &peers)?;
            assert_eq!(ips, format!("fd77:1::beef:{host:x}/128"));
            peers.push(ClientRecord {
                wg_allowed_ips: ips,
                ..Default::default()
            });
        }
        assert!(next_wg_peer_ips(&ib, &peers).is_err());
        Ok(())
    }

    #[test]
    fn core_history_keeps_recent_minutes_and_events() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Database::open(&dir.path().join("panel.db"), dir.path())?;
        let now = Utc::now().timestamp_millis() / 60_000 * 60_000;
        let old = now - 86_400_000;
        db.save_core_minute(old, json!({"time":old}))?;
        db.save_core_minute(now, json!({"time":now,"cpu":15}))?;
        db.record_core_event("restart");
        let history = db.core_history()?;
        assert_eq!(history["minutes"], json!([{"time":now,"cpu":15}]));
        assert_eq!(history["events"][0]["kind"], "restart");
        Ok(())
    }

    #[test]
    fn daily_proxy_history_survives_counter_resets_and_reopen() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("panel.db");
        let db = Database::open(&file, dir.path())?;
        let rows = db.daily_traffic()?;
        assert_eq!(rows.len(), 30);
        assert!(rows.iter().all(|r| r["up"].is_null()));
        let yesterday = rows[28]["day"].as_str().unwrap();
        let today = rows[29]["day"].as_str().unwrap();
        let empty = HashMap::new();
        db.add_traffic_deltas(&empty, Some((yesterday, 0, 0)))?;
        db.add_traffic_deltas(&empty, Some((today, 19, 27)))?;
        db.add_traffic_deltas(&empty, Some((today, 3, 4)))?;
        db.reset_all_traffic()?;
        drop(db);
        let rows = Database::open(&file, dir.path())?.daily_traffic()?;
        assert_eq!(rows[28], json!({"day": yesterday, "up": 0, "down": 0}));
        assert_eq!(rows[29], json!({"day": today, "up": 22, "down": 31}));
        Ok(())
    }

    #[test]
    fn subscription_counts_include_only_enabled_nodes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Database::open(&dir.path().join("panel.db"), dir.path())?;
        db.backend.execute_batch(
            "INSERT INTO subscriptions(sub_id, token, name, enable, created_at)
             VALUES ('aLl','all-token','',1,0), ('*','star-token','',1,0),
                    ('team','team-token','',0,0), ('TEAM','upper-token','',1,0);
             INSERT INTO inbounds
               (id,tag,remark,port,enable,protocol,protocol_settings,stream_settings,created_at,updated_at)
             VALUES (1,'a','',1001,1,'anytls','{}','{}',0,0),
                    (2,'b','',1002,0,'anytls','{}','{}',0,0);
             INSERT INTO clients(inbound_id,name,sub_id,enable,created_at)
             VALUES (1,'one','team',1,0), (1,'two','team',1,0), (1,'three','other',1,0),
                    (1,'disabled','team',0,0), (2,'disabled inbound','team',1,0);",
        )?;
        let counts: Vec<_> = db
            .subscriptions_with_counts()?
            .into_iter()
            .map(|(_, n)| n)
            .collect();
        assert_eq!(counts, [0, 3, 3, 2, 0]);
        db.backend.execute("DELETE FROM clients", sql_params![])?;
        assert!(db.subscriptions_with_counts()?.iter().all(|(_, n)| *n == 0));
        Ok(())
    }

    #[test]
    fn clash_settings_are_live_and_missing_defaults_are_seeded_on_open() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("panel.db");
        let db = Database::open(&file, dir.path())?;
        let (addr, secret) = db.clash_api_settings()?;
        assert_eq!(addr, "127.0.0.1:19090");
        assert!(!secret.is_empty());
        db.set_setting_kv("clash_api_secret", "changed")?;
        db.set_setting_kv("clash_api_addr", "")?;
        assert_eq!(db.clash_api_settings()?, (String::new(), "changed".into()));
        db.backend.execute(
            "DELETE FROM settings WHERE key='clash_api_addr'",
            sql_params![],
        )?;
        drop(db);
        let reopened = Database::open(&file, dir.path())?;
        assert_eq!(reopened.clash_api_settings()?, (addr, "changed".into()));
        assert_eq!(reopened.get_settings()?.clash_api_secret, "changed");
        Ok(())
    }

    #[test]
    fn status_totals_and_single_inbound_match_list_semantics() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Database::open(&dir.path().join("panel.db"), dir.path())?;
        assert_eq!(
            to_value(db.inbound_totals()?)?,
            json!({
                "up_bytes": 0, "down_bytes": 0, "inbounds_total": 0,
                "inbounds_enabled": 0, "clients_total": 0
            })
        );
        db.backend.execute_batch(
            "INSERT INTO inbounds
               (id, tag, remark, port, enable, protocol, protocol_settings, stream_settings,
                up_bytes, down_bytes, total_quota_bytes, expiry_time, created_at, updated_at)
             VALUES (1,'a','',1001,0,'vless','{}','{}',12,8,1000,900,0,0),
                    (2,'b','',1002,1,'anytls','{}','{}',20,30,2000,800,0,0);
             INSERT INTO clients (id,inbound_id,name,enable,up_bytes,created_at)
             VALUES (10,2,'first',0,7,0), (11,1,'single',1,3,0), (12,2,'last',1,9,0);",
        )?;
        assert_eq!(
            to_value(db.inbound_totals()?)?,
            json!({
                "up_bytes": 32, "down_bytes": 38, "inbounds_total": 2,
                "inbounds_enabled": 1, "clients_total": 3
            })
        );
        let list = db.list_inbounds()?;
        for inbound in &list {
            assert_eq!(to_value(db.get_inbound(inbound.id)?)?, to_value(inbound)?);
        }
        assert!(db.get_inbound(999)?.is_none());
        let single = &list[0].clients[0];
        assert_eq!(
            (
                single.up_bytes,
                single.down_bytes,
                single.total_quota_bytes,
                single.expiry_time
            ),
            (12, 8, 1000, 900)
        );
        let multi: Vec<_> = list[1].clients.iter().map(|c| (c.id, c.up_bytes)).collect();
        assert_eq!(multi, [(10, 7), (12, 9)]);
        Ok(())
    }

    #[test]
    fn cluster_token_single_lookup_and_error_propagation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Database::open(&dir.path().join("panel.db"), dir.path())?;

        // Initially disabled; missing or empty key both reject tokens cleanly
        assert!(!db.verify_cluster_api_token("sp_anything"));
        let cfg0 = db.get_cluster_local_config()?;
        assert!(!cfg0.instance_id.is_empty());
        assert_eq!(
            db.get_cluster_instance_id()?.as_deref(),
            Some(cfg0.instance_id.as_str())
        );

        let saved = db.save_cluster_local_identity("HK-01", "HK", "🇭🇰")?;
        assert_eq!(saved.instance_id, cfg0.instance_id);
        assert_eq!(saved.local_name, "HK-01");
        assert_eq!(saved.local_region, "HK");
        assert_eq!(saved.local_region_flag, "🇭🇰");

        let tok = db.rotate_cluster_api_token()?;
        assert!(db.verify_cluster_api_token(&tok));
        assert!(!db.verify_cluster_api_token(&format!("{tok}x")));
        assert!(!db.verify_cluster_api_token(""));

        // Deleting the token row distinguishes missing key (Ok(None)) from DB error
        db.backend.execute(
            "DELETE FROM settings WHERE key = 'cluster_api_token'",
            sql_params![],
        )?;
        assert_eq!(db.get_cluster_api_token()?, None);
        assert!(!db.verify_cluster_api_token(&tok));

        // Real database error must propagate as Err instead of being swallowed into empty defaults
        db.backend.execute_batch("DROP TABLE settings;")?;
        assert!(db.get_cluster_api_token().is_err());
        assert!(db.get_cluster_local_config().is_err());
        assert!(!db.verify_cluster_api_token(&tok));
        Ok(())
    }

    /// RAII guard that creates an isolated temporary PostgreSQL database for integration tests
    /// and ALWAYS drops only that temporary database on exit (never touching existing databases).
    struct TempPgDb {
        admin_url: String,
        db_name: String,
        test_url: String,
    }

    impl TempPgDb {
        fn create(base_url: &str) -> Result<Self> {
            let mut admin_parsed = url::Url::parse(base_url)
                .with_context(|| format!("invalid PostgreSQL URL: {base_url}"))?;
            admin_parsed.set_path("/postgres");
            let admin_url = admin_parsed.to_string();

            let db_name = format!(
                "shoes_panel_test_{}",
                generate_random_alnum(10).to_ascii_lowercase()
            );
            let admin = SqlBackend::open_postgres(&admin_url)?;
            admin.execute_batch(&format!("CREATE DATABASE \"{db_name}\";"))?;

            let mut test_parsed = admin_parsed;
            test_parsed.set_path(&format!("/{db_name}"));
            let test_url = test_parsed.to_string();
            Ok(Self {
                admin_url,
                db_name,
                test_url,
            })
        }
    }

    impl Drop for TempPgDb {
        fn drop(&mut self) {
            if let Ok(admin) = SqlBackend::open_postgres(&self.admin_url) {
                let _ = admin.execute(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = ?1 AND pid <> pg_backend_pid()",
                    sql_params![self.db_name.clone()],
                );
                let _ = admin.execute_batch(&format!("DROP DATABASE IF EXISTS \"{}\";", self.db_name));
            }
        }
    }

    /// Full end-to-end PostgreSQL integration test covering schema, auth, 2FA, inbounds, clients,
    /// port ranges (including 10,000-row EXPLAIN ANALYZE), batch expiry/reset, rollback, batched
    /// traffic accounting, subscriptions, certs, outbound/routing/DNS/rules, cluster nodes,
    /// dedicated streaming `.db` backup & restore, and transparent read reconnect.
    ///
    /// Always creates & drops its own isolated `shoes_panel_test_*` database; never alters existing DBs.
    /// Run with:
    /// `TEST_POSTGRES_URL="postgres://postgres:123@127.0.0.1:5432/postgres" cargo test --locked postgres_full_suite -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn postgres_full_suite() -> Result<()> {
        let base_url = std::env::var("TEST_POSTGRES_URL")
            .unwrap_or_else(|_| "postgres://postgres:123@127.0.0.1:5432/postgres".to_string());
        let temp_pg = TempPgDb::create(&base_url)?;
        let url = temp_pg.test_url.clone();
        let dir = tempfile::tempdir()?;

        // 0. Brand-new empty PostgreSQL DB must report has_existing_panel_data = false
        assert!(!Database::has_existing_panel_data_postgres(&url)?);

        // 1. Fresh open & idempotent reopen
        let db = Database::open_postgres(&url, dir.path())?;
        assert_eq!(db.kind(), DbKind::Postgres);
        assert!(
            db.display_target().starts_with("postgres://")
                && !db.display_target().contains("123")
                && db.display_target().ends_with(&format!("/{}", temp_pg.db_name)),
            "unexpected display_target: {}",
            db.display_target()
        );
        assert!(Database::has_existing_panel_data_postgres(&url)?);
        assert!(db.is_default_credentials());
        assert!(db.verify_user("admin", "admin")?);

        // Reopen on existing schema (versioned lock-free fast path)
        let db = Database::open_postgres(&url, dir.path())?;
        assert_eq!(db.get_admin_username()?, "admin");

        // 2. Auth + 2FA TOTP + Recovery codes
        db.update_credentials(Some("admin"), "pgadmin", "pgpass123")?;
        assert!(!db.is_default_credentials());
        assert!(db.verify_user("pgadmin", "pgpass123")?);
        let (secret, uri, account) = db.begin_totp_setup()?;
        assert_eq!(account, "pgadmin");
        assert!(uri.starts_with("otpauth://totp/"));
        let step = Utc::now().timestamp().div_euclid(30) as u64;
        let code = crate::totp::format_totp_code(crate::totp::compute_totp_at_step(
            &crate::totp::decode_base32(&secret)?,
            step,
        ));
        let recovery = db.enable_totp("pgpass123", &code)?;
        assert_eq!(recovery.len(), 8);
        assert_eq!(db.get_totp_status()?, (true, 8));
        // Replay guard rejects same step
        assert_eq!(db.verify_login_totp(&code)?, TotpVerifyOutcome::Invalid);
        // Recovery code succeeds and decrements remaining count
        assert_eq!(
            db.verify_login_totp(&recovery[0])?,
            TotpVerifyOutcome::ValidRecovery { remaining: 7 }
        );
        assert_eq!(db.get_totp_status()?, (true, 7));
        assert!(db.disable_totp_force_cli()?);
        assert_eq!(db.get_totp_status()?, (false, 0));

        // 3. Settings + Clash API + Subscription Template
        let mut settings = db.get_settings()?;
        settings.public_host = "pg.example.com".into();
        settings.tg_bot.interactive_enabled = true;
        db.save_settings(&settings)?;
        assert_eq!(db.get_settings()?.public_host, "pg.example.com");
        assert!(db.get_settings()?.tg_bot.interactive_enabled);
        let (clash_addr, clash_sec) = db.clash_api_settings()?;
        assert_eq!(clash_addr, "127.0.0.1:19090");
        assert!(!clash_sec.is_empty());

        // 4. Inbounds + Multi-User Clients + Port Ranges + Conflict + Rollback
        let mut ib = db.create_inbound(serde_json::from_value(json!({
            "protocol": "anytls",
            "remark": "pg-anytls",
            "port": 25000,
            "clients": [
                {"name": "alice", "sub_id": "team", "total_quota_bytes": 5000},
                {"name": "bob", "sub_id": "default", "expiry_time": 1_800_000_000_000i64}
            ]
        }))?)?;
        assert_eq!(ib.clients.len(), 2);
        let alice_id = ib.clients[0].id;
        db.backend.execute(
            "UPDATE clients SET up_bytes = 111, down_bytes = 222 WHERE id = ?1",
            sql_params![alice_id],
        )?;
        ib.remark = "pg-anytls-v2".into();
        let saved = db.update_inbound(ib.id, ib)?;
        assert_eq!(saved.clients[0].up_bytes, 111);
        assert_eq!(saved.clients[0].down_bytes, 222);

        // Add & update & delete client
        let with_charlie = db.add_client(
            saved.id,
            ClientRecord {
                name: "charlie".into(),
                password: "secret".into(),
                sub_id: "team".into(),
                ..Default::default()
            },
        )?;
        assert_eq!(with_charlie.clients.len(), 3);
        let charlie_id = with_charlie.clients[2].id;
        let after_del = db.delete_client(charlie_id)?;
        assert_eq!(after_del.clients.len(), 2);

        // Delete + undo_config_deletion (tests RETURNING * + sequence sync on PG!)
        let del = db.delete_config_rows(ConfigTable::Inbounds, &[saved.id])?;
        assert_eq!(del.affected, 1);
        assert!(db.get_inbound(saved.id)?.is_none());
        db.undo_config_deletion(del)?;
        assert_eq!(db.get_inbound(saved.id)?.unwrap().clients.len(), 2);

        // Port hopping range reservation & conflict detection
        let mut hop = db.create_inbound(serde_json::from_value(json!({
            "protocol": "hysteria2",
            "remark": "pg-hop",
            "port": 26000,
            "protocol_settings": {"port_range": "26000-26005,26010"}
        }))?)?;
        assert_eq!(db.next_available_port(26002)?, 26006);
        db.assign_inbound_port(&mut hop, 26001, false)?;
        // Shifting 26000-26005 to 26006-26011 would collide with reserved port 26010,
        // so the entire range shifts cleanly past 26010 -> 26011-26016,26021.
        assert_eq!(hop.port, 26011);
        assert_eq!(hop.protocol_settings.port_range, "26011-26016,26021");

        // Batch extend expiry (tests portable CASE without SQLite scalar MIN/MAX!)
        assert_eq!(
            db.batch_extend_inbounds_expiry(&[saved.id], Some(30), None, true, true)?,
            1
        );
        let extended = db.get_inbound(saved.id)?.unwrap();
        assert!(extended.expiry_time > Utc::now().timestamp_millis());
        assert!(extended.clients[0].expiry_time > Utc::now().timestamp_millis());

        // 5. Traffic accounting, daily_traffic, core_history, totals, quotas
        let today = chrono::Local::now().date_naive().format("%Y-%m-%d").to_string();
        db.add_traffic_deltas(
            &HashMap::from([(saved.tag.clone(), (1000, 2000))]),
            Some((&today, 1000, 2000)),
        )?;
        db.add_traffic_deltas(
            &HashMap::from([(saved.tag.clone(), (500, 500))]),
            Some((&today, 500, 500)),
        )?;
        let totals = db.inbound_totals()?;
        assert_eq!((totals.up_bytes, totals.down_bytes, totals.inbounds_total), (1500, 2500, 2));
        let daily = db.daily_traffic()?;
        assert_eq!(daily.len(), 30);
        assert_eq!(daily[29]["up"], json!(1500));
        assert_eq!(daily[29]["down"], json!(2500));

        let minute_ts = Utc::now().timestamp_millis() / 60_000 * 60_000;
        db.save_core_minute(minute_ts, json!({"time": minute_ts, "cpu": 42}))?;
        db.record_core_event("pg-test");
        let hist = db.core_history()?;
        assert_eq!(hist["minutes"].as_array().unwrap().len(), 1);
        assert_eq!(hist["events"][0]["kind"], json!("pg-test"));

        // 6. Subscriptions with counts (including case-insensitive 'all' + CAST(SUM AS BIGINT))
        db.save_subscription(serde_json::from_value(json!({
            "sub_id": "All",
            "token": "",
            "name": "All Nodes",
            "enable": true,
            "include_cluster": true
        }))?)?;
        let subs = db.subscriptions_with_counts()?;
        let all_sub = subs.iter().find(|(s, _)| s.sub_id == "All").unwrap();
        assert!(all_sub.1 >= 3);

        // 7. Certs, Outbound Groups, Routing Rules, DNS Groups, Rule Source Groups, Cluster Nodes
        let cert = db.save_certificate(serde_json::from_value(json!({
            "name": "pg-cert",
            "cert_type": "file",
            "cert_file": "/tmp/a.crt",
            "key_file": "/tmp/a.key"
        }))?)?;
        db.restore_certificate(&cert)?;

        let og = db.save_outbound_group(serde_json::from_value(json!({
            "name": "pg-out",
            "enable": true,
            "group_type": "selector"
        }))?)?;
        assert_eq!(db.list_outbound_groups()?.len(), 1);
        assert_eq!(og.name, "pg-out");

        let rr = db.save_routing_rule(RoutingRuleRecord {
            priority: 10,
            enable: true,
            match_type: "domain_suffix".into(),
            match_value: "example.com".into(),
            action: "allow".into(),
            outbound: "direct".into(),
            ..Default::default()
        })?;
        assert_eq!(rr.priority, 10);

        let dns = db.save_dns_group(serde_json::from_value(json!({
            "name": "pg-dns",
            "enable": true
        }))?)?;
        assert_eq!(dns.name, "pg-dns");

        let rs = db.save_rule_source_group(serde_json::from_value(json!({
            "name": "pg-rules",
            "enable": true
        }))?)?;
        assert_eq!(rs.name, "pg-rules");

        let cn = db.save_cluster_node(serde_json::from_value(json!({
            "name": "SG-01",
            "api_url": "https://sg.example.com:54321",
            "api_token": "sp_secret_token_123",
            "enable": true,
            "include_in_sub": true
        }))?)?;
        assert_eq!(cn.name, "SG-01");
        let local_tok = db.rotate_cluster_api_token()?;
        assert!(db.verify_cluster_api_token(&local_tok));

        // 8. Cross-engine `.db` Backup & Restore (PG -> portable SQLite .db -> PG + sequence sync!)
        let pg_snapshot_bytes = db.backup_snapshot()?;
        assert!(pg_snapshot_bytes.starts_with(b"SQLite format 3\0"));

        // Verify exported snapshot opens cleanly in SQLite with identical state
        let sqlite_path = dir.path().join("from-pg.db");
        std::fs::write(&sqlite_path, &pg_snapshot_bytes)?;
        let sqlite_db = Database::open(&sqlite_path, dir.path())?;
        assert_eq!(sqlite_db.get_settings()?.public_host, "pg.example.com");
        assert_eq!(sqlite_db.list_inbounds()?.len(), 2);
        assert_eq!(sqlite_db.list_cluster_nodes()?.len(), 1);

        // Mutate PG, then restore the portable `.db` snapshot back into PG
        db.set_setting_kv("public_host", "mutated.example.com")?;
        db.delete_inbound(saved.id)?;
        assert_eq!(db.list_inbounds()?.len(), 1);

        let pre_name = db.restore_from_bytes(&pg_snapshot_bytes)?;
        assert!(dir.path().join("backups").join(pre_name).is_file());
        assert_eq!(db.get_settings()?.public_host, "pg.example.com");
        assert_eq!(db.list_inbounds()?.len(), 2);

        // Crucial: verify BIGSERIAL sequences were synced after restore so new inserts succeed!
        let post_restore_ib = db.create_inbound(serde_json::from_value(json!({
            "protocol": "vless",
            "remark": "after-restore",
            "port": 27000
        }))?)?;
        assert!(post_restore_ib.id > saved.id);
        assert_eq!(db.list_inbounds()?.len(), 3);

        // 9. Performance & reliability checks:
        // (a) Prepared statement cache populated and reused without growing on repeated hot queries
        let cache_before = db.backend.pg_stmt_cache_len();
        assert!(cache_before > 0, "expected PG prepared statement cache to be populated");
        for _ in 0..20 {
            let _ = db.inbound_totals()?;
            let _ = db.verify_cluster_api_token(&local_tok);
        }
        assert!(
            db.backend.pg_stmt_cache_len() <= cache_before + 2,
            "repeated queries should hit statement cache instead of growing unboundedly"
        );

        // (b) Selective partial index idx_inbounds_port_range exists and old idx_inbounds_range is dropped
        let idx_count = db
            .backend
            .query_one(
                "SELECT COUNT(*) FROM pg_indexes WHERE tablename = 'inbounds' AND indexname = 'idx_inbounds_port_range'",
                sql_params![],
            )?
            .get_i64(0)?;
        assert_eq!(idx_count, 1);

        // (c) Transparent auto-reconnect + retry for strictly read-only queries & BEGIN
        let pid = db
            .backend
            .query_one("SELECT pg_backend_pid()", sql_params![])?
            .get_i64(0)?;
        let killer = SqlBackend::open_postgres(&url)?;
        let _ = killer.query_one("SELECT pg_terminate_backend(?1)", sql_params![pid])?;
        std::thread::sleep(std::time::Duration::from_millis(50));
        // Read-only SELECT and read_transaction (REPEATABLE READ READ ONLY) transparently reconnect
        assert!(db.verify_cluster_api_token(&local_tok));
        assert_eq!(db.list_inbounds()?.len(), 3);
        let new_pid = db
            .backend
            .query_one("SELECT pg_backend_pid()", sql_params![])?
            .get_i64(0)?;
        assert_ne!(pid, new_pid);
        drop(killer);

        // (d) Chunked bulk batch operations (enable, reset, delete) + 120-client streaming backup/restore
        let all_ids: Vec<i64> = db.list_inbounds()?.into_iter().map(|i| i.id).collect();
        assert_eq!(db.batch_set_inbounds_enable(&all_ids, false)?, all_ids.len());
        assert_eq!(db.inbound_totals()?.inbounds_enabled, 0);
        assert_eq!(db.batch_set_inbounds_enable(&all_ids, true)?, all_ids.len());
        assert_eq!(db.batch_reset_inbounds_traffic(&all_ids)?, all_ids.len());
        assert_eq!(db.inbound_totals()?.up_bytes, 0);

        // Batched multi-inbound traffic deltas (single UPDATE ... FROM (VALUES ...))
        let mut multi_deltas = HashMap::new();
        for ib_item in db.list_inbounds()? {
            multi_deltas.insert(ib_item.tag, (123u64, 456u64));
        }
        db.add_traffic_deltas(&multi_deltas, Some((&today, 369, 1368)))?;
        let totals_after_batch = db.inbound_totals()?;
        assert_eq!(totals_after_batch.up_bytes, 369);
        assert_eq!(totals_after_batch.down_bytes, 1368);

        let bulk_clients: Vec<serde_json::Value> = (0..120)
            .map(|i| json!({"name": format!("bulk-user-{i}"), "password": format!("pw-{i}")}))
            .collect();
        let bulk_ib = db.create_inbound(serde_json::from_value(json!({
            "protocol": "anytls",
            "remark": "bulk-120",
            "port": 27100,
            "clients": bulk_clients
        }))?)?;
        assert_eq!(bulk_ib.clients.len(), 120);

        let t0 = std::time::Instant::now();
        let big_snap = db.backup_snapshot()?;
        let t_backup = t0.elapsed();
        let t1 = std::time::Instant::now();
        let _ = db.restore_from_bytes(&big_snap)?;
        let t_restore = t1.elapsed();
        println!(
            "PG 18.6 dedicated streaming 120-client snapshot: backup={:?}, restore={:?}, stmt_cache={}",
            t_backup,
            t_restore,
            db.backend.pg_stmt_cache_len()
        );
        assert_eq!(db.get_inbound(bulk_ib.id)?.unwrap().clients.len(), 120);
        assert_eq!(db.batch_delete_inbounds(&[bulk_ib.id])?, 1);

        // (e) Real 10,000-row EXPLAIN ANALYZE proving selective non-empty port_range index scan
        db.backend.execute_batch(
            "DELETE FROM inbounds;
             INSERT INTO inbounds (
                 tag, remark, enable, listen, port, protocol, protocol_settings, stream_settings,
                 up_bytes, down_bytes, total_quota_bytes, expiry_time, auto_reset_day,
                 last_reset_month, created_at, updated_at
             )
             SELECT
                 'bench-' || g,
                 'bench-' || g,
                 1,
                 '0.0.0.0',
                 30000 + (g % 30000),
                 'vless',
                 CASE WHEN g <= 10
                      THEN '{\"port_range\":\"' || (40000 + g * 10) || '-' || (40005 + g * 10) || '\"}'
                      ELSE '{\"port_range\":\"\"}' END,
                 '{}',
                 0, 0, 0, 0, 0, '', 0, 0
             FROM generate_series(1, 10000) AS g;
             ANALYZE inbounds;",
        )?;
        let plan_rows = db.backend.query_all(
            &format!(
                "EXPLAIN (ANALYZE, FORMAT TEXT) SELECT port, COALESCE(NULLIF(protocol_settings, '')::jsonb ->> 'port_range', '') FROM inbounds WHERE {HAS_PORT_RANGE_PG}"
            ),
            sql_params![],
        )?;
        let plan_text: String = plan_rows
            .into_iter()
            .map(|r| r.get_string(0).unwrap_or_default())
            .collect::<Vec<_>>()
            .join("\n");
        println!("PG 18.6 10k-row port_range EXPLAIN ANALYZE:\n{plan_text}");
        assert!(
            plan_text.contains("idx_inbounds_port_range"),
            "expected planner to use selective idx_inbounds_port_range on 10k rows, got:\n{plan_text}"
        );
        assert!(
            plan_text.contains("rows=10"),
            "expected exactly 10 non-empty port_range rows scanned, got:\n{plan_text}"
        );
        // Also verify port-conflict UNION query uses BOTH idx_inbounds_port AND idx_inbounds_port_range (zero Seq Scan)
        let conflict_plan_rows = db.backend.query_all(
            &format!(
                "EXPLAIN (ANALYZE, FORMAT TEXT)
                 SELECT id, remark, listen, protocol, protocol_settings, stream_settings, port
                 FROM inbounds WHERE port BETWEEN ?1 AND ?2
                 UNION
                 SELECT id, remark, listen, protocol, protocol_settings, stream_settings, port
                 FROM inbounds WHERE {HAS_PORT_RANGE_PG}"
            ),
            sql_params![30500i64, 30500i64],
        )?;
        let conflict_plan_text: String = conflict_plan_rows
            .into_iter()
            .map(|r| r.get_string(0).unwrap_or_default())
            .collect::<Vec<_>>()
            .join("\n");
        println!("PG 18.6 10k-row check_port_conflict UNION EXPLAIN ANALYZE:\n{conflict_plan_text}");
        assert!(
            conflict_plan_text.contains("idx_inbounds_port")
                && conflict_plan_text.contains("idx_inbounds_port_range")
                && !conflict_plan_text.contains("Seq Scan"),
            "expected pure Index Scans (no Seq Scan) on 10k rows, got:\n{conflict_plan_text}"
        );
        let reserved = db.reserved_range_ports()?;
        // 10 inbounds * (1 primary port + 6 ports in range) = 70 distinct reserved ports
        assert_eq!(reserved.len(), 70);

        // 10. Regression tests for audit findings on live PG 18.6:
        // (a) `db status` (`open_readonly_with_config`), fast-path `open_postgres`, AND upgrade
        //     from missing `schema_version` must NEVER block behind a plain READ ONLY reader on
        //     `routing_rules` even with a strict 500ms lock_timeout!
        {
            let reader_url = url.clone();
            let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
            let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
            let reader_handle = std::thread::spawn(move || -> Result<()> {
                let reader_backend = SqlBackend::open_postgres(&reader_url)?;
                reader_backend.read_transaction(move |tx| {
                    let _ = tx.query_one("SELECT COUNT(*) FROM routing_rules", sql_params![])?;
                    let _ = ready_tx.send(());
                    let _ = done_rx.recv();
                    Ok(())
                })
            });
            ready_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .context("timed out waiting for PG reader tx")?;

            let sep = if url.contains('?') { '&' } else { '?' };
            let timeout_url = format!("{url}{sep}options=-c%20lock_timeout%3D500ms");
            let ro_db = Database::open_readonly_with_config(
                dir.path(),
                &DbConfig::postgres(timeout_url.clone()),
            )?;
            let _ = ro_db.inbound_totals()?;
            drop(ro_db);

            // Fast-path open_postgres (schema_version == "2") must NOT acquire any table lock
            let fast_db = Database::open_postgres(&timeout_url, dir.path())?;
            let _ = fast_db.inbound_totals()?;
            drop(fast_db);

            // Simulate v0.1.9 schema upgrade (schema_version missing, columns already present):
            // information_schema check must skip ALTER TABLE so lock_timeout=500ms still passes!
            db.backend.execute(
                "DELETE FROM settings WHERE key = 'schema_version'",
                sql_params![],
            )?;
            let upgraded_db = Database::open_postgres(&timeout_url, dir.path())?;
            let _ = upgraded_db.inbound_totals()?;
            drop(upgraded_db);

            let _ = done_tx.send(());
            reader_handle
                .join()
                .map_err(|_| anyhow!("reader thread panicked"))??;
        }

        // (b) Atomic PG `restore_from_bytes` with concurrent writer:
        //     EVERY committed write MUST appear in EITHER live PG OR `pre-restore-*.db` (0 lost writes!).
        {
            // Restore clean baseline first so `inbounds` isn't 10k rows during concurrent restore test
            let _ = db.restore_from_bytes(&pg_snapshot_bytes)?;
            let base_snap = db.backup_snapshot()?;

            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let committed_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let stop_w = stop.clone();
            let count_w = committed_count.clone();
            let writer_url = url.clone();
            let writer_dir = dir.path().to_path_buf();
            let writer_handle = std::thread::spawn(move || -> Result<Vec<String>> {
                let wdb = Database::open_postgres(&writer_url, &writer_dir)?;
                let mut committed = Vec::new();
                let mut i = 0usize;
                while !stop_w.load(std::sync::atomic::Ordering::Relaxed) {
                    let key = format!("restore_race_key_{i}");
                    let val = format!("v{i}");
                    if wdb.set_setting_kv(&key, &val).is_ok() {
                        committed.push(key);
                        count_w.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    i += 1;
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                Ok(committed)
            });

            // Let a few writes commit before starting restore
            let wait_start = std::time::Instant::now();
            while committed_count.load(std::sync::atomic::Ordering::Relaxed) < 3
                && wait_start.elapsed() < std::time::Duration::from_secs(3)
            {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let pre_race_name = db.restore_from_bytes(&base_snap)?;
            std::thread::sleep(std::time::Duration::from_millis(40));
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            let committed_keys = writer_handle
                .join()
                .map_err(|_| anyhow!("writer thread panicked"))??;
            assert!(
                committed_keys.len() >= 3,
                "expected concurrent writes during restore test, got {}",
                committed_keys.len()
            );

            let live_keys: HashSet<String> = db
                .backend
                .query_all(
                    "SELECT key FROM settings WHERE key LIKE 'restore_race_key_%'",
                    sql_params![],
                )?
                .into_iter()
                .map(|r| r.get_string(0))
                .collect::<Result<_>>()?;
            let pre_db = Database::open(
                &dir.path().join("backups").join(&pre_race_name),
                dir.path(),
            )?;
            let pre_keys: HashSet<String> = pre_db
                .backend
                .query_all(
                    "SELECT key FROM settings WHERE key LIKE 'restore_race_key_%'",
                    sql_params![],
                )?
                .into_iter()
                .map(|r| r.get_string(0))
                .collect::<Result<_>>()?;
            for k in &committed_keys {
                assert!(
                    live_keys.contains(k) || pre_keys.contains(k),
                    "committed write '{k}' vanished from BOTH live PG and pre-restore backup!"
                );
            }
            println!(
                "PG 18.6 atomic restore concurrency check passed: {} committed writes (in_pre={}, in_live={})",
                committed_keys.len(),
                pre_keys.len(),
                live_keys.len()
            );
        }

        // (c) Multi-instance concurrent TOTP & recovery code race on PG:
        //     Two independent DB connections racing with the identical code -> strictly 1 succeeds!
        {
            let (secret, _, _) = db.begin_totp_setup()?;
            let step = Utc::now().timestamp().div_euclid(30) as u64;
            let secret_bytes = crate::totp::decode_base32(&secret)?;
            let init_code =
                crate::totp::format_totp_code(crate::totp::compute_totp_at_step(&secret_bytes, step));
            let recovery = db.enable_totp("pgpass123", &init_code)?;

            // Set last_used_step to step - 2 so `step` is freshly usable for the concurrent race
            db.set_setting_kv("totp_last_used_step", &(step.saturating_sub(2)).to_string())?;
            let fresh_code =
                crate::totp::format_totp_code(crate::totp::compute_totp_at_step(&secret_bytes, step));

            let barrier1 = std::sync::Arc::new(std::sync::Barrier::new(2));
            let mut totp_handles = Vec::new();
            for _ in 0..2 {
                let u = url.clone();
                let d = dir.path().to_path_buf();
                let b = barrier1.clone();
                let c = fresh_code.clone();
                totp_handles.push(std::thread::spawn(move || -> Result<TotpVerifyOutcome> {
                    let inst = Database::open_postgres(&u, &d)?;
                    b.wait();
                    inst.verify_login_totp(&c)
                }));
            }
            let totp_results: Vec<TotpVerifyOutcome> = totp_handles
                .into_iter()
                .map(|h| h.join().map_err(|_| anyhow!("totp race thread panicked"))?)
                .collect::<Result<_>>()?;
            let totp_ok = totp_results
                .iter()
                .filter(|r| matches!(r, TotpVerifyOutcome::ValidTotp))
                .count();
            assert_eq!(
                totp_ok, 1,
                "concurrent TOTP race must accept strictly once, got: {totp_results:?}"
            );

            // Now race the identical single-use recovery code across 2 independent PG connections
            let barrier2 = std::sync::Arc::new(std::sync::Barrier::new(2));
            let mut rec_handles = Vec::new();
            for _ in 0..2 {
                let u = url.clone();
                let d = dir.path().to_path_buf();
                let b = barrier2.clone();
                let rc = recovery[0].clone();
                rec_handles.push(std::thread::spawn(move || -> Result<TotpVerifyOutcome> {
                    let inst = Database::open_postgres(&u, &d)?;
                    b.wait();
                    inst.verify_login_totp(&rc)
                }));
            }
            let rec_results: Vec<TotpVerifyOutcome> = rec_handles
                .into_iter()
                .map(|h| h.join().map_err(|_| anyhow!("recovery race thread panicked"))?)
                .collect::<Result<_>>()?;
            let rec_ok = rec_results
                .iter()
                .filter(|r| matches!(r, TotpVerifyOutcome::ValidRecovery { .. }))
                .count();
            assert_eq!(
                rec_ok, 1,
                "concurrent recovery code race must accept strictly once, got: {rec_results:?}"
            );
            assert_eq!(db.get_totp_status()?, (true, 7));
        }

        // (d) Direct streaming backup_to_file + indexed client/subscription usage queries on PG
        {
            let streamed_path = dir.path().join("streamed-pg.db");
            let sz = db.backup_to_file(&streamed_path)?;
            assert!(sz > 4096);
            let reopened_sqlite = Database::open(&streamed_path, dir.path())?;
            assert_eq!(reopened_sqlite.get_settings()?.public_host, "pg.example.com");

            let client_idx_cnt = db
                .backend
                .query_one(
                    "SELECT COUNT(*) FROM pg_indexes
                     WHERE tablename = 'clients'
                       AND indexname IN ('idx_clients_uuid_lower', 'idx_clients_password')",
                    sql_params![],
                )?
                .get_i64(0)?;
            assert_eq!(client_idx_cnt, 2);

            let sub_usage = db.local_subscription_usage("all")?;
            assert!(sub_usage.matched_nodes >= 1);
            assert!(db.find_client_usage_by_credential("nonexistent-cred-12345")?.is_none());
        }

        // Drop `db` before `temp_pg` drops so the isolated temp database closes cleanly
        drop(db);
        Ok(())
    }

    #[test]
    fn sqlite_backup_to_file_tgbot_pruning_and_indexed_sub_usage() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("panel.db");
        let db = Database::open(&db_path, dir.path())?;

        // Invalid driver in DbConfig must fail loudly (never silently fall back to SQLite)
        let bad_cfg = DbConfig {
            driver: "postgress".to_string(),
            url: "postgres://user:pass@127.0.0.1:5432/db".to_string(),
        };
        assert!(Database::open_with_config(dir.path(), &bad_cfg).is_err());
        assert!(Database::open_readonly_with_config(dir.path(), &bad_cfg).is_err());

        // Create inbound with known UUID & password and verify indexed usage helpers
        let ib = db.create_inbound(serde_json::from_value(json!({
            "protocol": "anytls",
            "remark": "sub-usage-node",
            "port": 28888,
            "total_quota_bytes": 100000,
            "clients": [
                {"name": "alice", "uuid": "AAAABBBB-CCCC-DDDD-EEEE-FFFFFFFF0001", "password": "pw-alice-secret", "sub_id": "vip"}
            ]
        }))?)?;
        db.add_traffic_deltas(&HashMap::from([(ib.tag.clone(), (1234, 5678))]), None)?;

        let usage = db.local_subscription_usage("vip")?;
        assert_eq!(usage.matched_nodes, 1);
        assert_eq!(usage.up_bytes, 1234);
        assert_eq!(usage.down_bytes, 5678);
        assert_eq!(usage.total_quota_bytes, 100000);

        let by_uuid = db
            .find_client_usage_by_credential("aaaabbbb-cccc-dddd-eeee-ffffffff0001")?
            .expect("case-insensitive UUID match");
        assert_eq!(by_uuid.client_name, "alice");
        assert_eq!(by_uuid.up_bytes + by_uuid.down_bytes, 6912);

        let by_pw = db
            .find_client_usage_by_credential("pw-alice-secret")?
            .expect("exact password match");
        assert_eq!(by_pw.client_name, "alice");
        assert!(db.find_client_usage_by_credential("does-not-exist-999")?.is_none());

        // Stream backup_to_file directly to disk & verify tgbot- backups are pruned with auto-/manual-
        let direct_path = dir.path().join("direct-stream.db");
        assert!(db.backup_to_file(&direct_path)? > 4096);
        let direct_db = Database::open(&direct_path, dir.path())?;
        assert_eq!(direct_db.list_inbounds()?.len(), 1);

        let (_, pre_path) = crate::ops_util::create_local_backup_file(&db, "pre-restore", None)?;
        assert!(pre_path.is_file());
        let _ = crate::ops_util::create_local_backup_file(&db, "tgbot", None)?;
        std::thread::sleep(std::time::Duration::from_millis(15));
        let _ = crate::ops_util::create_local_backup_file(&db, "tgbot", None)?;
        std::thread::sleep(std::time::Duration::from_millis(15));
        let _ = crate::ops_util::create_local_backup_file(&db, "auto", None)?;
        std::thread::sleep(std::time::Duration::from_millis(15));
        let _ = crate::ops_util::create_local_backup_file(&db, "manual", Some(2))?;

        let remaining = crate::ops_util::list_local_backups(dir.path())?;
        let managed_cnt = remaining
            .iter()
            .filter(|b| crate::ops_util::is_managed_backup_filename(&b.filename))
            .count();
        assert_eq!(managed_cnt, 2, "expected managed backups (incl. tgbot-) pruned to 2, got: {remaining:?}");
        assert!(
            remaining.iter().any(|b| b.filename.starts_with("pre-restore-")),
            "pre-restore safety backups must NOT be pruned"
        );
        Ok(())
    }

    #[test]
    fn p1_client_quota_expiry_monthly_reenable_and_cert_backup_roundtrip() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Database::open(&dir.path().join("panel.db"), dir.path())?;

        // 1. Multi-user AnyTLS inbound with 2 clients; edit client quota/expiry and enforce expiry
        let ib = db.create_inbound(Inbound {
            id: 0,
            tag: String::new(),
            remark: "AnyTLS-Multi".into(),
            enable: true,
            listen: "0.0.0.0".into(),
            port: 34443,
            protocol: "anytls".into(),
            protocol_settings: Default::default(),
            stream_settings: Default::default(),
            up_bytes: 0,
            down_bytes: 0,
            total_quota_bytes: 1000,
            expiry_time: 0,
            auto_reset_day: 1,
            last_reset_month: String::new(),
            created_at: 0,
            updated_at: 0,
            clients: vec![
                ClientRecord {
                    name: "alice".into(),
                    enable: true,
                    password: "pw-alice-123".into(),
                    sub_id: "default".into(),
                    ..Default::default()
                },
                ClientRecord {
                    name: "bob".into(),
                    enable: true,
                    password: "pw-bob-123".into(),
                    sub_id: "default".into(),
                    ..Default::default()
                },
            ],
        })?;
        let mut alice = ib.clients[0].clone();
        let t_feb = chrono::DateTime::parse_from_rfc3339("2030-02-15T12:00:00Z")?
            .with_timezone(&Utc);
        let t_mar = chrono::DateTime::parse_from_rfc3339("2030-03-02T12:00:00Z")?
            .with_timezone(&Utc);
        alice.total_quota_bytes = 500;
        alice.expiry_time = t_feb.timestamp_millis() - 1000;
        let updated = db.update_client(alice.id, alice)?;
        assert_eq!(updated.clients[0].total_quota_bytes, 500);
        assert_eq!(updated.clients[0].expiry_time, t_feb.timestamp_millis() - 1000);

        // First enforce sets baseline month AND auto-disables expired client alice
        let out1 = db.enforce_quotas_at_detailed(t_feb)?;
        assert!(out1.disabled_tags.contains(&ib.tag));
        let refreshed = db.list_inbounds()?;
        assert!(!refreshed[0].clients[0].enable, "expired client alice must be disabled");
        assert!(refreshed[0].clients[1].enable, "non-expired client bob must stay enabled");

        // Exhaust inbound quota -> inbound auto-disabled
        let mut deltas = HashMap::new();
        deltas.insert(ib.tag.clone(), (600u64, 600u64));
        db.add_traffic_deltas(&deltas, None)?;
        let out2 = db.enforce_quotas_at_detailed(t_feb)?;
        assert!(out2.disabled_tags.contains(&ib.tag));
        assert!(!db.list_inbounds()?[0].enable);

        // Next month reset clears traffic AND automatically re-enables non-expired quota-disabled inbound
        let out3 = db.enforce_quotas_at_detailed(t_mar)?;
        assert!(out3.reenabled_tags.contains(&ib.tag));
        let after_reset = &db.list_inbounds()?[0];
        assert!(after_reset.enable, "quota-disabled inbound must re-enable after monthly reset");
        assert_eq!(after_reset.up_bytes + after_reset.down_bytes, 0);

        // 2. Backup snapshot embeds certs/* PEMs and restore recreates them on a fresh host
        let cert_dir = dir.path().join("certs");
        std::fs::create_dir_all(&cert_dir)?;
        std::fs::write(cert_dir.join("site.crt"), b"-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n")?;
        std::fs::write(cert_dir.join("site.key"), b"-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\n")?;

        let snapshot_bytes = db.backup_snapshot()?;

        let fresh_dir = tempfile::tempdir()?;
        let fresh_db = Database::open(&fresh_dir.path().join("panel.db"), fresh_dir.path())?;
        fresh_db.restore_from_bytes(&snapshot_bytes)?;

        assert_eq!(
            std::fs::read_to_string(fresh_dir.path().join("certs/site.crt"))?,
            "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n"
        );
        assert_eq!(
            std::fs::read_to_string(fresh_dir.path().join("certs/site.key"))?,
            "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\n"
        );
        Ok(())
    }
}
