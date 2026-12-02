use anyhow::{anyhow, Context, Result};
use chrono::{TimeZone, Utc};
use parking_lot::Mutex;
use reqwest::Client;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

use crate::cluster::ClusterManager;
use crate::db::Database;
use crate::models::PanelSettings;
use crate::monitor::RuntimeMonitor;
use crate::ops_util::{build_backup_caption, create_local_backup, send_backup_to_telegram};
use crate::process::ShoesProcessManager;

const LOGIN_FAIL_COOLDOWN: Duration = Duration::from_secs(60);
const RESOURCE_ALERT_COOLDOWN: Duration = Duration::from_secs(30 * 60);
const RESOURCE_CHECK_INTERVAL: Duration = Duration::from_secs(30);

pub struct TelegramService {
    db: Arc<Database>,
    proc_mgr: Arc<ShoesProcessManager>,
    monitor: Arc<RuntimeMonitor>,
    cluster: Arc<ClusterManager>,
    http: Client,
    poll_http: Client,
    wake_notify: Notify,
    cooldowns: Mutex<AlertCooldownState>,
}

#[derive(Default)]
struct AlertCooldownState {
    /// Last login failure alert timestamp per IP
    login_fail_by_ip: HashMap<String, Instant>,
    /// Cluster nodes currently in alerted-offline state -> timestamp when they went offline
    cluster_offline_since: HashMap<i64, Instant>,
    /// Consecutive sync failure counter per cluster node
    cluster_fail_streak: HashMap<i64, u32>,
    /// Consecutive high-load sample count
    high_load_streak: u32,
    /// Active high-load alert state & last alert instant
    high_load_alerted_at: Option<Instant>,
}

#[derive(Debug, Deserialize)]
struct TgUpdatesEnvelope {
    ok: bool,
    #[serde(default)]
    result: Vec<TgUpdate>,
}

#[derive(Debug, Deserialize)]
struct TgUpdate {
    update_id: i64,
    #[serde(default)]
    message: Option<TgMessage>,
}

#[derive(Debug, Deserialize)]
struct TgMessage {
    chat: TgChat,
    #[serde(default)]
    from: Option<TgUser>,
    #[serde(default)]
    text: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TgUser {
    id: i64,
}

#[derive(Debug, Deserialize)]
struct TgChat {
    id: i64,
    #[serde(default, rename = "type")]
    chat_type: String,
}

/// Resolves the set of Telegram numeric **User IDs** authorized to invoke admin bot commands.
/// - If `tg_bot.admin_user_ids` is configured, uses ONLY positive numeric IDs from it.
/// - Otherwise falls back ONLY to positive numeric IDs in `tg_chat_id` (private user DMs),
///   strictly excluding negative group/supergroup/channel IDs so alert-group members NEVER
///   inherit admin or `/backup` privileges.
pub fn resolve_admin_user_ids(settings: &PanelSettings) -> HashSet<String> {
    let source = if !settings.tg_bot.admin_user_ids.trim().is_empty() {
        settings.tg_bot.admin_user_ids.as_str()
    } else {
        settings.tg_chat_id.as_str()
    };
    parse_chat_ids(source)
        .into_iter()
        .filter(|id| id.parse::<i64>().is_ok_and(|v| v > 0))
        .collect()
}

pub fn parse_chat_ids(csv: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for part in csv.split([',', ' ', '\n', '\r', ';']) {
        let t = part.trim();
        if !t.is_empty() && seen.insert(t.to_string()) {
            out.push(t.to_string());
        }
    }
    out
}

pub fn effective_tg_api_base(custom: &str) -> String {
    validate_tg_api_base(custom).unwrap_or_else(|_| "https://api.telegram.org".to_string())
}

pub fn validate_tg_api_base(custom: &str) -> Result<String> {
    let trimmed = custom.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok("https://api.telegram.org".to_string());
    }
    let mut parsed = url::Url::parse(trimmed)
        .with_context(|| format!("Invalid Telegram API base URL '{trimmed}'"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(anyhow!("Telegram API base URL must use http:// or https://"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(anyhow!(
            "Telegram API base URL must not contain embedded credentials"
        ));
    }
    let Some(host) = parsed.host_str() else {
        return Err(anyhow!("Telegram API base URL must include a host"));
    };
    if crate::db::is_blocked_metadata_host(host) {
        return Err(anyhow!(
            "Telegram API base URL cannot target link-local or cloud metadata hosts"
        ));
    }
    parsed.set_query(None);
    parsed.set_fragment(None);
    Ok(parsed.to_string().trim_end_matches('/').to_string())
}

fn esc_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(c),
        }
    }
    out
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    if bytes == 0 {
        return "0 B".to_string();
    }
    let mut val = bytes as f64;
    let mut idx = 0usize;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{} B", bytes)
    } else {
        format!("{val:.2} {}", UNITS[idx])
    }
}

fn format_uptime(secs: u64) -> String {
    let d = secs / 86400;
    let h = (secs % 86400) / 3600;
    let m = (secs % 3600) / 60;
    if d > 0 {
        format!("{d}d {h}h {m}m")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else {
        format!("{m}m {}s", secs % 60)
    }
}

impl TelegramService {
    pub fn new(
        db: Arc<Database>,
        proc_mgr: Arc<ShoesProcessManager>,
        monitor: Arc<RuntimeMonitor>,
        cluster: Arc<ClusterManager>,
    ) -> Arc<Self> {
        let ua = format!("shoes-panel/{}", env!("CARGO_PKG_VERSION"));
        let http = Client::builder()
            .timeout(Duration::from_secs(12))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(&ua)
            .build()
            .expect("failed to build Telegram HTTP client");
        let poll_http = Client::builder()
            .timeout(Duration::from_secs(22))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(&ua)
            .build()
            .expect("failed to build Telegram poll HTTP client");

        let svc = Arc::new(Self {
            db,
            proc_mgr,
            monitor,
            cluster,
            http,
            poll_http,
            wake_notify: Notify::new(),
            cooldowns: Mutex::new(AlertCooldownState::default()),
        });
        Self::spawn_bot_poller(svc.clone());
        Self::spawn_resource_watcher(svc.clone());
        svc
    }

    /// Wakes the long-polling Bot loop immediately when `PanelSettings` are updated.
    pub fn notify_settings_changed(&self) {
        self.wake_notify.notify_waiters();
    }

    fn host_label(&self, settings: &PanelSettings) -> String {
        if let Ok(local_cfg) = self.db.get_cluster_local_config() {
            let name = local_cfg.local_name.trim();
            if !name.is_empty() {
                let flag = local_cfg.local_region_flag.trim();
                if !flag.is_empty() {
                    return format!("{flag} {name}");
                }
                return name.to_string();
            }
        }
        let ph = settings.public_host.trim();
        if !ph.is_empty() {
            ph.to_string()
        } else {
            "shoes-panel".to_string()
        }
    }

    pub async fn send_html_to_chat(
        &self,
        api_base: &str,
        bot_token: &str,
        chat_id: &str,
        html: &str,
    ) -> Result<()> {
        let base = effective_tg_api_base(api_base);
        let url = format!("{base}/bot{}/sendMessage", bot_token.trim());
        let resp = self
            .http
            .post(&url)
            .json(&json!({
                "chat_id": chat_id.trim(),
                "text": html,
                "parse_mode": "HTML",
                "disable_web_page_preview": true,
            }))
            .send()
            .await
            .with_context(|| format!("Failed to reach Telegram API for chat {chat_id}"))?;

        let status = resp.status();
        let body_txt = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            let desc = serde_json::from_str::<Value>(&body_txt)
                .ok()
                .and_then(|v| v["description"].as_str().map(str::to_string))
                .unwrap_or(body_txt);
            return Err(anyhow!(
                "Telegram sendMessage failed for chat '{chat_id}' (HTTP {}): {desc}",
                status.as_u16()
            ));
        }
        if let Ok(v) = serde_json::from_str::<Value>(&body_txt) {
            if v.get("ok").and_then(Value::as_bool) == Some(false) {
                let desc = v["description"].as_str().unwrap_or("unknown Telegram error");
                return Err(anyhow!("Telegram API error for '{chat_id}': {desc}"));
            }
        }
        Ok(())
    }

    pub async fn broadcast_admin_html(&self, settings: &PanelSettings, html: &str) -> Result<usize> {
        let token = settings.tg_bot_token.trim();
        if token.is_empty() {
            return Ok(0);
        }
        let chats = parse_chat_ids(&settings.tg_chat_id);
        if chats.is_empty() {
            return Ok(0);
        }
        let mut sent = 0usize;
        for cid in chats {
            self.send_html_to_chat(&settings.tg_bot.api_base_url, token, &cid, html)
                .await?;
            sent += 1;
        }
        Ok(sent)
    }

    /// Tests Bot connectivity (`getMe`) and sends a test alert message to all configured admin Chat IDs.
    pub async fn test_bot_notification(
        &self,
        bot_token: &str,
        chat_id_csv: &str,
        api_base_url: &str,
    ) -> Result<(String, usize)> {
        let token = bot_token.trim();
        if token.is_empty() {
            return Err(anyhow!("Telegram Bot Token is empty"));
        }
        let chats = parse_chat_ids(chat_id_csv);
        if chats.is_empty() {
            return Err(anyhow!("Telegram Chat ID is empty"));
        }
        let base = effective_tg_api_base(api_base_url);
        let me_resp = self
            .http
            .get(format!("{base}/bot{token}/getMe"))
            .send()
            .await
            .context("Failed to connect to Telegram Bot API (getMe)")?;
        let me_status = me_resp.status();
        let me_txt = me_resp.text().await.unwrap_or_default();
        let me_json: Value = serde_json::from_str(&me_txt).unwrap_or_else(|_| json!({}));
        if !me_status.is_success() || me_json.get("ok").and_then(Value::as_bool) != Some(true) {
            let desc = me_json["description"].as_str().unwrap_or(me_txt.as_str());
            return Err(anyhow!("Telegram Bot Token validation failed: {desc}"));
        }
        let bot_username = me_json["result"]["username"]
            .as_str()
            .unwrap_or("bot")
            .to_string();

        let settings = self.db.get_settings()?;
        let host = self.host_label(&settings);
        let now_str = Utc::now().format("%Y-%m-%d %H:%M:%S UTC");
        let msg = format!(
            "✅ <b>[Shoes Panel] Telegram Bot 连通性测试成功</b>\n\
             • 节点主机：<code>{}</code>\n\
             • 机器人：<code>@{}</code>\n\
             • 面板版本：<code>v{}</code>\n\
             • 时间：<code>{}</code>\n\n\
             💡 发送 <code>/help</code> 查看交互式运维指令。",
            esc_html(&host),
            esc_html(&bot_username),
            env!("CARGO_PKG_VERSION"),
            now_str
        );

        let mut sent = 0usize;
        for cid in chats {
            self.send_html_to_chat(api_base_url, token, &cid, &msg)
                .await?;
            sent += 1;
        }
        Ok((bot_username, sent))
    }

    // ==================== Proactive Alert Hooks ====================

    pub fn notify_login_success(
        self: &Arc<Self>,
        username: &str,
        client_ip: &str,
        auth_detail: &str,
    ) {
        let Ok(settings) = self.db.get_settings() else {
            return;
        };
        if !settings.tg_bot.notify_login_success || settings.tg_bot_token.trim().is_empty() {
            return;
        }
        let host = self.host_label(&settings);
        let user = username.to_string();
        let ip = client_ip.to_string();
        let detail = auth_detail.to_string();
        let svc = self.clone();
        tokio::spawn(async move {
            let now_str = Utc::now().format("%Y-%m-%d %H:%M:%S UTC");
            let html = format!(
                "🔐 <b>[Shoes Panel] 管理员登录成功</b>\n\
                 • 节点：<code>{}</code>\n\
                 • 账号：<code>{}</code>\n\
                 • 来源 IP：<code>{}</code>\n\
                 • 验证方式：{}\n\
                 • 时间：<code>{}</code>",
                esc_html(&host),
                esc_html(&user),
                esc_html(&ip),
                esc_html(&detail),
                now_str
            );
            if let Err(e) = svc.broadcast_admin_html(&settings, &html).await {
                tracing::warn!("Telegram login success alert failed: {e:#}");
            }
        });
    }

    pub fn notify_login_failure(
        self: &Arc<Self>,
        username: &str,
        client_ip: &str,
        reason: &str,
        locked_secs: Option<u64>,
    ) {
        let Ok(settings) = self.db.get_settings() else {
            return;
        };
        if !settings.tg_bot.notify_login_failure || settings.tg_bot_token.trim().is_empty() {
            return;
        }

        // Always alert immediately on lockout; otherwise rate-limit per IP to 1 alert / 60s
        if locked_secs.is_none() {
            let mut guard = self.cooldowns.lock();
            let now = Instant::now();
            guard
                .login_fail_by_ip
                .retain(|_, t| now.duration_since(*t) < LOGIN_FAIL_COOLDOWN * 5);
            if let Some(last) = guard.login_fail_by_ip.get(client_ip) {
                if now.duration_since(*last) < LOGIN_FAIL_COOLDOWN {
                    return;
                }
            }
            guard.login_fail_by_ip.insert(client_ip.to_string(), now);
        }

        let host = self.host_label(&settings);
        let user = username.to_string();
        let ip = client_ip.to_string();
        let reason_str = reason.to_string();
        let svc = self.clone();
        tokio::spawn(async move {
            let now_str = Utc::now().format("%Y-%m-%d %H:%M:%S UTC");
            let title = if let Some(secs) = locked_secs {
                format!("🚨 <b>[Shoes Panel] 登录防爆破锁定触发（封锁 {secs}s）</b>")
            } else {
                "⚠️ <b>[Shoes Panel] 面板登录失败告警</b>".to_string()
            };
            let html = format!(
                "{title}\n\
                 • 节点：<code>{}</code>\n\
                 • 尝试账号：<code>{}</code>\n\
                 • 来源 IP：<code>{}</code>\n\
                 • 原因：{}\n\
                 • 时间：<code>{}</code>",
                esc_html(&host),
                esc_html(&user),
                esc_html(&ip),
                esc_html(&reason_str),
                now_str
            );
            if let Err(e) = svc.broadcast_admin_html(&settings, &html).await {
                tracing::warn!("Telegram login failure alert failed: {e:#}");
            }
        });
    }

    /// Called by `ClusterManager::sync_node` after each remote sync attempt.
    /// Alerts after 2 consecutive failures (anti-flap) and sends recovery notice when back online.
    pub fn record_cluster_sync_outcome(
        self: &Arc<Self>,
        node_id: i64,
        node_label: &str,
        api_url: &str,
        online: bool,
        latency_ms: Option<u64>,
        err_msg: Option<&str>,
    ) {
        enum Transition {
            None,
            WentOffline,
            Recovered { down_secs: u64 },
        }

        let transition = {
            let mut guard = self.cooldowns.lock();
            if online {
                guard.cluster_fail_streak.remove(&node_id);
                if let Some(since) = guard.cluster_offline_since.remove(&node_id) {
                    Transition::Recovered {
                        down_secs: since.elapsed().as_secs(),
                    }
                } else {
                    Transition::None
                }
            } else {
                let streak = guard.cluster_fail_streak.entry(node_id).or_insert(0);
                *streak = streak.saturating_add(1);
                if *streak >= 2 && !guard.cluster_offline_since.contains_key(&node_id) {
                    guard.cluster_offline_since.insert(node_id, Instant::now());
                    Transition::WentOffline
                } else {
                    Transition::None
                }
            }
        };

        if matches!(transition, Transition::None) {
            return;
        }
        let Ok(settings) = self.db.get_settings() else {
            return;
        };
        if !settings.tg_bot.notify_cluster_status || settings.tg_bot_token.trim().is_empty() {
            return;
        }

        let master = self.host_label(&settings);
        let label = node_label.to_string();
        let url = api_url.to_string();
        let err_owned = err_msg.unwrap_or("unreachable").to_string();
        let svc = self.clone();

        tokio::spawn(async move {
            let now_str = Utc::now().format("%Y-%m-%d %H:%M:%S UTC");
            let html = match transition {
                Transition::WentOffline => format!(
                    "🔴 <b>[Shoes Panel] 集群远程节点离线告警</b>\n\
                     • 主控面板：<code>{}</code>\n\
                     • 离线节点：<b>{}</b>\n\
                     • 节点地址：<code>{}</code>\n\
                     • 错误详情：<code>{}</code>\n\
                     • 时间：<code>{}</code>",
                    esc_html(&master),
                    esc_html(&label),
                    esc_html(&url),
                    esc_html(&err_owned),
                    now_str
                ),
                Transition::Recovered { down_secs } => format!(
                    "🟢 <b>[Shoes Panel] 集群远程节点已恢复在线</b>\n\
                     • 主控面板：<code>{}</code>\n\
                     • 恢复节点：<b>{}</b>\n\
                     • 当前延迟：<code>{} ms</code>\n\
                     • 持续离线：<code>{}</code>\n\
                     • 时间：<code>{}</code>",
                    esc_html(&master),
                    esc_html(&label),
                    latency_ms.unwrap_or(0),
                    format_uptime(down_secs),
                    now_str
                ),
                Transition::None => return,
            };
            if let Err(e) = svc.broadcast_admin_html(&settings, &html).await {
                tracing::warn!("Telegram cluster status alert failed: {e:#}");
            }
        });
    }

    /// Called by `RuntimeMonitor` when one or more inbounds hit quota or expiry and are auto-disabled.
    pub fn notify_inbounds_auto_disabled(self: &Arc<Self>, disabled_tags: Vec<String>) {
        if disabled_tags.is_empty() {
            return;
        }
        let Ok(settings) = self.db.get_settings() else {
            return;
        };
        if !settings.tg_bot.notify_quota_expiry || settings.tg_bot_token.trim().is_empty() {
            return;
        }
        let host = self.host_label(&settings);
        let inbounds = self.db.list_inbounds().unwrap_or_default();
        let tag_set: HashSet<&str> = disabled_tags.iter().map(String::as_str).collect();
        let mut lines = Vec::new();
        for ib in inbounds.iter().filter(|i| tag_set.contains(i.tag.as_str())) {
            let name = if ib.remark.trim().is_empty() {
                ib.tag.as_str()
            } else {
                ib.remark.trim()
            };
            let used = (ib.up_bytes.max(0) as u64).saturating_add(ib.down_bytes.max(0) as u64);
            let quota_str = if ib.total_quota_bytes > 0 {
                format!(
                    "{} / {}",
                    format_bytes(used),
                    format_bytes(ib.total_quota_bytes as u64)
                )
            } else {
                format_bytes(used)
            };
            lines.push(format!(
                "• <b>{}</b> (<code>:{}/{}</code>) — 流量: <code>{}</code>",
                esc_html(name),
                ib.port,
                esc_html(&ib.protocol),
                quota_str
            ));
        }
        if lines.is_empty() {
            for t in &disabled_tags {
                lines.push(format!("• <code>{}</code>", esc_html(t)));
            }
        }
        let svc = self.clone();
        tokio::spawn(async move {
            let now_str = Utc::now().format("%Y-%m-%d %H:%M:%S UTC");
            let html = format!(
                "⏳ <b>[Shoes Panel] 节点到期 / 配额耗尽自动停用</b>\n\
                 • 节点主机：<code>{}</code>\n\
                 {}\n\
                 • 时间：<code>{}</code>",
                esc_html(&host),
                lines.join("\n"),
                now_str
            );
            if let Err(e) = svc.broadcast_admin_html(&settings, &html).await {
                tracing::warn!("Telegram quota/expiry alert failed: {e:#}");
            }
        });
    }

    // ==================== Background Resource Watcher ====================

    fn spawn_resource_watcher(svc: Arc<Self>) {
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(RESOURCE_CHECK_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let Ok(settings) = svc.db.get_settings() else {
                    continue;
                };
                if !settings.tg_bot.notify_resource_load || settings.tg_bot_token.trim().is_empty()
                {
                    let mut g = svc.cooldowns.lock();
                    g.high_load_streak = 0;
                    g.high_load_alerted_at = None;
                    continue;
                }

                let sys = svc.monitor.snapshot();
                let cpu_pct = sys.cpu_usage.round().clamp(0.0, 100.0) as u8;
                let mem_pct = if sys.mem_total > 0 {
                    ((sys.mem_used as f64 / sys.mem_total as f64) * 100.0)
                        .round()
                        .clamp(0.0, 100.0) as u8
                } else {
                    0
                };
                let disk_pct = if sys.disk_total > 0 {
                    ((sys.disk_used as f64 / sys.disk_total as f64) * 100.0)
                        .round()
                        .clamp(0.0, 100.0) as u8
                } else {
                    0
                };

                let cpu_th = settings.tg_bot.cpu_threshold_pct.clamp(50, 100);
                let mem_th = settings.tg_bot.mem_threshold_pct.clamp(50, 100);
                let disk_th = settings.tg_bot.disk_threshold_pct.clamp(50, 100);

                let over = cpu_pct >= cpu_th || mem_pct >= mem_th || disk_pct >= disk_th;
                let recovered = cpu_pct <= cpu_th.saturating_sub(5)
                    && mem_pct <= mem_th.saturating_sub(5)
                    && disk_pct <= disk_th.saturating_sub(3);

                let action = {
                    let mut g = svc.cooldowns.lock();
                    if over {
                        g.high_load_streak = g.high_load_streak.saturating_add(1);
                        let should_fire = g.high_load_streak >= 3
                            && g.high_load_alerted_at
                                .is_none_or(|t| t.elapsed() >= RESOURCE_ALERT_COOLDOWN);
                        if should_fire {
                            g.high_load_alerted_at = Some(Instant::now());
                            Some(true)
                        } else {
                            None
                        }
                    } else if recovered {
                        g.high_load_streak = 0;
                        if g.high_load_alerted_at.take().is_some() {
                            Some(false)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };

                if let Some(is_high) = action {
                    let host = svc.host_label(&settings);
                    let now_str = Utc::now().format("%Y-%m-%d %H:%M:%S UTC");
                    let html = if is_high {
                        format!(
                            "🔥 <b>[Shoes Panel] 服务器资源高负载告警</b>\n\
                             • 节点：<code>{}</code>\n\
                             • CPU：<code>{}%</code> (阈值 {}%)\n\
                             • 内存：<code>{}%</code> ({} / {}，阈值 {}%)\n\
                             • 磁盘：<code>{}%</code> ({} / {}，阈值 {}%)\n\
                             • 活动连接：<code>{}</code>\n\
                             • 时间：<code>{}</code>",
                            esc_html(&host),
                            cpu_pct,
                            cpu_th,
                            mem_pct,
                            format_bytes(sys.mem_used),
                            format_bytes(sys.mem_total),
                            mem_th,
                            disk_pct,
                            format_bytes(sys.disk_used),
                            format_bytes(sys.disk_total),
                            disk_th,
                            sys.active_connections,
                            now_str
                        )
                    } else {
                        format!(
                            "✅ <b>[Shoes Panel] 服务器资源负载已恢复正常</b>\n\
                             • 节点：<code>{}</code>\n\
                             • CPU：<code>{}%</code> | 内存：<code>{}%</code> | 磁盘：<code>{}%</code>\n\
                             • 时间：<code>{}</code>",
                            esc_html(&host),
                            cpu_pct,
                            mem_pct,
                            disk_pct,
                            now_str
                        )
                    };
                    let _ = svc.broadcast_admin_html(&settings, &html).await;
                }
            }
        });
    }

    // ==================== Interactive Long-Polling Bot ====================

    fn spawn_bot_poller(svc: Arc<Self>) {
        tokio::spawn(async move {
            let mut offset: i64 = 0;
            let mut active_token = String::new();

            loop {
                let settings = match svc.db.get_settings() {
                    Ok(s) => s,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        continue;
                    }
                };

                let token = settings.tg_bot_token.trim().to_string();
                if !settings.tg_bot.interactive_enabled || token.is_empty() {
                    let _ = tokio::time::timeout(Duration::from_secs(8), svc.wake_notify.notified())
                        .await;
                    continue;
                }

                if token != active_token {
                    active_token = token.clone();
                    offset = 0;
                }

                let base = effective_tg_api_base(&settings.tg_bot.api_base_url);
                let url = format!("{base}/bot{token}/getUpdates");

                let poll_fut = svc
                    .poll_http
                    .post(&url)
                    .json(&json!({
                        "offset": offset,
                        "timeout": 12,
                        "allowed_updates": ["message"],
                    }))
                    .send();

                let resp_res = tokio::select! {
                    _ = svc.wake_notify.notified() => {
                        continue;
                    }
                    r = poll_fut => r,
                };

                let resp = match resp_res {
                    Ok(r) => r,
                    Err(e) => {
                        tracing::debug!("Telegram getUpdates poll failed: {}", e.without_url());
                        let _ = tokio::time::timeout(
                            Duration::from_secs(5),
                            svc.wake_notify.notified(),
                        )
                        .await;
                        continue;
                    }
                };

                if !resp.status().is_success() {
                    let _ =
                        tokio::time::timeout(Duration::from_secs(8), svc.wake_notify.notified())
                            .await;
                    continue;
                }

                let parsed: TgUpdatesEnvelope = match resp.json().await {
                    Ok(v) => v,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        continue;
                    }
                };
                if !parsed.ok {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    continue;
                }

                // Re-read fresh settings before handling updates in case admin User IDs changed
                let fresh_settings = svc.db.get_settings().unwrap_or(settings);
                let admin_user_ids = resolve_admin_user_ids(&fresh_settings);

                for upd in parsed.result {
                    if upd.update_id >= offset {
                        offset = upd.update_id + 1;
                    }
                    let Some(msg) = upd.message else {
                        continue;
                    };
                    let Some(text) = msg.text.as_deref().map(str::trim).filter(|s| !s.is_empty())
                    else {
                        continue;
                    };
                    let chat_id_str = msg.chat.id.to_string();
                    let is_group_chat = msg.chat.id < 0
                        || matches!(
                            msg.chat.chat_type.as_str(),
                            "group" | "supergroup" | "channel"
                        );
                    let sender_id = msg
                        .from
                        .as_ref()
                        .map(|u| u.id.to_string())
                        .or_else(|| (!is_group_chat).then(|| chat_id_str.clone()));
                    let is_admin = sender_id
                        .as_deref()
                        .is_some_and(|sid| admin_user_ids.contains(sid));

                    if let Some(reply) = svc
                        .handle_bot_command(
                            &fresh_settings,
                            &chat_id_str,
                            sender_id.as_deref(),
                            is_group_chat,
                            is_admin,
                            text,
                        )
                        .await
                    {
                        let _ = svc
                            .send_html_to_chat(
                                &fresh_settings.tg_bot.api_base_url,
                                &token,
                                &chat_id_str,
                                &reply,
                            )
                            .await;
                    }
                }
            }
        });
    }

    async fn handle_bot_command(
        &self,
        settings: &PanelSettings,
        chat_id: &str,
        sender_id: Option<&str>,
        is_group_chat: bool,
        is_admin: bool,
        raw_text: &str,
    ) -> Option<String> {
        if !raw_text.starts_with('/') {
            return None;
        }
        let mut parts = raw_text.splitn(2, char::is_whitespace);
        let cmd_raw = parts.next().unwrap_or("");
        let arg = parts.next().unwrap_or("").trim();
        let cmd = cmd_raw
            .split('@')
            .next()
            .unwrap_or(cmd_raw)
            .to_ascii_lowercase();

        // `/id` is always safe and helps admins obtain both Chat ID (for alerts) and User ID (for admin commands)
        if cmd == "/id" {
            let user_line = sender_id
                .map(|uid| format!("\n👤 <b>Telegram User ID</b>: <code>{}</code>", esc_html(uid)))
                .unwrap_or_default();
            return Some(format!(
                "🆔 <b>Telegram Chat ID</b>: <code>{}</code>{}\n权限状态：{}",
                esc_html(chat_id),
                user_line,
                if is_admin {
                    "✅ 已授权管理员"
                } else {
                    "👤 普通访客"
                }
            ));
        }

        // Public self-service subscription / client traffic query (opt-in)
        if !is_admin {
            if settings.tg_bot.allow_public_sub_query && matches!(cmd.as_str(), "/sub" | "/usage") {
                if arg.is_empty() {
                    return Some(
                        "📊 请发送 <code>/sub 您的订阅Token或客户端UUID</code> 查询剩余流量与有效期。"
                            .to_string(),
                    );
                }
                return Some(self.build_public_usage_reply(arg));
            }
            return None;
        }

        // Admin-only commands below
        match cmd.as_str() {
            "/start" | "/help" => Some(self.build_admin_help(settings)),
            "/status" => Some(self.build_status_reply(settings).await),
            "/cluster" => Some(self.build_cluster_reply(settings).await),
            "/inbounds" | "/nodes" => Some(self.build_inbounds_reply()),
            "/sub" | "/usage" => {
                if arg.is_empty() {
                    Some(self.build_admin_subs_overview())
                } else {
                    Some(self.build_public_usage_reply(arg))
                }
            }
            "/find" | "/search" => {
                if arg.is_empty() {
                    Some("🔍 用法：<code>/find 备注、端口、用户名、subId 或 UUID</code>".to_string())
                } else {
                    Some(self.build_find_reply(arg))
                }
            }
            "/restart_shoes" => match self.proc_mgr.restart().await {
                Ok(st) => Some(format!(
                    "🔄 <b>Shoes 核心已重启</b>\n• 状态：{}\n• PID：<code>{}</code>",
                    if st.running { "🟢 运行中" } else { "🔴 已停止" },
                    st.pid.map(|p| p.to_string()).unwrap_or_else(|| "—".into())
                )),
                Err(e) => Some(format!(
                    "❌ <b>Shoes 重启失败</b>：<code>{}</code>",
                    esc_html(&e.to_string())
                )),
            },
            "/reload_shoes" => match self.proc_mgr.reload_config().await {
                Ok(_) => Some("♻️ <b>Shoes 配置热重载成功</b>".to_string()),
                Err(e) => Some(format!(
                    "❌ <b>Shoes 配置重载失败</b>：<code>{}</code>",
                    esc_html(&e.to_string())
                )),
            },
            "/backup" => {
                if is_group_chat {
                    return Some(
                        "⚠️ <b>安全限制</b>：出于数据安全考虑，<code>/backup</code> 仅允许管理员在<b>与机器人私聊</b>中使用，禁止将整库备份发送到群组或频道。"
                            .to_string(),
                    );
                }
                let retain = settings.auto_backup_retain_count.clamp(1, 100) as usize;
                let db = self.db.clone();
                let backup_res =
                    tokio::task::spawn_blocking(move || create_local_backup(&db, "tgbot", Some(retain)))
                        .await;
                match backup_res {
                    Ok(Ok((entry, bytes))) => {
                        let host = self.host_label(settings);
                        let caption = build_backup_caption(&self.db, &host);
                        let base_opt = if settings.tg_bot.api_base_url.trim().is_empty() {
                            None
                        } else {
                            Some(settings.tg_bot.api_base_url.as_str())
                        };
                        match send_backup_to_telegram(
                            base_opt,
                            &settings.tg_bot_token,
                            chat_id,
                            &entry.filename,
                            &bytes,
                            &caption,
                        )
                        .await
                        {
                            Ok(_) => None,
                            Err(e) => Some(format!(
                                "❌ 发送备份文件失败：<code>{}</code>",
                                esc_html(&e.to_string())
                            )),
                        }
                    }
                    Ok(Err(e)) => Some(format!(
                        "❌ 生成数据库备份失败：<code>{}</code>",
                        esc_html(&e.to_string())
                    )),
                    Err(e) => Some(format!(
                        "❌ 备份任务异常：<code>{}</code>",
                        esc_html(&e.to_string())
                    )),
                }
            }
            _ => Some("❓ 未知指令，发送 <code>/help</code> 查看可用命令列表。".to_string()),
        }
    }

    fn build_admin_help(&self, settings: &PanelSettings) -> String {
        let host = self.host_label(settings);
        format!(
            "🤖 <b>Shoes Panel 运维机器人</b> (<code>{}</code>)\n\n\
             • <code>/status</code> — 查看本机 CPU/内存/磁盘/Shoes 与实时速率\n\
             • <code>/cluster</code> — 查看多节点轻量集群在线/延迟/总流量\n\
             • <code>/inbounds</code> — 查看入站节点列表与流量统计\n\
             • <code>/find &lt;关键词&gt;</code> — 搜索备注/端口/客户端/UUID 流量详情\n\
             • <code>/sub [token]</code> — 查看订阅列表或查询指定订阅/UUID 用量\n\
             • <code>/reload_shoes</code> — 热重载 Shoes 配置文件\n\
             • <code>/restart_shoes</code> — 重启 Shoes 核心进程\n\
             • <code>/backup</code> — 立即备份数据库并发送到私聊会话（仅限私聊）\n\
             • <code>/id</code> — 查看当前会话 Chat ID 与发送者 User ID",
            esc_html(&host)
        )
    }

    async fn build_status_reply(&self, settings: &PanelSettings) -> String {
        let host = self.host_label(settings);
        let sys = self.monitor.snapshot();
        let shoes = self.proc_mgr.status().await;
        let totals = self.db.inbound_totals().unwrap_or_default();
        let up_spd = if sys.clash_online {
            sys.proxy_up_speed
        } else {
            sys.net_tx_speed
        };
        let down_spd = if sys.clash_online {
            sys.proxy_down_speed
        } else {
            sys.net_rx_speed
        };
        let mem_pct = if sys.mem_total > 0 {
            (sys.mem_used as f64 / sys.mem_total as f64 * 100.0).round() as u64
        } else {
            0
        };
        let disk_pct = if sys.disk_total > 0 {
            (sys.disk_used as f64 / sys.disk_total as f64 * 100.0).round() as u64
        } else {
            0
        };

        format!(
            "📊 <b>节点运行状态</b> — <code>{}</code>\n\
             • Shoes 核心：{} (<code>{}</code>)\n\
             • CPU 负载：<code>{:.1}%</code> ({} 核)\n\
             • 物理内存：<code>{}%</code> ({} / {})\n\
             • 磁盘存储：<code>{}%</code> ({} / {})\n\
             • 实时速率：<code>↑ {}/s · ↓ {}/s</code>\n\
             • 活动连接：<code>{}</code> | 启用入站：<code>{}/{}</code> (客户端 {})\n\
             • 累计流量：<code>↑ {} · ↓ {}</code>\n\
             • 系统在线：<code>{}</code>",
            esc_html(&host),
            if shoes.running { "🟢 运行中" } else { "🔴 已停止" },
            esc_html(if shoes.version.is_empty() {
                "—"
            } else {
                &shoes.version
            }),
            sys.cpu_usage,
            sys.cpu_cores,
            mem_pct,
            format_bytes(sys.mem_used),
            format_bytes(sys.mem_total),
            disk_pct,
            format_bytes(sys.disk_used),
            format_bytes(sys.disk_total),
            format_bytes(up_spd),
            format_bytes(down_spd),
            sys.active_connections,
            totals.inbounds_enabled,
            totals.inbounds_total,
            totals.clients_total,
            format_bytes(totals.up_bytes.max(0) as u64),
            format_bytes(totals.down_bytes.max(0) as u64),
            format_uptime(sys.host_uptime_secs),
        )
    }

    async fn build_cluster_reply(&self, settings: &PanelSettings) -> String {
        let local_label = self.host_label(settings);
        let local_shoes = self.proc_mgr.status().await;
        let local_totals = self.db.inbound_totals().unwrap_or_default();
        let nodes = self.db.list_cluster_nodes().unwrap_or_default();
        let snaps = self.cluster.get_snapshots();

        let mut total_nodes = 1usize;
        let mut online_nodes = 1usize;
        let mut total_up = local_totals.up_bytes.max(0) as u64;
        let mut total_down = local_totals.down_bytes.max(0) as u64;

        let mut lines = vec![format!(
            "• 🟢 <b>{}</b> [本机] — Shoes: {} | 入站: <code>{}/{}</code> | 流量: <code>{}</code>",
            esc_html(&local_label),
            if local_shoes.running { "运行中" } else { "停止" },
            local_totals.inbounds_enabled,
            local_totals.inbounds_total,
            format_bytes(total_up.saturating_add(total_down))
        )];

        for n in nodes.iter().filter(|n| n.enable) {
            total_nodes += 1;
            let disp = if n.region_flag.trim().is_empty() {
                n.name.clone()
            } else {
                format!("{} {}", n.region_flag.trim(), n.name)
            };
            if let Some(s) = snaps.get(&n.id) {
                if s.online {
                    online_nodes += 1;
                    let u = s.totals.up_bytes.max(0) as u64;
                    let d = s.totals.down_bytes.max(0) as u64;
                    total_up = total_up.saturating_add(u);
                    total_down = total_down.saturating_add(d);
                    lines.push(format!(
                        "• 🟢 <b>{}</b> (<code>{}ms</code>) — Shoes: {} | 入站: <code>{}/{}</code> | 流量: <code>{}</code>",
                        esc_html(&disp),
                        s.latency_ms.unwrap_or(0),
                        if s.shoes.running { "运行中" } else { "停止" },
                        s.totals.inbounds_enabled,
                        s.totals.inbounds_total,
                        format_bytes(u.saturating_add(d))
                    ));
                    continue;
                }
            }
            lines.push(format!("• 🔴 <b>{}</b> — 离线", esc_html(&disp)));
        }

        format!(
            "🌐 <b>轻量集群状态总览</b>\n\
             在线节点：<code>{} / {}</code> | 集群总流量：<code>↑ {} · ↓ {}</code>\n\n{}",
            online_nodes,
            total_nodes,
            format_bytes(total_up),
            format_bytes(total_down),
            lines.join("\n")
        )
    }

    fn build_inbounds_reply(&self) -> String {
        let mut inbounds = self.db.list_inbounds().unwrap_or_default();
        if inbounds.is_empty() {
            return "📭 当前暂无入站节点。".to_string();
        }
        inbounds.sort_by_key(|i| std::cmp::Reverse(i.up_bytes.saturating_add(i.down_bytes)));
        let total_len = inbounds.len();
        let mut lines = Vec::new();
        for ib in inbounds.into_iter().take(20) {
            let status = if ib.enable { "🟢" } else { "⚪" };
            let name = if ib.remark.trim().is_empty() {
                &ib.tag
            } else {
                ib.remark.trim()
            };
            let used = (ib.up_bytes.max(0) as u64).saturating_add(ib.down_bytes.max(0) as u64);
            let quota = if ib.total_quota_bytes > 0 {
                format!(
                    "{}/{}",
                    format_bytes(used),
                    format_bytes(ib.total_quota_bytes as u64)
                )
            } else {
                format_bytes(used)
            };
            lines.push(format!(
                "{status} <b>{}</b> (<code>:{}/{}</code>) — <code>{}</code>",
                esc_html(name),
                ib.port,
                esc_html(&ib.protocol),
                quota
            ));
        }
        if total_len > 20 {
            lines.push(format!("… 其余 {} 个节点可用 /find 搜索", total_len - 20));
        }
        format!("📡 <b>入站节点列表 ({total_len})</b>\n\n{}", lines.join("\n"))
    }

    fn build_admin_subs_overview(&self) -> String {
        let subs = self.db.subscriptions_with_counts().unwrap_or_default();
        if subs.is_empty() {
            return "📭 当前暂无订阅记录。".to_string();
        }
        let mut lines = Vec::new();
        for (s, local_cnt) in subs {
            let rem_cnt = if s.include_cluster {
                self.cluster.count_remote_sub_nodes(&s.sub_id)
            } else {
                0
            };
            lines.push(format!(
                "• {} <b>{}</b> (subId: <code>{}</code>) — 节点: <code>{}</code> (本机 {} + 集群 {})\n  Token: <code>{}</code>",
                if s.enable { "🟢" } else { "⚪" },
                esc_html(&s.name),
                esc_html(&s.sub_id),
                local_cnt + rem_cnt,
                local_cnt,
                rem_cnt,
                esc_html(&s.token)
            ));
        }
        format!("🔗 <b>订阅组列表</b>\n\n{}", lines.join("\n"))
    }

    fn build_find_reply(&self, keyword: &str) -> String {
        let kw = keyword.to_ascii_lowercase();
        let inbounds = self.db.list_inbounds().unwrap_or_default();
        let mut matches = Vec::new();

        for ib in &inbounds {
            let ib_hit = ib.remark.to_ascii_lowercase().contains(&kw)
                || ib.tag.to_ascii_lowercase().contains(&kw)
                || ib.port.to_string() == kw;
            let matching_clients: Vec<_> = ib
                .clients
                .iter()
                .filter(|c| {
                    c.name.to_ascii_lowercase().contains(&kw)
                        || c.sub_id.to_ascii_lowercase().contains(&kw)
                        || (!c.uuid.is_empty() && c.uuid.to_ascii_lowercase().contains(&kw))
                })
                .collect();

            if ib_hit || !matching_clients.is_empty() {
                let name = if ib.remark.trim().is_empty() {
                    &ib.tag
                } else {
                    ib.remark.trim()
                };
                let used = (ib.up_bytes.max(0) as u64).saturating_add(ib.down_bytes.max(0) as u64);
                let quota = if ib.total_quota_bytes > 0 {
                    format!(
                        "{} / {}",
                        format_bytes(used),
                        format_bytes(ib.total_quota_bytes as u64)
                    )
                } else {
                    format!("{} (不限额)", format_bytes(used))
                };
                let exp = format_expiry_ms(ib.expiry_time);
                matches.push(format!(
                    "• {} <b>{}</b> (<code>:{}/{}</code>)\n  已用：<code>{}</code> | 到期：<code>{}</code>",
                    if ib.enable { "🟢" } else { "🔴" },
                    esc_html(name),
                    ib.port,
                    esc_html(&ib.protocol),
                    quota,
                    esc_html(&exp)
                ));
                if matches.len() >= 12 {
                    break;
                }
            }
        }

        if matches.is_empty() {
            format!("🔍 未找到匹配 <code>{}</code> 的节点或客户端。", esc_html(keyword))
        } else {
            format!(
                "🔍 <b>搜索结果</b> (<code>{}</code>)\n\n{}",
                esc_html(keyword),
                matches.join("\n")
            )
        }
    }

    fn build_public_usage_reply(&self, query: &str) -> String {
        let q = query.trim();

        // 1. Exact Subscription Token match (indexed lookup + single SQL aggregate, no list_inbounds())
        if let Ok(Some(sub)) = self.db.find_subscription_by_token(q) {
            let match_all = sub.sub_id.eq_ignore_ascii_case("all") || sub.sub_id == "*";
            let local = self
                .db
                .local_subscription_usage(&sub.sub_id)
                .unwrap_or_default();
            let mut up = local.up_bytes;
            let mut down = local.down_bytes;
            let mut total_quota = local.total_quota_bytes;
            let min_expiry = local.min_expiry_ms;
            let mut matched_nodes = local.matched_nodes;

            if sub.include_cluster {
                let snaps = self.cluster.get_snapshots();
                if let Ok(rnodes) = self.db.list_cluster_nodes() {
                    let now_ms = Utc::now().timestamp_millis();
                    for rn in rnodes.iter().filter(|n| n.enable && n.include_in_sub) {
                        if let Some(snap) = snaps.get(&rn.id) {
                            if !snap.has_usable_inbounds(now_ms) {
                                continue;
                            }
                            for ib in snap
                                .inbounds
                                .iter()
                                .filter(|i| i.enable && i.protocol != "portforward")
                            {
                                let has_client = ib.clients.iter().any(|c| {
                                    c.enable && (match_all || c.sub_id.trim() == sub.sub_id.trim())
                                });
                                if has_client {
                                    matched_nodes += 1;
                                    up = up.saturating_add(ib.up_bytes.max(0) as u64);
                                    down = down.saturating_add(ib.down_bytes.max(0) as u64);
                                    if ib.total_quota_bytes > 0 {
                                        total_quota =
                                            total_quota.saturating_add(ib.total_quota_bytes as u64);
                                    }
                                }
                            }
                        }
                    }
                }
            }

            let used = up.saturating_add(down);
            let quota_str = if total_quota > 0 {
                let rem = total_quota.saturating_sub(used);
                format!(
                    "{} / {} (剩余 {})",
                    format_bytes(used),
                    format_bytes(total_quota),
                    format_bytes(rem)
                )
            } else {
                format!("{} (不限额)", format_bytes(used))
            };
            return format!(
                "📦 <b>订阅用量查询</b> — <b>{}</b>\n\
                 • 状态：🟢 有效（可用节点 {} 个）\n\
                 • 上传 / 下载：<code>{} / {}</code>\n\
                 • 总计用量：<code>{}</code>\n\
                 • 到期时间：<code>{}</code>",
                esc_html(&sub.name),
                matched_nodes,
                format_bytes(up),
                format_bytes(down),
                quota_str,
                esc_html(&format_expiry_ms(min_expiry))
            );
        }

        // 2. Exact Client UUID or Password (>= 8 chars) point-lookup via partial indexes
        if let Ok(Some(client)) = self.db.find_client_usage_by_credential(q) {
            let used = client.up_bytes.saturating_add(client.down_bytes);
            let quota_str = if client.quota_bytes > 0 {
                format!(
                    "{} / {} (剩余 {})",
                    format_bytes(used),
                    format_bytes(client.quota_bytes),
                    format_bytes(client.quota_bytes.saturating_sub(used))
                )
            } else {
                format!("{} (不限额)", format_bytes(used))
            };
            return format!(
                "👤 <b>节点用量查询</b> — <b>{}</b>\n\
                 • 状态：{}\n\
                 • 已用流量：<code>{}</code>\n\
                 • 到期时间：<code>{}</code>",
                esc_html(&client.client_name),
                if client.active {
                    "🟢 正常启用"
                } else {
                    "🔴 已停用"
                },
                quota_str,
                esc_html(&format_expiry_ms(client.expiry_ms))
            );
        }

        "❓ 未找到对应的订阅或凭据，请核对订阅 Token 或客户端 UUID。".to_string()
    }
}

fn format_expiry_ms(expiry_ms: i64) -> String {
    if expiry_ms <= 0 {
        return "永不到期".to_string();
    }
    let Some(dt) = Utc.timestamp_millis_opt(expiry_ms).single() else {
        return "未知".to_string();
    };
    let now_ms = Utc::now().timestamp_millis();
    if expiry_ms <= now_ms {
        format!("{} (已过期)", dt.format("%Y-%m-%d %H:%M UTC"))
    } else {
        let rem_days = (expiry_ms - now_ms) / 86_400_000;
        format!("{} (剩余 {} 天)", dt.format("%Y-%m-%d"), rem_days)
    }
}
