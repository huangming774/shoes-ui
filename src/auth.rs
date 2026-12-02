use axum::http::{header, HeaderMap};
use chrono::Utc;
use parking_lot::Mutex;
use std::collections::HashMap;

use crate::crypto_util::generate_random_alnum;

pub const SESSION_COOKIE_NAME: &str = "shoes_panel_session";

const MAX_LOGIN_FAILURES: u32 = 8;
const FAILURE_WINDOW_MS: i64 = 5 * 60 * 1000;
const LOCKOUT_DURATION_MS: i64 = 5 * 60 * 1000;
const MAX_GUARD_BUCKETS: usize = 4096;
const MAX_ACTIVE_SESSIONS: usize = 256;

/// In-memory per-IP brute-force protection for public-facing panel login endpoints.
#[derive(Default)]
pub struct LoginGuard {
    buckets: Mutex<HashMap<String, LoginGuardState>>,
}

#[derive(Default)]
struct LoginGuardState {
    failures: u32,
    first_failure_ms: i64,
    locked_until_ms: i64,
    last_seen_ms: i64,
}

impl LoginGuard {
    fn normalize_key(key: &str) -> String {
        let trimmed = key.trim();
        if trimmed.is_empty() {
            "direct".to_string()
        } else {
            trimmed.chars().take(64).collect()
        }
    }

    fn prune_locked(map: &mut HashMap<String, LoginGuardState>, now: i64) {
        map.retain(|_, st| {
            st.locked_until_ms > now
                || (st.first_failure_ms > 0 && now - st.first_failure_ms <= FAILURE_WINDOW_MS)
        });
        if map.len() >= MAX_GUARD_BUCKETS {
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, st)| st.last_seen_ms)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }
    }

    pub fn check_locked(&self, key: &str) -> Option<u64> {
        let now = Utc::now().timestamp_millis();
        let k = Self::normalize_key(key);
        let mut map = self.buckets.lock();
        if let Some(entry) = map.get_mut(&k) {
            if entry.locked_until_ms > now {
                let secs = ((entry.locked_until_ms - now) + 999) / 1000;
                return Some(secs.max(1) as u64);
            }
            if entry.locked_until_ms > 0 && entry.locked_until_ms <= now {
                map.remove(&k);
            }
        }
        None
    }

    pub fn record_failure(&self, key: &str) -> Option<u64> {
        let now = Utc::now().timestamp_millis();
        let k = Self::normalize_key(key);
        let mut map = self.buckets.lock();
        if map.len() >= MAX_GUARD_BUCKETS && !map.contains_key(&k) {
            Self::prune_locked(&mut map, now);
        }
        let entry = map.entry(k).or_default();
        entry.last_seen_ms = now;
        if entry.first_failure_ms == 0 || now - entry.first_failure_ms > FAILURE_WINDOW_MS {
            entry.failures = 1;
            entry.first_failure_ms = now;
            entry.locked_until_ms = 0;
            return None;
        }
        entry.failures += 1;
        if entry.failures >= MAX_LOGIN_FAILURES {
            entry.locked_until_ms = now + LOCKOUT_DURATION_MS;
            return Some((LOCKOUT_DURATION_MS / 1000) as u64);
        }
        None
    }

    pub fn record_success(&self, key: &str) {
        let k = Self::normalize_key(key);
        self.buckets.lock().remove(&k);
    }
}

pub struct SessionStore {
    // token -> (username, expires_at_ms)
    sessions: Mutex<HashMap<String, (String, i64)>>,
}

impl Default for SessionStore {
    fn default() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
        }
    }
}

impl SessionStore {
    pub fn create_session(&self, username: &str, ttl_hours: u64) -> String {
        let now = Utc::now().timestamp_millis();
        let lifetime_ms = ttl_hours.max(1).saturating_mul(3_600_000);
        let expires = now.saturating_add(i64::try_from(lifetime_ms).unwrap_or(i64::MAX));
        let token = generate_random_alnum(40);
        let mut guard = self.sessions.lock();
        guard.retain(|_, (_, exp)| *exp > now);
        if guard.len() >= MAX_ACTIVE_SESSIONS {
            if let Some(oldest_tok) = guard
                .iter()
                .min_by_key(|(_, (_, exp))| *exp)
                .map(|(t, _)| t.clone())
            {
                guard.remove(&oldest_tok);
            }
        }
        guard.insert(token.clone(), (username.to_string(), expires));
        token
    }

    pub fn validate(&self, token: &str) -> Option<String> {
        if token.is_empty() {
            return None;
        }
        let now = Utc::now().timestamp_millis();
        let mut guard = self.sessions.lock();
        if let Some((user, exp)) = guard.get(token) {
            if *exp > now {
                return Some(user.clone());
            }
            guard.remove(token);
        }
        None
    }

    pub fn revoke(&self, token: &str) {
        self.sessions.lock().remove(token);
    }

    pub fn revoke_all(&self) {
        self.sessions.lock().clear();
    }

    pub fn revoke_except(&self, keep_token: Option<&str>) {
        let mut guard = self.sessions.lock();
        if let Some(keep) = keep_token.filter(|t| !t.is_empty()) {
            guard.retain(|tok, _| tok == keep);
        } else {
            guard.clear();
        }
    }
}

pub fn has_bearer_token(headers: &HeaderMap) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|t| !t.trim().is_empty())
}

pub fn extract_token_from_headers(headers: &HeaderMap) -> Option<String> {
    if let Some(auth_val) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(tok) = auth_val.strip_prefix("Bearer ") {
            let t = tok.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    if let Some(cookie_hdr) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
        for part in cookie_hdr.split(';') {
            if let Some((k, v)) = part.trim().split_once('=') {
                if k.trim() == SESSION_COOKIE_NAME && !v.trim().is_empty() {
                    return Some(v.trim().to_string());
                }
            }
        }
    }
    None
}

pub fn extract_cluster_token_from_headers(headers: &HeaderMap) -> Option<String> {
    if let Some(tok) = headers
        .get("x-cluster-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(tok.to_string());
    }
    extract_token_from_headers(headers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_guard_isolates_ips_and_resets_on_success() {
        let guard = LoginGuard::default();
        for _ in 0..7 {
            assert!(guard.record_failure("1.2.3.4").is_none());
        }
        assert!(guard.record_failure("1.2.3.4").is_some());
        assert!(guard.check_locked("1.2.3.4").is_some());
        // Different IP must not be locked out
        assert!(guard.check_locked("5.6.7.8").is_none());

        guard.record_success("1.2.3.4");
        assert!(guard.check_locked("1.2.3.4").is_none());
    }

    #[test]
    fn session_store_revoke_except_preserves_current() {
        let store = SessionStore::default();
        let t1 = store.create_session("admin", 1);
        let t2 = store.create_session("admin", 1);
        assert!(store.validate(&t1).is_some());
        assert!(store.validate(&t2).is_some());

        store.revoke_except(Some(&t1));
        assert!(store.validate(&t1).is_some());
        assert!(store.validate(&t2).is_none());
    }

    #[test]
    fn extract_token_prefers_bearer_over_cookie() {
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            header::COOKIE,
            format!("{SESSION_COOKIE_NAME}=cookie_tok").parse().unwrap(),
        );
        assert_eq!(extract_token_from_headers(&hdrs).as_deref(), Some("cookie_tok"));
        assert!(!has_bearer_token(&hdrs));

        hdrs.insert(header::AUTHORIZATION, "Bearer bearer_tok".parse().unwrap());
        assert_eq!(extract_token_from_headers(&hdrs).as_deref(), Some("bearer_tok"));
        assert!(has_bearer_token(&hdrs));
    }
}
