use rand::RngCore;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::RwLock;
use std::time::{Duration, Instant};

pub const MAX_SESSIONS: usize = 10_000;
pub const MAX_ENTRIES_PER_SESSION: usize = 50_000;
pub const MAX_RETIRED_TRACES: usize = 40_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultEntry {
    pub token: String,
    pub raw_value: String,
    pub entity_type: String,
    pub trace_id: String,
    pub access_count: usize,
}

pub struct SessionVault {
    salt: [u8; 32],
    default_ttl: Duration,
    token_re: Regex,
    inner: RwLock<VaultInner>,
}

struct VaultInner {
    token_map: HashMap<String, HashMap<String, VaultEntry>>,
    hash_map: HashMap<String, HashMap<String, String>>,
    counters: HashMap<String, HashMap<String, usize>>,
    retired_counters: HashMap<String, HashMap<String, usize>>,
    retired_order: VecDeque<String>,
    session_created: HashMap<String, Instant>,
}

impl SessionVault {
    pub fn new(default_ttl_secs: u64) -> Self {
        let mut salt = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut salt);
        Self {
            salt,
            default_ttl: Duration::from_secs(default_ttl_secs.max(1)),
            token_re: Regex::new(r"\[[A-Z0-9_]{1,32}_\d{1,9}\]").unwrap(),
            inner: RwLock::new(VaultInner {
                token_map: HashMap::new(),
                hash_map: HashMap::new(),
                counters: HashMap::new(),
                retired_counters: HashMap::new(),
                retired_order: VecDeque::new(),
                session_created: HashMap::new(),
            }),
        }
    }

    fn hash_value(&self, raw: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(&self.salt);
        hasher.update(raw.as_bytes());
        format!("{:x}", hasher.finalize())
    }

    fn retire_counters_locked(inner: &mut VaultInner, trace_id: &str) {
        if let Some(cur) = inner.counters.remove(trace_id) {
            if cur.is_empty() {
                return;
            }
            let entry = inner.retired_counters.entry(trace_id.to_string()).or_default();
            for (etype, count) in cur {
                let hwm = entry.entry(etype).or_insert(0);
                if count > *hwm {
                    *hwm = count;
                }
            }
            if !inner.retired_order.iter().any(|t| t == trace_id) {
                inner.retired_order.push_back(trace_id.to_string());
            }
            while inner.retired_order.len() > MAX_RETIRED_TRACES {
                if let Some(oldest) = inner.retired_order.pop_front() {
                    inner.retired_counters.remove(&oldest);
                }
            }
        }
    }

    fn evict_session_locked(inner: &mut VaultInner, trace_id: &str) {
        inner.token_map.remove(trace_id);
        inner.hash_map.remove(trace_id);
        inner.session_created.remove(trace_id);
        Self::retire_counters_locked(inner, trace_id);
    }

    fn cleanup_expired_locked(inner: &mut VaultInner, ttl: Duration, now: Instant) -> usize {
        let expired: Vec<String> = inner
            .session_created
            .iter()
            .filter(|(_, &last_seen)| now.duration_since(last_seen) > ttl)
            .map(|(tid, _)| tid.clone())
            .collect();
        let count = expired.len();
        for tid in expired {
            Self::evict_session_locked(inner, &tid);
        }
        count
    }

    fn ensure_live_session_locked(
        inner: &mut VaultInner,
        trace_id: &str,
        ttl: Duration,
        now: Instant,
        refresh: bool,
    ) -> bool {
        if let Some(&last_seen) = inner.session_created.get(trace_id) {
            if now.duration_since(last_seen) > ttl {
                Self::evict_session_locked(inner, trace_id);
                return false;
            }
            if refresh {
                inner.session_created.insert(trace_id.to_string(), now);
            }
            return true;
        }
        false
    }

    pub fn cleanup_expired(&self) -> usize {
        let mut inner = self.inner.write().unwrap();
        Self::cleanup_expired_locked(&mut inner, self.default_ttl, Instant::now())
    }

    pub fn try_get_or_create_token(
        &self,
        trace_id: &str,
        raw_value: &str,
        entity_type: &str,
    ) -> Result<String, String> {
        let now = Instant::now();
        let hashed = self.hash_value(raw_value);
        let mut inner = self.inner.write().unwrap();

        if !Self::ensure_live_session_locked(&mut inner, trace_id, self.default_ttl, now, true) {
            if inner.session_created.len() >= MAX_SESSIONS {
                Self::cleanup_expired_locked(&mut inner, self.default_ttl, now);
            }
            if inner.session_created.len() >= MAX_SESSIONS {
                if let Some(oldest_tid) = inner
                    .session_created
                    .iter()
                    .min_by_key(|(_, ts)| *ts)
                    .map(|(tid, _)| tid.clone())
                {
                    Self::evict_session_locked(&mut inner, &oldest_tid);
                }
            }
            let seeded = inner
                .retired_counters
                .get(trace_id)
                .cloned()
                .unwrap_or_default();
            inner.session_created.insert(trace_id.to_string(), now);
            inner.token_map.insert(trace_id.to_string(), HashMap::new());
            inner.hash_map.insert(trace_id.to_string(), HashMap::new());
            inner.counters.insert(trace_id.to_string(), seeded);
        }

        let existing_token = inner
            .hash_map
            .get(trace_id)
            .and_then(|h| h.get(&hashed).cloned());
        if let Some(token) = existing_token {
            if let Some(session_tokens) = inner.token_map.get_mut(trace_id) {
                if let Some(entry) = session_tokens.get_mut(&token) {
                    entry.access_count += 1;
                    return Ok(entry.token.clone());
                }
            }
        }

        let current_len = inner
            .token_map
            .get(trace_id)
            .map(|m| m.len())
            .unwrap_or(0);
        if current_len >= MAX_ENTRIES_PER_SESSION {
            return Err(format!(
                "ZeroLeakCapacityExceeded: session '{}' exceeded max entries ({})",
                trace_id, MAX_ENTRIES_PER_SESSION
            ));
        }

        let session_counters = inner.counters.get_mut(trace_id).unwrap();
        let counter = session_counters.entry(entity_type.to_string()).or_insert(0);
        *counter += 1;
        let token = format!("[{}_{}]", entity_type, *counter);

        let entry = VaultEntry {
            token: token.clone(),
            raw_value: raw_value.to_string(),
            entity_type: entity_type.to_string(),
            trace_id: trace_id.to_string(),
            access_count: 1,
        };

        inner.token_map.get_mut(trace_id).unwrap().insert(token.clone(), entry);
        inner.hash_map.get_mut(trace_id).unwrap().insert(hashed, token.clone());
        Ok(token)
    }

    pub fn get_or_create_token(&self, trace_id: &str, raw_value: &str, entity_type: &str) -> String {
        self.try_get_or_create_token(trace_id, raw_value, entity_type)
            .expect("ZeroLeak session capacity exceeded")
    }

    pub fn resolve_token(&self, trace_id: &str, token: &str) -> Option<String> {
        let now = Instant::now();
        let mut inner = self.inner.write().unwrap();
        if !Self::ensure_live_session_locked(&mut inner, trace_id, self.default_ttl, now, false) {
            return None;
        }
        let raw_opt = inner
            .token_map
            .get_mut(trace_id)
            .and_then(|m| m.get_mut(token))
            .map(|entry| {
                entry.access_count += 1;
                entry.raw_value.clone()
            });
        if raw_opt.is_some() {
            inner.session_created.insert(trace_id.to_string(), now);
        }
        raw_opt
    }

    pub fn unmask_text(
        &self,
        trace_id: &str,
        text: &str,
        max_output_bytes: usize,
    ) -> Result<(String, usize), String> {
        if text.len() > max_output_bytes {
            return Err(format!(
                "ZeroLeakInputLimitExceeded: unmask input exceeds limit ({} > {})",
                text.len(),
                max_output_bytes
            ));
        }
        let now = Instant::now();
        let mut inner = self.inner.write().unwrap();
        if !Self::ensure_live_session_locked(&mut inner, trace_id, self.default_ttl, now, true) {
            return Ok((text.to_string(), 0));
        }
        if !text.contains('[') {
            return Ok((text.to_string(), 0));
        }

        let session_tokens = match inner.token_map.get_mut(trace_id) {
            Some(m) => m,
            None => return Ok((text.to_string(), 0)),
        };

        let mut out = String::with_capacity(text.len().min(max_output_bytes));
        let mut last_idx = 0usize;
        let mut restituted_count = 0usize;

        for m in self.token_re.find_iter(text) {
            let prefix = &text[last_idx..m.start()];
            if out.len() + prefix.len() > max_output_bytes {
                return Err("ZeroLeakInputLimitExceeded: unmask output exceeds byte budget".to_string());
            }
            out.push_str(prefix);

            let tok = m.as_str();
            let rep = if let Some(entry) = session_tokens.get_mut(tok) {
                entry.access_count += 1;
                restituted_count += 1;
                entry.raw_value.as_str()
            } else {
                tok
            };

            if out.len() + rep.len() > max_output_bytes {
                return Err("ZeroLeakInputLimitExceeded: unmask output exceeds byte budget".to_string());
            }
            out.push_str(rep);
            last_idx = m.end();
        }

        let suffix = &text[last_idx..];
        if out.len() + suffix.len() > max_output_bytes {
            return Err("ZeroLeakInputLimitExceeded: unmask output exceeds byte budget".to_string());
        }
        out.push_str(suffix);
        Ok((out, restituted_count))
    }

    pub fn get_active_tokens(&self, trace_id: &str) -> HashSet<String> {
        let now = Instant::now();
        let mut inner = self.inner.write().unwrap();
        if !Self::ensure_live_session_locked(&mut inner, trace_id, self.default_ttl, now, false) {
            return HashSet::new();
        }
        inner
            .token_map
            .get(trace_id)
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default()
    }

    pub fn get_session_entries(&self, trace_id: &str) -> Vec<VaultEntry> {
        let now = Instant::now();
        let mut inner = self.inner.write().unwrap();
        if !Self::ensure_live_session_locked(&mut inner, trace_id, self.default_ttl, now, false) {
            return Vec::new();
        }
        inner
            .token_map
            .get(trace_id)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn touch(&self, trace_id: &str) -> bool {
        let now = Instant::now();
        let mut inner = self.inner.write().unwrap();
        Self::ensure_live_session_locked(&mut inner, trace_id, self.default_ttl, now, true)
    }

    pub fn purge(&self, trace_id: &str) -> bool {
        let mut inner = self.inner.write().unwrap();
        let existed = inner.token_map.contains_key(trace_id);
        Self::evict_session_locked(&mut inner, trace_id);
        existed
    }
}
