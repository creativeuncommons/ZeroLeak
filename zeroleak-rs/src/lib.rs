pub mod detectors;
pub mod firewall;
pub mod three_rep;
pub mod unicode_tables;
pub mod vault;

use detectors::EntityPatterns;
use firewall::PromptInjectionFirewall;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, RwLock};
use std::time::Instant;
pub use vault::{SessionVault, VaultEntry};

pub const MAX_RECEIPTS: usize = 10_000;
pub const MAX_ADVISORIES_PER_RECEIPT: usize = 100;
pub const MAX_SCAN_BYTES: usize = 2_000_000;
pub const MAX_UNMASK_BYTES: usize = 4_000_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReceipt {
    pub trace_id: String,
    pub mode: String,
    pub masked_count: usize,
    pub restituted_count: usize,
    pub types_detected: HashMap<String, usize>,
    pub advisories: Vec<String>,
    pub advisories_overflow: usize,
    pub duration_ms: f64,
    pub zero_disk_leakage: bool,
}

#[derive(Default)]
struct ReceiptStore {
    map: HashMap<String, AuditReceipt>,
    order: VecDeque<String>,
}

impl ReceiptStore {
    fn record(&mut self, tid: &str, mut receipt: AuditReceipt) {
        if receipt.advisories.len() > MAX_ADVISORIES_PER_RECEIPT {
            let extra = receipt.advisories.len() - MAX_ADVISORIES_PER_RECEIPT;
            receipt.advisories.truncate(MAX_ADVISORIES_PER_RECEIPT);
            receipt.advisories_overflow += extra;
        }
        if let Some(existing) = self.map.get_mut(tid) {
            existing.masked_count += receipt.masked_count;
            existing.restituted_count += receipt.restituted_count;
            existing.duration_ms += receipt.duration_ms;
            existing.advisories_overflow += receipt.advisories_overflow;
            for (k, v) in receipt.types_detected {
                *existing.types_detected.entry(k).or_insert(0) += v;
            }
            let remaining = MAX_ADVISORIES_PER_RECEIPT.saturating_sub(existing.advisories.len());
            let adv_len = receipt.advisories.len();
            if remaining > 0 {
                existing.advisories.extend(receipt.advisories.into_iter().take(remaining));
            }
            if adv_len > remaining {
                existing.advisories_overflow += adv_len - remaining;
            }
        } else {
            if self.map.len() >= MAX_RECEIPTS {
                while let Some(oldest) = self.order.pop_front() {
                    if self.map.remove(&oldest).is_some() {
                        break;
                    }
                }
            }
            self.order.push_back(tid.to_string());
            self.map.insert(tid.to_string(), receipt);
        }
    }
}

pub struct ZeroLeak {
    pub mode: String,
    pub enabled_entities: HashSet<String>,
    pub allowlist: HashSet<String>,
    pub vault: Arc<SessionVault>,
    patterns: EntityPatterns,
    firewall: PromptInjectionFirewall,
    token_re: Regex,
    receipts: RwLock<ReceiptStore>,
}

impl Default for ZeroLeak {
    fn default() -> Self {
        Self::new("enforce", None, None, 1800)
    }
}

impl ZeroLeak {
    pub fn new(
        mode: &str,
        enabled_entities: Option<Vec<String>>,
        allowlist: Option<Vec<String>>,
        vault_ttl_secs: u64,
    ) -> Self {
        let default_entities = vec![
            "EMAIL",
            "PHONE_US",
            "SSN",
            "CREDIT_CARD",
            "IP_ADDRESS",
            "API_KEY_HIGH_ENTROPY",
            "BEARER_TOKEN",
            "JWT",
            "CRYPTO_WALLET",
        ];

        let default_allowlist = vec![
            "localhost",
            "127.0.0.1",
            "::1",
            "example.com",
            "test.com",
            "schema.org",
            "w3.org",
        ];

        let entities: HashSet<String> = enabled_entities
            .unwrap_or_else(|| default_entities.into_iter().map(String::from).collect())
            .into_iter()
            .collect();

        let allowed: HashSet<String> = allowlist
            .unwrap_or_else(|| default_allowlist.into_iter().map(String::from).collect())
            .into_iter()
            .map(|s| s.to_lowercase())
            .collect();

        Self {
            mode: if mode == "observe" { "observe".to_string() } else { "enforce".to_string() },
            enabled_entities: entities,
            allowlist: allowed,
            vault: Arc::new(SessionVault::new(vault_ttl_secs)),
            patterns: EntityPatterns::default(),
            firewall: PromptInjectionFirewall::default(),
            token_re: Regex::new(r"\[[A-Z0-9_]{1,32}_\d{1,9}\]").unwrap(),
            receipts: RwLock::new(ReceiptStore::default()),
        }
    }

    pub fn try_mask(&self, text: &str, trace_id: Option<&str>) -> Result<String, String> {
        if text.len() > MAX_SCAN_BYTES {
            return Err(format!(
                "ZeroLeakInputLimitExceeded: input exceeds max bytes ({} > {})",
                text.len(),
                MAX_SCAN_BYTES
            ));
        }

        let t0 = Instant::now();
        let tid = trace_id
            .map(String::from)
            .unwrap_or_else(|| format!("trc_{:x}", rand::random::<u64>()));

        let matches = self
            .patterns
            .scan(text, &self.enabled_entities, &self.allowlist);

        let mut types_detected: HashMap<String, usize> = HashMap::new();
        let mut advisories = Vec::new();
        let mut advisories_overflow = 0usize;

        if self.mode == "observe" {
            if matches.is_empty() {
                self.vault.touch(&tid);
            }
            for m in &matches {
                *types_detected.entry(m.entity_type.clone()).or_insert(0) += 1;
                if advisories.len() < MAX_ADVISORIES_PER_RECEIPT {
                    advisories.push(format!(
                        "[ZeroLeak OBSERVE] Would mask {} (len={})",
                        m.entity_type,
                        m.raw_value.chars().count()
                    ));
                } else {
                    advisories_overflow += 1;
                }
            }
            let receipt = AuditReceipt {
                trace_id: tid.clone(),
                mode: self.mode.clone(),
                masked_count: 0,
                restituted_count: 0,
                types_detected,
                advisories,
                advisories_overflow,
                duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
                zero_disk_leakage: true,
            };
            self.receipts.write().unwrap().record(&tid, receipt);
            return Ok(text.to_string());
        }

        // Pair real PII matches with unminted literal token syntax so raw [TYPE_N] roundtrips without expanding
        struct MaskItem {
            start: usize,
            end: usize,
            entity_type: String,
            raw_value: String,
            is_pii: bool,
        }

        let mut items: Vec<MaskItem> = matches
            .iter()
            .map(|m| MaskItem {
                start: m.start,
                end: m.end,
                entity_type: m.entity_type.clone(),
                raw_value: m.raw_value.clone(),
                is_pii: true,
            })
            .collect();

        if text.contains('[') {
            let mut literal_spans = Vec::new();
            for lm in self.token_re.find_iter(text) {
                let overlaps_real = matches.iter().any(|rm| !(lm.end() <= rm.start || lm.start() >= rm.end));
                if !overlaps_real {
                    literal_spans.push((lm.start(), lm.end(), lm.as_str().to_string()));
                }
            }
            if !literal_spans.is_empty() {
                let already_minted = self.vault.get_active_tokens(&tid);
                let mut added = false;
                for (ls, le, lval) in literal_spans {
                    if !already_minted.contains(&lval) {
                        items.push(MaskItem {
                            start: ls,
                            end: le,
                            entity_type: "LITERAL_TOKEN".to_string(),
                            raw_value: lval,
                            is_pii: false,
                        });
                        added = true;
                    }
                }
                if added {
                    items.sort_by_key(|it| it.start);
                }
            }
        }

        if items.is_empty() {
            self.vault.touch(&tid);
            let receipt = AuditReceipt {
                trace_id: tid.clone(),
                mode: self.mode.clone(),
                masked_count: 0,
                restituted_count: 0,
                types_detected,
                advisories,
                advisories_overflow: 0,
                duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
                zero_disk_leakage: true,
            };
            self.receipts.write().unwrap().record(&tid, receipt);
            return Ok(text.to_string());
        }

        let mut result = String::with_capacity(text.len().min(MAX_UNMASK_BYTES));
        let mut last_idx = 0usize;
        let mut pii_count = 0usize;

        for item in &items {
            let prefix = &text[last_idx..item.start];
            if result.len() + prefix.len() > MAX_UNMASK_BYTES {
                return Err("ZeroLeakInputLimitExceeded: mask output exceeds byte budget".to_string());
            }
            result.push_str(prefix);
            let token = self.vault.try_get_or_create_token(&tid, &item.raw_value, &item.entity_type)?;
            if result.len() + token.len() > MAX_UNMASK_BYTES {
                return Err("ZeroLeakInputLimitExceeded: mask output exceeds byte budget".to_string());
            }
            result.push_str(&token);
            if item.is_pii {
                *types_detected.entry(item.entity_type.clone()).or_insert(0) += 1;
                pii_count += 1;
            }
            last_idx = item.end;
        }
        let suffix = &text[last_idx..];
        if result.len() + suffix.len() > MAX_UNMASK_BYTES {
            return Err("ZeroLeakInputLimitExceeded: mask output exceeds byte budget".to_string());
        }
        result.push_str(suffix);

        let receipt = AuditReceipt {
            trace_id: tid.clone(),
            mode: self.mode.clone(),
            masked_count: pii_count,
            restituted_count: 0,
            types_detected,
            advisories,
            advisories_overflow: 0,
            duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
            zero_disk_leakage: true,
        };
        self.receipts.write().unwrap().record(&tid, receipt);

        Ok(result)
    }

    pub fn mask(&self, text: &str, trace_id: Option<&str>) -> String {
        self.try_mask(text, trace_id).expect("ZeroLeak mask failed")
    }

    pub fn try_unmask(&self, text: &str, trace_id: &str) -> Result<String, String> {
        let t0 = Instant::now();
        let (restituted, restituted_count) = self.vault.unmask_text(trace_id, text, MAX_UNMASK_BYTES)?;

        if let Some(r) = self.receipts.write().unwrap().map.get_mut(trace_id) {
            r.restituted_count += restituted_count;
            r.duration_ms += t0.elapsed().as_secs_f64() * 1000.0;
        }

        Ok(restituted)
    }

    pub fn unmask(&self, text: &str, trace_id: &str) -> String {
        self.try_unmask(text, trace_id).expect("ZeroLeak unmask failed")
    }

    pub fn sanitize_tool_output(&self, text: &str) -> String {
        self.firewall.sanitize(text)
    }

    pub fn get_audit_receipt(&self, trace_id: &str) -> Option<AuditReceipt> {
        self.receipts.read().unwrap().map.get(trace_id).cloned()
    }
}
