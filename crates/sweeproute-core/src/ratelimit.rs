//! Fixed-window per-key rate-limit policy math (clause CORE-8). Identical
//! algorithm in node (`auth::RateLimiter`) and cloud
//! (`payment_plane::RateLimiter`); core keeps node's stale-bucket eviction
//! so attacker-influenced keys cannot grow the map without bound.
//! Caller supplies `now_secs`; core reads no clock.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};

const MAX_TRACKED_KEYS: usize = 10_000;

#[derive(Debug, Clone)]
pub struct RateLimiter {
    limit: u32,
    window_secs: u64,
    buckets: BTreeMap<String, (u64, u32)>,
    last_evict_window: Option<u64>,
}

impl RateLimiter {
    pub fn new(limit: u32, window_secs: u64) -> Self {
        Self {
            limit,
            window_secs: window_secs.max(1),
            buckets: BTreeMap::new(),
            last_evict_window: None,
        }
    }

    /// True (and counts the hit) iff `key` is under the limit this window.
    /// Evicts stale buckets at most once per window and refuses new keys
    /// fail-closed once `MAX_TRACKED_KEYS` is exceeded.
    pub fn allow(&mut self, key: &str, now_secs: u64) -> bool {
        let window = now_secs / self.window_secs;
        if self.buckets.len() >= MAX_TRACKED_KEYS && self.last_evict_window != Some(window) {
            self.buckets
                .retain(|_, (bucket_window, _)| *bucket_window >= window.saturating_sub(1));
            self.last_evict_window = Some(window);
        }
        if let Some(entry) = self.buckets.get_mut(key) {
            if entry.0 != window {
                *entry = (window, 0);
            }
            if entry.1 >= self.limit {
                return false;
            }
            entry.1 += 1;
            return true;
        }
        if self.buckets.len() >= MAX_TRACKED_KEYS || self.limit == 0 {
            return false;
        }
        self.buckets.insert(key.to_string(), (window, 1));
        true
    }

    pub fn tracked_keys(&self) -> usize {
        self.buckets.len()
    }
}
