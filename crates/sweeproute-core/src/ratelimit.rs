//! Fixed-window per-key rate-limit policy math (clause CORE-8). Identical
//! algorithm in node (`auth::RateLimiter`) and cloud
//! (`payment_plane::RateLimiter`); core keeps node's stale-bucket eviction
//! so attacker-influenced keys cannot grow the map without bound.
//! Caller supplies `now_secs`; core reads no clock.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};

#[derive(Debug, Clone)]
pub struct RateLimiter {
    limit: u32,
    window_secs: u64,
    buckets: BTreeMap<String, (u64, u32)>,
}

impl RateLimiter {
    pub fn new(limit: u32, window_secs: u64) -> Self {
        Self {
            limit,
            window_secs: window_secs.max(1),
            buckets: BTreeMap::new(),
        }
    }

    /// True (and counts the hit) iff `key` is under the limit this window.
    pub fn allow(&mut self, key: &str, now_secs: u64) -> bool {
        let window = now_secs / self.window_secs;
        if self.buckets.len() > 10_000 {
            self.buckets
                .retain(|_, (bucket_window, _)| *bucket_window >= window.saturating_sub(1));
        }
        let entry = self.buckets.entry(key.to_string()).or_insert((window, 0));
        if entry.0 != window {
            *entry = (window, 0);
        }
        if entry.1 >= self.limit {
            return false;
        }
        entry.1 += 1;
        true
    }

    pub fn tracked_keys(&self) -> usize {
        self.buckets.len()
    }
}
