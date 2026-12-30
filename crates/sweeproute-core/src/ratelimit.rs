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

    /// Whole seconds until `key`'s current window ends, or 0 when a slot
    /// is available at `now_secs` (clause CORE-8, wait report). A slot reads as
    /// available for an unseen key, for a stale bucket (any stored window
    /// other than the current one, matching `allow`'s reset), and while
    /// the current window's count is under the limit. The report never
    /// under-states a refusal `allow` would give: a zero limit, and an
    /// unseen key while the tracked-key cap is reached (both fail-closed
    /// in `allow`), report the window remainder. Pure report: it never
    /// counts a hit, never inserts a bucket, and never mutates;
    /// stale-bucket eviction stays in `allow`, which is the only writer.
    pub fn retry_after_secs(&self, key: &str, now_secs: u64) -> u64 {
        let window = now_secs / self.window_secs;
        let window_remainder = (window + 1) * self.window_secs - now_secs;
        if self.limit == 0 {
            return window_remainder;
        }
        match self.buckets.get(key) {
            Some((bucket_window, count)) if *bucket_window == window && *count >= self.limit => {
                window_remainder
            }
            Some(_) => 0,
            None if self.buckets.len() >= MAX_TRACKED_KEYS => window_remainder,
            None => 0,
        }
    }

    pub fn tracked_keys(&self) -> usize {
        self.buckets.len()
    }
}

#[cfg(test)]
mod tests {
    use super::RateLimiter;

    #[test]
    fn wait_report_zero_for_unseen_key_and_open_window() {
        let mut rl = RateLimiter::new(3, 60);
        // A key never seen has a slot now.
        assert_eq!(rl.retry_after_secs("never-seen", 1003), 0);
        // A partially filled window still has a slot.
        assert!(rl.allow("k", 1000));
        assert!(rl.allow("k", 1001));
        assert_eq!(rl.retry_after_secs("k", 1002), 0);
    }

    #[test]
    fn wait_report_is_exact_window_remainder_when_full() {
        let mut rl = RateLimiter::new(3, 60);
        assert!(rl.allow("k", 1000));
        assert!(rl.allow("k", 1001));
        assert!(rl.allow("k", 1002));
        // Window covering 1000..=1019 ends at 1020.
        assert_eq!(rl.retry_after_secs("k", 1003), 17);
        assert_eq!(rl.retry_after_secs("k", 1019), 1);
        // Reporting never counts a hit: the window stays exactly full.
        assert!(!rl.allow("k", 1019));
    }

    #[test]
    fn wait_report_zero_after_window_rollover() {
        let mut rl = RateLimiter::new(1, 60);
        assert!(rl.allow("k", 1000));
        assert_eq!(rl.retry_after_secs("k", 1000), 20);
        // The next window opens at 1020; the stale bucket reads available.
        assert_eq!(rl.retry_after_secs("k", 1020), 0);
        assert!(rl.allow("k", 1020));
    }
}
