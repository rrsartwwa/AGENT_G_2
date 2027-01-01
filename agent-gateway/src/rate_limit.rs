use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

const DEFAULT_IDLE_TTL: Duration = Duration::from_secs(300);

#[derive(Debug, Clone)]
struct BucketEntry {
    tokens: f64,
    last_refill: Instant,
    last_seen: Instant,
}

pub struct RateLimiter {
    rps: f64,
    burst: f64,
    max_entries: usize,
    idle_ttl: Duration,
    entries: Mutex<HashMap<(String, String), BucketEntry>>,
}

impl RateLimiter {
    pub fn new(rps: f64, burst: u32, max_entries: usize) -> Self {
        debug_assert!(rps.is_finite() && rps > 0.0);
        debug_assert!(burst >= 1);
        debug_assert!(max_entries >= 1);
        Self {
            rps,
            burst: f64::from(burst),
            max_entries: max_entries.max(1),
            idle_ttl: DEFAULT_IDLE_TTL,
            entries: Mutex::new(HashMap::new()),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_idle_ttl(mut self, ttl: Duration) -> Self {
        self.idle_ttl = ttl;
        self
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Consume 1 token for `(tenant_id, agent_id)`.
    /// Returns `Ok(())` if admitted, or `Err(retry_after_seconds)` (`>= 1`) when rate-limited.
    pub fn check(&self, tenant_id: &str, agent_id: &str) -> Result<(), u64> {
        self.check_at(tenant_id, agent_id, Instant::now())
    }

    pub(crate) fn check_at(
        &self,
        tenant_id: &str,
        agent_id: &str,
        now: Instant,
    ) -> Result<(), u64> {
        let mut map = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let key = (tenant_id.to_string(), agent_id.to_string());

        if let Some(entry) = map.get_mut(&key) {
            let elapsed = now
                .saturating_duration_since(entry.last_refill)
                .as_secs_f64();
            entry.tokens = (entry.tokens + elapsed * self.rps).min(self.burst);
            entry.last_refill = now;
            entry.last_seen = now;
            if entry.tokens >= 1.0 {
                entry.tokens -= 1.0;
                return Ok(());
            }
            let wait_secs = ((1.0 - entry.tokens) / self.rps).ceil();
            return Err((wait_secs as u64).max(1));
        }

        // Bounded memory guard: evict expired idle entries first, then LRU entry.
        if map.len() >= self.max_entries {
            let ttl = self.idle_ttl;
            map.retain(|_, v| now.saturating_duration_since(v.last_seen) < ttl);
        }
        if map.len() >= self.max_entries
            && let Some(lru_key) = map
                .iter()
                .min_by_key(|(_, v)| v.last_seen)
                .map(|(k, _)| k.clone())
        {
            map.remove(&lru_key);
        }

        map.insert(
            key,
            BucketEntry {
                tokens: (self.burst - 1.0).max(0.0),
                last_refill: now,
                last_seen: now,
            },
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_exhaustion_returns_retry_after_and_isolates_agents() {
        let limiter = RateLimiter::new(2.0, 2, 100);
        let t0 = Instant::now();

        assert!(limiter.check_at("t1", "a1", t0).is_ok());
        assert!(limiter.check_at("t1", "a1", t0).is_ok());
        let retry = limiter.check_at("t1", "a1", t0).unwrap_err();
        assert!(retry >= 1, "Retry-After must be >= 1, got {retry}");

        // Different agent or different tenant is isolated.
        assert!(limiter.check_at("t1", "a2", t0).is_ok());
        assert!(limiter.check_at("t2", "a1", t0).is_ok());

        // After 1 second at 2 RPS, tokens refill and a1 is admitted again.
        let t1 = t0 + Duration::from_secs(1);
        assert!(limiter.check_at("t1", "a1", t1).is_ok());
    }

    #[test]
    fn max_entries_bounds_memory_with_ttl_and_lru_eviction() {
        let limiter = RateLimiter::new(10.0, 5, 4).with_idle_ttl(Duration::from_secs(60));
        let t0 = Instant::now();

        for i in 0..50 {
            let now = t0 + Duration::from_millis(i);
            assert!(
                limiter
                    .check_at("tenant-a", &format!("agent-{i}"), now)
                    .is_ok()
            );
            assert!(
                limiter.len() <= 4,
                "limiter exceeded max_entries: {}",
                limiter.len()
            );
        }
        assert_eq!(limiter.len(), 4);
    }
}
