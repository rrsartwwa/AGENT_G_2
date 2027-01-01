use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const DEFAULT_CB_FAILURE_THRESHOLD: u32 = 5;
pub const DEFAULT_CB_COOLDOWN_SECONDS: u64 = 30;
pub const DEFAULT_CB_MAX_HOSTS: usize = 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CircuitBreakerConfig {
    pub failure_threshold: u32,
    pub cooldown_seconds: u64,
    pub max_hosts: usize,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: DEFAULT_CB_FAILURE_THRESHOLD,
            cooldown_seconds: DEFAULT_CB_COOLDOWN_SECONDS,
            max_hosts: DEFAULT_CB_MAX_HOSTS,
        }
    }
}

impl CircuitBreakerConfig {
    pub fn from_env() -> Result<Self, String> {
        let failure_threshold =
            parse_positive_u32_env("CB_FAILURE_THRESHOLD", DEFAULT_CB_FAILURE_THRESHOLD)?;
        let cooldown_seconds =
            parse_positive_u64_env("CB_COOLDOWN_SECONDS", DEFAULT_CB_COOLDOWN_SECONDS)?;
        let max_hosts = parse_positive_usize_env("CB_MAX_HOSTS", DEFAULT_CB_MAX_HOSTS)?;
        let cfg = Self {
            failure_threshold,
            cooldown_seconds,
            max_hosts,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.failure_threshold == 0 {
            return Err("CB_FAILURE_THRESHOLD must be >= 1".into());
        }
        if self.cooldown_seconds == 0 {
            return Err("CB_COOLDOWN_SECONDS must be >= 1".into());
        }
        if self.max_hosts == 0 {
            return Err("CB_MAX_HOSTS must be >= 1".into());
        }
        Ok(())
    }
}

fn parse_positive_u32_env(var: &str, default: u32) -> Result<u32, String> {
    match std::env::var(var) {
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(e) => Err(format!("invalid {var}: {e}")),
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(format!("{var} must be a positive integer"));
            }
            let val = trimmed
                .parse::<u32>()
                .map_err(|_| format!("{var} must be a positive integer"))?;
            if val == 0 {
                return Err(format!("{var} must be >= 1"));
            }
            Ok(val)
        }
    }
}

fn parse_positive_u64_env(var: &str, default: u64) -> Result<u64, String> {
    match std::env::var(var) {
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(e) => Err(format!("invalid {var}: {e}")),
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(format!("{var} must be a positive integer"));
            }
            let val = trimmed
                .parse::<u64>()
                .map_err(|_| format!("{var} must be a positive integer"))?;
            if val == 0 {
                return Err(format!("{var} must be >= 1"));
            }
            Ok(val)
        }
    }
}

fn parse_positive_usize_env(var: &str, default: usize) -> Result<usize, String> {
    match std::env::var(var) {
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(e) => Err(format!("invalid {var}: {e}")),
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(format!("{var} must be a positive integer"));
            }
            let val = trimmed
                .parse::<usize>()
                .map_err(|_| format!("{var} must be a positive integer"))?;
            if val == 0 {
                return Err(format!("{var} must be >= 1"));
            }
            Ok(val)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CircuitRejection {
    pub host: String,
    pub retry_after_secs: u64,
}

#[derive(Debug, Clone)]
struct HostEntry {
    state: CircuitState,
    consecutive_failures: u32,
    opened_at: Option<Instant>,
    half_open_probe_in_flight: bool,
    last_access_seq: u64,
}

#[derive(Debug)]
struct BreakerInner {
    entries: HashMap<String, HostEntry>,
    access_seq: u64,
}

#[derive(Debug)]
pub struct CircuitBreaker {
    cfg: CircuitBreakerConfig,
    cooldown: Duration,
    inner: Mutex<BreakerInner>,
}

impl CircuitBreaker {
    pub fn new(cfg: CircuitBreakerConfig) -> Result<Self, String> {
        cfg.validate()?;
        let cooldown = Duration::from_secs(cfg.cooldown_seconds);
        Ok(Self {
            cfg,
            cooldown,
            inner: Mutex::new(BreakerInner {
                entries: HashMap::new(),
                access_seq: 0,
            }),
        })
    }

    pub fn allow_request(&self, host: &str) -> Result<(), CircuitRejection> {
        self.allow_request_at(host, Instant::now())
    }

    pub fn record_success(&self, host: &str) {
        self.record_success_at(host, Instant::now());
    }

    pub fn record_failure(&self, host: &str) -> CircuitState {
        self.record_failure_at(host, Instant::now())
    }

    pub fn state_of(&self, host: &str) -> CircuitState {
        self.state_of_at(host, Instant::now())
    }

    pub fn tracked_hosts(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    pub(crate) fn allow_request_at(
        &self,
        host: &str,
        now: Instant,
    ) -> Result<(), CircuitRejection> {
        let key = normalize_host(host);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.access_seq = guard.access_seq.saturating_add(1);
        let seq = guard.access_seq;

        let Some(entry) = guard.entries.get_mut(&key) else {
            return Ok(());
        };
        entry.last_access_seq = seq;

        match entry.state {
            CircuitState::Closed => Ok(()),
            CircuitState::Open => {
                let opened = entry.opened_at.unwrap_or(now);
                let elapsed = now.saturating_duration_since(opened);
                if elapsed >= self.cooldown {
                    entry.state = CircuitState::HalfOpen;
                    entry.half_open_probe_in_flight = true;
                    Ok(())
                } else {
                    let rem = self.cooldown.saturating_sub(elapsed);
                    let retry_after_secs = rem.as_secs().max(1);
                    Err(CircuitRejection {
                        host: key,
                        retry_after_secs,
                    })
                }
            }
            CircuitState::HalfOpen => {
                if entry.half_open_probe_in_flight {
                    Err(CircuitRejection {
                        host: key,
                        retry_after_secs: 1,
                    })
                } else {
                    entry.half_open_probe_in_flight = true;
                    Ok(())
                }
            }
        }
    }

    pub(crate) fn record_success_at(&self, host: &str, _now: Instant) {
        let key = normalize_host(host);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.access_seq = guard.access_seq.saturating_add(1);
        let seq = guard.access_seq;

        if let Some(entry) = guard.entries.get_mut(&key) {
            entry.state = CircuitState::Closed;
            entry.consecutive_failures = 0;
            entry.opened_at = None;
            entry.half_open_probe_in_flight = false;
            entry.last_access_seq = seq;
        }
    }

    pub(crate) fn record_failure_at(&self, host: &str, now: Instant) -> CircuitState {
        let key = normalize_host(host);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.access_seq = guard.access_seq.saturating_add(1);
        let seq = guard.access_seq;

        if !guard.entries.contains_key(&key) && guard.entries.len() >= self.cfg.max_hosts {
            evict_lru(&mut guard.entries);
        }

        let entry = guard.entries.entry(key).or_insert(HostEntry {
            state: CircuitState::Closed,
            consecutive_failures: 0,
            opened_at: None,
            half_open_probe_in_flight: false,
            last_access_seq: seq,
        });
        entry.last_access_seq = seq;
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);

        if entry.state == CircuitState::HalfOpen
            || entry.consecutive_failures >= self.cfg.failure_threshold
        {
            entry.state = CircuitState::Open;
            entry.opened_at = Some(now);
            entry.half_open_probe_in_flight = false;
        }
        entry.state
    }

    pub(crate) fn state_of_at(&self, host: &str, now: Instant) -> CircuitState {
        let key = normalize_host(host);
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = guard.entries.get(&key) else {
            return CircuitState::Closed;
        };
        match entry.state {
            CircuitState::Open => {
                let opened = entry.opened_at.unwrap_or(now);
                if now.saturating_duration_since(opened) >= self.cooldown {
                    CircuitState::HalfOpen
                } else {
                    CircuitState::Open
                }
            }
            other => other,
        }
    }
}

fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn evict_lru(entries: &mut HashMap<String, HostEntry>) {
    if let Some(oldest_key) = entries
        .iter()
        .min_by_key(|(_, entry)| entry.last_access_seq)
        .map(|(k, _)| k.clone())
    {
        entries.remove(&oldest_key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transitions_closed_open_half_open_closed() {
        let cb = CircuitBreaker::new(CircuitBreakerConfig {
            failure_threshold: 3,
            cooldown_seconds: 10,
            max_hosts: 100,
        })
        .unwrap();
        let t0 = Instant::now();

        assert!(cb.allow_request_at("api.example.com", t0).is_ok());
        assert_eq!(
            cb.record_failure_at("api.example.com", t0),
            CircuitState::Closed
        );
        assert_eq!(
            cb.record_failure_at("API.EXAMPLE.COM.", t0),
            CircuitState::Closed
        );
        assert_eq!(
            cb.record_failure_at("api.example.com", t0),
            CircuitState::Open
        );

        // Open rejects immediately before cooldown expires
        let rej = cb
            .allow_request_at("api.example.com", t0 + Duration::from_secs(4))
            .unwrap_err();
        assert_eq!(rej.host, "api.example.com");
        assert!(rej.retry_after_secs >= 5);

        // Other hosts remain unaffected (per-host isolation)
        assert!(
            cb.allow_request_at("other.example.com", t0 + Duration::from_secs(4))
                .is_ok()
        );

        // After cooldown, single HalfOpen probe is allowed; concurrent second probe is rejected
        let t_probe = t0 + Duration::from_secs(10);
        assert!(cb.allow_request_at("api.example.com", t_probe).is_ok());
        assert_eq!(
            cb.state_of_at("api.example.com", t_probe),
            CircuitState::HalfOpen
        );
        assert!(cb.allow_request_at("api.example.com", t_probe).is_err());

        // Probe success closes circuit and resets failure counter
        cb.record_success_at("api.example.com", t_probe);
        assert_eq!(
            cb.state_of_at("api.example.com", t_probe),
            CircuitState::Closed
        );
        assert!(cb.allow_request_at("api.example.com", t_probe).is_ok());
    }

    #[test]
    fn half_open_probe_failure_reopens_circuit() {
        let cb = CircuitBreaker::new(CircuitBreakerConfig {
            failure_threshold: 2,
            cooldown_seconds: 15,
            max_hosts: 10,
        })
        .unwrap();
        let t0 = Instant::now();
        cb.record_failure_at("flaky.test", t0);
        cb.record_failure_at("flaky.test", t0);
        assert_eq!(cb.state_of_at("flaky.test", t0), CircuitState::Open);

        let t1 = t0 + Duration::from_secs(15);
        assert!(cb.allow_request_at("flaky.test", t1).is_ok());
        assert_eq!(cb.record_failure_at("flaky.test", t1), CircuitState::Open);
        assert!(
            cb.allow_request_at("flaky.test", t1 + Duration::from_secs(1))
                .is_err()
        );
    }

    #[test]
    fn lru_eviction_caps_tracked_hosts() {
        let cb = CircuitBreaker::new(CircuitBreakerConfig {
            failure_threshold: 1,
            cooldown_seconds: 30,
            max_hosts: 2,
        })
        .unwrap();
        let t0 = Instant::now();

        cb.record_failure_at("host-a.test", t0);
        cb.record_failure_at("host-b.test", t0);
        assert_eq!(cb.tracked_hosts(), 2);

        // Touch host-a so host-b becomes least recently used
        let _ = cb.allow_request_at("host-a.test", t0);

        // Inserting host-c must evict host-b, keeping host-a and host-c
        cb.record_failure_at("host-c.test", t0);
        assert_eq!(cb.tracked_hosts(), 2);
        assert_eq!(cb.state_of_at("host-a.test", t0), CircuitState::Open);
        assert_eq!(cb.state_of_at("host-b.test", t0), CircuitState::Closed);
        assert_eq!(cb.state_of_at("host-c.test", t0), CircuitState::Open);
    }

    #[test]
    fn rejects_zero_config_fail_closed() {
        assert!(
            CircuitBreaker::new(CircuitBreakerConfig {
                failure_threshold: 0,
                cooldown_seconds: 30,
                max_hosts: 100,
            })
            .is_err()
        );
        assert!(
            CircuitBreaker::new(CircuitBreakerConfig {
                failure_threshold: 5,
                cooldown_seconds: 0,
                max_hosts: 100,
            })
            .is_err()
        );
        assert!(
            CircuitBreaker::new(CircuitBreakerConfig {
                failure_threshold: 5,
                cooldown_seconds: 30,
                max_hosts: 0,
            })
            .is_err()
        );
    }
}
