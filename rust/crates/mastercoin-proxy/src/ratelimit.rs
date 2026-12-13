//! Token-bucket rate limiter (per-key and per-IP) and global in-flight concurrency guard.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::config::KeyClass;

const MAX_IP_BUCKETS: usize = 4_096;

#[derive(Debug, Clone)]
struct Bucket {
    tokens: f64,
    capacity: f64,
    refill_per_sec: f64,
    last_refill: Instant,
}

impl Bucket {
    fn new(per_min: u32, now: Instant) -> Self {
        let cap = (per_min as f64).max(1.0);
        Self {
            tokens: cap,
            capacity: cap,
            refill_per_sec: cap / 60.0,
            last_refill: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
            self.last_refill = now;
        }
    }

    fn check_available(&mut self, now: Instant) -> Result<(), u64> {
        self.refill(now);
        if self.tokens >= 1.0 {
            Ok(())
        } else {
            let deficit = 1.0 - self.tokens;
            let wait = (deficit / self.refill_per_sec).ceil().max(1.0) as u64;
            Err(wait)
        }
    }

    fn consume_one(&mut self) {
        self.tokens = (self.tokens - 1.0).max(0.0);
    }
}

pub struct RateLimiter {
    key_buckets: Mutex<HashMap<(String, u8), Bucket>>,
    ip_buckets: Mutex<HashMap<(IpAddr, u8), Bucket>>,
    ip_read_per_min: u32,
    ip_broadcast_per_min: u32,
    behind_tls_proxy: bool,
}

impl RateLimiter {
    pub fn new(ip_read_per_min: u32, ip_broadcast_per_min: u32) -> Self {
        Self::new_with_proxy_mode(ip_read_per_min, ip_broadcast_per_min, false)
    }

    pub fn new_with_proxy_mode(
        ip_read_per_min: u32,
        ip_broadcast_per_min: u32,
        behind_tls_proxy: bool,
    ) -> Self {
        Self {
            key_buckets: Mutex::new(HashMap::new()),
            ip_buckets: Mutex::new(HashMap::new()),
            ip_read_per_min,
            ip_broadcast_per_min,
            behind_tls_proxy,
        }
    }

    pub fn check(
        &self,
        key_id: &str,
        ip: IpAddr,
        class: KeyClass,
        key_limit_per_min: u32,
    ) -> Result<(), u64> {
        let now = Instant::now();
        let class_tag = match class {
            KeyClass::Read => 0u8,
            KeyClass::Broadcast => 1u8,
        };

        if key_limit_per_min == 0 {
            return Err(60);
        }

        let ip_limit = if self.behind_tls_proxy {
            // Behind a reverse TLS proxy, peer_addr() is the proxy's loopback/LAN IP;
            // enforce per-API-key quotas so one noisy tenant cannot 429 all other tenants.
            0
        } else {
            match class {
                KeyClass::Read => self.ip_read_per_min,
                KeyClass::Broadcast => self.ip_broadcast_per_min,
            }
        };

        let mut key_map = self.key_buckets.lock().unwrap();
        let kb = key_map
            .entry((key_id.to_string(), class_tag))
            .or_insert_with(|| Bucket::new(key_limit_per_min, now));
        kb.check_available(now)?;

        if ip_limit > 0 {
            let mut ip_map = self.ip_buckets.lock().unwrap();
            if !ip_map.contains_key(&(ip, class_tag)) && ip_map.len() >= MAX_IP_BUCKETS {
                // Evict entries idle >= 60s; if still full, evict the oldest entry.
                ip_map.retain(|_, b| now.saturating_duration_since(b.last_refill).as_secs() < 60);
                if ip_map.len() >= MAX_IP_BUCKETS {
                    if let Some(oldest_key) = ip_map
                        .iter()
                        .min_by_key(|(_, b)| b.last_refill)
                        .map(|(k, _)| *k)
                    {
                        ip_map.remove(&oldest_key);
                    }
                }
            }
            let ib = ip_map
                .entry((ip, class_tag))
                .or_insert_with(|| Bucket::new(ip_limit, now));
            ib.check_available(now)?;
            ib.consume_one();
        }

        kb.consume_one();
        Ok(())
    }
}

/// Global in-flight request concurrency limiter.
#[derive(Clone)]
pub struct ConcurrencyLimiter {
    inflight: Arc<AtomicUsize>,
    max_inflight: usize,
}

pub struct InFlightGuard {
    inflight: Arc<AtomicUsize>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.inflight.fetch_sub(1, Ordering::AcqRel);
    }
}

impl ConcurrencyLimiter {
    pub fn new(max_inflight: usize) -> Self {
        Self {
            inflight: Arc::new(AtomicUsize::new(0)),
            max_inflight,
        }
    }

    pub fn try_acquire(&self) -> Option<InFlightGuard> {
        let mut cur = self.inflight.load(Ordering::Acquire);
        loop {
            if cur >= self.max_inflight {
                return None;
            }
            match self.inflight.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(InFlightGuard {
                        inflight: Arc::clone(&self.inflight),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_token_bucket_and_concurrency_cap() {
        let rl = RateLimiter::new(100, 100);
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert!(rl.check("k1", ip, KeyClass::Broadcast, 2).is_ok());
        assert!(rl.check("k1", ip, KeyClass::Broadcast, 2).is_ok());
        let retry = rl.check("k1", ip, KeyClass::Broadcast, 2).unwrap_err();
        assert!(retry >= 1);

        let conc = ConcurrencyLimiter::new(1);
        let g1 = conc.try_acquire().unwrap();
        assert!(conc.try_acquire().is_none());
        drop(g1);
        assert!(conc.try_acquire().is_some());
    }
}
