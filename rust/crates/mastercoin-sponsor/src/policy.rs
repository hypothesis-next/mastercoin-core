//! Sponsorship policy, property whitelists, satoshi cost caps, and sliding-window rate limits.

use std::collections::HashMap;

/// Security and budget rules enforced by the gasless fee-sponsor relay.
#[derive(Debug, Clone)]
pub struct SponsorPolicy {
    /// Whitelisted Omni property IDs eligible for fee sponsorship (e.g. community stablecoin #3).
    pub allowed_properties: Vec<u32>,
    /// Controlled miner fee rate in sat/vB applied to sponsored transactions.
    pub fee_rate_sat_vb: u64,
    /// Hard ceiling on net satoshis spent by the sponsor per transaction
    /// (`sponsor_input_sats - sponsor_change_sats`). Prevents dust-drain attacks.
    pub max_sponsor_cost_sats: u64,
    /// Maximum sponsored transactions per sender address within `window_secs`.
    pub max_txs_per_sender: u32,
    /// Sliding rate-limit window duration in seconds.
    pub window_secs: u64,
    /// Lease TTL in seconds for two-phase `prepare` -> `finalize` handshakes.
    pub lease_ttl_secs: u64,
}

impl Default for SponsorPolicy {
    fn default() -> Self {
        Self {
            allowed_properties: vec![1, 3],
            fee_rate_sat_vb: 5,
            max_sponsor_cost_sats: 5_000,
            max_txs_per_sender: 20,
            window_secs: 3_600,
            lease_ttl_secs: 120,
        }
    }
}

impl SponsorPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if self.allowed_properties.is_empty() {
            return Err("allowed_properties must not be empty".to_string());
        }
        if self.fee_rate_sat_vb == 0 {
            return Err("fee_rate_sat_vb must be >= 1".to_string());
        }
        if self.max_sponsor_cost_sats == 0 {
            return Err("max_sponsor_cost_sats must be >= 1".to_string());
        }
        if self.max_txs_per_sender == 0 {
            return Err("max_txs_per_sender must be >= 1".to_string());
        }
        if self.window_secs == 0 {
            return Err("window_secs must be >= 1".to_string());
        }
        if self.lease_ttl_secs == 0 {
            return Err("lease_ttl_secs must be >= 1".to_string());
        }
        Ok(())
    }

    pub fn is_property_allowed(&self, property_id: u32) -> bool {
        self.allowed_properties.contains(&property_id)
    }
}

/// Maximum distinct sender addresses tracked in memory (prevents OOM via address rotation).
pub const MAX_TRACKED_SENDERS: usize = 16_384;

/// Per-sender sliding-window quota tracker with bounded memory.
#[derive(Debug, Default)]
pub struct SenderQuotaTracker {
    history: HashMap<String, Vec<u64>>,
}

impl SenderQuotaTracker {
    pub fn check_and_record(
        &mut self,
        sender: &str,
        now_unix: u64,
        max_txs: u32,
        window_secs: u64,
    ) -> Result<(), String> {
        if window_secs == 0 {
            return Err("window_secs must be >= 1".to_string());
        }
        if max_txs == 0 {
            return Err(format!(
                "sender {} exceeded gasless quota (0 txs per {}s)",
                sender, window_secs
            ));
        }

        // Prune expired senders when at capacity so random-address floods cannot OOM the relay.
        if !self.history.contains_key(sender) && self.history.len() >= MAX_TRACKED_SENDERS {
            self.history.retain(|_, v| {
                v.retain(|&ts| now_unix.saturating_sub(ts) < window_secs);
                !v.is_empty()
            });
            if self.history.len() >= MAX_TRACKED_SENDERS {
                if let Some(oldest_key) = self
                    .history
                    .iter()
                    .min_by_key(|(_, v)| v.last().copied().unwrap_or(0))
                    .map(|(k, _)| k.clone())
                {
                    self.history.remove(&oldest_key);
                }
            }
        }

        let timestamps = self.history.entry(sender.to_string()).or_default();
        timestamps.retain(|&ts| now_unix.saturating_sub(ts) < window_secs);
        if timestamps.len() >= max_txs as usize {
            return Err(format!(
                "sender {} exceeded gasless quota ({} txs per {}s)",
                sender, max_txs, window_secs
            ));
        }
        timestamps.push(now_unix);
        Ok(())
    }

    pub fn tracked_senders(&self) -> usize {
        self.history.len()
    }
}
