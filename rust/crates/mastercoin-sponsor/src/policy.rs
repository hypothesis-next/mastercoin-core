//! Sponsorship policy, property whitelists, satoshi cost caps, spender-adverse ceiling fee
//! math, sliding-window sender rate limits, and WAL-backed global epoch pool budgets.
//!
//! Adopted from Ductor (github.com/ductor-io/ductor, PRs #174, #187, #204) by Alex Gibson (realtydev), Apache-2.0, re-implemented for mastercoin-core.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use mastercoin_wire::tx::MAX_MONEY_SATS;

/// Default hard pool-wide satoshi spend ceiling per epoch (500,000 sat = 0.005 BTC).
pub const DEFAULT_MAX_EPOCH_BUDGET_SATS: u64 = 500_000;

/// Default global sponsor budget epoch duration in seconds (24 hours).
pub const DEFAULT_EPOCH_SECS: u64 = 86_400;

/// Maximum WAL file size accepted when reloading `EpochBudgetTracker` from disk (16 MiB).
pub const MAX_BUDGET_WAL_BYTES: usize = 16 * 1024 * 1024;

/// Maximum ASCII byte length for a reservation identifier written to the budget WAL.
pub const MAX_RESERVATION_ID_BYTES: usize = 128;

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
    /// Hard pool-wide satoshi budget across all senders within each `epoch_secs` epoch.
    /// Bounds total sponsor drain even under >`MAX_TRACKED_SENDERS` Sybil address rotation.
    pub max_epoch_budget_sats: u64,
    /// Duration in seconds of each global pool budget epoch.
    pub epoch_secs: u64,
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
            max_epoch_budget_sats: DEFAULT_MAX_EPOCH_BUDGET_SATS,
            epoch_secs: DEFAULT_EPOCH_SECS,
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
        if self.max_epoch_budget_sats == 0 {
            return Err("max_epoch_budget_sats must be >= 1".to_string());
        }
        if self.epoch_secs == 0 {
            return Err("epoch_secs must be >= 1".to_string());
        }
        Ok(())
    }

    pub fn is_property_allowed(&self, property_id: u32) -> bool {
        self.allowed_properties.contains(&property_id)
    }
}

/// Spender-adverse BIP-141 virtual size from transaction weight (`ceil(weight_wu / 4)`).
pub fn vsize_from_weight_ceil(weight_wu: u64) -> u64 {
    weight_wu.div_ceil(4)
}

/// Convert a fee quote in `sat/kvB` to an integer `sat/vB` rate using spender-adverse upward
/// rounding (`ceil(sat_kvb / 1000)`), failing closed on `0`.
pub fn fee_rate_sat_vb_from_sat_kvb_ceil(fee_rate_sat_kvb: u64) -> Result<u64, String> {
    if fee_rate_sat_kvb == 0 {
        return Err("fee_rate_sat_kvb must be >= 1".to_string());
    }
    Ok(fee_rate_sat_kvb.div_ceil(1_000))
}

/// Compute checked miner fee in satoshis from `vsize_vbytes` and `fee_rate_sat_vb` (fail-closed on
/// zero or overflow; never truncates or saturates).
pub fn checked_fee_sats_ceil(vsize_vbytes: u64, fee_rate_sat_vb: u64) -> Result<u64, String> {
    if vsize_vbytes == 0 {
        return Err("vsize_vbytes must be >= 1".to_string());
    }
    if fee_rate_sat_vb == 0 {
        return Err("fee_rate_sat_vb must be >= 1".to_string());
    }
    let fee = vsize_vbytes
        .checked_mul(fee_rate_sat_vb)
        .ok_or_else(|| "fee computation overflow".to_string())?;
    if fee > MAX_MONEY_SATS {
        return Err("fee exceeds MAX_MONEY_SATS".to_string());
    }
    Ok(fee)
}

/// Compute checked miner fee in satoshis from `vsize_vbytes` and fractional `fee_rate_sat_kvb`
/// using spender-adverse ceiling division (`ceil(vsize_vbytes * fee_rate_sat_kvb / 1000)`).
///
/// Positive inputs NEVER round down to `0`.
pub fn checked_fee_sats_from_sat_kvb_ceil(
    vsize_vbytes: u64,
    fee_rate_sat_kvb: u64,
) -> Result<u64, String> {
    if vsize_vbytes == 0 {
        return Err("vsize_vbytes must be >= 1".to_string());
    }
    if fee_rate_sat_kvb == 0 {
        return Err("fee_rate_sat_kvb must be >= 1".to_string());
    }
    let prod = (vsize_vbytes as u128) * (fee_rate_sat_kvb as u128);
    let ceil_sats = prod.div_ceil(1_000);
    let fee = u64::try_from(ceil_sats).map_err(|_| "fee computation overflow".to_string())?;
    if fee > MAX_MONEY_SATS {
        return Err("fee exceeds MAX_MONEY_SATS".to_string());
    }
    Ok(fee)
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

    /// Roll back a provisional `check_and_record` entry when a subsequent pre-lock check refuses
    /// the request before any UTXO is leased.
    pub fn rollback_last(&mut self, sender: &str, recorded_unix: u64) {
        let mut remove_key = false;
        if let Some(timestamps) = self.history.get_mut(sender) {
            if let Some(pos) = timestamps.iter().rposition(|&ts| ts == recorded_unix) {
                timestamps.remove(pos);
            }
            remove_key = timestamps.is_empty();
        }
        if remove_key {
            self.history.remove(sender);
        }
    }

    pub fn tracked_senders(&self) -> usize {
        self.history.len()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BudgetReservation {
    reserved_sats: u64,
    expires_at_unix: u64,
    epoch_index: u64,
}

/// Point-in-time accounting snapshot of the global sponsor pool epoch budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochBudgetSnapshot {
    pub epoch_index: u64,
    pub committed_sats: u64,
    pub reserved_sats: u64,
    pub pinned_expired_sats: u64,
    pub active_reservations: usize,
}

impl EpochBudgetSnapshot {
    pub fn used_sats(&self) -> u64 {
        self.committed_sats
            .saturating_add(self.reserved_sats)
            .saturating_add(self.pinned_expired_sats)
    }

    pub fn remaining_sats(&self, max_epoch_budget_sats: u64) -> u64 {
        max_epoch_budget_sats.saturating_sub(self.used_sats())
    }
}

/// Global pool-wide epoch satoshi budget tracker with optional append-only WAL durability.
///
/// Defends against Sybil address-rotation floods (`> MAX_TRACKED_SENDERS`) and daemon restarts:
/// - Reserves ceiling satoshis on `prepare` before UTXO lock,
/// - Commits actual spent satoshis on `finalize`,
/// - Releases explicitly returned unspent reservations, and
/// - Pins expired unreturned reservations (`pinned_expired_sats`) so indeterminate broadcasts or
///   post-crash unreturned leases never fail open.
#[derive(Debug, Default)]
pub struct EpochBudgetTracker {
    current_epoch: Option<u64>,
    committed_sats: u64,
    pinned_expired_sats: u64,
    reservations: HashMap<String, BudgetReservation>,
    wal_path: Option<PathBuf>,
}

impl EpochBudgetTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Open a global epoch budget tracker backed by an optional append-only WAL file.
    ///
    /// If `wal_path` exists, replays all persisted records fail-closed; if it does not exist,
    /// creates an empty WAL file ready for append durability.
    pub fn open(wal_path: Option<PathBuf>) -> Result<Self, String> {
        let mut tracker = Self {
            current_epoch: None,
            committed_sats: 0,
            pinned_expired_sats: 0,
            reservations: HashMap::new(),
            wal_path: None,
        };

        if let Some(path) = wal_path {
            if path.exists() {
                tracker.replay_wal_file(&path)?;
            } else {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() && !parent.exists() {
                        std::fs::create_dir_all(parent).map_err(|e| {
                            format!("failed to create budget WAL directory: {}", e)
                        })?;
                    }
                }
                let f = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)
                    .map_err(|e| format!("failed to initialize budget WAL file: {}", e))?;
                f.sync_all()
                    .map_err(|e| format!("failed to sync new budget WAL file: {}", e))?;
            }
            tracker.wal_path = Some(path);
        }

        Ok(tracker)
    }

    pub fn wal_path(&self) -> Option<&Path> {
        self.wal_path.as_deref()
    }

    fn validate_reservation_id(id: &str) -> Result<(), String> {
        if id.is_empty()
            || id.len() > MAX_RESERVATION_ID_BYTES
            || !id.bytes().all(|b| (0x21..=0x7e).contains(&b))
        {
            return Err("invalid budget reservation_id (must be 1..=128 ASCII graphic chars)".to_string());
        }
        Ok(())
    }

    fn parse_strict_wal_u64(token: &str, label: &str) -> Result<u64, String> {
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("corrupted budget WAL: invalid {}", label));
        }
        token
            .parse::<u64>()
            .map_err(|_| format!("corrupted budget WAL: {} overflow", label))
    }

    fn replay_advance_epoch(&mut self, rec_epoch: u64) -> Result<(), String> {
        if let Some(cur) = self.current_epoch {
            if rec_epoch < cur {
                return Err(format!(
                    "corrupted budget WAL: epoch regressed from {} to {}",
                    cur, rec_epoch
                ));
            }
            if rec_epoch > cur {
                self.current_epoch = Some(rec_epoch);
                self.committed_sats = 0;
                self.pinned_expired_sats = 0;
            }
        } else {
            self.current_epoch = Some(rec_epoch);
        }
        Ok(())
    }

    fn replay_wal_file(&mut self, path: &Path) -> Result<(), String> {
        let f = File::open(path)
            .map_err(|e| format!("failed to open budget WAL '{}': {}", path.display(), e))?;
        let mut raw = Vec::new();
        f.take((MAX_BUDGET_WAL_BYTES + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|e| format!("failed to read budget WAL: {}", e))?;
        if raw.len() > MAX_BUDGET_WAL_BYTES {
            return Err(format!(
                "budget WAL exceeds {} byte safety cap",
                MAX_BUDGET_WAL_BYTES
            ));
        }
        let content = std::str::from_utf8(&raw)
            .map_err(|_| "corrupted budget WAL: invalid UTF-8".to_string())?;

        for (line_no, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split(' ').collect();
            if parts.first().copied() != Some("V1") || parts.len() < 4 {
                return Err(format!(
                    "corrupted budget WAL at line {}: malformed header",
                    line_no + 1
                ));
            }
            match parts[1] {
                "RESERVE" => {
                    if parts.len() != 6 {
                        return Err(format!(
                            "corrupted budget WAL at line {}: invalid RESERVE arity",
                            line_no + 1
                        ));
                    }
                    let rec_epoch = Self::parse_strict_wal_u64(parts[2], "epoch")?;
                    let expires_at = Self::parse_strict_wal_u64(parts[3], "expires_at")?;
                    let sats = Self::parse_strict_wal_u64(parts[4], "sats")?;
                    let id = parts[5];
                    Self::validate_reservation_id(id)?;
                    if sats == 0 {
                        return Err(format!(
                            "corrupted budget WAL at line {}: zero RESERVE sats",
                            line_no + 1
                        ));
                    }
                    self.replay_advance_epoch(rec_epoch)?;
                    if self.reservations.contains_key(id) {
                        return Err(format!(
                            "corrupted budget WAL at line {}: duplicate active reservation '{}'",
                            line_no + 1,
                            id
                        ));
                    }
                    self.reservations.insert(
                        id.to_string(),
                        BudgetReservation {
                            reserved_sats: sats,
                            expires_at_unix: expires_at,
                            epoch_index: rec_epoch,
                        },
                    );
                }
                "COMMIT" => {
                    if parts.len() != 5 {
                        return Err(format!(
                            "corrupted budget WAL at line {}: invalid COMMIT arity",
                            line_no + 1
                        ));
                    }
                    let rec_epoch = Self::parse_strict_wal_u64(parts[2], "epoch")?;
                    let actual_sats = Self::parse_strict_wal_u64(parts[3], "actual_sats")?;
                    let id = parts[4];
                    Self::validate_reservation_id(id)?;
                    self.replay_advance_epoch(rec_epoch)?;
                    let _ = self.reservations.remove(id);
                    self.committed_sats = self
                        .committed_sats
                        .checked_add(actual_sats)
                        .ok_or_else(|| "corrupted budget WAL: committed_sats overflow".to_string())?;
                }
                "RELEASE" => {
                    if parts.len() != 4 {
                        return Err(format!(
                            "corrupted budget WAL at line {}: invalid RELEASE arity",
                            line_no + 1
                        ));
                    }
                    let rec_epoch = Self::parse_strict_wal_u64(parts[2], "epoch")?;
                    let id = parts[3];
                    Self::validate_reservation_id(id)?;
                    self.replay_advance_epoch(rec_epoch)?;
                    if self.reservations.remove(id).is_none() {
                        return Err(format!(
                            "corrupted budget WAL at line {}: RELEASE for unknown reservation '{}'",
                            line_no + 1,
                            id
                        ));
                    }
                }
                "PIN" => {
                    if parts.len() != 5 {
                        return Err(format!(
                            "corrupted budget WAL at line {}: invalid PIN arity",
                            line_no + 1
                        ));
                    }
                    let rec_epoch = Self::parse_strict_wal_u64(parts[2], "epoch")?;
                    let pinned_sats = Self::parse_strict_wal_u64(parts[3], "pinned_sats")?;
                    let id = parts[4];
                    Self::validate_reservation_id(id)?;
                    self.replay_advance_epoch(rec_epoch)?;
                    if let Some(prev) = self.reservations.remove(id) {
                        if prev.reserved_sats != pinned_sats {
                            return Err(format!(
                                "corrupted budget WAL at line {}: PIN sats mismatch",
                                line_no + 1
                            ));
                        }
                    }
                    self.pinned_expired_sats = self
                        .pinned_expired_sats
                        .checked_add(pinned_sats)
                        .ok_or_else(|| {
                            "corrupted budget WAL: pinned_expired_sats overflow".to_string()
                        })?;
                }
                other => {
                    return Err(format!(
                        "corrupted budget WAL at line {}: unknown op '{}'",
                        line_no + 1,
                        other
                    ));
                }
            }
        }
        Ok(())
    }

    fn append_wal_line(&self, line: &str) -> Result<(), String> {
        let Some(ref path) = self.wal_path else {
            return Ok(());
        };
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| format!("failed to open budget WAL for append: {}", e))?;
        f.write_all(line.as_bytes())
            .and_then(|_| f.write_all(b"\n"))
            .and_then(|_| f.flush())
            .and_then(|_| f.sync_data())
            .map_err(|e| format!("failed to persist budget WAL record: {}", e))
    }

    /// Synchronize epoch boundary and pin any expired unreturned reservations belonging to the
    /// active epoch. Never rolls the epoch index backwards on clock skew.
    pub fn sync_clock(&mut self, now_unix: u64, epoch_secs: u64) -> Result<u64, String> {
        if epoch_secs == 0 {
            return Err("epoch_secs must be >= 1".to_string());
        }
        let computed_epoch = now_unix / epoch_secs;
        let active_epoch = match self.current_epoch {
            Some(cur) if computed_epoch > cur => {
                self.current_epoch = Some(computed_epoch);
                self.committed_sats = 0;
                self.pinned_expired_sats = 0;
                computed_epoch
            }
            Some(cur) => cur,
            None => {
                self.current_epoch = Some(computed_epoch);
                computed_epoch
            }
        };

        // Sweep any reservations whose TTL has elapsed without being committed or explicitly
        // released as returned-unspent:
        // - If the reservation expired in an older epoch (< active_epoch), drop it.
        // - If it belongs to or expired inside `active_epoch`, pin its ceiling satoshis in
        //   `pinned_expired_sats` (and persist a `PIN` WAL entry).
        let expired_ids: Vec<(String, BudgetReservation)> = self
            .reservations
            .iter()
            .filter_map(|(id, r)| {
                if now_unix >= r.expires_at_unix {
                    Some((id.clone(), *r))
                } else {
                    None
                }
            })
            .collect();

        for (id, res) in expired_ids {
            let expiry_epoch = res.expires_at_unix.saturating_sub(1) / epoch_secs;
            if res.epoch_index < active_epoch && expiry_epoch < active_epoch {
                self.reservations.remove(&id);
            } else {
                let new_pinned = self
                    .pinned_expired_sats
                    .checked_add(res.reserved_sats)
                    .ok_or_else(|| "pinned_expired_sats overflow".to_string())?;
                self.append_wal_line(&format!(
                    "V1 PIN {} {} {}",
                    active_epoch, res.reserved_sats, id
                ))?;
                self.reservations.remove(&id);
                self.pinned_expired_sats = new_pinned;
            }
        }

        Ok(active_epoch)
    }

    fn current_reserved_sum(&self) -> Result<u64, String> {
        self.reservations
            .values()
            .try_fold(0u64, |acc, r| acc.checked_add(r.reserved_sats))
            .ok_or_else(|| "reserved_sats overflow".to_string())
    }

    fn current_used_sum(&self) -> Result<u64, String> {
        let reserved = self.current_reserved_sum()?;
        self.committed_sats
            .checked_add(reserved)
            .and_then(|v| v.checked_add(self.pinned_expired_sats))
            .ok_or_else(|| "epoch budget used_sats overflow".to_string())
    }

    /// Check whether `ceiling_sats` fits within `max_epoch_budget_sats` at `now_unix` without
    /// mutating reservations (after advancing epoch and pinning expired unreturned leases).
    pub fn check_available(
        &mut self,
        ceiling_sats: u64,
        now_unix: u64,
        max_epoch_budget_sats: u64,
        epoch_secs: u64,
    ) -> Result<(), String> {
        if ceiling_sats == 0 {
            return Err("ceiling_sats must be >= 1".to_string());
        }
        let active_epoch = self.sync_clock(now_unix, epoch_secs)?;
        let used = self.current_used_sum()?;
        let next_used = used
            .checked_add(ceiling_sats)
            .ok_or_else(|| "epoch budget requested cost overflow".to_string())?;
        if next_used > max_epoch_budget_sats {
            return Err(format!(
                "sponsor pool epoch {} budget exceeded (used {} + requested {} > cap {} sat)",
                active_epoch, used, ceiling_sats, max_epoch_budget_sats
            ));
        }
        Ok(())
    }

    /// Reserve `ceiling_sats` against the global pool epoch budget (persisting `RESERVE` to WAL).
    pub fn reserve(
        &mut self,
        reservation_id: &str,
        ceiling_sats: u64,
        expires_at_unix: u64,
        now_unix: u64,
        max_epoch_budget_sats: u64,
        epoch_secs: u64,
    ) -> Result<(), String> {
        Self::validate_reservation_id(reservation_id)?;
        if self.reservations.contains_key(reservation_id) {
            return Err(format!(
                "duplicate epoch budget reservation_id '{}'",
                reservation_id
            ));
        }
        self.check_available(ceiling_sats, now_unix, max_epoch_budget_sats, epoch_secs)?;
        let active_epoch = self.current_epoch.unwrap_or(now_unix / epoch_secs);
        self.append_wal_line(&format!(
            "V1 RESERVE {} {} {} {}",
            active_epoch, expires_at_unix, ceiling_sats, reservation_id
        ))?;
        self.reservations.insert(
            reservation_id.to_string(),
            BudgetReservation {
                reserved_sats: ceiling_sats,
                expires_at_unix,
                epoch_index: active_epoch,
            },
        );
        Ok(())
    }

    /// Commit `actual_sats` for `reservation_id` upon `finalize` completion, releasing any
    /// positive ceiling slack (`reserved_sats - actual_sats`) and persisting `COMMIT` to WAL.
    pub fn commit(
        &mut self,
        reservation_id: &str,
        actual_sats: u64,
        now_unix: u64,
        epoch_secs: u64,
    ) -> Result<(), String> {
        Self::validate_reservation_id(reservation_id)?;
        let active_epoch = self.sync_clock(now_unix, epoch_secs)?;
        let new_committed = self
            .committed_sats
            .checked_add(actual_sats)
            .ok_or_else(|| "committed_sats overflow".to_string())?;
        self.append_wal_line(&format!(
            "V1 COMMIT {} {} {}",
            active_epoch, actual_sats, reservation_id
        ))?;
        let _ = self.reservations.remove(reservation_id);
        self.committed_sats = new_committed;
        Ok(())
    }

    /// Release an unspent reservation whose sponsor UTXO was definitively returned to the pool
    /// without co-signing/broadcasting `vin[1]` (persisting `RELEASE` to WAL).
    pub fn release_returned(
        &mut self,
        reservation_id: &str,
        now_unix: u64,
        epoch_secs: u64,
    ) -> Result<bool, String> {
        Self::validate_reservation_id(reservation_id)?;
        if epoch_secs == 0 {
            return Err("epoch_secs must be >= 1".to_string());
        }
        if !self.reservations.contains_key(reservation_id) {
            let _ = self.sync_clock(now_unix, epoch_secs)?;
            return Ok(false);
        }
        let computed_epoch = now_unix / epoch_secs;
        let active_epoch = match self.current_epoch {
            Some(cur) if computed_epoch > cur => {
                self.current_epoch = Some(computed_epoch);
                self.committed_sats = 0;
                self.pinned_expired_sats = 0;
                computed_epoch
            }
            Some(cur) => cur,
            None => {
                self.current_epoch = Some(computed_epoch);
                computed_epoch
            }
        };
        self.append_wal_line(&format!("V1 RELEASE {} {}", active_epoch, reservation_id))?;
        self.reservations.remove(reservation_id);
        let _ = self.sync_clock(now_unix, epoch_secs)?;
        Ok(true)
    }

    /// Immediately pin an indeterminate/unreturned reservation's ceiling satoshis into
    /// `pinned_expired_sats` for the remainder of the epoch (persisting `PIN` to WAL).
    pub fn pin_unreturned(
        &mut self,
        reservation_id: &str,
        now_unix: u64,
        epoch_secs: u64,
    ) -> Result<bool, String> {
        Self::validate_reservation_id(reservation_id)?;
        let active_epoch = self.sync_clock(now_unix, epoch_secs)?;
        let Some(res) = self.reservations.get(reservation_id).copied() else {
            return Ok(false);
        };
        let new_pinned = self
            .pinned_expired_sats
            .checked_add(res.reserved_sats)
            .ok_or_else(|| "pinned_expired_sats overflow".to_string())?;
        self.append_wal_line(&format!(
            "V1 PIN {} {} {}",
            active_epoch, res.reserved_sats, reservation_id
        ))?;
        self.reservations.remove(reservation_id);
        self.pinned_expired_sats = new_pinned;
        Ok(true)
    }

    /// Return a synchronized point-in-time snapshot of the current epoch budget state.
    pub fn snapshot(&mut self, now_unix: u64, epoch_secs: u64) -> Result<EpochBudgetSnapshot, String> {
        let epoch_index = self.sync_clock(now_unix, epoch_secs)?;
        let reserved_sats = self.current_reserved_sum()?;
        Ok(EpochBudgetSnapshot {
            epoch_index,
            committed_sats: self.committed_sats,
            reserved_sats,
            pinned_expired_sats: self.pinned_expired_sats,
            active_reservations: self.reservations.len(),
        })
    }
}

