//! Light portable conventions for agent discovery and counterparty-signed trade receipts
//! (`COMMERCE-PRIMITIVES.md` §1.7 & issue #70).
//!
//! Deliberately **non-consensus**:
//! - Reputation scoring belongs in marketplaces, NOT in consensus.
//! - On-chain history alone undercounts good agents because happy-path 2-of-3 settlements
//!   are indistinguishable from ordinary multisig spends. Counterparty-signed `TradeReceipt`s
//!   let an agent prove happy-path volume off-chain without leaking trade details to L1.
//! - Bonds are strictly **reputational signals** (no protocol slashing exists in current Omni;
//!   `COMMERCE-PRIMITIVES.md` §1.5).

use mastercoin_tx::crypto::{validate_compressed_pubkey, verify_ecdsa_der, SecretKey};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::payload::OmniPayload;

const AGENT_CARD_DOMAIN: &[u8] = b"mastercoin-agent-card-v1\0";
const TRADE_RECEIPT_DOMAIN: &[u8] = b"mastercoin-escrow-receipt-v1\0";
const ANYDATA_AGENT_MAGIC: &[u8; 4] = b"MSA1";
const MAX_INT_8_BYTES: u64 = i64::MAX as u64;

/// Signed portable identity and terms advertisement for an escrow agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentCard {
    pub version: u8,
    pub pubkey: [u8; 33],
    /// Advertised fee in basis points (100 = 1.00%).
    pub fee_bps: u16,
    /// Optional address holding a publicly visible reputational bond (NOT protocol-slashable).
    pub bond_address: Option<String>,
    /// Optional URI to human-readable arbitration terms.
    pub terms_uri: String,
    /// DER-encoded ECDSA signature by `pubkey` over the canonical card digest.
    pub signature: Vec<u8>,
}

impl AgentCard {
    /// Honest disclaimer mandated by `COMMERCE-PRIMITIVES.md` §1.5.
    pub const BOND_DISCLAIMER: &'static str =
        "Bond is a public reputational signal only; current Omni consensus does not slash bonds.";

    fn validate_field_lengths(&self) -> Result<(), String> {
        if let Some(ref bond) = self.bond_address {
            if bond.len() > u16::MAX as usize {
                return Err("bond_address exceeds u16::MAX bytes".to_string());
            }
        }
        if self.terms_uri.len() > u16::MAX as usize {
            return Err("terms_uri exceeds u16::MAX bytes".to_string());
        }
        Ok(())
    }

    /// Canonical signing digest for this card's fields (excluding `signature`).
    /// Uses an explicit presence byte (`0x00` vs `0x01 || u16_len || bytes`) for `bond_address`
    /// so `None` and `Some("")` never collide.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(AGENT_CARD_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.pubkey);
        buf.extend_from_slice(&self.fee_bps.to_be_bytes());
        match &self.bond_address {
            None => buf.push(0x00),
            Some(bond) => {
                let len = bond.len().min(u16::MAX as usize);
                buf.push(0x01);
                buf.extend_from_slice(&(len as u16).to_be_bytes());
                buf.extend_from_slice(&bond.as_bytes()[..len]);
            }
        }
        let uri_len = self.terms_uri.len().min(u16::MAX as usize);
        buf.extend_from_slice(&(uri_len as u16).to_be_bytes());
        buf.extend_from_slice(&self.terms_uri.as_bytes()[..uri_len]);
        sha256(&buf)
    }

    /// Create and sign a new `AgentCard` (version 1).
    pub fn create_signed(
        sk: &SecretKey,
        fee_bps: u16,
        bond_address: Option<String>,
        terms_uri: String,
    ) -> Result<Self, String> {
        if fee_bps > 10_000 {
            return Err(format!("fee_bps {} exceeds 10000 (100%)", fee_bps));
        }
        let mut card = AgentCard {
            version: 1,
            pubkey: sk.compressed_pubkey(),
            fee_bps,
            bond_address,
            terms_uri,
            signature: Vec::new(),
        };
        card.validate_field_lengths()?;
        let digest = card.signing_digest();
        card.signature = sk.sign_ecdsa_der(&digest);
        if !card.verify()? {
            return Err("internal self-verify failed for AgentCard".to_string());
        }
        Ok(card)
    }

    /// Verify the card's ECDSA signature against `self.pubkey`.
    pub fn verify(&self) -> Result<bool, String> {
        if self.version != 1 {
            return Err(format!("unsupported AgentCard version {}", self.version));
        }
        if self.fee_bps > 10_000 {
            return Err(format!("fee_bps {} exceeds 10000", self.fee_bps));
        }
        validate_compressed_pubkey(&self.pubkey)?;
        self.validate_field_lengths()?;
        let digest = self.signing_digest();
        verify_ecdsa_der(&self.pubkey, &digest, &self.signature)
    }

    /// Encode a compact announcement suitable for an Omni Type 200 `AnyData` OP_RETURN payload
    /// (`"MSA1"` + version(1) + pubkey(33) + fee_bps(2) + truncated/full terms_uri <= 32 bytes).
    /// Total <= 72 bytes, fitting comfortably inside the 80-byte standard `OP_RETURN` relay cap
    /// (`"omni"` + 4-byte Type 200 header = 8 bytes overhead).
    pub fn to_anydata_payload(&self) -> Result<OmniPayload, String> {
        validate_compressed_pubkey(&self.pubkey)?;
        if self.fee_bps > 10_000 {
            return Err(format!("fee_bps {} exceeds 10000", self.fee_bps));
        }
        if self.terms_uri.len() > 32 {
            return Err(format!(
                "terms_uri length {} exceeds 32-byte compact AnyData limit (use JSON for longer URIs)",
                self.terms_uri.len()
            ));
        }
        let mut data = Vec::with_capacity(40 + self.terms_uri.len());
        data.extend_from_slice(ANYDATA_AGENT_MAGIC);
        data.push(self.version);
        data.extend_from_slice(&self.pubkey);
        data.extend_from_slice(&self.fee_bps.to_be_bytes());
        data.extend_from_slice(self.terms_uri.as_bytes());
        Ok(OmniPayload::AnyData { data })
    }

    /// Decode a compact Type 200 `AnyData` agent announcement (unsigned on-chain pointer).
    pub fn from_anydata_payload(payload: &OmniPayload) -> Result<AgentCard, String> {
        let data = match payload {
            OmniPayload::AnyData { data } => data,
            _ => return Err("expected OmniPayload::AnyData".to_string()),
        };
        if data.len() < 40 || &data[0..4] != ANYDATA_AGENT_MAGIC {
            return Err("AnyData payload is not an MSA1 agent announcement".to_string());
        }
        let version = data[4];
        if version != 1 {
            return Err(format!("unsupported MSA1 version {}", version));
        }
        let mut pubkey = [0u8; 33];
        pubkey.copy_from_slice(&data[5..38]);
        validate_compressed_pubkey(&pubkey)?;
        let fee_bps = u16::from_be_bytes([data[38], data[39]]);
        if fee_bps > 10_000 {
            return Err(format!("fee_bps {} exceeds 10000", fee_bps));
        }
        let terms_uri = String::from_utf8(data[40..].to_vec())
            .map_err(|_| "terms_uri is not valid UTF-8".to_string())?;
        Ok(AgentCard {
            version,
            pubkey,
            fee_bps,
            bond_address: None,
            terms_uri,
            signature: Vec::new(),
        })
    }

    /// Render the `AgentCard` as canonical JSON for marketplace directories and wallets.
    pub fn to_json(&self) -> String {
        let bond = match &self.bond_address {
            Some(b) => format!("\"{}\"", escape_json(b)),
            None => "null".to_string(),
        };
        format!(
            "{{\"version\":{},\"pubkey\":\"{}\",\"fee_bps\":{},\"bond_address\":{},\"bond_is_reputational_only\":true,\"terms_uri\":\"{}\",\"signature\":\"{}\"}}",
            self.version,
            hex::encode(&self.pubkey),
            self.fee_bps,
            bond,
            escape_json(&self.terms_uri),
            hex::encode(&self.signature)
        )
    }
}

/// Settlement outcome recorded in a portable counterparty-signed `TradeReceipt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ReceiptOutcome {
    /// Buyer + seller settled without invoking the agent.
    HappyPath = 0,
    /// Agent resolved dispute in favor of the buyer.
    DisputeBuyer = 1,
    /// Agent resolved dispute in favor of the seller.
    DisputeSeller = 2,
    /// Agent resolved dispute with a split.
    DisputeSplit = 3,
    /// Pre-signed `nLockTime` timeout refund was broadcast.
    TimeoutRefund = 4,
}

/// Off-chain counterparty-signed trade receipt proving an agent's participation (including
/// invisible happy-path trades) to marketplaces without polluting L1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TradeReceipt {
    pub version: u8,
    pub funding_txid: [u8; 32],
    pub settlement_txid: [u8; 32],
    pub property_id: u32,
    pub amount: u64,
    pub buyer_pubkey: [u8; 33],
    pub seller_pubkey: [u8; 33],
    pub agent_pubkey: [u8; 33],
    pub outcome: ReceiptOutcome,
    pub buyer_sig: Option<Vec<u8>>,
    pub seller_sig: Option<Vec<u8>>,
    pub agent_sig: Option<Vec<u8>>,
}

impl TradeReceipt {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        funding_txid: [u8; 32],
        settlement_txid: [u8; 32],
        property_id: u32,
        amount: u64,
        buyer_pubkey: [u8; 33],
        seller_pubkey: [u8; 33],
        agent_pubkey: [u8; 33],
        outcome: ReceiptOutcome,
    ) -> Self {
        Self {
            version: 1,
            funding_txid,
            settlement_txid,
            property_id,
            amount,
            buyer_pubkey,
            seller_pubkey,
            agent_pubkey,
            outcome,
            buyer_sig: None,
            seller_sig: None,
            agent_sig: None,
        }
    }

    /// Validate structural invariants: on-curve distinct participant pubkeys and valid Omni amount.
    pub fn validate(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!("unsupported TradeReceipt version {}", self.version));
        }
        if self.property_id == 0 {
            return Err("TradeReceipt property_id must be non-zero".to_string());
        }
        if self.amount == 0 || self.amount > MAX_INT_8_BYTES {
            return Err("TradeReceipt amount must be in 1..=MAX_INT_8_BYTES".to_string());
        }
        if self.funding_txid == self.settlement_txid {
            return Err("TradeReceipt funding_txid and settlement_txid must be distinct".to_string());
        }
        validate_compressed_pubkey(&self.buyer_pubkey)?;
        validate_compressed_pubkey(&self.seller_pubkey)?;
        validate_compressed_pubkey(&self.agent_pubkey)?;
        if self.buyer_pubkey == self.seller_pubkey
            || self.buyer_pubkey == self.agent_pubkey
            || self.seller_pubkey == self.agent_pubkey
        {
            return Err(
                "TradeReceipt buyer, seller, and agent public keys must all be distinct"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Canonical domain-separated digest signed by buyer, seller, and/or agent.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(210);
        buf.extend_from_slice(TRADE_RECEIPT_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.funding_txid);
        buf.extend_from_slice(&self.settlement_txid);
        buf.extend_from_slice(&self.property_id.to_be_bytes());
        buf.extend_from_slice(&self.amount.to_be_bytes());
        buf.extend_from_slice(&self.buyer_pubkey);
        buf.extend_from_slice(&self.seller_pubkey);
        buf.extend_from_slice(&self.agent_pubkey);
        buf.push(self.outcome as u8);
        sha256(&buf)
    }

    pub fn sign_as_buyer(&mut self, buyer_sk: &SecretKey) -> Result<(), String> {
        self.validate()?;
        if buyer_sk.compressed_pubkey() != self.buyer_pubkey {
            return Err("secret key does not match buyer_pubkey".to_string());
        }
        let sig = buyer_sk.sign_ecdsa_der(&self.signing_digest());
        self.buyer_sig = Some(sig);
        Ok(())
    }

    pub fn sign_as_seller(&mut self, seller_sk: &SecretKey) -> Result<(), String> {
        self.validate()?;
        if seller_sk.compressed_pubkey() != self.seller_pubkey {
            return Err("secret key does not match seller_pubkey".to_string());
        }
        let sig = seller_sk.sign_ecdsa_der(&self.signing_digest());
        self.seller_sig = Some(sig);
        Ok(())
    }

    pub fn sign_as_agent(&mut self, agent_sk: &SecretKey) -> Result<(), String> {
        self.validate()?;
        if agent_sk.compressed_pubkey() != self.agent_pubkey {
            return Err("secret key does not match agent_pubkey".to_string());
        }
        let sig = agent_sk.sign_ecdsa_der(&self.signing_digest());
        self.agent_sig = Some(sig);
        Ok(())
    }

    /// Verify structural invariants and all present signatures, returning `(buyer_ok, seller_ok, agent_ok)`.
    /// Returns `Err` if participant pubkeys are invalid/duplicated or any *present* signature is invalid.
    pub fn verify_signatures(&self) -> Result<(bool, bool, bool), String> {
        self.validate()?;
        let digest = self.signing_digest();

        let buyer_ok = match &self.buyer_sig {
            Some(sig) => {
                if !verify_ecdsa_der(&self.buyer_pubkey, &digest, sig)? {
                    return Err("invalid buyer signature on TradeReceipt".to_string());
                }
                true
            }
            None => false,
        };
        let seller_ok = match &self.seller_sig {
            Some(sig) => {
                if !verify_ecdsa_der(&self.seller_pubkey, &digest, sig)? {
                    return Err("invalid seller signature on TradeReceipt".to_string());
                }
                true
            }
            None => false,
        };
        let agent_ok = match &self.agent_sig {
            Some(sig) => {
                if !verify_ecdsa_der(&self.agent_pubkey, &digest, sig)? {
                    return Err("invalid agent signature on TradeReceipt".to_string());
                }
                true
            }
            None => false,
        };

        Ok((buyer_ok, seller_ok, agent_ok))
    }

    /// True when all three trade participants have distinct valid pubkeys and at least two
    /// distinct participants have validly signed the receipt.
    pub fn is_quorum_attested(&self) -> Result<bool, String> {
        let (b, s, a) = self.verify_signatures()?;
        let count = (b as u8) + (s as u8) + (a as u8);
        Ok(count >= 2)
    }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Default recommended trade-size cap as a fraction of an operator's unencumbered MSC (`#1`)
/// bond (`2500 bps` = 25% of bonded MSC; `REVIVAL-ROADMAP.md`, "Why: the value proposition").
pub const DEFAULT_BOND_CAPACITY_BPS: u16 = 2_500;

/// Mandatory honesty disclosure (`COMMERCE-PRIMITIVES.md` §1.5): operator bonds are
/// publicly verifiable reputational skin-in-the-game, not consensus-slashed collateral.
pub const OPERATOR_BOND_DISCLOSURE: &str =
    "Opt-in reputational MSC (#1) bond verified against live L1 state; Omni consensus does not slash operator bonds. Unbonded (0 MSC) operators may still operate freely.";

/// Live on-chain MSC (`#1`) operator bond verification snapshot for an escrow arbitrator,
/// gasless sponsor relay, or shielded pool operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorBondStatus {
    pub address: String,
    pub available_willets: u64,
    pub reserved_willets: u64,
    pub frozen_willets: u64,
    pub bonded: bool,
    pub tier: &'static str,
    pub capacity_bps: u16,
    pub recommended_max_trade_willets: u64,
}

impl OperatorBondStatus {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"ok\":true,\"address\":\"{}\",\"property_id\":1,\"bond_msc\":\"{}\",\"reserved_msc\":\"{}\",\"frozen_msc\":\"{}\",\"bonded\":{},\"tier\":\"{}\",\"capacity_bps\":{},\"recommended_max_trade_msc\":\"{}\",\"disclosure\":\"{}\"}}",
            escape_json(&self.address),
            format_divisible_willets(self.available_willets),
            format_divisible_willets(self.reserved_willets),
            format_divisible_willets(self.frozen_willets),
            self.bonded,
            self.tier,
            self.capacity_bps,
            format_divisible_willets(self.recommended_max_trade_willets),
            escape_json(OPERATOR_BOND_DISCLOSURE),
        )
    }
}

/// Parse an Omni divisible decimal string (e.g. `"12.50000000"`, `"0"`, `"5.25"`) into exact
/// integer willets (`1e-8`) without floating-point rounding.
pub fn parse_divisible_willets(s: &str) -> Result<u64, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("empty divisible amount".to_string());
    }
    let (whole_s, frac_s) = match trimmed.split_once('.') {
        Some((w, f)) => (w, f),
        None => (trimmed, ""),
    };
    if whole_s.is_empty()
        || !whole_s.bytes().all(|b| b.is_ascii_digit())
        || !frac_s.bytes().all(|b| b.is_ascii_digit())
        || frac_s.len() > 8
    {
        return Err(format!("invalid divisible amount '{}'", trimmed));
    }
    let whole = whole_s
        .parse::<u64>()
        .map_err(|_| format!("divisible whole part overflow '{}'", trimmed))?;
    let mut frac: u64 = 0;
    for b in frac_s.bytes() {
        frac = frac * 10 + (b - b'0') as u64;
    }
    for _ in frac_s.len()..8 {
        frac *= 10;
    }
    let total = whole
        .checked_mul(100_000_000)
        .and_then(|v| v.checked_add(frac))
        .filter(|&v| v <= MAX_INT_8_BYTES)
        .ok_or_else(|| format!("divisible amount '{}' exceeds MAX_INT_8_BYTES", trimmed))?;
    Ok(total)
}

/// Format exact integer willets into an 8-decimal Omni divisible string.
pub fn format_divisible_willets(willets: u64) -> String {
    format!("{}.{:08}", willets / 100_000_000, willets % 100_000_000)
}

/// Evaluate an operator's opt-in MSC (`#1`) bond status from live L1 balance fields.
/// Only unencumbered `available_willets` count toward the active bond; `reserved` and
/// `frozen` amounts are reported separately and excluded from capacity.
pub fn evaluate_operator_bond(
    address: impl Into<String>,
    available_willets: u64,
    reserved_willets: u64,
    frozen_willets: u64,
    capacity_bps: u16,
) -> OperatorBondStatus {
    let clamped_bps = capacity_bps.min(10_000);
    let bonded = available_willets > 0;
    let tier = if bonded { "bonded" } else { "unbonded" };
    let recommended_max_trade_willets =
        (((available_willets as u128) * (clamped_bps as u128)) / 10_000u128) as u64;
    OperatorBondStatus {
        address: address.into(),
        available_willets,
        reserved_willets,
        frozen_willets,
        bonded,
        tier,
        capacity_bps: clamped_bps,
        recommended_max_trade_willets,
    }
}

#[cfg(test)]
mod bond_tests {
    use super::*;

    #[test]
    fn test_operator_bond_evaluation_unbonded_and_bonded() {
        assert_eq!(parse_divisible_willets("0").unwrap(), 0);
        assert_eq!(parse_divisible_willets("12.50000000").unwrap(), 1_250_000_000);
        assert_eq!(parse_divisible_willets("0.00000001").unwrap(), 1);
        assert!(parse_divisible_willets("-1.0").is_err());
        assert!(parse_divisible_willets("1.000000001").is_err());

        // 0 MSC available (even with reserved MSC) is unbonded — opt-in, zero gate
        let unbonded = evaluate_operator_bond("bcrt1p0", 0, 500_000_000, 0, DEFAULT_BOND_CAPACITY_BPS);
        assert!(!unbonded.bonded);
        assert_eq!(unbonded.tier, "unbonded");
        assert_eq!(unbonded.recommended_max_trade_willets, 0);

        // 40.00000000 MSC bonded at 2500 bps -> 10.00000000 MSC recommended max trade
        let bonded = evaluate_operator_bond(
            "bc1qoperator",
            4_000_000_000,
            100_000_000,
            0,
            DEFAULT_BOND_CAPACITY_BPS,
        );
        assert!(bonded.bonded);
        assert_eq!(bonded.tier, "bonded");
        assert_eq!(bonded.recommended_max_trade_willets, 1_000_000_000);
        let j = bonded.to_json();
        assert!(j.contains("\"bond_msc\":\"40.00000000\""), "{}", j);
        assert!(j.contains("\"recommended_max_trade_msc\":\"10.00000000\""), "{}", j);
        assert!(j.contains("\"tier\":\"bonded\""), "{}", j);
    }
}
