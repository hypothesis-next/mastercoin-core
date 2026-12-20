//! Privacy-preserving Web of Trust (WOT) for Mastercoin sellers, arbiters, and operators.
//!
//! Zero external dependencies (`std` + workspace crates only) and zero L1 consensus changes.
//!
//! Core privacy architecture:
//! - **Identity keys != Payment keys**: A seller, arbiter, or operator publishes one persistent
//!   pseudonymous [`IdentityCard`] carrying their reputation while every actual payment uses
//!   unlinkable Shielded PQ stealth notes or per-trade ephemeral escrow keys (`privacy.rs`).
//! - **Role-scoped vouches & revocations ([`WotAttestation`])**: Trusting Alice as an `Arbiter`
//!   does not automatically trust her as a `Seller`; newer attestations supersede older ones so
//!   compromised or rogue participants can be revoked across the trust graph.
//! - **Sybil-resistant blinded trade proofs ([`BlindedTradeProof`])**: Counterparties sign
//!   blinded `receipt_commitment` hashes (hiding exact amounts and items); [`WotGraph::evaluate`]
//!   weights only receipts signed by counterparties reachable in your local WOT graph, caps
//!   combined `vouch + receipts` per hop-1 peer at `<= 50`, and separates happy vs disputed trades.
//! - **Anti-retaliation anonymous reviews ([`BlindReviewToken`] + [`AnonymousReview`])**:
//!   Built on secp256k1 Blind Schnorr signatures binding a one-time throwaway
//!   `reviewer_ephemeral_pubkey` and `token_id`. Proves a review came from a real settled trade
//!   while preventing even the issuer (seller or arbiter) from linking the review back to the
//!   specific buyer or invoice, preventing self-issued positive stuffing, and preventing relays
//!   from tampering with ratings.

use std::collections::{HashMap, HashSet};

use mastercoin_tx::crypto::{
    blind_schnorr_blind_challenge, blind_schnorr_unblind, tagged_hash, validate_compressed_pubkey,
    verify_blind_schnorr, verify_ecdsa_der, SecretKey,
};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::single_use::{NoncePoint33, SingleUseStore};

use crate::reputation::ReceiptOutcome;

const IDENTITY_CARD_DOMAIN: &[u8] = b"Mastercoin/WotIdentityCard/v1\0";
const ATTESTATION_DOMAIN: &[u8] = b"Mastercoin/WotAttestation/v1\0";
const BLINDED_TRADE_DOMAIN: &[u8] = b"Mastercoin/WotBlindedTrade/v1\0";
const ANON_REVIEW_DOMAIN: &[u8] = b"Mastercoin/WotAnonReview/v1\0";

/// Strict untrusted-input bounds for WOT fields and local graph storage.
pub const MAX_DISPLAY_NAME_BYTES: usize = 80;
pub const MAX_ONION_ENDPOINT_BYTES: usize = 128;
pub const MAX_BOND_ADDRESS_BYTES: usize = 128;
pub const MAX_WOT_SEEDS: usize = 256;
pub const MAX_WOT_CARDS: usize = 4_096;
pub const MAX_WOT_ATTESTATIONS: usize = 16_384;
pub const MAX_WOT_RECEIPTS: usize = 16_384;
pub const MAX_WOT_REVIEWS: usize = 16_384;
/// Per-untrusted-actor entry cap to prevent Sybil table flooding.
pub const MAX_UNTRUSTED_ENTRIES_PER_ACTOR: usize = 32;
/// Maximum identity cards serialized in `summary_json()` to bound HTTP response size.
pub const MAX_SUMMARY_CARDS: usize = 256;

/// Role scope for identity cards, vouches, revocations, and evaluations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum WotRole {
    Seller = 1,
    Arbiter = 2,
    PoolOperator = 3,
    SponsorRelay = 4,
}

fn truncate_err_token(s: &str) -> String {
    let mut out = String::new();
    for ch in s.chars().take(48) {
        out.push(ch);
    }
    if s.chars().count() > 48 {
        out.push_str("...");
    }
    out
}

impl WotRole {
    pub fn as_str(self) -> &'static str {
        match self {
            WotRole::Seller => "seller",
            WotRole::Arbiter => "arbiter",
            WotRole::PoolOperator => "pool_operator",
            WotRole::SponsorRelay => "sponsor_relay",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "seller" | "merchant" => Ok(WotRole::Seller),
            "arbiter" | "agent" | "escrow" => Ok(WotRole::Arbiter),
            "pool_operator" | "operator" | "pool" => Ok(WotRole::PoolOperator),
            "sponsor_relay" | "sponsor" | "relay" => Ok(WotRole::SponsorRelay),
            other => Err(format!(
                "unsupported WOT role '{}' (expected seller, arbiter, pool_operator, or sponsor_relay)",
                truncate_err_token(other)
            )),
        }
    }
}

fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn validate_onion_endpoint(ep: &str) -> Result<(), String> {
    if ep.is_empty() || ep.len() > MAX_ONION_ENDPOINT_BYTES {
        return Err(format!(
            "onion_endpoint length must be in 1..={}",
            MAX_ONION_ENDPOINT_BYTES
        ));
    }
    if ep.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err("onion_endpoint must not contain whitespace or control chars".to_string());
    }
    let host = match ep.rsplit_once(':') {
        Some((h, port_str)) => {
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid port in onion_endpoint".to_string());
            }
            let port: u16 = port_str
                .parse()
                .map_err(|_| "invalid port in onion_endpoint".to_string())?;
            if port == 0 {
                return Err("port in onion_endpoint must be non-zero".to_string());
            }
            h
        }
        None => ep,
    };
    let lower = host.to_ascii_lowercase();
    if !lower.ends_with(".onion") || lower.len() <= ".onion".len() {
        return Err("onion_endpoint must be a valid .onion hostname (optional :port)".to_string());
    }
    for label in lower.split('.') {
        if label.is_empty()
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(
                "onion_endpoint must be a valid .onion hostname (optional :port)".to_string(),
            );
        }
    }
    Ok(())
}

/// Persistent pseudonymous reputation identity card for a Seller, Arbiter, or Operator.
///
/// Decoupled from L1 Bitcoin spend addresses and per-trade ephemeral escrow keys so reputation
/// accumulates cleanly off-chain without revealing wallet balances or customer graphs on L1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityCard {
    pub version: u8,
    pub identity_pubkey: [u8; 33],
    pub role: WotRole,
    pub display_name: String,
    pub onion_endpoint: Option<String>,
    /// Optional SHA-256 commitment to the party's current Hybrid-PQ Shielded Receive Address JSON.
    pub shielded_address_hash: Option<[u8; 32]>,
    /// Optional advertised fee in basis points (0..=10000; 100 = 1.00%).
    pub fee_bps: u16,
    /// Optional public reputational bond address (NOT protocol-slashable).
    pub bond_address: Option<String>,
    /// Unix timestamp (seconds) when this identity card was signed.
    pub created_at: u64,
    /// Strict BIP-66 low-S DER ECDSA signature by `identity_pubkey`.
    pub signature: Vec<u8>,
}

impl IdentityCard {
    fn validate_fields(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!("unsupported IdentityCard version {}", self.version));
        }
        validate_compressed_pubkey(&self.identity_pubkey)?;
        if self.display_name.trim().is_empty()
            || self.display_name.len() > MAX_DISPLAY_NAME_BYTES
            || has_control_chars(&self.display_name)
        {
            return Err(format!(
                "display_name must be 1..={} printable bytes",
                MAX_DISPLAY_NAME_BYTES
            ));
        }
        if let Some(ref ep) = self.onion_endpoint {
            validate_onion_endpoint(ep)?;
        }
        if self.fee_bps > 10_000 {
            return Err(format!("fee_bps {} exceeds 10000", self.fee_bps));
        }
        if let Some(ref bond) = self.bond_address {
            if bond.trim().is_empty()
                || bond.len() > MAX_BOND_ADDRESS_BYTES
                || has_control_chars(bond)
            {
                return Err(format!(
                    "bond_address must be 1..={} printable bytes",
                    MAX_BOND_ADDRESS_BYTES
                ));
            }
        }
        Ok(())
    }

    /// Canonical domain-separated signing digest covering all fields except `signature`.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(IDENTITY_CARD_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.identity_pubkey);
        buf.push(self.role as u8);
        let name_len = self.display_name.len().min(u16::MAX as usize);
        buf.extend_from_slice(&(name_len as u16).to_be_bytes());
        buf.extend_from_slice(&self.display_name.as_bytes()[..name_len]);
        match &self.onion_endpoint {
            None => buf.push(0x00),
            Some(ep) => {
                let len = ep.len().min(u16::MAX as usize);
                buf.push(0x01);
                buf.extend_from_slice(&(len as u16).to_be_bytes());
                buf.extend_from_slice(&ep.as_bytes()[..len]);
            }
        }
        match &self.shielded_address_hash {
            None => buf.push(0x00),
            Some(h) => {
                buf.push(0x01);
                buf.extend_from_slice(h);
            }
        }
        buf.extend_from_slice(&self.fee_bps.to_be_bytes());
        match &self.bond_address {
            None => buf.push(0x00),
            Some(b) => {
                let len = b.len().min(u16::MAX as usize);
                buf.push(0x01);
                buf.extend_from_slice(&(len as u16).to_be_bytes());
                buf.extend_from_slice(&b.as_bytes()[..len]);
            }
        }
        buf.extend_from_slice(&self.created_at.to_be_bytes());
        sha256(&buf)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        sk: &SecretKey,
        role: WotRole,
        display_name: String,
        onion_endpoint: Option<String>,
        shielded_address_hash: Option<[u8; 32]>,
        fee_bps: u16,
        bond_address: Option<String>,
        created_at: u64,
    ) -> Result<Self, String> {
        let mut card = Self {
            version: 1,
            identity_pubkey: sk.compressed_pubkey(),
            role,
            display_name,
            onion_endpoint,
            shielded_address_hash,
            fee_bps,
            bond_address,
            created_at,
            signature: Vec::new(),
        };
        card.validate_fields()?;
        let digest = card.signing_digest();
        card.signature = sk.sign_ecdsa_der(&digest);
        if !card.verify()? {
            return Err("internal self-verify failed for IdentityCard".to_string());
        }
        Ok(card)
    }

    pub fn verify(&self) -> Result<bool, String> {
        self.validate_fields()?;
        let digest = self.signing_digest();
        verify_ecdsa_der(&self.identity_pubkey, &digest, &self.signature)
    }

    pub fn to_json(&self) -> String {
        let onion = match &self.onion_endpoint {
            Some(ep) => format!("\"{}\"", escape_json(ep)),
            None => "null".to_string(),
        };
        let sh_hash = match &self.shielded_address_hash {
            Some(h) => format!("\"{}\"", hex::encode(h)),
            None => "null".to_string(),
        };
        let bond = match &self.bond_address {
            Some(b) => format!("\"{}\"", escape_json(b)),
            None => "null".to_string(),
        };
        format!(
            concat!(
                "{{\"version\":{},\"identity_pubkey\":\"{}\",\"role\":\"{}\",",
                "\"display_name\":\"{}\",\"onion_endpoint\":{},\"shielded_address_hash\":{},",
                "\"fee_bps\":{},\"bond_address\":{},\"created_at\":{},\"signature\":\"{}\"}}"
            ),
            self.version,
            hex::encode(&self.identity_pubkey),
            self.role.as_str(),
            escape_json(&self.display_name),
            onion,
            sh_hash,
            self.fee_bps,
            bond,
            self.created_at,
            hex::encode(&self.signature),
        )
    }

    /// Serializes this card with `"kind":"card"` for direct ingestion into WOT stores,
    /// mirrors, and `mastercoin-desktop`'s `/api/v1/commerce/wot/ingest`.
    pub fn to_ingest_json(&self) -> String {
        let base = self.to_json();
        format!("{{\"kind\":\"card\",{}", &base[1..])
    }
}

/// Directed Web-of-Trust edge action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestationKind {
    /// Positive endorsement with bounded weight `1..=100`.
    Vouch { weight: u8 },
    /// Negative revocation / fraud warning committing to an off-chain evidence hash.
    Revoke { reason_hash: [u8; 32] },
}

/// Signed, role-scoped vouch or revocation from `issuer_pubkey` about `subject_pubkey`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WotAttestation {
    pub version: u8,
    pub issuer_pubkey: [u8; 33],
    pub subject_pubkey: [u8; 33],
    pub role: WotRole,
    pub kind: AttestationKind,
    pub issued_at: u64,
    pub note_hash: [u8; 32],
    pub signature: Vec<u8>,
}

impl WotAttestation {
    fn validate_fields(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!("unsupported WotAttestation version {}", self.version));
        }
        validate_compressed_pubkey(&self.issuer_pubkey)?;
        validate_compressed_pubkey(&self.subject_pubkey)?;
        if self.issuer_pubkey == self.subject_pubkey {
            return Err("self-attestation (issuer == subject) is forbidden".to_string());
        }
        if let AttestationKind::Vouch { weight } = self.kind {
            if weight == 0 || weight > 100 {
                return Err("vouch weight must be in 1..=100".to_string());
            }
        }
        Ok(())
    }

    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(160);
        buf.extend_from_slice(ATTESTATION_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.issuer_pubkey);
        buf.extend_from_slice(&self.subject_pubkey);
        buf.push(self.role as u8);
        match self.kind {
            AttestationKind::Vouch { weight } => {
                buf.push(0x01);
                buf.push(weight);
            }
            AttestationKind::Revoke { reason_hash } => {
                buf.push(0x02);
                buf.extend_from_slice(&reason_hash);
            }
        }
        buf.extend_from_slice(&self.issued_at.to_be_bytes());
        buf.extend_from_slice(&self.note_hash);
        sha256(&buf)
    }

    pub fn create_signed(
        issuer_sk: &SecretKey,
        subject_pubkey: [u8; 33],
        role: WotRole,
        kind: AttestationKind,
        issued_at: u64,
        note_hash: [u8; 32],
    ) -> Result<Self, String> {
        let mut att = Self {
            version: 1,
            issuer_pubkey: issuer_sk.compressed_pubkey(),
            subject_pubkey,
            role,
            kind,
            issued_at,
            note_hash,
            signature: Vec::new(),
        };
        att.validate_fields()?;
        let digest = att.signing_digest();
        att.signature = issuer_sk.sign_ecdsa_der(&digest);
        if !att.verify()? {
            return Err("internal self-verify failed for WotAttestation".to_string());
        }
        Ok(att)
    }

    pub fn verify(&self) -> Result<bool, String> {
        self.validate_fields()?;
        let digest = self.signing_digest();
        verify_ecdsa_der(&self.issuer_pubkey, &digest, &self.signature)
    }

    /// Serializes this attestation with `"kind":"attestation"` for portable bundles, mirrors, and desktop ingest.
    pub fn to_json(&self) -> String {
        let action_fields = match self.kind {
            AttestationKind::Vouch { weight } => format!("\"action\":\"vouch\",\"weight\":{}", weight),
            AttestationKind::Revoke { reason_hash } => format!(
                "\"action\":\"revoke\",\"reason_hash\":\"{}\"",
                hex::encode(&reason_hash)
            ),
        };
        format!(
            concat!(
                "{{\"kind\":\"attestation\",\"version\":{},\"issuer_pubkey\":\"{}\",",
                "\"subject_pubkey\":\"{}\",\"role\":\"{}\",{},\"issued_at\":{},",
                "\"note_hash\":\"{}\",\"signature\":\"{}\"}}"
            ),
            self.version,
            hex::encode(&self.issuer_pubkey),
            hex::encode(&self.subject_pubkey),
            self.role.as_str(),
            action_fields,
            self.issued_at,
            hex::encode(&self.note_hash),
            hex::encode(&self.signature),
        )
    }
}

/// Counterparty-signed blinded proof of a completed trade for a private Seller or Arbiter.
///
/// Reveals neither the exact trade amount nor item details (`receipt_commitment` is a salted
/// commitment from [`crate::privacy::private_receipt_commitment`]); `amount_tier` is an optional
/// coarse bucket (`0 = hidden`, `1..=4 = micro..large`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindedTradeProof {
    pub version: u8,
    pub subject_pubkey: [u8; 33],
    pub subject_role: WotRole,
    pub counterparty_pubkey: [u8; 33],
    pub receipt_commitment: [u8; 32],
    pub amount_tier: u8,
    pub outcome: ReceiptOutcome,
    pub issued_at: u64,
    pub signature: Vec<u8>,
}

impl BlindedTradeProof {
    fn validate_fields(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!(
                "unsupported BlindedTradeProof version {}",
                self.version
            ));
        }
        if self.subject_role != WotRole::Seller && self.subject_role != WotRole::Arbiter {
            return Err("BlindedTradeProof subject_role must be Seller or Arbiter".to_string());
        }
        validate_compressed_pubkey(&self.subject_pubkey)?;
        validate_compressed_pubkey(&self.counterparty_pubkey)?;
        if self.subject_pubkey == self.counterparty_pubkey {
            return Err("subject and counterparty pubkeys must be distinct".to_string());
        }
        if self.receipt_commitment == [0u8; 32] {
            return Err("receipt_commitment must be non-zero".to_string());
        }
        if self.amount_tier > 4 {
            return Err("amount_tier must be in 0..=4".to_string());
        }
        Ok(())
    }

    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(160);
        buf.extend_from_slice(BLINDED_TRADE_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.subject_pubkey);
        buf.push(self.subject_role as u8);
        buf.extend_from_slice(&self.counterparty_pubkey);
        buf.extend_from_slice(&self.receipt_commitment);
        buf.push(self.amount_tier);
        buf.push(self.outcome as u8);
        buf.extend_from_slice(&self.issued_at.to_be_bytes());
        sha256(&buf)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        counterparty_sk: &SecretKey,
        subject_pubkey: [u8; 33],
        subject_role: WotRole,
        receipt_commitment: [u8; 32],
        amount_tier: u8,
        outcome: ReceiptOutcome,
        issued_at: u64,
    ) -> Result<Self, String> {
        let mut proof = Self {
            version: 1,
            subject_pubkey,
            subject_role,
            counterparty_pubkey: counterparty_sk.compressed_pubkey(),
            receipt_commitment,
            amount_tier,
            outcome,
            issued_at,
            signature: Vec::new(),
        };
        proof.validate_fields()?;
        let digest = proof.signing_digest();
        proof.signature = counterparty_sk.sign_ecdsa_der(&digest);
        if !proof.verify()? {
            return Err("internal self-verify failed for BlindedTradeProof".to_string());
        }
        Ok(proof)
    }

    pub fn verify(&self) -> Result<bool, String> {
        self.validate_fields()?;
        let digest = self.signing_digest();
        verify_ecdsa_der(&self.counterparty_pubkey, &digest, &self.signature)
    }

    /// Serializes this blinded trade proof with `"kind":"blinded_trade"` for portable bundles & ingest.
    pub fn to_json(&self) -> String {
        let outcome_str = match self.outcome {
            ReceiptOutcome::HappyPath => "happy_path",
            ReceiptOutcome::DisputeBuyer => "dispute_buyer",
            ReceiptOutcome::DisputeSeller => "dispute_seller",
            ReceiptOutcome::DisputeSplit => "dispute_split",
            ReceiptOutcome::TimeoutRefund => "timeout_refund",
        };
        format!(
            concat!(
                "{{\"kind\":\"blinded_trade\",\"version\":{},\"subject_pubkey\":\"{}\",",
                "\"subject_role\":\"{}\",\"counterparty_pubkey\":\"{}\",",
                "\"receipt_commitment\":\"{}\",\"amount_tier\":{},\"outcome\":\"{}\",",
                "\"issued_at\":{},\"signature\":\"{}\"}}"
            ),
            self.version,
            hex::encode(&self.subject_pubkey),
            self.subject_role.as_str(),
            hex::encode(&self.counterparty_pubkey),
            hex::encode(&self.receipt_commitment),
            self.amount_tier,
            outcome_str,
            self.issued_at,
            hex::encode(&self.signature),
        )
    }
}

/// Computes the canonical digest blind-signed by a seller or arbiter when authorizing a one-time
/// anonymous review token.
///
/// Binds `(issuer_pubkey, subject_pubkey, subject_role, token_id, reviewer_ephemeral_pubkey)` so:
/// 1. The token cannot be replayed against a different seller/arbiter or role.
/// 2. Only the holder of `reviewer_ephemeral_sk` can attach a rating & comment hash, preventing
///    relays or malicious counterparties from altering a published review.
pub fn blind_review_token_digest(
    issuer_pubkey: &[u8; 33],
    subject_pubkey: &[u8; 33],
    subject_role: WotRole,
    token_id: &[u8; 32],
    reviewer_ephemeral_pubkey: &[u8; 33],
) -> [u8; 32] {
    let mut buf = [0u8; 33 + 33 + 1 + 32 + 33];
    buf[0..33].copy_from_slice(issuer_pubkey);
    buf[33..66].copy_from_slice(subject_pubkey);
    buf[66] = subject_role as u8;
    buf[67..99].copy_from_slice(token_id);
    buf[99..132].copy_from_slice(reviewer_ephemeral_pubkey);
    tagged_hash("Mastercoin/WotBlindReviewToken/v1", &buf)
}

/// Unblinded one-time review capability proving a real settled trade authorized by `issuer_pubkey`,
/// completely unlinkable to the original buyer or invoice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindReviewToken {
    pub issuer_pubkey: [u8; 33],
    pub subject_pubkey: [u8; 33],
    pub subject_role: WotRole,
    pub token_id: [u8; 32],
    pub reviewer_ephemeral_pubkey: [u8; 33],
    pub blind_r: [u8; 33],
    pub blind_s: [u8; 32],
}

impl BlindReviewToken {
    /// Requester step 1: blinds the review capability digest before sending `blinded_c` to the issuer.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_blind_request(
        issuer_pubkey: &[u8; 33],
        subject_pubkey: &[u8; 33],
        subject_role: WotRole,
        token_id: &[u8; 32],
        reviewer_ephemeral_pubkey: &[u8; 33],
        issuer_r: &[u8; 33],
        alpha: &[u8; 32],
        beta: &[u8; 32],
    ) -> Result<([u8; 33], [u8; 32]), String> {
        if *token_id == [0u8; 32] {
            return Err("token_id must be non-zero".to_string());
        }
        validate_compressed_pubkey(issuer_pubkey)?;
        validate_compressed_pubkey(subject_pubkey)?;
        validate_compressed_pubkey(reviewer_ephemeral_pubkey)?;
        if reviewer_ephemeral_pubkey == issuer_pubkey || reviewer_ephemeral_pubkey == subject_pubkey
        {
            return Err("reviewer_ephemeral_pubkey must be a fresh throwaway key".to_string());
        }
        let digest = blind_review_token_digest(
            issuer_pubkey,
            subject_pubkey,
            subject_role,
            token_id,
            reviewer_ephemeral_pubkey,
        );
        blind_schnorr_blind_challenge(issuer_pubkey, issuer_r, &digest, alpha, beta)
    }

    /// Issuer step 2: signs `blinded_c` by consuming single-use `nonce_sk` by value without ever
    /// learning `token_id`, `reviewer_ephemeral_pubkey`, or `r_prime`.
    pub fn issue_blind_signature(
        issuer_sk: &SecretKey,
        nonce_sk: SecretKey,
        blinded_c: &[u8; 32],
    ) -> Result<[u8; 32], String> {
        issuer_sk.blind_schnorr_sign(nonce_sk, blinded_c)
    }

    /// Guarded issuer step: burn the nonce point `R = k*G` (x-coordinate identity, so
    /// `k` and `n-k` collide) in the issuer's `store` before computing `s`. Reusing one
    /// nonce under two challenges would leak the issuer key, so a refused burn means
    /// no signature is produced.
    pub fn issue_blind_signature_guarded(
        store: &SingleUseStore,
        issuer_sk: &SecretKey,
        nonce_sk: SecretKey,
        blinded_c: &[u8; 32],
    ) -> Result<[u8; 32], String> {
        let r = NoncePoint33::from_array(nonce_sk.compressed_pubkey())
            .map_err(|e| e.to_string())?;
        store.claim_burn_once(r).map_err(|e| e.to_string())?;
        Self::issue_blind_signature(issuer_sk, nonce_sk, blinded_c)
    }

    /// Requester step 3: unblinds the issuer's signature and self-verifies the resulting token.
    #[allow(clippy::too_many_arguments)]
    pub fn finalize_unblinded(
        issuer_pubkey: [u8; 33],
        subject_pubkey: [u8; 33],
        subject_role: WotRole,
        token_id: [u8; 32],
        reviewer_ephemeral_pubkey: [u8; 33],
        r_prime: [u8; 33],
        blind_s: &[u8; 32],
        alpha: &[u8; 32],
    ) -> Result<Self, String> {
        let s_prime = blind_schnorr_unblind(blind_s, alpha)?;
        let tok = Self {
            issuer_pubkey,
            subject_pubkey,
            subject_role,
            token_id,
            reviewer_ephemeral_pubkey,
            blind_r: r_prime,
            blind_s: s_prime,
        };
        if !tok.verify()? {
            return Err("unblinded BlindReviewToken failed verification".to_string());
        }
        Ok(tok)
    }

    pub fn verify(&self) -> Result<bool, String> {
        if self.token_id == [0u8; 32] {
            return Ok(false);
        }
        validate_compressed_pubkey(&self.issuer_pubkey)?;
        validate_compressed_pubkey(&self.subject_pubkey)?;
        validate_compressed_pubkey(&self.reviewer_ephemeral_pubkey)?;
        if self.reviewer_ephemeral_pubkey == self.issuer_pubkey
            || self.reviewer_ephemeral_pubkey == self.subject_pubkey
        {
            return Ok(false);
        }
        let digest = blind_review_token_digest(
            &self.issuer_pubkey,
            &self.subject_pubkey,
            self.subject_role,
            &self.token_id,
            &self.reviewer_ephemeral_pubkey,
        );
        verify_blind_schnorr(&self.issuer_pubkey, &digest, &self.blind_r, &self.blind_s)
    }
}

/// Anti-retaliation anonymous buyer review authenticated by a one-time [`BlindReviewToken`]
/// and signed by the buyer's fresh throwaway `reviewer_ephemeral_sk`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnonymousReview {
    pub version: u8,
    pub token: BlindReviewToken,
    /// Rating on a 1..=5 star scale.
    pub rating: u8,
    /// Optional SHA-256 hash of an off-chain review body.
    pub comment_hash: [u8; 32],
    pub issued_at: u64,
    /// DER ECDSA signature by `token.reviewer_ephemeral_pubkey` binding the full proof & rating.
    pub review_signature: Vec<u8>,
}

impl AnonymousReview {
    fn validate_fields(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!(
                "unsupported AnonymousReview version {}",
                self.version
            ));
        }
        if self.rating < 1 || self.rating > 5 {
            return Err("review rating must be in 1..=5".to_string());
        }
        Ok(())
    }

    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(ANON_REVIEW_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.token.issuer_pubkey);
        buf.extend_from_slice(&self.token.subject_pubkey);
        buf.push(self.token.subject_role as u8);
        buf.extend_from_slice(&self.token.token_id);
        buf.extend_from_slice(&self.token.reviewer_ephemeral_pubkey);
        buf.extend_from_slice(&self.token.blind_r);
        buf.extend_from_slice(&self.token.blind_s);
        buf.push(self.rating);
        buf.extend_from_slice(&self.comment_hash);
        buf.extend_from_slice(&self.issued_at.to_be_bytes());
        sha256(&buf)
    }

    pub fn create_signed(
        reviewer_ephemeral_sk: &SecretKey,
        token: BlindReviewToken,
        rating: u8,
        comment_hash: [u8; 32],
        issued_at: u64,
    ) -> Result<Self, String> {
        if reviewer_ephemeral_sk.compressed_pubkey() != token.reviewer_ephemeral_pubkey {
            return Err(
                "reviewer_ephemeral_sk does not match token.reviewer_ephemeral_pubkey".to_string(),
            );
        }
        if !token.verify()? {
            return Err("cannot create AnonymousReview with invalid BlindReviewToken".to_string());
        }
        let mut rev = Self {
            version: 1,
            token,
            rating,
            comment_hash,
            issued_at,
            review_signature: Vec::new(),
        };
        rev.validate_fields()?;
        let digest = rev.signing_digest();
        rev.review_signature = reviewer_ephemeral_sk.sign_ecdsa_der(&digest);
        if !rev.verify()? {
            return Err("internal self-verify failed for AnonymousReview".to_string());
        }
        Ok(rev)
    }

    pub fn verify(&self) -> Result<bool, String> {
        self.validate_fields()?;
        if !self.token.verify()? {
            return Ok(false);
        }
        let digest = self.signing_digest();
        verify_ecdsa_der(
            &self.token.reviewer_ephemeral_pubkey,
            &digest,
            &self.review_signature,
        )
    }

    /// Serializes this blind-signed anonymous review with `"kind":"anonymous_review"`.
    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\"kind\":\"anonymous_review\",\"version\":{},\"issuer_pubkey\":\"{}\",",
                "\"subject_pubkey\":\"{}\",\"subject_role\":\"{}\",\"token_id\":\"{}\",",
                "\"reviewer_ephemeral_pubkey\":\"{}\",\"blind_r\":\"{}\",\"blind_s\":\"{}\",",
                "\"rating\":{},\"comment_hash\":\"{}\",\"issued_at\":{},\"review_signature\":\"{}\"}}"
            ),
            self.version,
            hex::encode(&self.token.issuer_pubkey),
            hex::encode(&self.token.subject_pubkey),
            self.token.subject_role.as_str(),
            hex::encode(&self.token.token_id),
            hex::encode(&self.token.reviewer_ephemeral_pubkey),
            hex::encode(&self.token.blind_r),
            hex::encode(&self.token.blind_s),
            self.rating,
            hex::encode(&self.comment_hash),
            self.issued_at,
            hex::encode(&self.review_signature),
        )
    }
}

/// High-level local trust classification produced by [`WotGraph::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustVerdict {
    Trusted,
    Cautious,
    Untrusted,
    Revoked,
}

impl TrustVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            TrustVerdict::Trusted => "TRUSTED",
            TrustVerdict::Cautious => "CAUTIOUS",
            TrustVerdict::Untrusted => "UNTRUSTED",
            TrustVerdict::Revoked => "REVOKED",
        }
    }
}

/// Detailed local 2-hop Web-of-Trust evaluation for a `(subject_pubkey, role)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustEvaluation {
    pub subject_pubkey: [u8; 33],
    pub role: WotRole,
    pub verdict: TrustVerdict,
    /// Normalized local trust score in `0..=100`.
    pub score: u8,
    pub is_trusted_seed: bool,
    pub revoked_by_seed: bool,
    pub hop1_vouch_count: usize,
    pub hop1_vouch_weight: u32,
    pub hop2_vouch_count: usize,
    pub hop2_vouch_weight: u32,
    pub hop1_revoke_count: usize,
    pub hop2_revoke_count: usize,
    pub total_blinded_receipts: usize,
    /// Unique blinded trade commitments signed by counterparties trusted in this local WOT graph.
    pub wot_weighted_receipts: usize,
    pub happy_wot_receipts: usize,
    pub disputed_wot_receipts: usize,
    pub verified_anon_reviews: usize,
    /// Anonymous reviews whose blind token was issued by an independent WOT-trusted issuer
    /// (`issuer != subject`), immune to untrusted Sybil spam and self-issued stuffing.
    pub wot_weighted_anon_reviews: usize,
    /// Average rating in tenths (`10..=50`) strictly over `wot_weighted_anon_reviews`, or `0` if none.
    pub anon_rating_avg_tenths: u16,
    pub card_display_name: Option<String>,
    pub card_onion_endpoint: Option<String>,
}

impl TrustEvaluation {
    pub fn to_json(&self) -> String {
        let name = match &self.card_display_name {
            Some(n) => format!("\"{}\"", escape_json(n)),
            None => "null".to_string(),
        };
        let onion = match &self.card_onion_endpoint {
            Some(o) => format!("\"{}\"", escape_json(o)),
            None => "null".to_string(),
        };
        format!(
            concat!(
                "{{\"ok\":true,\"subject_pubkey\":\"{}\",\"role\":\"{}\",",
                "\"verdict\":\"{}\",\"score\":{},\"is_trusted_seed\":{},\"revoked_by_seed\":{},",
                "\"hop1_vouch_count\":{},\"hop1_vouch_weight\":{},",
                "\"hop2_vouch_count\":{},\"hop2_vouch_weight\":{},",
                "\"hop1_revoke_count\":{},\"hop2_revoke_count\":{},",
                "\"total_blinded_receipts\":{},\"wot_weighted_receipts\":{},",
                "\"happy_wot_receipts\":{},\"disputed_wot_receipts\":{},",
                "\"verified_anon_reviews\":{},\"wot_weighted_anon_reviews\":{},",
                "\"anon_rating_avg_tenths\":{},",
                "\"display_name\":{},\"onion_endpoint\":{}}}"
            ),
            hex::encode(&self.subject_pubkey),
            self.role.as_str(),
            self.verdict.as_str(),
            self.score,
            self.is_trusted_seed,
            self.revoked_by_seed,
            self.hop1_vouch_count,
            self.hop1_vouch_weight,
            self.hop2_vouch_count,
            self.hop2_vouch_weight,
            self.hop1_revoke_count,
            self.hop2_revoke_count,
            self.total_blinded_receipts,
            self.wot_weighted_receipts,
            self.happy_wot_receipts,
            self.disputed_wot_receipts,
            self.verified_anon_reviews,
            self.wot_weighted_anon_reviews,
            self.anon_rating_avg_tenths,
            name,
            onion,
        )
    }
}

/// Sovereign local Web-of-Trust graph running inside a user's wallet or desktop shell.
///
/// Zero central reputation server: scores are computed purely from *your* chosen trusted seeds,
/// verified signed attestations, Sybil-filtered blinded trade receipts, and blind-signed reviews.
#[derive(Debug, Default, Clone)]
pub struct WotGraph {
    /// Local user's trusted root seeds (`pubkey -> weight in 1..=100`).
    trusted_seeds: HashMap<[u8; 33], u8>,
    /// Verified pseudonymous identity cards keyed by `(identity_pubkey, role)`.
    cards: HashMap<([u8; 33], WotRole), IdentityCard>,
    /// Latest verified attestation per `(issuer_pubkey, subject_pubkey, role)`.
    attestations: HashMap<([u8; 33], [u8; 33], WotRole), WotAttestation>,
    /// Verified blinded trade proofs keyed by `(subject_pubkey, subject_role, counterparty_pubkey, receipt_commitment)`
    /// so an untrusted attacker cannot front-run a trusted counterparty's commitment.
    receipts: HashMap<([u8; 33], WotRole, [u8; 33], [u8; 32]), BlindedTradeProof>,
    /// Verified anonymous reviews deduplicated by `(issuer_pubkey, token_id)`.
    reviews: HashMap<([u8; 33], [u8; 32]), AnonymousReview>,
}

impl WotGraph {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds or updates a trusted root seed (e.g. a known contact, arbiter, or community guild).
    pub fn add_trusted_seed(&mut self, pubkey: [u8; 33], weight: u8) -> Result<(), String> {
        validate_compressed_pubkey(&pubkey)?;
        if weight == 0 || weight > 100 {
            return Err("trusted seed weight must be in 1..=100".to_string());
        }
        if !self.trusted_seeds.contains_key(&pubkey) && self.trusted_seeds.len() >= MAX_WOT_SEEDS {
            return Err(format!("trusted seed cap ({}) reached", MAX_WOT_SEEDS));
        }
        self.trusted_seeds.insert(pubkey, weight);
        Ok(())
    }

    pub fn remove_trusted_seed(&mut self, pubkey: &[u8; 33]) -> bool {
        self.trusted_seeds.remove(pubkey).is_some()
    }

    pub fn trusted_seeds(&self) -> Vec<([u8; 33], u8)> {
        let mut out: Vec<_> = self.trusted_seeds.iter().map(|(&k, &w)| (k, w)).collect();
        out.sort_by_key(|(k, _)| *k);
        out
    }

    pub fn cards(&self) -> Vec<IdentityCard> {
        let mut out: Vec<_> = self.cards.values().cloned().collect();
        out.sort_by_key(|c| (c.created_at, c.identity_pubkey, c.role as u8));
        out
    }

    pub fn attestations(&self) -> Vec<WotAttestation> {
        let mut out: Vec<_> = self.attestations.values().cloned().collect();
        out.sort_by_key(|a| (a.issued_at, a.issuer_pubkey, a.subject_pubkey, a.role as u8));
        out
    }

    pub fn receipts(&self) -> Vec<BlindedTradeProof> {
        let mut out: Vec<_> = self.receipts.values().cloned().collect();
        out.sort_by_key(|p| {
            (
                p.issued_at,
                p.subject_pubkey,
                p.subject_role as u8,
                p.counterparty_pubkey,
                p.receipt_commitment,
            )
        });
        out
    }

    pub fn reviews(&self) -> Vec<AnonymousReview> {
        let mut out: Vec<_> = self.reviews.values().cloned().collect();
        out.sort_by_key(|r| (r.issued_at, r.token.issuer_pubkey, r.token.token_id));
        out
    }

    /// Returns active trusted seeds, excluding any seed revoked in any role by another trusted seed.
    fn compute_active_seeds(&self) -> HashMap<[u8; 33], u8> {
        let mut revoked_seeds: HashSet<[u8; 33]> = HashSet::new();
        for (&(issuer, subject, _role), att) in &self.attestations {
            if self.trusted_seeds.contains_key(&issuer)
                && self.trusted_seeds.contains_key(&subject)
                && matches!(att.kind, AttestationKind::Revoke { .. })
            {
                revoked_seeds.insert(subject);
            }
        }
        self.trusted_seeds
            .iter()
            .filter(|(pk, _)| !revoked_seeds.contains(*pk))
            .map(|(&pk, &w)| (pk, w))
            .collect()
    }

    /// Returns all actors currently trusted (active root seeds + non-revoked hop-1 peers in any role).
    fn compute_all_trusted_actors(&self) -> HashSet<[u8; 33]> {
        let active_seeds = self.compute_active_seeds();
        let mut revoked: HashSet<[u8; 33]> = HashSet::new();
        let mut trusted: HashSet<[u8; 33]> = active_seeds.keys().copied().collect();

        for (&(issuer, subject, _role), att) in &self.attestations {
            if !active_seeds.contains_key(&issuer) {
                continue;
            }
            match att.kind {
                AttestationKind::Revoke { .. } => {
                    revoked.insert(subject);
                }
                AttestationKind::Vouch { .. } => {
                    trusted.insert(subject);
                }
            }
        }
        for pk in revoked {
            if !active_seeds.contains_key(&pk) {
                trusted.remove(&pk);
            }
        }
        trusted
    }

    /// Verifies and ingests a signed [`IdentityCard`], requiring strictly newer `created_at` to replace.
    ///
    /// Evicts the oldest untrusted card when full so Sybil flooding cannot block trusted actors.
    pub fn ingest_card(&mut self, card: IdentityCard) -> Result<(), String> {
        if !card.verify()? {
            return Err("IdentityCard signature verification failed".to_string());
        }
        self.insert_verified_card(card)
    }

    /// Inserts an already-verified [`IdentityCard`] (caller MUST have called `card.verify()?`).
    pub fn insert_verified_card(&mut self, card: IdentityCard) -> Result<(), String> {
        let key = (card.identity_pubkey, card.role);
        if let Some(existing) = self.cards.get(&key) {
            if card.created_at <= existing.created_at {
                return Err(
                    "stale IdentityCard (created_at must be strictly newer than existing card)"
                        .to_string(),
                );
            }
            self.cards.insert(key, card);
            return Ok(());
        }

        let trusted = self.compute_all_trusted_actors();
        let actor_trusted = trusted.contains(&card.identity_pubkey);
        if !actor_trusted {
            let count = self
                .cards
                .keys()
                .filter(|(pk, _)| *pk == card.identity_pubkey)
                .count();
            if count >= MAX_UNTRUSTED_ENTRIES_PER_ACTOR {
                return Err("untrusted identity card quota exceeded for pubkey".to_string());
            }
        }
        if self.cards.len() >= MAX_WOT_CARDS {
            let victim = self
                .cards
                .iter()
                .filter(|((pk, _), _)| !trusted.contains(pk))
                .min_by_key(|(k, c)| (c.created_at, k.0, k.1 as u8))
                .map(|(k, _)| *k);
            if actor_trusted {
                if let Some(vk) = victim {
                    self.cards.remove(&vk);
                } else {
                    return Err(format!("IdentityCard cap ({}) reached", MAX_WOT_CARDS));
                }
            } else {
                return Err(format!("IdentityCard cap ({}) reached", MAX_WOT_CARDS));
            }
        }
        self.cards.insert(key, card);
        Ok(())
    }

    /// Verifies and ingests a signed [`WotAttestation`].
    ///
    /// Newer timestamps supersede older attestations from the same `(issuer, subject, role)`;
    /// on equal timestamp, `Revoke` always takes precedence over `Vouch` (fail-safe).
    /// When at capacity, untrusted attestations are evicted to guarantee trusted seeds/peers
    /// can always publish emergency revocations.
    pub fn ingest_attestation(&mut self, att: WotAttestation) -> Result<(), String> {
        if !att.verify()? {
            return Err("WotAttestation signature verification failed".to_string());
        }
        self.insert_verified_attestation(att)
    }

    /// Inserts an already-verified [`WotAttestation`] (caller MUST have called `att.verify()?`).
    pub fn insert_verified_attestation(&mut self, att: WotAttestation) -> Result<(), String> {
        let key = (att.issuer_pubkey, att.subject_pubkey, att.role);
        if let Some(existing) = self.attestations.get(&key) {
            if att.issued_at < existing.issued_at {
                return Err("stale WotAttestation (older than existing attestation)".to_string());
            }
            if att.issued_at == existing.issued_at
                && matches!(existing.kind, AttestationKind::Revoke { .. })
                && matches!(att.kind, AttestationKind::Vouch { .. })
            {
                return Err(
                    "cannot overwrite Revoke with Vouch at the same timestamp".to_string(),
                );
            }
            self.attestations.insert(key, att);
            return Ok(());
        }

        let trusted = self.compute_all_trusted_actors();
        let actor_trusted = trusted.contains(&att.issuer_pubkey);
        if !actor_trusted {
            let count = self
                .attestations
                .keys()
                .filter(|(issuer, _, _)| *issuer == att.issuer_pubkey)
                .count();
            if count >= MAX_UNTRUSTED_ENTRIES_PER_ACTOR {
                return Err("untrusted attestation quota exceeded for issuer".to_string());
            }
        }
        if self.attestations.len() >= MAX_WOT_ATTESTATIONS {
            let victim = self
                .attestations
                .iter()
                .filter(|((issuer, _, _), _)| !trusted.contains(issuer))
                .min_by_key(|(k, a)| (a.issued_at, k.0, k.1, k.2 as u8))
                .map(|(k, _)| *k);
            if actor_trusted {
                if let Some(vk) = victim {
                    self.attestations.remove(&vk);
                } else {
                    return Err(format!(
                        "WotAttestation cap ({}) reached",
                        MAX_WOT_ATTESTATIONS
                    ));
                }
            } else {
                return Err(format!(
                    "WotAttestation cap ({}) reached",
                    MAX_WOT_ATTESTATIONS
                ));
            }
        }
        self.attestations.insert(key, att);
        Ok(())
    }

    /// Verifies and ingests a counterparty-signed [`BlindedTradeProof`].
    pub fn ingest_blinded_trade(&mut self, proof: BlindedTradeProof) -> Result<(), String> {
        if !proof.verify()? {
            return Err("BlindedTradeProof signature verification failed".to_string());
        }
        self.insert_verified_blinded_trade(proof)
    }

    /// Inserts an already-verified [`BlindedTradeProof`] (caller MUST have called `proof.verify()?`).
    pub fn insert_verified_blinded_trade(
        &mut self,
        proof: BlindedTradeProof,
    ) -> Result<(), String> {
        let key = (
            proof.subject_pubkey,
            proof.subject_role,
            proof.counterparty_pubkey,
            proof.receipt_commitment,
        );
        if self.receipts.contains_key(&key) {
            return Err("duplicate BlindedTradeProof for counterparty and commitment".to_string());
        }

        let trusted = self.compute_all_trusted_actors();
        let actor_trusted = trusted.contains(&proof.counterparty_pubkey);
        if !actor_trusted {
            let count = self
                .receipts
                .keys()
                .filter(|(_, _, cp, _)| *cp == proof.counterparty_pubkey)
                .count();
            if count >= MAX_UNTRUSTED_ENTRIES_PER_ACTOR {
                return Err("untrusted blinded receipt quota exceeded for counterparty".to_string());
            }
        }
        if self.receipts.len() >= MAX_WOT_RECEIPTS {
            let victim = self
                .receipts
                .iter()
                .filter(|((_, _, cp, _), _)| !trusted.contains(cp))
                .min_by_key(|(k, p)| (p.issued_at, k.0, k.1 as u8, k.2, k.3))
                .map(|(k, _)| *k);
            if actor_trusted {
                if let Some(vk) = victim {
                    self.receipts.remove(&vk);
                } else {
                    return Err(format!(
                        "BlindedTradeProof cap ({}) reached",
                        MAX_WOT_RECEIPTS
                    ));
                }
            } else {
                return Err(format!(
                    "BlindedTradeProof cap ({}) reached",
                    MAX_WOT_RECEIPTS
                ));
            }
        }
        self.receipts.insert(key, proof);
        Ok(())
    }

    /// Verifies and ingests a blind-signed [`AnonymousReview`], deduplicating by `(issuer, token_id)`.
    pub fn ingest_anonymous_review(&mut self, review: AnonymousReview) -> Result<(), String> {
        if !review.verify()? {
            return Err("AnonymousReview verification failed".to_string());
        }
        self.insert_verified_anonymous_review(review)
    }

    /// Inserts an already-verified [`AnonymousReview`] (caller MUST have called `review.verify()?`).
    pub fn insert_verified_anonymous_review(
        &mut self,
        review: AnonymousReview,
    ) -> Result<(), String> {
        let key = (review.token.issuer_pubkey, review.token.token_id);
        if self.reviews.contains_key(&key) {
            return Err("duplicate AnonymousReview token_id for issuer".to_string());
        }

        let trusted = self.compute_all_trusted_actors();
        let actor_trusted = trusted.contains(&review.token.issuer_pubkey);
        if !actor_trusted {
            let count = self
                .reviews
                .keys()
                .filter(|(issuer, _)| *issuer == review.token.issuer_pubkey)
                .count();
            if count >= MAX_UNTRUSTED_ENTRIES_PER_ACTOR {
                return Err("untrusted anonymous review quota exceeded for issuer".to_string());
            }
        }
        if self.reviews.len() >= MAX_WOT_REVIEWS {
            let victim = self
                .reviews
                .iter()
                .filter(|((issuer, _), _)| !trusted.contains(issuer))
                .min_by_key(|(k, r)| (r.issued_at, k.0, k.1))
                .map(|(k, _)| *k);
            if actor_trusted {
                if let Some(vk) = victim {
                    self.reviews.remove(&vk);
                } else {
                    return Err(format!("AnonymousReview cap ({}) reached", MAX_WOT_REVIEWS));
                }
            } else {
                return Err(format!("AnonymousReview cap ({}) reached", MAX_WOT_REVIEWS));
            }
        }
        self.reviews.insert(key, review);
        Ok(())
    }

    /// Returns hop-1 trusted peers (`pubkey -> effective weight 1..=100`) reachable from
    /// `active_seeds` via non-revoked vouches in `target_role` or `WotRole::Arbiter`.
    ///
    /// Security invariants:
    /// - Any peer revoked by an active seed in **any** role is disqualified as a hop-1 introducer.
    /// - A single seed vouching for the same peer in multiple roles takes `max`, never sums.
    fn compute_hop1_trusted_peers(
        &self,
        active_seeds: &HashMap<[u8; 33], u8>,
        target_role: WotRole,
    ) -> HashMap<[u8; 33], u8> {
        let mut revoked_any_role: HashSet<[u8; 33]> = HashSet::new();
        let mut per_seed_best: HashMap<([u8; 33], [u8; 33]), u32> = HashMap::new();

        for (&(issuer, subject, role), att) in &self.attestations {
            let Some(&seed_w) = active_seeds.get(&issuer) else {
                continue;
            };
            if matches!(att.kind, AttestationKind::Revoke { .. }) {
                revoked_any_role.insert(subject);
                continue;
            }
            if role != target_role && role != WotRole::Arbiter {
                continue;
            }
            if let AttestationKind::Vouch { weight } = att.kind {
                let eff = (((seed_w as u32) * (weight as u32)) / 100).max(1);
                let entry = per_seed_best.entry((issuer, subject)).or_insert(0);
                if eff > *entry {
                    *entry = eff;
                }
            }
        }

        let mut acc: HashMap<[u8; 33], u32> = HashMap::new();
        for ((_seed, subject), best_eff) in per_seed_best {
            if revoked_any_role.contains(&subject) || self.trusted_seeds.contains_key(&subject) {
                continue;
            }
            let e = acc.entry(subject).or_insert(0);
            *e = (*e).saturating_add(best_eff);
        }

        acc.into_iter()
            .map(|(pk, w)| (pk, w.min(100) as u8))
            .collect()
    }

    /// Evaluates `(subject_pubkey, role)` locally using 2-hop Web-of-Trust scoring, hard seed
    /// revocation overrides, per-introducer caps, Sybil-filtered blinded trade receipts, and
    /// independent blind-signed reviews.
    pub fn evaluate(
        &self,
        subject_pubkey: [u8; 33],
        role: WotRole,
    ) -> Result<TrustEvaluation, String> {
        validate_compressed_pubkey(&subject_pubkey)?;

        let seed_weight = self.trusted_seeds.get(&subject_pubkey).copied();
        let is_trusted_seed = seed_weight.is_some();

        let active_seeds = self.compute_active_seeds();
        let hop1_peers = self.compute_hop1_trusted_peers(&active_seeds, role);

        let mut revoked_by_seed = false;
        let mut hop1_vouch_count = 0usize;
        let mut hop1_vouch_weight = 0u32;
        let mut hop1_revoke_count = 0usize;
        let mut hop2_vouch_count = 0usize;
        let mut hop2_vouch_weight = 0u32;
        let mut hop2_revoke_count = 0usize;

        // Track combined positive and negative influence per hop-1 peer so no single compromised
        // peer can unilaterally forge TRUSTED (>= 60) or slash an honest subject unboundedly.
        let mut hop1_peer_pos: HashMap<[u8; 33], u32> = HashMap::new();
        let mut hop1_peer_neg: HashMap<[u8; 33], u32> = HashMap::new();

        for (&(issuer, subject, att_role), att) in &self.attestations {
            if subject != subject_pubkey {
                continue;
            }
            // Any trusted seed revoking `subject` in `role` (or revoking another trusted seed in any role) triggers seed revocation.
            if let Some(&sw) = active_seeds.get(&issuer) {
                if att_role != role {
                    continue;
                }
                match att.kind {
                    AttestationKind::Vouch { weight } => {
                        hop1_vouch_count += 1;
                        let eff = (((sw as u32) * (weight as u32)) / 100).max(1);
                        hop1_vouch_weight = hop1_vouch_weight.saturating_add(eff);
                    }
                    AttestationKind::Revoke { .. } => {
                        revoked_by_seed = true;
                        hop1_revoke_count += 1;
                    }
                }
            } else if self.trusted_seeds.contains_key(&issuer)
                && is_trusted_seed
                && att_role == role
                && matches!(att.kind, AttestationKind::Revoke { .. })
            {
                revoked_by_seed = true;
                hop1_revoke_count += 1;
            } else if let Some(&peer_w) = hop1_peers.get(&issuer) {
                if att_role != role {
                    continue;
                }
                match att.kind {
                    AttestationKind::Vouch { weight } => {
                        hop2_vouch_count += 1;
                        let raw = (((peer_w as u32) * (weight as u32)) / 200).clamp(1, 50);
                        let e = hop1_peer_pos.entry(issuer).or_insert(0);
                        *e = (*e).saturating_add(raw).min(50);
                        hop2_vouch_weight = hop2_vouch_weight.saturating_add(raw);
                    }
                    AttestationKind::Revoke { .. } => {
                        hop2_revoke_count += 1;
                        let cap = (((peer_w as u32) * 40) / 100).clamp(1, 40);
                        let e = hop1_peer_neg.entry(issuer).or_insert(0);
                        *e = (*e).saturating_add(cap).min(cap);
                    }
                }
            }
        }

        // Blinded trade receipts: deduplicate by `receipt_commitment` during evaluation so one
        // trade is counted at most once, preferring trusted counterparties over untrusted ones.
        let mut all_commitments: HashSet<[u8; 32]> = HashSet::new();
        // commitment -> (tier: 2=active_seed, 1=hop1_peer; counterparty_pk; outcome)
        let mut best_trusted_by_comm: HashMap<[u8; 32], (u8, [u8; 33], ReceiptOutcome)> =
            HashMap::new();
        for (&(subj, subj_role, cp, comm), proof) in &self.receipts {
            if subj != subject_pubkey || subj_role != role {
                continue;
            }
            all_commitments.insert(comm);
            let tier = if active_seeds.contains_key(&cp) {
                2u8
            } else if hop1_peers.contains_key(&cp) {
                1u8
            } else {
                0u8
            };
            if tier > 0 {
                let replace = match best_trusted_by_comm.get(&comm) {
                    None => true,
                    Some(&(prev_tier, prev_cp, _)) => {
                        tier > prev_tier || (tier == prev_tier && cp < prev_cp)
                    }
                };
                if replace {
                    best_trusted_by_comm.insert(comm, (tier, cp, proof.outcome));
                }
            }
        }

        let total_blinded_receipts = all_commitments.len();
        let wot_weighted_receipts = best_trusted_by_comm.len();
        let mut happy_wot_receipts = 0usize;
        let mut disputed_wot_receipts = 0usize;
        let mut seed_receipt_bonus = 0u32;
        let mut seed_dispute_penalty: HashMap<[u8; 33], u32> = HashMap::new();
        let mut peer_receipt_bonus: HashMap<[u8; 33], u32> = HashMap::new();

        for (tier, cp, outcome) in best_trusted_by_comm.into_values() {
            match outcome {
                ReceiptOutcome::HappyPath => {
                    happy_wot_receipts += 1;
                    if tier == 2 {
                        seed_receipt_bonus = seed_receipt_bonus.saturating_add(5).min(25);
                    } else {
                        // Each hop-1 peer's receipts add at most +10 AND combined with their
                        // vouch stay capped at <= 50 (prevents single-peer TRUSTED forgery).
                        let pb = peer_receipt_bonus.entry(cp).or_insert(0);
                        if *pb < 10 {
                            let add = (10 - *pb).min(5);
                            *pb += add;
                            let total_p = hop1_peer_pos.entry(cp).or_insert(0);
                            *total_p = (*total_p).saturating_add(add).min(50);
                        }
                    }
                }
                ReceiptOutcome::DisputeBuyer | ReceiptOutcome::TimeoutRefund => {
                    disputed_wot_receipts += 1;
                    if tier == 2 {
                        let pen = seed_dispute_penalty.entry(cp).or_insert(0);
                        *pen = (*pen).saturating_add(15).min(30);
                    } else {
                        let peer_w = hop1_peers.get(&cp).copied().unwrap_or(0) as u32;
                        let cap = ((peer_w * 40) / 100).clamp(1, 40);
                        let pen = (((peer_w * 15) / 100).max(1)).min(15);
                        let e = hop1_peer_neg.entry(cp).or_insert(0);
                        *e = (*e).saturating_add(pen).min(cap);
                    }
                }
                ReceiptOutcome::DisputeSeller | ReceiptOutcome::DisputeSplit => {
                    disputed_wot_receipts += 1;
                }
            }
        }

        // Anonymous blind-signed reviews:
        // - `anon_rating_avg_tenths` and `wot_weighted_anon_reviews` count ONLY independent,
        //   WOT-trusted issuers (`issuer != subject`), immune to Sybil spam & self-stuffing.
        // - Self-issued tokens (`issuer == subject`) may ONLY apply bounded negative penalty
        //   for ratings <= 2 (preserving direct buyer-seller anti-retaliation).
        let mut verified_anon_reviews = 0usize;
        let mut wot_weighted_anon_reviews = 0usize;
        let mut trusted_rating_sum = 0u64;
        let mut seed_review_penalty: HashMap<[u8; 33], u32> = HashMap::new();
        let mut self_review_penalty = 0u32;

        for rev in self.reviews.values() {
            if rev.token.subject_pubkey != subject_pubkey || rev.token.subject_role != role {
                continue;
            }
            verified_anon_reviews += 1;
            let issuer = rev.token.issuer_pubkey;
            if issuer == subject_pubkey {
                if rev.rating <= 2 {
                    self_review_penalty = self_review_penalty.saturating_add(15).min(30);
                }
            } else if active_seeds.contains_key(&issuer) {
                wot_weighted_anon_reviews += 1;
                trusted_rating_sum += rev.rating as u64;
                if rev.rating <= 2 {
                    let e = seed_review_penalty.entry(issuer).or_insert(0);
                    *e = (*e).saturating_add(15).min(30);
                }
            } else if let Some(&peer_w) = hop1_peers.get(&issuer) {
                wot_weighted_anon_reviews += 1;
                trusted_rating_sum += rev.rating as u64;
                if rev.rating <= 2 {
                    let cap = (((peer_w as u32) * 40) / 100).clamp(1, 40);
                    let pen = (((peer_w as u32) * 15) / 100).clamp(1, 15);
                    let e = hop1_peer_neg.entry(issuer).or_insert(0);
                    *e = (*e).saturating_add(pen).min(cap);
                }
            }
        }

        let anon_rating_avg_tenths = if wot_weighted_anon_reviews > 0 {
            ((trusted_rating_sum * 10) / (wot_weighted_anon_reviews as u64)) as u16
        } else {
            0
        };

        let (score, verdict) = if revoked_by_seed {
            (0u8, TrustVerdict::Revoked)
        } else {
            let mut s: i32 = 0;
            if let Some(sw) = seed_weight {
                s += sw as i32;
            }
            s += hop1_vouch_weight.min(100) as i32;
            // Sum per-peer capped hop-2 contributions (each peer <= 50; combined hop-2 capped at 60).
            let hop2_combined_pos: u32 = hop1_peer_pos
                .values()
                .copied()
                .fold(0u32, u32::saturating_add)
                .min(60);
            s += hop2_combined_pos as i32;
            s += seed_receipt_bonus as i32;

            let total_seed_dispute_pen: u32 = seed_dispute_penalty
                .values()
                .copied()
                .fold(0u32, u32::saturating_add);
            let total_seed_rev_pen: u32 = seed_review_penalty
                .values()
                .copied()
                .fold(0u32, u32::saturating_add);
            let total_peer_neg: u32 = hop1_peer_neg
                .values()
                .copied()
                .fold(0u32, u32::saturating_add);

            s -= total_seed_dispute_pen as i32;
            s -= total_seed_rev_pen as i32;
            s -= self_review_penalty as i32;
            // Hop-2 peers cannot unilaterally revoke the user's own trusted_seed.
            if is_trusted_seed {
                s -= total_peer_neg.min(50) as i32;
            } else {
                s -= total_peer_neg as i32;
            }

            let clamped = s.clamp(0, 100) as u8;
            let v = if !is_trusted_seed && hop2_revoke_count > 0 && clamped < 20 {
                TrustVerdict::Revoked
            } else if clamped >= 60 {
                TrustVerdict::Trusted
            } else if clamped >= 20 {
                TrustVerdict::Cautious
            } else {
                TrustVerdict::Untrusted
            };
            (clamped, v)
        };

        let card = self.cards.get(&(subject_pubkey, role));
        Ok(TrustEvaluation {
            subject_pubkey,
            role,
            verdict,
            score,
            is_trusted_seed,
            revoked_by_seed,
            hop1_vouch_count,
            hop1_vouch_weight,
            hop2_vouch_count,
            hop2_vouch_weight,
            hop1_revoke_count,
            hop2_revoke_count,
            total_blinded_receipts,
            wot_weighted_receipts,
            happy_wot_receipts,
            disputed_wot_receipts,
            verified_anon_reviews,
            wot_weighted_anon_reviews,
            anon_rating_avg_tenths,
            card_display_name: card.map(|c| c.display_name.clone()),
            card_onion_endpoint: card.and_then(|c| c.onion_endpoint.clone()),
        })
    }

    /// Lightweight O(1) JSON status counts for mutation endpoints (`seed`, `ingest`).
    pub fn counts_json(&self) -> String {
        format!(
            concat!(
                "{{\"ok\":true,",
                "\"trusted_seed_count\":{},",
                "\"identity_card_count\":{},",
                "\"attestation_count\":{},",
                "\"blinded_receipt_count\":{},",
                "\"anonymous_review_count\":{}}}"
            ),
            self.trusted_seeds.len(),
            self.cards.len(),
            self.attestations.len(),
            self.receipts.len(),
            self.reviews.len(),
        )
    }

    pub fn summary_json(&self) -> String {
        let seeds: Vec<String> = self
            .trusted_seeds()
            .into_iter()
            .map(|(pk, w)| format!("{{\"pubkey\":\"{}\",\"weight\":{}}}", hex::encode(&pk), w))
            .collect();
        let mut cards_vec: Vec<&IdentityCard> = self.cards.values().collect();
        // Show newest cards first, capped at MAX_SUMMARY_CARDS to bound HTTP response size.
        cards_vec.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.identity_pubkey.cmp(&b.identity_pubkey))
                .then_with(|| (a.role as u8).cmp(&(b.role as u8)))
        });
        let total_cards = cards_vec.len();
        let cards_json: Vec<String> = cards_vec
            .into_iter()
            .take(MAX_SUMMARY_CARDS)
            .map(IdentityCard::to_json)
            .collect();
        format!(
            concat!(
                "{{\"ok\":true,",
                "\"trusted_seeds\":[{}],",
                "\"identity_cards\":[{}],",
                "\"identity_card_count\":{},",
                "\"attestation_count\":{},",
                "\"blinded_receipt_count\":{},",
                "\"anonymous_review_count\":{}}}"
            ),
            seeds.join(","),
            cards_json.join(","),
            total_cards,
            self.attestations.len(),
            self.receipts.len(),
            self.reviews.len(),
        )
    }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::privacy::private_receipt_commitment;
    use mastercoin_wire::address::Network;

    fn sk(seed: u8) -> SecretKey {
        let mut b = [0u8; 32];
        b[31] = seed;
        SecretKey::from_bytes(b, Network::Regtest).unwrap()
    }

    fn sk_u32(seed: u32) -> SecretKey {
        let mut b = [0u8; 32];
        b[28..32].copy_from_slice(&seed.to_be_bytes());
        SecretKey::from_bytes(b, Network::Regtest).unwrap()
    }

    fn make_anon_review(
        issuer_sk: &SecretKey,
        subject_pk: [u8; 33],
        role: WotRole,
        nonce_seed: u32,
        reviewer_seed: u32,
        token_label: &[u8],
        rating: u8,
        issued_at: u64,
    ) -> AnonymousReview {
        let nonce_sk = sk_u32(nonce_seed);
        let issuer_r = nonce_sk.compressed_pubkey();
        let reviewer_eph = sk_u32(reviewer_seed);
        let token_id = sha256(token_label);
        let mut alpha = [0u8; 32];
        alpha[31] = 61;
        let mut beta = [0u8; 32];
        beta[31] = 73;

        let (r_prime, blinded_c) = BlindReviewToken::prepare_blind_request(
            &issuer_sk.compressed_pubkey(),
            &subject_pk,
            role,
            &token_id,
            &reviewer_eph.compressed_pubkey(),
            &issuer_r,
            &alpha,
            &beta,
        )
        .unwrap();
        let blind_s =
            BlindReviewToken::issue_blind_signature(issuer_sk, nonce_sk, &blinded_c).unwrap();
        let tok = BlindReviewToken::finalize_unblinded(
            issuer_sk.compressed_pubkey(),
            subject_pk,
            role,
            token_id,
            reviewer_eph.compressed_pubkey(),
            r_prime,
            &blind_s,
            &alpha,
        )
        .unwrap();
        AnonymousReview::create_signed(&reviewer_eph, tok, rating, sha256(token_label), issued_at)
            .unwrap()
    }

    #[test]
    fn identity_card_validates_onion_and_rejects_tampering() {
        let seller = sk(10);
        let sh_hash = sha256(b"seller-shielded-pq-address");
        let card = IdentityCard::create_signed(
            &seller,
            WotRole::Seller,
            "Sovereign Hardware Shop".to_string(),
            Some("sovereignshop123456.onion:8080".to_string()),
            Some(sh_hash),
            0,
            None,
            1_750_000_000,
        )
        .unwrap();
        assert!(card.verify().unwrap());

        // Tampered display_name fails verification
        let mut tampered = card.clone();
        tampered.display_name = "Impostor Shop".to_string();
        assert!(!tampered.verify().unwrap());

        // Non-.onion, +port, and leading/trailing hyphen endpoints rejected
        for bad_ep in [
            "clearnet.example.com:80",
            "shop123.onion:+80",
            "-.onion",
            "-bad.onion:80",
            "bad-.onion:80",
            "shop123.onion:0",
        ] {
            assert!(
                IdentityCard::create_signed(
                    &seller,
                    WotRole::Seller,
                    "Bad".to_string(),
                    Some(bad_ep.to_string()),
                    None,
                    0,
                    None,
                    1_750_000_000,
                )
                .is_err(),
                "should reject onion endpoint: {bad_ep}"
            );
        }

        // Equal-timestamp overwrite rejected in WotGraph
        let mut g = WotGraph::new();
        g.ingest_card(card.clone()).unwrap();
        assert!(g.ingest_card(card).is_err());
    }

    #[test]
    fn wot_two_hop_scoring_role_isolation_sybil_resistance_and_revocation() {
        let my_seed = sk(1);
        let arbiter = sk(2);
        let seller = sk(3);
        let sybil_attacker = sk(4);
        let sybil_sock1 = sk(5);
        let sybil_sock2 = sk(6);

        let mut g = WotGraph::new();
        g.add_trusted_seed(my_seed.compressed_pubkey(), 100).unwrap();

        let seller_card = IdentityCard::create_signed(
            &seller,
            WotRole::Seller,
            "Private Goods".to_string(),
            Some("privategoods999.onion".to_string()),
            None,
            0,
            None,
            1_000,
        )
        .unwrap();
        g.ingest_card(seller_card).unwrap();

        // 1. Seed vouches for Arbiter (hop-1)
        let v_arb = WotAttestation::create_signed(
            &my_seed,
            arbiter.compressed_pubkey(),
            WotRole::Arbiter,
            AttestationKind::Vouch { weight: 90 },
            1_000,
            [0u8; 32],
        )
        .unwrap();
        g.ingest_attestation(v_arb).unwrap();

        let arb_eval = g.evaluate(arbiter.compressed_pubkey(), WotRole::Arbiter).unwrap();
        assert_eq!(arb_eval.verdict, TrustVerdict::Trusted);
        assert_eq!(arb_eval.score, 90);

        // Role isolation: vouching Alice as Arbiter does NOT make her a trusted Seller!
        let arb_as_seller = g.evaluate(arbiter.compressed_pubkey(), WotRole::Seller).unwrap();
        assert_eq!(arb_as_seller.verdict, TrustVerdict::Untrusted);
        assert_eq!(arb_as_seller.score, 0);

        // 2. Trusted Arbiter vouches for Private Seller (hop-2, attenuated 50% -> 45)
        let v_seller = WotAttestation::create_signed(
            &arbiter,
            seller.compressed_pubkey(),
            WotRole::Seller,
            AttestationKind::Vouch { weight: 100 },
            1_010,
            [0u8; 32],
        )
        .unwrap();
        g.ingest_attestation(v_seller).unwrap();

        // Add 3 blinded happy-path receipts from our trusted seed -> boosts score into TRUSTED
        for i in 1u8..=3 {
            let comm = private_receipt_commitment(
                &[i; 32],
                1,
                100_000_000,
                ReceiptOutcome::HappyPath,
                &[i + 10; 32],
            )
            .unwrap();
            let proof = BlindedTradeProof::create_signed(
                &my_seed,
                seller.compressed_pubkey(),
                WotRole::Seller,
                comm,
                2,
                ReceiptOutcome::HappyPath,
                1_020 + i as u64,
            )
            .unwrap();
            g.ingest_blinded_trade(proof).unwrap();
        }
        let s_eval = g.evaluate(seller.compressed_pubkey(), WotRole::Seller).unwrap();
        assert_eq!(s_eval.hop2_vouch_count, 1);
        assert_eq!(s_eval.wot_weighted_receipts, 3);
        assert_eq!(s_eval.happy_wot_receipts, 3);
        assert_eq!(s_eval.score, 60); // 45 (hop2) + 15 (3*5 seed receipts)
        assert_eq!(s_eval.verdict, TrustVerdict::Trusted);
        assert_eq!(s_eval.card_display_name.as_deref(), Some("Private Goods"));

        // 3. Sybil farming check: unknown attacker self-farms receipts + vouches -> score MUST stay 0!
        let sybil_vouch = WotAttestation::create_signed(
            &sybil_sock1,
            sybil_attacker.compressed_pubkey(),
            WotRole::Seller,
            AttestationKind::Vouch { weight: 100 },
            1_000,
            [0u8; 32],
        )
        .unwrap();
        g.ingest_attestation(sybil_vouch).unwrap();
        let sybil_comm = private_receipt_commitment(
            &[0xaa; 32],
            1,
            500_000_000,
            ReceiptOutcome::HappyPath,
            &[0xbb; 32],
        )
        .unwrap();
        let sybil_receipt = BlindedTradeProof::create_signed(
            &sybil_sock2,
            sybil_attacker.compressed_pubkey(),
            WotRole::Seller,
            sybil_comm,
            4,
            ReceiptOutcome::HappyPath,
            1_001,
        )
        .unwrap();
        g.ingest_blinded_trade(sybil_receipt).unwrap();

        let sybil_eval = g
            .evaluate(sybil_attacker.compressed_pubkey(), WotRole::Seller)
            .unwrap();
        assert_eq!(sybil_eval.total_blinded_receipts, 1);
        assert_eq!(sybil_eval.wot_weighted_receipts, 0);
        assert_eq!(sybil_eval.score, 0);
        assert_eq!(sybil_eval.verdict, TrustVerdict::Untrusted);

        // 4. Hard revocation override: seed revokes Seller -> score drops immediately to 0 (REVOKED)!
        let rev = WotAttestation::create_signed(
            &my_seed,
            seller.compressed_pubkey(),
            WotRole::Seller,
            AttestationKind::Revoke {
                reason_hash: sha256(b"non-delivery-dispute-lost"),
            },
            1_050,
            [0u8; 32],
        )
        .unwrap();
        g.ingest_attestation(rev).unwrap();
        let revoked_eval = g.evaluate(seller.compressed_pubkey(), WotRole::Seller).unwrap();
        assert!(revoked_eval.revoked_by_seed);
        assert_eq!(revoked_eval.score, 0);
        assert_eq!(revoked_eval.verdict, TrustVerdict::Revoked);

        // Self-vouch MUST be rejected
        assert!(WotAttestation::create_signed(
            &seller,
            seller.compressed_pubkey(),
            WotRole::Seller,
            AttestationKind::Vouch { weight: 100 },
            2_000,
            [0u8; 32],
        )
        .is_err());
    }

    #[test]
    fn blind_signed_anonymous_review_anti_retaliation_and_sybil_stuffing_blocked() {
        let arbiter = sk(20);
        let seller = sk(21);
        let sybil = sk(22);

        let rev_arb = make_anon_review(
            &arbiter,
            seller.compressed_pubkey(),
            WotRole::Seller,
            100,
            200,
            b"honest-arbiter-review-1",
            2,
            1_750_000_500,
        );
        assert!(rev_arb.verify().unwrap());

        let mut tampered_rating = rev_arb.clone();
        tampered_rating.rating = 5;
        assert!(!tampered_rating.verify().unwrap());

        let mut g = WotGraph::new();
        g.add_trusted_seed(arbiter.compressed_pubkey(), 100).unwrap();
        g.ingest_anonymous_review(rev_arb.clone()).unwrap();
        // Duplicate token_id rejected
        assert!(g.ingest_anonymous_review(rev_arb).is_err());

        // B1 Attack A: Untrusted Sybil tries to stuff 5-star reviews -> MUST NOT affect avg or weighted count
        let rev_sybil = make_anon_review(
            &sybil,
            seller.compressed_pubkey(),
            WotRole::Seller,
            101,
            201,
            b"sybil-5-star",
            5,
            1_750_000_501,
        );
        g.ingest_anonymous_review(rev_sybil).unwrap();

        // B1 Attack B: Seller self-issues 5-star review -> MUST NOT inflate avg or weighted count
        let rev_self_5 = make_anon_review(
            &seller,
            seller.compressed_pubkey(),
            WotRole::Seller,
            102,
            202,
            b"self-5-star-stuffing",
            5,
            1_750_000_502,
        );
        g.ingest_anonymous_review(rev_self_5).unwrap();

        let eval = g.evaluate(seller.compressed_pubkey(), WotRole::Seller).unwrap();
        assert_eq!(eval.verified_anon_reviews, 3);
        assert_eq!(eval.wot_weighted_anon_reviews, 1); // ONLY the independent trusted arbiter!
        assert_eq!(eval.anon_rating_avg_tenths, 20); // Strictly 2.0 / 5.0!
    }

    #[test]
    fn single_compromised_hop1_peer_cannot_forge_trusted_or_revoke_seed() {
        let seed = sk(30);
        let compromised_peer = sk(31);
        let attacker = sk(32);

        let mut g = WotGraph::new();
        g.add_trusted_seed(seed.compressed_pubkey(), 100).unwrap();

        // Seed vouches for peer (weight 100)
        g.ingest_attestation(
            WotAttestation::create_signed(
                &seed,
                compromised_peer.compressed_pubkey(),
                WotRole::Arbiter,
                AttestationKind::Vouch { weight: 100 },
                1_000,
                [0u8; 32],
            )
            .unwrap(),
        )
        .unwrap();

        // B2 Attack A: Compromised hop-1 peer vouches 100 + submits 5 happy receipts for attacker
        g.ingest_attestation(
            WotAttestation::create_signed(
                &compromised_peer,
                attacker.compressed_pubkey(),
                WotRole::Seller,
                AttestationKind::Vouch { weight: 100 },
                1_010,
                [0u8; 32],
            )
            .unwrap(),
        )
        .unwrap();
        for i in 1u8..=5 {
            let comm = private_receipt_commitment(
                &[i; 32],
                1,
                100_000_000,
                ReceiptOutcome::HappyPath,
                &[i + 40; 32],
            )
            .unwrap();
            g.ingest_blinded_trade(
                BlindedTradeProof::create_signed(
                    &compromised_peer,
                    attacker.compressed_pubkey(),
                    WotRole::Seller,
                    comm,
                    2,
                    ReceiptOutcome::HappyPath,
                    1_020 + i as u64,
                )
                .unwrap(),
            )
            .unwrap();
        }
        let att_eval = g.evaluate(attacker.compressed_pubkey(), WotRole::Seller).unwrap();
        assert!(att_eval.score <= 50, "single hop-1 peer exceeded 50: {}", att_eval.score);
        assert_ne!(att_eval.verdict, TrustVerdict::Trusted);

        // B2 Attack B: Compromised hop-1 peer tries to revoke + 1-star-spam the user's own trusted_seed
        g.ingest_attestation(
            WotAttestation::create_signed(
                &compromised_peer,
                seed.compressed_pubkey(),
                WotRole::Seller,
                AttestationKind::Revoke {
                    reason_hash: sha256(b"grief"),
                },
                1_050,
                [0u8; 32],
            )
            .unwrap(),
        )
        .unwrap();
        for i in 0u32..5 {
            let rev = make_anon_review(
                &compromised_peer,
                seed.compressed_pubkey(),
                WotRole::Seller,
                300 + i,
                400 + i,
                format!("grief-token-{i}").as_bytes(),
                1,
                1_060 + i as u64,
            );
            g.ingest_anonymous_review(rev).unwrap();
        }
        let seed_eval = g.evaluate(seed.compressed_pubkey(), WotRole::Seller).unwrap();
        assert_ne!(seed_eval.verdict, TrustVerdict::Revoked);
        assert!(seed_eval.score >= 50, "seed score slashed too far: {}", seed_eval.score);
    }

    #[test]
    fn frontrun_blinded_receipt_and_cross_role_seed_revocation_are_handled_safely() {
        let seed = sk(40);
        let peer = sk(41);
        let seller = sk(42);
        let attacker = sk(43);

        let mut g = WotGraph::new();
        g.add_trusted_seed(seed.compressed_pubkey(), 100).unwrap();

        // M2: Untrusted attacker front-runs a receipt_commitment before trusted seed submits it
        let comm = private_receipt_commitment(
            &[0x77; 32],
            1,
            100_000_000,
            ReceiptOutcome::HappyPath,
            &[0x88; 32],
        )
        .unwrap();
        g.ingest_blinded_trade(
            BlindedTradeProof::create_signed(
                &attacker,
                seller.compressed_pubkey(),
                WotRole::Seller,
                comm,
                2,
                ReceiptOutcome::HappyPath,
                1_000,
            )
            .unwrap(),
        )
        .unwrap();
        // Genuine trusted proof for same commitment MUST still be accepted and counted!
        g.ingest_blinded_trade(
            BlindedTradeProof::create_signed(
                &seed,
                seller.compressed_pubkey(),
                WotRole::Seller,
                comm,
                2,
                ReceiptOutcome::HappyPath,
                1_001,
            )
            .unwrap(),
        )
        .unwrap();
        let ev = g.evaluate(seller.compressed_pubkey(), WotRole::Seller).unwrap();
        assert_eq!(ev.total_blinded_receipts, 1);
        assert_eq!(ev.wot_weighted_receipts, 1);

        // M1: Seed vouches for peer as Arbiter (60) + Seller (60) -> max 60 (not 120!)
        g.ingest_attestation(
            WotAttestation::create_signed(
                &seed,
                peer.compressed_pubkey(),
                WotRole::Arbiter,
                AttestationKind::Vouch { weight: 60 },
                1_000,
                [0u8; 32],
            )
            .unwrap(),
        )
        .unwrap();
        g.ingest_attestation(
            WotAttestation::create_signed(
                &seed,
                peer.compressed_pubkey(),
                WotRole::Seller,
                AttestationKind::Vouch { weight: 60 },
                1_000,
                [0u8; 32],
            )
            .unwrap(),
        )
        .unwrap();
        let active_seeds = g.compute_active_seeds();
        let peers = g.compute_hop1_trusted_peers(&active_seeds, WotRole::Seller);
        assert_eq!(peers.get(&peer.compressed_pubkey()), Some(&60));

        // Seed revokes peer in Seller role -> peer is disqualified as hop-1 introducer in ALL roles
        g.ingest_attestation(
            WotAttestation::create_signed(
                &seed,
                peer.compressed_pubkey(),
                WotRole::Seller,
                AttestationKind::Revoke {
                    reason_hash: sha256(b"compromised-key"),
                },
                1_050,
                [0u8; 32],
            )
            .unwrap(),
        )
        .unwrap();
        let peers_after = g.compute_hop1_trusted_peers(&active_seeds, WotRole::Arbiter);
        assert!(!peers_after.contains_key(&peer.compressed_pubkey()));
    }
}
