//! Post-Algebraic (`WOTS+-SHA256` / `HashMerkle`) Web-of-Trust Overlay & Cryptographic Bond Delegation.
//!
//! Normative specifications:
//! - `doc/mastercoin/HASH-ONLY-CRYPTO-RESILIENCE.md` (§3.2, §3.4)
//! - `doc/mastercoin/MASTERCOIN-SPEC.md` (§2.5 — cryptographic `bond_address` attribution & `∑ share_i ≤ 100%`)
//! - `doc/mastercoin/COMMERCE-PRIMITIVES.md` (§1.5 — anti-whale-spoofing & anti-double-counting)
//!
//! Design invariants:
//! - **Zero external dependencies (`std`-only)** and **zero breaking changes** to v1 `IdentityCard`
//!   or `WotAttestation` wire structs.
//! - **Shor-resistant rotation lock:** Once an operator binds `(identity_pubkey, role)` to a 32-byte
//!   pure-SHA256 `HashMerkle` root (`PqIdentityBinding`), rotating to a new `pq_root` requires a
//!   `HashMerkleSignature` from the *previous* `pq_root`. Even an adversary who solves `secp256k1`
//!   discrete logs cannot hijack or replace an operator's `pq_root`.
//! - **Tier-3 `HashOnlyEmergency` survival mode:** Vouches, revocations (`PqWotAttestation`), and
//!   L1-`MCQR`-anchored bond delegations (`BondDelegationProof`) can be verified **100% using
//!   `SHA-256`** with zero elliptic-curve, RSA, or lattice assumptions.
//! - **Fail-closed bond attribution (`BondCapacityLedger`):** Self-asserted `bond_address` strings
//!   receive **0 willets** of bond credit unless backed by a verified `BondDelegationProof` from a
//!   public key cryptographically controlling `bond_address` (and optional L1 `MCQR` `pq_root`),
//!   with total active allocations per `bond_address` strictly capped at `∑ share_bps ≤ 10,000` (`100%`).

use std::collections::{HashMap, HashSet};

use mastercoin_tx::crypto::{
    expand_sec1_pubkey_derivations, validate_compressed_pubkey, verify_ecdsa_der, SecretKey,
};
use mastercoin_wire::hash::{hash160, sha256};
use mastercoin_wire::hex;
use mastercoin_wire::pq_hash::{
    ct_eq_32, verify_hash_merkle_signature, HashMerkleKeypair, HashMerkleSignature, McqrScheme,
};
use mastercoin_wire::script::{
    p2pkh_script_pubkey, p2sh_p2wpkh_redeem_script, p2sh_script_pubkey, p2wpkh_script_pubkey,
};
use mastercoin_wire::single_use::{SingleUseStore, WotsLeafKey};
use mastercoin_wire::{Address, AddressKind, Network};

use crate::wot::{AttestationKind, WotRole, MAX_BOND_ADDRESS_BYTES};

const PQ_IDENTITY_BIND_DOMAIN: &[u8] = b"Mastercoin/WotPqIdentityBind/v1\0";
const PQ_ATTESTATION_DOMAIN: &[u8] = b"Mastercoin/WotPqAttestation/v1\0";
const BOND_DELEGATION_DOMAIN: &[u8] = b"Mastercoin/WotBondDelegation/v1\0";
const BOND_REVOCATION_DOMAIN: &[u8] = b"Mastercoin/WotBondRevocation/v1\0";

/// Maximum `PqIdentityBinding` entries stored in [`PqWotOverlay`].
pub const MAX_PQ_IDENTITY_BINDINGS: usize = 4_096;
/// Maximum `PqWotAttestation` entries stored in [`PqWotOverlay`].
pub const MAX_PQ_ATTESTATIONS: usize = 16_384;
/// Maximum active `BondDelegationProof` entries stored in [`BondCapacityLedger`].
pub const MAX_BOND_DELEGATIONS: usize = 4_096;
/// Maximum revocation tombstones stored in [`BondCapacityLedger`].
pub const MAX_BOND_REVOCATIONS: usize = 16_384;
/// Maximum distinct `(operator_pubkey, role)` delegations permitted from a single `bond_address`.
pub const MAX_DELEGATIONS_PER_BOND_ADDR: usize = 32;
/// Maximum consumed one-time WOTS+ `(pq_root, leaf_index)` pairs tracked per overlay or ledger.
pub const MAX_TRACKED_WOTS_LEAVES: usize = 65_536;
/// 100.00% bond capacity in basis points.
pub const FULL_BOND_SHARE_BPS: u16 = 10_000;

/// Verification policy for post-algebraic WoT and bond delegation artifacts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostAlgebraicMode {
    /// Normal operation: requires BOTH valid `secp256k1` ECDSA signature AND valid pure-SHA256
    /// `HashMerkleSignature` (`WOTS+-SHA256`).
    HybridDual,
    /// Emergency Tier-2/Tier-3 post-ECC/post-lattice mode: ignores ECDSA completely and verifies
    /// **100% via `SHA-256`** against pre-registered `PqIdentityBinding` or L1 `MCQR` roots.
    HashOnlyEmergency,
}

fn canonical_network_tag(tag: &str) -> Result<(&'static str, Network), String> {
    let trimmed = tag.trim();
    if trimmed.is_empty() || trimmed.len() > 32 {
        return Err("network tag length must be in 1..=32".to_string());
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "mainnet" | "main" => Ok(("mainnet", Network::Mainnet)),
        "testnet" | "test" => Ok(("testnet", Network::Testnet)),
        "signet" => Ok(("signet", Network::Testnet)),
        "regtest" => Ok(("regtest", Network::Regtest)),
        other => Err(format!(
            "unsupported network '{}' (expected mainnet, testnet, signet, or regtest)",
            other
        )),
    }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Verify that `compressed_pubkey` cryptographically controls `bond_address` on `network_tag`
/// via standard hashed-at-rest single-key Bitcoin/Mastercoin templates (`P2PKH` compressed or
/// uncompressed, `P2WPKH`, or `P2SH-P2WPKH`), returning the canonical encoded address string
/// (normalizing BIP-173 Bech32 to lowercase while preserving Base58Check identically).
///
/// Taproot (`P2TR`) addresses are intentionally rejected for long-lived operator bonds because
/// `P2TR` exposes a raw `secp256k1` public key on-chain at rest (`HASH-ONLY-CRYPTO-RESILIENCE.md` §3.1).
pub fn verify_pubkey_controls_bond_address(
    compressed_pubkey: &[u8; 33],
    network_tag: &str,
    bond_address: &str,
) -> Result<String, String> {
    let (canonical_net, expected_net) = canonical_network_tag(network_tag)?;
    let trimmed = bond_address.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_BOND_ADDRESS_BYTES {
        return Err(format!(
            "bond_address length must be in 1..={}",
            MAX_BOND_ADDRESS_BYTES
        ));
    }
    let parsed = Address::parse(trimmed)
        .map_err(|e| format!("invalid bond_address '{}': {}", trimmed, e))?;
    // Bech32/Bech32m HRPs distinguish testnet (`tb`) vs regtest (`bcrt`), whereas Base58 P2PKH/P2SH
    // share version bytes (0x6f / 0xc4) across testnet, signet, and regtest (`Address::parse` yields Testnet).
    let is_witness = matches!(
        parsed.kind,
        AddressKind::P2wpkh(_) | AddressKind::P2wsh(_) | AddressKind::P2tr(_)
    );
    let net_ok = if is_witness {
        parsed.network == expected_net
    } else {
        (parsed.network == Network::Mainnet) == (expected_net == Network::Mainnet)
    };
    if !net_ok {
        return Err(format!(
            "bond_address network {:?} does not match expected network '{}'",
            parsed.network, canonical_net
        ));
    }
    let (pk33, pk65, _) = expand_sec1_pubkey_derivations(compressed_pubkey)?;
    let pkh_comp = hash160(&pk33);
    let pkh_uncomp = hash160(&pk65);
    let redeem = p2sh_p2wpkh_redeem_script(&pkh_comp);

    let target_spk = parsed.script_pubkey();
    let matches_key = target_spk == p2pkh_script_pubkey(&pkh_comp)
        || target_spk == p2pkh_script_pubkey(&pkh_uncomp)
        || target_spk == p2wpkh_script_pubkey(&pkh_comp)
        || target_spk == p2sh_script_pubkey(&hash160(&redeem));

    if !matches_key {
        return Err(
            "bond_pubkey does not control bond_address (requires P2PKH, P2WPKH, or P2SH-P2WPKH derived from bond_pubkey; P2TR raw-key-at-rest bonds are rejected)"
                .to_string(),
        );
    }
    Ok(parsed.encode())
}

fn compute_pq_identity_bind_digest(
    version: u8,
    identity_pubkey: &[u8; 33],
    role: WotRole,
    scheme: McqrScheme,
    pq_root: &[u8; 32],
    previous_pq_root: Option<&[u8; 32]>,
    bound_at: u64,
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(144);
    buf.extend_from_slice(PQ_IDENTITY_BIND_DOMAIN);
    buf.push(version);
    buf.extend_from_slice(identity_pubkey);
    buf.push(role as u8);
    buf.push(scheme as u8);
    buf.extend_from_slice(pq_root);
    match previous_pq_root {
        None => buf.push(0x00),
        Some(prev) => {
            buf.push(0x01);
            buf.extend_from_slice(prev);
        }
    }
    buf.extend_from_slice(&bound_at.to_be_bytes());
    sha256(&buf)
}

/// Dual-signed post-algebraic binding linking a WoT `(identity_pubkey, role)` to a 32-byte
/// pure-SHA256 `HashMerkleKeypair` root (`WOTS+-SHA256`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqIdentityBinding {
    pub version: u8,
    pub identity_pubkey: [u8; 33],
    pub role: WotRole,
    pub scheme: McqrScheme,
    pub pq_root: [u8; 32],
    /// Required when rotating an existing `PqIdentityBinding`: commits to the superseded `pq_root`.
    pub previous_pq_root: Option<[u8; 32]>,
    pub bound_at: u64,
    /// Classical ECDSA signature by `identity_pubkey` (required for initial bindings and in
    /// `HybridDual` mode; optional in `HashOnlyEmergency` rotations authorized by `previous_pq_signature`).
    pub ecdsa_signature: Option<Vec<u8>>,
    /// Pure-SHA256 `HashMerkleSignature` proof-of-possession under `pq_root`.
    pub pq_signature: HashMerkleSignature,
    /// Pure-SHA256 `HashMerkleSignature` authorization under `previous_pq_root` when rotating.
    pub previous_pq_signature: Option<HashMerkleSignature>,
}

impl PqIdentityBinding {
    fn validate_fields(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!("unsupported PqIdentityBinding version {}", self.version));
        }
        validate_compressed_pubkey(&self.identity_pubkey)?;
        if self.scheme != McqrScheme::HashMerkleWotsSha256 {
            return Err("PqIdentityBinding v1 requires HashMerkleWotsSha256 scheme".to_string());
        }
        if ct_eq_32(&self.pq_root, &[0u8; 32]) {
            return Err("pq_root must not be all-zero".to_string());
        }
        match (&self.previous_pq_root, &self.previous_pq_signature) {
            (Some(prev), Some(_)) => {
                if ct_eq_32(prev, &[0u8; 32]) {
                    return Err("previous_pq_root must not be all-zero".to_string());
                }
                if ct_eq_32(prev, &self.pq_root) {
                    return Err("rotation pq_root must differ from previous_pq_root".to_string());
                }
            }
            (None, None) => {}
            _ => {
                return Err(
                    "previous_pq_root and previous_pq_signature must either both be Some or both be None"
                        .to_string(),
                )
            }
        }
        Ok(())
    }

    pub fn signing_digest(&self) -> [u8; 32] {
        compute_pq_identity_bind_digest(
            self.version,
            &self.identity_pubkey,
            self.role,
            self.scheme,
            &self.pq_root,
            self.previous_pq_root.as_ref(),
            self.bound_at,
        )
    }

    /// Create an initial dual-signed (`ECDSA + HashMerkle`) post-algebraic identity binding,
    /// consuming exactly one `WOTS+-SHA256` leaf from `pq_kp`.
    pub fn create_initial(
        identity_sk: &SecretKey,
        pq_kp: &mut HashMerkleKeypair,
        role: WotRole,
        bound_at: u64,
    ) -> Result<Self, String> {
        let identity_pubkey = identity_sk.compressed_pubkey();
        let pq_root = pq_kp.root();
        let digest = compute_pq_identity_bind_digest(
            1,
            &identity_pubkey,
            role,
            McqrScheme::HashMerkleWotsSha256,
            &pq_root,
            None,
            bound_at,
        );
        let ecdsa_sig = identity_sk.sign_ecdsa_der(&digest);
        let pq_sig = pq_kp
            .sign_next(&digest)
            .map_err(|e| format!("HashMerkle sign failed: {}", e))?;
        let binding = Self {
            version: 1,
            identity_pubkey,
            role,
            scheme: McqrScheme::HashMerkleWotsSha256,
            pq_root,
            previous_pq_root: None,
            bound_at,
            ecdsa_signature: Some(ecdsa_sig),
            pq_signature: pq_sig,
            previous_pq_signature: None,
        };
        if !binding.verify(PostAlgebraicMode::HybridDual)? {
            return Err("internal self-verify failed for initial PqIdentityBinding".to_string());
        }
        Ok(binding)
    }

    /// Rotate an existing `HashMerkleKeypair` (`prev_pq_kp`) to a fresh `new_pq_kp`.
    /// When `identity_sk` is `Some(sk)`, includes a dual ECDSA signature (`HybridDual`);
    /// when `None`, produces a 100% pure-SHA256 rotation valid under `HashOnlyEmergency`.
    pub fn create_rotation(
        identity_pubkey: [u8; 33],
        identity_sk: Option<&SecretKey>,
        prev_pq_kp: &mut HashMerkleKeypair,
        new_pq_kp: &mut HashMerkleKeypair,
        role: WotRole,
        bound_at: u64,
    ) -> Result<Self, String> {
        validate_compressed_pubkey(&identity_pubkey)?;
        if let Some(sk) = identity_sk {
            if sk.compressed_pubkey() != identity_pubkey {
                return Err("identity_sk does not match identity_pubkey".to_string());
            }
        }
        let prev_root = prev_pq_kp.root();
        let new_root = new_pq_kp.root();
        if ct_eq_32(&prev_root, &new_root) {
            return Err("new_pq_kp root must differ from prev_pq_kp root".to_string());
        }
        if prev_pq_kp.remaining_signatures() == 0 {
            return Err("prev_pq_kp has no remaining WOTS+ leaves".to_string());
        }
        if new_pq_kp.remaining_signatures() == 0 {
            return Err("new_pq_kp has no remaining WOTS+ leaves".to_string());
        }
        let digest = compute_pq_identity_bind_digest(
            1,
            &identity_pubkey,
            role,
            McqrScheme::HashMerkleWotsSha256,
            &new_root,
            Some(&prev_root),
            bound_at,
        );
        let ecdsa_signature = identity_sk.map(|sk| sk.sign_ecdsa_der(&digest));
        let prev_sig = prev_pq_kp
            .sign_next(&digest)
            .map_err(|e| format!("previous HashMerkle sign failed: {}", e))?;
        let new_sig = new_pq_kp
            .sign_next(&digest)
            .map_err(|e| format!("new HashMerkle sign failed: {}", e))?;

        let mode = if ecdsa_signature.is_some() {
            PostAlgebraicMode::HybridDual
        } else {
            PostAlgebraicMode::HashOnlyEmergency
        };
        let binding = Self {
            version: 1,
            identity_pubkey,
            role,
            scheme: McqrScheme::HashMerkleWotsSha256,
            pq_root: new_root,
            previous_pq_root: Some(prev_root),
            bound_at,
            ecdsa_signature,
            pq_signature: new_sig,
            previous_pq_signature: Some(prev_sig),
        };
        if !binding.verify(mode)? {
            return Err("internal self-verify failed for rotated PqIdentityBinding".to_string());
        }
        Ok(binding)
    }

    /// Verify cryptographic signatures on this binding under `mode`.
    /// - Under `HybridDual`, requires BOTH valid `ecdsa_signature` AND pure-SHA256 `pq_signature`
    ///   (plus `previous_pq_signature` if rotating).
    /// - Under `HashOnlyEmergency`, initial ECDSA-bootstrapped bindings (`previous_pq_root == None`)
    ///   are **rejected** (preventing a Shor adversary from hijacking unbound `secp256k1` keys);
    ///   only pure-SHA256 rotations anchored to `previous_pq_root` are accepted.
    pub fn verify(&self, mode: PostAlgebraicMode) -> Result<bool, String> {
        self.validate_fields()?;
        if mode == PostAlgebraicMode::HashOnlyEmergency && self.previous_pq_root.is_none() {
            return Ok(false);
        }
        let digest = self.signing_digest();

        // Pure-SHA256 proof-of-possession under `pq_root` is ALWAYS mandatory.
        if !verify_hash_merkle_signature(&self.pq_root, &digest, &self.pq_signature) {
            return Ok(false);
        }
        // If rotating, pure-SHA256 authorization under `previous_pq_root` is ALWAYS mandatory.
        if let (Some(prev_root), Some(prev_sig)) =
            (&self.previous_pq_root, &self.previous_pq_signature)
        {
            if !verify_hash_merkle_signature(prev_root, &digest, prev_sig) {
                return Ok(false);
            }
        }

        if mode == PostAlgebraicMode::HybridDual {
            let Some(ref ecdsa_sig) = self.ecdsa_signature else {
                return Ok(false);
            };
            if !verify_ecdsa_der(&self.identity_pubkey, &digest, ecdsa_sig)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub fn to_json(&self) -> String {
        let prev_root_json = match &self.previous_pq_root {
            Some(r) => format!("\"{}\"", hex::encode(r)),
            None => "null".to_string(),
        };
        let ecdsa_json = match &self.ecdsa_signature {
            Some(s) => format!("\"{}\"", hex::encode(s)),
            None => "null".to_string(),
        };
        let prev_sig_json = match &self.previous_pq_signature {
            Some(s) => format!("\"{}\"", hex::encode(&s.to_bytes())),
            None => "null".to_string(),
        };
        format!(
            "{{\"kind\":\"pq_identity_binding\",\"version\":{},\"identity_pubkey\":\"{}\",\"role\":\"{}\",\"scheme\":{},\"pq_root\":\"{}\",\"previous_pq_root\":{},\"bound_at\":{},\"ecdsa_signature\":{},\"pq_signature\":\"{}\",\"previous_pq_signature\":{}}}",
            self.version,
            hex::encode(&self.identity_pubkey),
            self.role.as_str(),
            self.scheme as u8,
            hex::encode(&self.pq_root),
            prev_root_json,
            self.bound_at,
            ecdsa_json,
            hex::encode(&self.pq_signature.to_bytes()),
            prev_sig_json,
        )
    }
}

fn compute_pq_attestation_digest(
    version: u8,
    issuer_pubkey: &[u8; 33],
    issuer_pq_root: &[u8; 32],
    subject_pubkey: &[u8; 33],
    subject_pq_root: Option<&[u8; 32]>,
    role: WotRole,
    kind: AttestationKind,
    issued_at: u64,
    note_hash: &[u8; 32],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(224);
    buf.extend_from_slice(PQ_ATTESTATION_DOMAIN);
    buf.push(version);
    buf.extend_from_slice(issuer_pubkey);
    buf.extend_from_slice(issuer_pq_root);
    buf.extend_from_slice(subject_pubkey);
    match subject_pq_root {
        None => buf.push(0x00),
        Some(r) => {
            buf.push(0x01);
            buf.extend_from_slice(r);
        }
    }
    buf.push(role as u8);
    match kind {
        AttestationKind::Vouch { weight } => {
            buf.push(0x01);
            buf.push(weight);
        }
        AttestationKind::Revoke { reason_hash } => {
            buf.push(0x02);
            buf.extend_from_slice(&reason_hash);
        }
    }
    buf.extend_from_slice(&issued_at.to_be_bytes());
    buf.extend_from_slice(note_hash);
    sha256(&buf)
}

/// Post-algebraic Web-of-Trust vouch or revocation signed with `HashMerkleSignature` (`WOTS+-SHA256`)
/// and optional classical ECDSA dual signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqWotAttestation {
    pub version: u8,
    pub issuer_pubkey: [u8; 33],
    pub issuer_pq_root: [u8; 32],
    pub subject_pubkey: [u8; 33],
    pub subject_pq_root: Option<[u8; 32]>,
    pub role: WotRole,
    pub kind: AttestationKind,
    pub issued_at: u64,
    pub note_hash: [u8; 32],
    pub ecdsa_signature: Option<Vec<u8>>,
    pub pq_signature: HashMerkleSignature,
}

impl PqWotAttestation {
    fn validate_raw_fields(
        version: u8,
        issuer_pubkey: &[u8; 33],
        issuer_pq_root: &[u8; 32],
        subject_pubkey: &[u8; 33],
        subject_pq_root: Option<&[u8; 32]>,
        kind: AttestationKind,
    ) -> Result<(), String> {
        if version != 1 {
            return Err(format!("unsupported PqWotAttestation version {}", version));
        }
        validate_compressed_pubkey(issuer_pubkey)?;
        validate_compressed_pubkey(subject_pubkey)?;
        if issuer_pubkey == subject_pubkey {
            return Err("self-attestation (issuer_pubkey == subject_pubkey) is forbidden".to_string());
        }
        if ct_eq_32(issuer_pq_root, &[0u8; 32]) {
            return Err("issuer_pq_root must not be all-zero".to_string());
        }
        if let Some(subj_root) = subject_pq_root {
            if ct_eq_32(subj_root, &[0u8; 32]) {
                return Err("subject_pq_root must not be all-zero".to_string());
            }
            if ct_eq_32(subj_root, issuer_pq_root) {
                return Err("self-attestation (issuer_pq_root == subject_pq_root) is forbidden".to_string());
            }
        }
        if let AttestationKind::Vouch { weight } = kind {
            if weight == 0 || weight > 100 {
                return Err("vouch weight must be in 1..=100".to_string());
            }
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), String> {
        Self::validate_raw_fields(
            self.version,
            &self.issuer_pubkey,
            &self.issuer_pq_root,
            &self.subject_pubkey,
            self.subject_pq_root.as_ref(),
            self.kind,
        )
    }

    pub fn signing_digest(&self) -> [u8; 32] {
        compute_pq_attestation_digest(
            self.version,
            &self.issuer_pubkey,
            &self.issuer_pq_root,
            &self.subject_pubkey,
            self.subject_pq_root.as_ref(),
            self.role,
            self.kind,
            self.issued_at,
            &self.note_hash,
        )
    }

    /// Create a dual-signed (`HybridDual`) or pure-SHA256 (`HashOnlyEmergency`, `issuer_sk = None`)
    /// post-algebraic WoT vouch or revocation. Pre-validates all fields before consuming a
    /// stateful `WOTS+-SHA256` leaf.
    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        issuer_pubkey: [u8; 33],
        issuer_sk: Option<&SecretKey>,
        issuer_pq_kp: &mut HashMerkleKeypair,
        subject_pubkey: [u8; 33],
        subject_pq_root: Option<[u8; 32]>,
        role: WotRole,
        kind: AttestationKind,
        issued_at: u64,
        note_hash: [u8; 32],
    ) -> Result<Self, String> {
        if let Some(sk) = issuer_sk {
            if sk.compressed_pubkey() != issuer_pubkey {
                return Err("issuer_sk does not match issuer_pubkey".to_string());
            }
        }
        let issuer_pq_root = issuer_pq_kp.root();
        Self::validate_raw_fields(
            1,
            &issuer_pubkey,
            &issuer_pq_root,
            &subject_pubkey,
            subject_pq_root.as_ref(),
            kind,
        )?;
        if issuer_pq_kp.remaining_signatures() == 0 {
            return Err("issuer_pq_kp has no remaining WOTS+ leaves".to_string());
        }
        let digest = compute_pq_attestation_digest(
            1,
            &issuer_pubkey,
            &issuer_pq_root,
            &subject_pubkey,
            subject_pq_root.as_ref(),
            role,
            kind,
            issued_at,
            &note_hash,
        );
        let ecdsa_signature = issuer_sk.map(|sk| sk.sign_ecdsa_der(&digest));
        let pq_signature = issuer_pq_kp
            .sign_next(&digest)
            .map_err(|e| format!("HashMerkle sign failed: {}", e))?;
        let mode = if ecdsa_signature.is_some() {
            PostAlgebraicMode::HybridDual
        } else {
            PostAlgebraicMode::HashOnlyEmergency
        };
        let att = Self {
            version: 1,
            issuer_pubkey,
            issuer_pq_root,
            subject_pubkey,
            subject_pq_root,
            role,
            kind,
            issued_at,
            note_hash,
            ecdsa_signature,
            pq_signature,
        };
        if !att.verify(mode)? {
            return Err("internal self-verify failed for PqWotAttestation".to_string());
        }
        Ok(att)
    }

    pub fn verify(&self, mode: PostAlgebraicMode) -> Result<bool, String> {
        self.validate_fields()?;
        let digest = self.signing_digest();
        if !verify_hash_merkle_signature(&self.issuer_pq_root, &digest, &self.pq_signature) {
            return Ok(false);
        }
        if mode == PostAlgebraicMode::HybridDual {
            let Some(ref ecdsa_sig) = self.ecdsa_signature else {
                return Ok(false);
            };
            if !verify_ecdsa_der(&self.issuer_pubkey, &digest, ecdsa_sig)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub fn to_json(&self) -> String {
        let subj_root_json = match &self.subject_pq_root {
            Some(r) => format!("\"{}\"", hex::encode(r)),
            None => "null".to_string(),
        };
        let ecdsa_json = match &self.ecdsa_signature {
            Some(s) => format!("\"{}\"", hex::encode(s)),
            None => "null".to_string(),
        };
        let kind_fields = match self.kind {
            AttestationKind::Vouch { weight } => {
                format!("\"attestation\":\"vouch\",\"weight\":{}", weight)
            }
            AttestationKind::Revoke { reason_hash } => format!(
                "\"attestation\":\"revoke\",\"reason_hash\":\"{}\"",
                hex::encode(&reason_hash)
            ),
        };
        format!(
            "{{\"kind\":\"pq_wot_attestation\",\"version\":{},\"issuer_pubkey\":\"{}\",\"issuer_pq_root\":\"{}\",\"subject_pubkey\":\"{}\",\"subject_pq_root\":{},\"role\":\"{}\",{},\"issued_at\":{},\"note_hash\":\"{}\",\"ecdsa_signature\":{},\"pq_signature\":\"{}\"}}",
            self.version,
            hex::encode(&self.issuer_pubkey),
            hex::encode(&self.issuer_pq_root),
            hex::encode(&self.subject_pubkey),
            subj_root_json,
            self.role.as_str(),
            kind_fields,
            self.issued_at,
            hex::encode(&self.note_hash),
            ecdsa_json,
            hex::encode(&self.pq_signature.to_bytes()),
        )
    }
}

/// Post-algebraic Web-of-Trust registry enforcing Shor-resistant `pq_root` rotation locks and
/// pure-SHA256 vouch / revocation verification across Tier-3 ECC + lattice failure scenarios.
#[derive(Debug, Clone, Default)]
pub struct PqWotOverlay {
    bindings: HashMap<([u8; 33], WotRole), PqIdentityBinding>,
    /// Verified historical and active `pq_root` lineage per `(identity_pubkey, role)`.
    verified_root_lineage: HashMap<([u8; 33], WotRole), HashSet<[u8; 32]>>,
    /// Anti-replay tracking of consumed `(pq_root, leaf_index)` one-time WOTS+ leaves!
    used_wots_leaves: HashSet<([u8; 32], u32)>,
    attestations: HashMap<([u8; 33], [u8; 33], WotRole), PqWotAttestation>,
}

impl PqWotOverlay {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn active_pq_root(&self, identity_pubkey: &[u8; 33], role: WotRole) -> Option<[u8; 32]> {
        self.bindings
            .get(&(*identity_pubkey, role))
            .map(|b| b.pq_root)
    }

    /// Ingest a [`PqIdentityBinding`], enforcing:
    /// 1. Valid signature(s) under `mode` (initial ECDSA-bootstrapped bindings are rejected under
    ///    `HashOnlyEmergency`).
    /// 2. WOTS+ one-time leaf non-reuse (`(pq_root, leaf_index)` never accepted for two distinct digests),
    ///    checked atomically prior to any state mutation.
    /// 3. **Shor-resistant rotation lock:** If `(identity_pubkey, role)` already has a registered
    ///    `pq_root`, replacement requires `bound_at > existing.bound_at` AND
    ///    `previous_pq_root == Some(existing.pq_root)` (verified via `previous_pq_signature`).
    pub fn ingest_identity_binding(
        &mut self,
        binding: PqIdentityBinding,
        mode: PostAlgebraicMode,
    ) -> Result<(), String> {
        if mode == PostAlgebraicMode::HashOnlyEmergency && binding.previous_pq_root.is_none() {
            return Err(
                "HashOnlyEmergency rejects initial ECDSA-bootstrapped PqIdentityBinding; pre-registered PQ root rotation required"
                    .to_string(),
            );
        }
        if !binding.verify(mode)? {
            return Err("PqIdentityBinding cryptographic verification failed".to_string());
        }
        let key = (binding.identity_pubkey, binding.role);
        let new_leaf = (binding.pq_root, binding.pq_signature.leaf_index);
        if self.used_wots_leaves.contains(&new_leaf) {
            return Err("WOTS+ one-time leaf index on pq_root was already consumed".to_string());
        }

        let prev_leaf = match self.bindings.get(&key) {
            None => {
                if binding.previous_pq_root.is_some() {
                    return Err(
                        "cannot ingest rotation PqIdentityBinding when no prior pq_root exists"
                            .to_string(),
                    );
                }
                if self.bindings.len() >= MAX_PQ_IDENTITY_BINDINGS {
                    return Err(format!(
                        "PqIdentityBinding cap ({}) reached",
                        MAX_PQ_IDENTITY_BINDINGS
                    ));
                }
                None
            }
            Some(existing) => {
                if binding.bound_at <= existing.bound_at {
                    return Err(
                        "stale PqIdentityBinding (bound_at must be strictly newer than existing)"
                            .to_string(),
                    );
                }
                let Some(prev_root) = binding.previous_pq_root else {
                    return Err(
                        "PqIdentityBinding overwrite rejected: existing pq_root requires previous_pq_root + pure-SHA256 rotation signature (Shor key-hijack protection)"
                            .to_string(),
                    );
                };
                if !ct_eq_32(&prev_root, &existing.pq_root) {
                    return Err(
                        "PqIdentityBinding previous_pq_root does not match currently active pq_root"
                            .to_string(),
                    );
                }
                let Some(ref prev_sig) = binding.previous_pq_signature else {
                    return Err("missing previous_pq_signature on rotation binding".to_string());
                };
                let pl = (prev_root, prev_sig.leaf_index);
                if pl == new_leaf || self.used_wots_leaves.contains(&pl) {
                    return Err(
                        "WOTS+ one-time leaf index on previous_pq_root was already consumed"
                            .to_string(),
                    );
                }
                Some(pl)
            }
        };

        let needed_leaves = if prev_leaf.is_some() { 2 } else { 1 };
        if self.used_wots_leaves.len().saturating_add(needed_leaves) > MAX_TRACKED_WOTS_LEAVES {
            return Err(format!(
                "PqWotOverlay tracked WOTS+ leaf cap ({}) reached",
                MAX_TRACKED_WOTS_LEAVES
            ));
        }

        // All checks passed; mutate overlay state atomically.
        if let Some(pl) = prev_leaf {
            self.used_wots_leaves.insert(pl);
        }
        self.used_wots_leaves.insert(new_leaf);
        self.verified_root_lineage
            .entry(key)
            .or_default()
            .insert(binding.pq_root);
        self.bindings.insert(key, binding);
        Ok(())
    }

    /// Ingest a [`PqWotAttestation`], requiring `issuer_pq_root` to match the issuer's active
    /// registered `PqIdentityBinding` for `issuer_binding_role`, enforcing WOTS+ leaf uniqueness,
    /// capacity caps, and monotonic `issued_at`.
    pub fn ingest_attestation(
        &mut self,
        att: PqWotAttestation,
        issuer_binding_role: WotRole,
        mode: PostAlgebraicMode,
    ) -> Result<(), String> {
        let Some(bound) = self.bindings.get(&(att.issuer_pubkey, issuer_binding_role)) else {
            return Err("issuer has no registered PqIdentityBinding in overlay".to_string());
        };
        if !ct_eq_32(&bound.pq_root, &att.issuer_pq_root) {
            return Err("attestation issuer_pq_root does not match issuer's active pq_root".to_string());
        }
        if !att.verify(mode)? {
            return Err("PqWotAttestation cryptographic verification failed".to_string());
        }
        let att_key = (att.issuer_pubkey, att.subject_pubkey, att.role);
        if let Some(existing) = self.attestations.get(&att_key) {
            if att.issued_at <= existing.issued_at {
                return Err("stale PqWotAttestation (issued_at must be strictly newer)".to_string());
            }
        } else if self.attestations.len() >= MAX_PQ_ATTESTATIONS {
            return Err(format!("PqWotAttestation cap ({}) reached", MAX_PQ_ATTESTATIONS));
        }
        let leaf_key = (att.issuer_pq_root, att.pq_signature.leaf_index);
        if self.used_wots_leaves.contains(&leaf_key) {
            return Err("WOTS+ one-time leaf index on issuer_pq_root was already consumed".to_string());
        }
        if self.used_wots_leaves.len() >= MAX_TRACKED_WOTS_LEAVES {
            return Err(format!(
                "PqWotOverlay tracked WOTS+ leaf cap ({}) reached",
                MAX_TRACKED_WOTS_LEAVES
            ));
        }
        self.used_wots_leaves.insert(leaf_key);
        self.attestations.insert(att_key, att);
        Ok(())
    }

    /// Evaluate pure-SHA256 direct hop-1 trust from `trusted_seeds` (`[(seed_pubkey, seed_role)]`)
    /// toward `(subject_pubkey, subject_role)`: returns `(net_vouch_weight, revoked_by_seed)`.
    /// - Deduplicates `seed_pubkey` entries so duplicate seeds never double-count weight.
    /// - If ANY trusted seed issued a `Revoke`, `revoked_by_seed` is `true` and weight is `0`.
    /// - For `Vouch` attestations pinning `subject_pq_root = Some(req_root)`, requires
    ///   `(subject_pubkey, subject_role)` to have an active `PqIdentityBinding` whose verified
    ///   `pq_root` lineage includes `req_root`.
    pub fn evaluate_seed_posture(
        &self,
        trusted_seeds: &[([u8; 33], WotRole)],
        subject_pubkey: &[u8; 33],
        subject_role: WotRole,
    ) -> (u32, bool) {
        let mut total_weight = 0u32;
        let mut evaluated_seed_pks: HashSet<[u8; 33]> = HashSet::with_capacity(trusted_seeds.len());
        let subj_key = (*subject_pubkey, subject_role);
        for &(seed_pk, seed_role) in trusted_seeds {
            let Some(bound) = self.bindings.get(&(seed_pk, seed_role)) else {
                continue;
            };
            let Some(att) = self
                .attestations
                .get(&(seed_pk, *subject_pubkey, subject_role))
            else {
                continue;
            };
            // Only honor attestations signed under the seed's currently active `pq_root`.
            if !ct_eq_32(&att.issuer_pq_root, &bound.pq_root) {
                continue;
            }
            if !evaluated_seed_pks.insert(seed_pk) {
                continue;
            }
            match att.kind {
                AttestationKind::Revoke { .. } => return (0, true),
                AttestationKind::Vouch { weight } => {
                    if let Some(ref req_subj_root) = att.subject_pq_root {
                        let lineage_ok = self.bindings.contains_key(&subj_key)
                            && self
                                .verified_root_lineage
                                .get(&subj_key)
                                .map_or(false, |set| set.contains(req_subj_root));
                        if !lineage_ok {
                            continue;
                        }
                    }
                    total_weight = total_weight.saturating_add(weight as u32);
                }
            }
        }
        (total_weight, false)
    }
}

fn compute_bond_delegation_digest(
    version: u8,
    canonical_net: &str,
    bond_address: &str,
    bond_pubkey: &[u8; 33],
    bond_pq_root: Option<&[u8; 32]>,
    operator_pubkey: &[u8; 33],
    role: WotRole,
    share_bps: u16,
    issued_at: u64,
    expires_at: Option<u64>,
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(BOND_DELEGATION_DOMAIN);
    buf.push(version);
    buf.extend_from_slice(&(canonical_net.len() as u16).to_be_bytes());
    buf.extend_from_slice(canonical_net.as_bytes());
    let addr_trimmed = bond_address.trim();
    buf.extend_from_slice(&(addr_trimmed.len() as u16).to_be_bytes());
    buf.extend_from_slice(addr_trimmed.as_bytes());
    buf.extend_from_slice(bond_pubkey);
    match bond_pq_root {
        None => buf.push(0x00),
        Some(r) => {
            buf.push(0x01);
            buf.extend_from_slice(r);
        }
    }
    buf.extend_from_slice(operator_pubkey);
    buf.push(role as u8);
    buf.extend_from_slice(&share_bps.to_be_bytes());
    buf.extend_from_slice(&issued_at.to_be_bytes());
    match expires_at {
        None => buf.push(0x00),
        Some(exp) => {
            buf.push(0x01);
            buf.extend_from_slice(&exp.to_be_bytes());
        }
    }
    sha256(&buf)
}

/// Cryptographic proof that the holder controlling L1 `bond_address` on `network` allocated
/// `share_bps` (`1..=10_000`, `10_000 = 100%`) of its `MSC` (`#1`) bond capacity to
/// `(operator_pubkey, role)` (`MASTERCOIN-SPEC.md` §2.5, `COMMERCE-PRIMITIVES.md` §1.5).
///
/// Supports both self-bonding (`bond_pubkey == operator_pubkey`) and OG-underwritten co-bonding
/// (`bond_pubkey != operator_pubkey`), plus optional post-algebraic `HashMerkle` dual-signing
/// anchored to the bond holder's L1 `MCQR` recovery root!
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BondDelegationProof {
    pub version: u8,
    pub network: String,
    pub bond_address: String,
    pub bond_pubkey: [u8; 33],
    pub bond_pq_root: Option<[u8; 32]>,
    pub operator_pubkey: [u8; 33],
    pub role: WotRole,
    pub share_bps: u16,
    pub issued_at: u64,
    pub expires_at: Option<u64>,
    pub ecdsa_signature: Option<Vec<u8>>,
    pub pq_signature: Option<HashMerkleSignature>,
}

impl BondDelegationProof {
    fn validate_fields(&self) -> Result<(&'static str, String), String> {
        if self.version != 1 {
            return Err(format!("unsupported BondDelegationProof version {}", self.version));
        }
        let (canonical_net, _) = canonical_network_tag(&self.network)?;
        validate_compressed_pubkey(&self.bond_pubkey)?;
        validate_compressed_pubkey(&self.operator_pubkey)?;
        let canonical_addr =
            verify_pubkey_controls_bond_address(&self.bond_pubkey, canonical_net, &self.bond_address)?;
        if self.bond_address != canonical_addr {
            return Err(format!(
                "bond_address '{}' is not in canonical encoded form '{}'",
                self.bond_address, canonical_addr
            ));
        }
        if self.share_bps == 0 || self.share_bps > FULL_BOND_SHARE_BPS {
            return Err(format!(
                "share_bps {} must be in 1..={}",
                self.share_bps, FULL_BOND_SHARE_BPS
            ));
        }
        if let Some(exp) = self.expires_at {
            if exp <= self.issued_at {
                return Err("expires_at must be strictly greater than issued_at".to_string());
            }
        }
        match (&self.bond_pq_root, &self.pq_signature) {
            (Some(r), Some(_)) => {
                if ct_eq_32(r, &[0u8; 32]) {
                    return Err("bond_pq_root must not be all-zero".to_string());
                }
            }
            (None, None) => {}
            _ => {
                return Err(
                    "bond_pq_root and pq_signature must either both be Some or both be None"
                        .to_string(),
                )
            }
        }
        Ok((canonical_net, canonical_addr))
    }

    pub fn signing_digest(&self) -> Result<[u8; 32], String> {
        let (canonical_net, canonical_addr) = self.validate_fields()?;
        Ok(compute_bond_delegation_digest(
            self.version,
            canonical_net,
            &canonical_addr,
            &self.bond_pubkey,
            self.bond_pq_root.as_ref(),
            &self.operator_pubkey,
            self.role,
            self.share_bps,
            self.issued_at,
            self.expires_at,
        ))
    }

    /// Create a signed `BondDelegationProof` from the key controlling `bond_address` (with optional
    /// post-algebraic `HashMerkle` dual-signature from `bond_pq_kp`). Canonicalizes `bond_address`
    /// and validates all fields before consuming any stateful `WOTS+-SHA256` leaf.
    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        network: &str,
        bond_address: String,
        bond_sk: &SecretKey,
        mut bond_pq_kp: Option<&mut HashMerkleKeypair>,
        operator_pubkey: [u8; 33],
        role: WotRole,
        share_bps: u16,
        issued_at: u64,
        expires_at: Option<u64>,
    ) -> Result<Self, String> {
        let (canonical_net, _) = canonical_network_tag(network)?;
        let bond_pubkey = bond_sk.compressed_pubkey();
        validate_compressed_pubkey(&operator_pubkey)?;
        let canonical_addr =
            verify_pubkey_controls_bond_address(&bond_pubkey, canonical_net, &bond_address)?;
        if share_bps == 0 || share_bps > FULL_BOND_SHARE_BPS {
            return Err(format!(
                "share_bps {} must be in 1..={}",
                share_bps, FULL_BOND_SHARE_BPS
            ));
        }
        if let Some(exp) = expires_at {
            if exp <= issued_at {
                return Err("expires_at must be strictly greater than issued_at".to_string());
            }
        }
        if let Some(ref kp) = bond_pq_kp {
            if kp.remaining_signatures() == 0 {
                return Err("bond_pq_kp has no remaining WOTS+ leaves".to_string());
            }
        }
        let bond_pq_root = bond_pq_kp.as_ref().map(|kp| kp.root());
        let digest = compute_bond_delegation_digest(
            1,
            canonical_net,
            &canonical_addr,
            &bond_pubkey,
            bond_pq_root.as_ref(),
            &operator_pubkey,
            role,
            share_bps,
            issued_at,
            expires_at,
        );
        let ecdsa_sig = bond_sk.sign_ecdsa_der(&digest);
        let pq_signature = match bond_pq_kp.as_mut() {
            Some(kp) => Some(
                kp.sign_next(&digest)
                    .map_err(|e| format!("HashMerkle sign failed: {}", e))?,
            ),
            None => None,
        };
        let proof = Self {
            version: 1,
            network: canonical_net.to_string(),
            bond_address: canonical_addr,
            bond_pubkey,
            bond_pq_root,
            operator_pubkey,
            role,
            share_bps,
            issued_at,
            expires_at,
            ecdsa_signature: Some(ecdsa_sig),
            pq_signature,
        };
        if !proof.verify(PostAlgebraicMode::HybridDual, bond_pq_root.as_ref())? {
            return Err("internal self-verify failed for BondDelegationProof".to_string());
        }
        Ok(proof)
    }

    pub fn is_expired_at(&self, now_unix: u64) -> bool {
        self.expires_at.map(|exp| now_unix >= exp).unwrap_or(false)
    }

    /// Verify this `BondDelegationProof`:
    /// - Always verifies `bond_pubkey` algebraically derives canonical `bond_address`.
    /// - When `expected_l1_mcqr_root` is `Some(root)`, requires `self.bond_pq_root == Some(*root)`
    ///   and verifies `self.pq_signature` via pure `SHA-256`!
    /// - Under `PostAlgebraicMode::HashOnlyEmergency`, requires `pq_signature` (and
    ///   `expected_l1_mcqr_root.is_some()`, anchoring `bond_address` to L1 `MCQR` without trusting
    ///   `bond_pubkey`'s ECDSA signature!).
    /// - Under `PostAlgebraicMode::HybridDual`, requires valid `ecdsa_signature` by `bond_pubkey`
    ///   (plus valid `pq_signature` whenever `bond_pq_root` is present).
    pub fn verify(
        &self,
        mode: PostAlgebraicMode,
        expected_l1_mcqr_root: Option<&[u8; 32]>,
    ) -> Result<bool, String> {
        let digest = self.signing_digest()?;

        if let Some(req_root) = expected_l1_mcqr_root {
            let Some(ref actual_root) = self.bond_pq_root else {
                return Ok(false);
            };
            if !ct_eq_32(actual_root, req_root) {
                return Ok(false);
            }
        }

        if let (Some(pq_root), Some(pq_sig)) = (&self.bond_pq_root, &self.pq_signature) {
            if !verify_hash_merkle_signature(pq_root, &digest, pq_sig) {
                return Ok(false);
            }
        } else if mode == PostAlgebraicMode::HashOnlyEmergency || expected_l1_mcqr_root.is_some() {
            return Ok(false);
        }

        if mode == PostAlgebraicMode::HashOnlyEmergency {
            // In emergency post-ECC mode, `bond_pubkey -> bond_address` alone cannot stop a Shor
            // attacker who inverted `bond_pubkey`; an L1 `MCQR` root anchor MUST be supplied!
            if expected_l1_mcqr_root.is_none() {
                return Ok(false);
            }
            return Ok(true);
        }

        let Some(ref ecdsa_sig) = self.ecdsa_signature else {
            return Ok(false);
        };
        verify_ecdsa_der(&self.bond_pubkey, &digest, ecdsa_sig)
    }

    pub fn to_json(&self) -> String {
        let pq_root_json = match &self.bond_pq_root {
            Some(r) => format!("\"{}\"", hex::encode(r)),
            None => "null".to_string(),
        };
        let exp_json = match self.expires_at {
            Some(e) => e.to_string(),
            None => "null".to_string(),
        };
        let ecdsa_json = match &self.ecdsa_signature {
            Some(s) => format!("\"{}\"", hex::encode(s)),
            None => "null".to_string(),
        };
        let pq_sig_json = match &self.pq_signature {
            Some(s) => format!("\"{}\"", hex::encode(&s.to_bytes())),
            None => "null".to_string(),
        };
        format!(
            "{{\"kind\":\"bond_delegation\",\"version\":{},\"network\":\"{}\",\"bond_address\":\"{}\",\"bond_pubkey\":\"{}\",\"bond_pq_root\":{},\"operator_pubkey\":\"{}\",\"role\":\"{}\",\"share_bps\":{},\"issued_at\":{},\"expires_at\":{},\"ecdsa_signature\":{},\"pq_signature\":{}}}",
            self.version,
            escape_json(&self.network),
            escape_json(&self.bond_address),
            hex::encode(&self.bond_pubkey),
            pq_root_json,
            hex::encode(&self.operator_pubkey),
            self.role.as_str(),
            self.share_bps,
            self.issued_at,
            exp_json,
            ecdsa_json,
            pq_sig_json,
        )
    }
}

fn compute_bond_revocation_digest(
    version: u8,
    canonical_net: &str,
    canonical_bond_address: &str,
    bond_pubkey: &[u8; 33],
    bond_pq_root: Option<&[u8; 32]>,
    operator_pubkey: &[u8; 33],
    role: WotRole,
    revoked_at: u64,
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(224);
    buf.extend_from_slice(BOND_REVOCATION_DOMAIN);
    buf.push(version);
    buf.extend_from_slice(&(canonical_net.len() as u16).to_be_bytes());
    buf.extend_from_slice(canonical_net.as_bytes());
    buf.extend_from_slice(&(canonical_bond_address.len() as u16).to_be_bytes());
    buf.extend_from_slice(canonical_bond_address.as_bytes());
    buf.extend_from_slice(bond_pubkey);
    match bond_pq_root {
        None => buf.push(0x00),
        Some(r) => {
            buf.push(0x01);
            buf.extend_from_slice(r);
        }
    }
    buf.extend_from_slice(operator_pubkey);
    buf.push(role as u8);
    buf.extend_from_slice(&revoked_at.to_be_bytes());
    sha256(&buf)
}

/// Signed revocation allowing a bond holder / OG underwriter to immediately withdraw delegated
/// `MSC` bond capacity from `(operator_pubkey, role)` (`COMMERCE-PRIMITIVES.md` §1.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BondRevocationProof {
    pub version: u8,
    pub network: String,
    pub bond_address: String,
    pub bond_pubkey: [u8; 33],
    pub bond_pq_root: Option<[u8; 32]>,
    pub operator_pubkey: [u8; 33],
    pub role: WotRole,
    pub revoked_at: u64,
    pub ecdsa_signature: Option<Vec<u8>>,
    pub pq_signature: Option<HashMerkleSignature>,
}

impl BondRevocationProof {
    fn validate_fields(&self) -> Result<(&'static str, String), String> {
        if self.version != 1 {
            return Err(format!("unsupported BondRevocationProof version {}", self.version));
        }
        let (canonical_net, _) = canonical_network_tag(&self.network)?;
        validate_compressed_pubkey(&self.bond_pubkey)?;
        validate_compressed_pubkey(&self.operator_pubkey)?;
        let canonical_addr =
            verify_pubkey_controls_bond_address(&self.bond_pubkey, canonical_net, &self.bond_address)?;
        if self.bond_address != canonical_addr {
            return Err(format!(
                "bond_address '{}' is not in canonical encoded form '{}'",
                self.bond_address, canonical_addr
            ));
        }
        match (&self.bond_pq_root, &self.pq_signature) {
            (Some(r), Some(_)) => {
                if ct_eq_32(r, &[0u8; 32]) {
                    return Err("bond_pq_root must not be all-zero".to_string());
                }
            }
            (None, None) => {}
            _ => {
                return Err(
                    "bond_pq_root and pq_signature must either both be Some or both be None"
                        .to_string(),
                )
            }
        }
        Ok((canonical_net, canonical_addr))
    }

    pub fn signing_digest(&self) -> Result<[u8; 32], String> {
        let (canonical_net, canonical_addr) = self.validate_fields()?;
        Ok(compute_bond_revocation_digest(
            self.version,
            canonical_net,
            &canonical_addr,
            &self.bond_pubkey,
            self.bond_pq_root.as_ref(),
            &self.operator_pubkey,
            self.role,
            self.revoked_at,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        network: &str,
        bond_address: String,
        bond_sk: Option<&SecretKey>,
        bond_pubkey: [u8; 33],
        mut bond_pq_kp: Option<&mut HashMerkleKeypair>,
        operator_pubkey: [u8; 33],
        role: WotRole,
        revoked_at: u64,
    ) -> Result<Self, String> {
        validate_compressed_pubkey(&bond_pubkey)?;
        validate_compressed_pubkey(&operator_pubkey)?;
        if let Some(sk) = bond_sk {
            if sk.compressed_pubkey() != bond_pubkey {
                return Err("bond_sk does not match bond_pubkey".to_string());
            }
        }
        if bond_sk.is_none() && bond_pq_kp.is_none() {
            return Err("BondRevocationProof requires at least one of bond_sk or bond_pq_kp".to_string());
        }
        let (canonical_net, _) = canonical_network_tag(network)?;
        let canonical_addr =
            verify_pubkey_controls_bond_address(&bond_pubkey, canonical_net, &bond_address)?;
        if let Some(ref kp) = bond_pq_kp {
            if kp.remaining_signatures() == 0 {
                return Err("bond_pq_kp has no remaining WOTS+ leaves".to_string());
            }
        }
        let bond_pq_root = bond_pq_kp.as_ref().map(|kp| kp.root());
        let digest = compute_bond_revocation_digest(
            1,
            canonical_net,
            &canonical_addr,
            &bond_pubkey,
            bond_pq_root.as_ref(),
            &operator_pubkey,
            role,
            revoked_at,
        );
        let ecdsa_signature = bond_sk.map(|sk| sk.sign_ecdsa_der(&digest));
        let pq_signature = match bond_pq_kp.as_mut() {
            Some(kp) => Some(
                kp.sign_next(&digest)
                    .map_err(|e| format!("HashMerkle sign failed: {}", e))?,
            ),
            None => None,
        };
        let rev = Self {
            version: 1,
            network: canonical_net.to_string(),
            bond_address: canonical_addr,
            bond_pubkey,
            bond_pq_root,
            operator_pubkey,
            role,
            revoked_at,
            ecdsa_signature,
            pq_signature,
        };
        let mode = if rev.ecdsa_signature.is_some() {
            PostAlgebraicMode::HybridDual
        } else {
            PostAlgebraicMode::HashOnlyEmergency
        };
        if !rev.verify(mode, bond_pq_root.as_ref())? {
            return Err("internal self-verify failed for BondRevocationProof".to_string());
        }
        Ok(rev)
    }

    pub fn verify(
        &self,
        mode: PostAlgebraicMode,
        expected_l1_mcqr_root: Option<&[u8; 32]>,
    ) -> Result<bool, String> {
        let digest = self.signing_digest()?;
        if let Some(req_root) = expected_l1_mcqr_root {
            let Some(ref actual_root) = self.bond_pq_root else {
                return Ok(false);
            };
            if !ct_eq_32(actual_root, req_root) {
                return Ok(false);
            }
        }
        if let (Some(pq_root), Some(pq_sig)) = (&self.bond_pq_root, &self.pq_signature) {
            if !verify_hash_merkle_signature(pq_root, &digest, pq_sig) {
                return Ok(false);
            }
        } else if mode == PostAlgebraicMode::HashOnlyEmergency || expected_l1_mcqr_root.is_some() {
            return Ok(false);
        }
        if mode == PostAlgebraicMode::HashOnlyEmergency {
            return Ok(expected_l1_mcqr_root.is_some());
        }
        let Some(ref ecdsa_sig) = self.ecdsa_signature else {
            return Ok(false);
        };
        verify_ecdsa_der(&self.bond_pubkey, &digest, ecdsa_sig)
    }

    pub fn to_json(&self) -> String {
        let pq_root_json = match &self.bond_pq_root {
            Some(r) => format!("\"{}\"", hex::encode(r)),
            None => "null".to_string(),
        };
        let ecdsa_json = match &self.ecdsa_signature {
            Some(s) => format!("\"{}\"", hex::encode(s)),
            None => "null".to_string(),
        };
        let pq_sig_json = match &self.pq_signature {
            Some(s) => format!("\"{}\"", hex::encode(&s.to_bytes())),
            None => "null".to_string(),
        };
        format!(
            "{{\"kind\":\"bond_revocation\",\"version\":{},\"network\":\"{}\",\"bond_address\":\"{}\",\"bond_pubkey\":\"{}\",\"bond_pq_root\":{},\"operator_pubkey\":\"{}\",\"role\":\"{}\",\"revoked_at\":{},\"ecdsa_signature\":{},\"pq_signature\":{}}}",
            self.version,
            escape_json(&self.network),
            escape_json(&self.bond_address),
            hex::encode(&self.bond_pubkey),
            pq_root_json,
            hex::encode(&self.operator_pubkey),
            self.role.as_str(),
            self.revoked_at,
            ecdsa_json,
            pq_sig_json,
        )
    }
}

/// Cryptographic bond-attribution and anti-double-counting ledger (`MASTERCOIN-SPEC.md` §2.5).
///
/// Tracks verified [`BondDelegationProof`]s and [`BondRevocationProof`]s, enforcing:
/// 1. `bond_pubkey` cryptographically controls canonical `bond_address` (defeating 0-`MSC` whale spoofing).
/// 2. Active non-expired allocations per `(network, canonical_bond_address)` satisfy
///    `∑ share_bps ≤ 10,000` (defeating 1-to-`N` underwriter over-leverage and Bech32 case-alias bypass).
/// 3. Optional L1 `MCQR` pure-SHA256 root anchoring for Tier-3 post-ECC resilience.
#[derive(Debug, Clone, Default)]
pub struct BondCapacityLedger {
    /// Keyed by `(canonical_network, canonical_bond_address) -> ((operator_pubkey, role) -> BondDelegationProof)`.
    delegations: HashMap<(String, String), HashMap<([u8; 33], WotRole), BondDelegationProof>>,
    /// High-water revocation timestamp per `(canonical_network, canonical_bond_address, operator_pubkey, role)`.
    revocations: HashMap<(String, String, [u8; 33], WotRole), u64>,
    used_wots_leaves: HashSet<([u8; 32], u32)>,
    total_entries: usize,
}

impl BondCapacityLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Ingest a [`BondDelegationProof`] as of `now_unix`, enforcing `∑ share_bps ≤ 10,000` across
    /// all active non-expired delegations on `(network, canonical_bond_address)`.
    pub fn ingest_delegation(
        &mut self,
        proof: BondDelegationProof,
        now_unix: u64,
        mode: PostAlgebraicMode,
        expected_l1_mcqr_root: Option<&[u8; 32]>,
    ) -> Result<(), String> {
        let (canonical_net, canonical_addr) = proof.validate_fields()?;
        if proof.is_expired_at(now_unix) {
            return Err("BondDelegationProof is already expired".to_string());
        }
        if !proof.verify(mode, expected_l1_mcqr_root)? {
            return Err("BondDelegationProof cryptographic verification failed".to_string());
        }
        let addr_key = (canonical_net.to_string(), canonical_addr);
        let op_key = (proof.operator_pubkey, proof.role);
        let rev_key = (
            addr_key.0.clone(),
            addr_key.1.clone(),
            proof.operator_pubkey,
            proof.role,
        );
        if let Some(&rev_ts) = self.revocations.get(&rev_key) {
            if proof.issued_at <= rev_ts {
                return Err(
                    "BondDelegationProof predates an existing BondRevocationProof".to_string(),
                );
            }
        }

        let existing_per_addr = self.delegations.get(&addr_key);
        let is_new = match existing_per_addr.and_then(|m| m.get(&op_key)) {
            Some(existing) => {
                if proof.issued_at <= existing.issued_at {
                    return Err(
                        "stale BondDelegationProof (issued_at must be strictly newer)".to_string(),
                    );
                }
                false
            }
            None => {
                let cur_addr_len = existing_per_addr.map_or(0, |m| m.len());
                if cur_addr_len >= MAX_DELEGATIONS_PER_BOND_ADDR {
                    return Err(format!(
                        "per-bond_address delegation cap ({}) reached",
                        MAX_DELEGATIONS_PER_BOND_ADDR
                    ));
                }
                if self.total_entries >= MAX_BOND_DELEGATIONS {
                    return Err(format!(
                        "BondCapacityLedger cap ({}) reached",
                        MAX_BOND_DELEGATIONS
                    ));
                }
                true
            }
        };

        // Compute total active share_bps across all OTHER non-expired operators on this `bond_address`.
        let other_active_bps: u32 = existing_per_addr
            .map(|m| {
                m.iter()
                    .filter(|&(k, p)| *k != op_key && !p.is_expired_at(now_unix))
                    .map(|(_, p)| p.share_bps as u32)
                    .sum()
            })
            .unwrap_or(0);
        let new_total_bps = other_active_bps + (proof.share_bps as u32);
        if new_total_bps > FULL_BOND_SHARE_BPS as u32 {
            return Err(format!(
                "bond_address '{}' over-allocated: active share sum {} bps + {} bps = {} bps > 10000 bps (100%)",
                proof.bond_address, other_active_bps, proof.share_bps, new_total_bps
            ));
        }

        let pending_leaf = if let (Some(pq_root), Some(pq_sig)) = (&proof.bond_pq_root, &proof.pq_signature) {
            let leaf_key = (*pq_root, pq_sig.leaf_index);
            if self.used_wots_leaves.contains(&leaf_key) {
                return Err("WOTS+ one-time leaf index on bond_pq_root was already consumed".to_string());
            }
            if self.used_wots_leaves.len() >= MAX_TRACKED_WOTS_LEAVES {
                return Err(format!(
                    "BondCapacityLedger tracked WOTS+ leaf cap ({}) reached",
                    MAX_TRACKED_WOTS_LEAVES
                ));
            }
            Some(leaf_key)
        } else {
            None
        };

        // All checks passed; mutate ledger state atomically.
        if let Some(leaf_key) = pending_leaf {
            self.used_wots_leaves.insert(leaf_key);
        }
        self.delegations
            .entry(addr_key)
            .or_default()
            .insert(op_key, proof);
        if is_new {
            self.total_entries += 1;
        }
        Ok(())
    }

    /// Ingest a [`BondRevocationProof`], immediately stripping delegated bond credit for
    /// `(operator_pubkey, role)` on `(network, canonical_bond_address)`.
    pub fn ingest_revocation(
        &mut self,
        rev: BondRevocationProof,
        mode: PostAlgebraicMode,
        expected_l1_mcqr_root: Option<&[u8; 32]>,
    ) -> Result<(), String> {
        let (canonical_net, canonical_addr) = rev.validate_fields()?;
        if !rev.verify(mode, expected_l1_mcqr_root)? {
            return Err("BondRevocationProof cryptographic verification failed".to_string());
        }
        let addr_key = (canonical_net.to_string(), canonical_addr);
        let op_key = (rev.operator_pubkey, rev.role);
        let rev_key = (
            addr_key.0.clone(),
            addr_key.1.clone(),
            rev.operator_pubkey,
            rev.role,
        );

        if let Some(existing) = self
            .delegations
            .get(&addr_key)
            .and_then(|m| m.get(&op_key))
        {
            if rev.revoked_at < existing.issued_at {
                return Err(
                    "stale BondRevocationProof (revoked_at < active delegation issued_at)"
                        .to_string(),
                );
            }
        }
        if let Some(&prev_rev) = self.revocations.get(&rev_key) {
            if rev.revoked_at <= prev_rev {
                return Err(
                    "stale BondRevocationProof (revoked_at must be strictly newer than existing revocation)"
                        .to_string(),
                );
            }
        } else if self.revocations.len() >= MAX_BOND_REVOCATIONS {
            return Err(format!(
                "BondCapacityLedger revocation cap ({}) reached",
                MAX_BOND_REVOCATIONS
            ));
        }

        let pending_leaf = if let (Some(pq_root), Some(pq_sig)) = (&rev.bond_pq_root, &rev.pq_signature) {
            let leaf_key = (*pq_root, pq_sig.leaf_index);
            if self.used_wots_leaves.contains(&leaf_key) {
                return Err("WOTS+ one-time leaf index on bond_pq_root was already consumed".to_string());
            }
            if self.used_wots_leaves.len() >= MAX_TRACKED_WOTS_LEAVES {
                return Err(format!(
                    "BondCapacityLedger tracked WOTS+ leaf cap ({}) reached",
                    MAX_TRACKED_WOTS_LEAVES
                ));
            }
            Some(leaf_key)
        } else {
            None
        };

        // All checks passed; mutate ledger state atomically and prune empty inner maps.
        if let Some(leaf_key) = pending_leaf {
            self.used_wots_leaves.insert(leaf_key);
        }
        let mut prune_addr = false;
        if let Some(per_addr) = self.delegations.get_mut(&addr_key) {
            if per_addr.remove(&op_key).is_some() {
                self.total_entries = self.total_entries.saturating_sub(1);
            }
            prune_addr = per_addr.is_empty();
        }
        if prune_addr {
            self.delegations.remove(&addr_key);
        }
        self.revocations.insert(rev_key, rev.revoked_at);
        Ok(())
    }

    /// Compute the verified `MSC` (`#1`) bond willets credited to `(operator_pubkey, role)` from
    /// `bond_address` given `confirmed_l1_msc_willets` queried from L1 (`/api/v1/operator/bond`).
    ///
    /// Returns **`0`** if:
    /// - No verified `BondDelegationProof` exists for `(network, bond_address, operator_pubkey, role)`
    ///   (defeating self-asserted whale-address spoofing!).
    /// - The delegation has expired (`now_unix >= expires_at`) or been revoked.
    /// - `required_l1_mcqr_root` is `Some(root)` and the delegation was not dual-signed by `root`.
    #[allow(clippy::too_many_arguments)]
    pub fn credited_bond_willets(
        &self,
        network: &str,
        bond_address: &str,
        operator_pubkey: &[u8; 33],
        role: WotRole,
        confirmed_l1_msc_willets: u64,
        now_unix: u64,
        required_l1_mcqr_root: Option<&[u8; 32]>,
    ) -> u64 {
        let Ok((canonical_net, _)) = canonical_network_tag(network) else {
            return 0;
        };
        let trimmed = bond_address.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_BOND_ADDRESS_BYTES {
            return 0;
        }
        let Ok(parsed_addr) = Address::parse(trimmed) else {
            return 0;
        };
        let addr_key = (canonical_net.to_string(), parsed_addr.encode());
        let Some(proof) = self
            .delegations
            .get(&addr_key)
            .and_then(|m| m.get(&(*operator_pubkey, role)))
        else {
            return 0;
        };
        if proof.is_expired_at(now_unix) {
            return 0;
        }
        if let Some(req_root) = required_l1_mcqr_root {
            match &proof.bond_pq_root {
                Some(actual) if ct_eq_32(actual, req_root) => {}
                _ => return 0,
            }
        }
        ((confirmed_l1_msc_willets as u128 * proof.share_bps as u128)
            / (FULL_BOND_SHARE_BPS as u128)) as u64
    }

    /// Compute conservative maximum per-trade exposure (`max_trade <= alpha * credited_bond`,
    /// where `alpha_bps` is expressed in basis points, e.g. `2_000 = 0.20x` of credited bond).
    #[allow(clippy::too_many_arguments)]
    pub fn max_trade_exposure_willets(
        &self,
        network: &str,
        bond_address: &str,
        operator_pubkey: &[u8; 33],
        role: WotRole,
        confirmed_l1_msc_willets: u64,
        alpha_bps: u32,
        now_unix: u64,
        required_l1_mcqr_root: Option<&[u8; 32]>,
    ) -> u64 {
        let credited = self.credited_bond_willets(
            network,
            bond_address,
            operator_pubkey,
            role,
            confirmed_l1_msc_willets,
            now_unix,
            required_l1_mcqr_root,
        );
        let prod = (credited as u128) * (alpha_bps as u128) / 10_000u128;
        prod.min(u64::MAX as u128) as u64
    }
}

/// Maximum serialized JSON byte size accepted for a single post-algebraic WoT or bond artifact (`64 KiB`).
pub const MAX_PQ_ARTIFACT_JSON_BYTES: usize = 65_536;
/// Maximum hex string length accepted for a serialized [`HashMerkleSignature`] (`8,192` hex chars = `4,096` bytes).
pub const MAX_PQ_SIG_HEX_LEN: usize = 8_192;

fn check_allowed_json_keys(
    fields: &[(String, crate::wot_store::JsonVal)],
    allowed: &[&str],
) -> Result<(), String> {
    for (k, _) in fields {
        if !allowed.contains(&k.as_str()) {
            return Err(format!("unexpected JSON field '{}'", k));
        }
    }
    Ok(())
}

fn field_unique_nullable_u64(
    fields: &[(String, crate::wot_store::JsonVal)],
    key: &str,
) -> Result<Option<u64>, String> {
    let mut seen = false;
    let mut found: Option<u64> = None;
    for (k, v) in fields {
        if k == key {
            if seen {
                return Err(format!("duplicate '{}' field", key));
            }
            seen = true;
            match v {
                crate::wot_store::JsonVal::Null => found = None,
                crate::wot_store::JsonVal::Num(raw) => {
                    if !raw.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(format!("'{}' must be a non-negative integer or null", key));
                    }
                    let n = raw
                        .parse::<u64>()
                        .map_err(|_| format!("'{}' integer overflow", key))?;
                    found = Some(n);
                }
                _ => return Err(format!("'{}' must be an unsigned integer or null", key)),
            }
        }
    }
    Ok(found)
}

fn parse_pq_sig_hex(s: &str, label: &str) -> Result<HashMerkleSignature, String> {
    let t = s.trim();
    if t.len() < 2
        || t.len() > MAX_PQ_SIG_HEX_LEN
        || t.len() % 2 != 0
        || !t.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(format!(
            "{} must be even hexadecimal within 2..={} chars",
            label, MAX_PQ_SIG_HEX_LEN
        ));
    }
    let raw = hex::decode(t).map_err(|_| format!("invalid hex for {}", label))?;
    HashMerkleSignature::from_bytes(&raw).map_err(|e| format!("invalid {}: {}", label, e))
}

/// Unified parsed post-algebraic Web-of-Trust or cryptographic bond-delegation JSON artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqWotArtifact {
    IdentityBinding(PqIdentityBinding),
    Attestation(PqWotAttestation),
    BondDelegation(BondDelegationProof),
    BondRevocation(BondRevocationProof),
}

impl PqWotArtifact {
    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::IdentityBinding(_) => "pq_identity_binding",
            Self::Attestation(_) => "pq_wot_attestation",
            Self::BondDelegation(_) => "bond_delegation",
            Self::BondRevocation(_) => "bond_revocation",
        }
    }

    pub fn to_json(&self) -> String {
        match self {
            Self::IdentityBinding(b) => b.to_json(),
            Self::Attestation(a) => a.to_json(),
            Self::BondDelegation(d) => d.to_json(),
            Self::BondRevocation(r) => r.to_json(),
        }
    }

    /// Verify a parsed artifact under `mode`, optionally pinning the authorizing signer's
    /// 32-byte PQ root (`previous_pq_root` for rotations, `pq_root` for initial bindings,
    /// `issuer_pq_root` for attestations, or `bond_pq_root` for bond delegations/revocations).
    ///
    /// In [`PostAlgebraicMode::HashOnlyEmergency`], stateless verification **fails closed**
    /// (`Ok(false)`) unless `expected_signer_pq_root` is `Some(...)`, preventing self-asserted
    /// PQ-root spoofing against arbitrary `secp256k1` identities when ECDSA is disabled.
    pub fn verify(
        &self,
        mode: PostAlgebraicMode,
        expected_signer_pq_root: Option<&[u8; 32]>,
    ) -> Result<bool, String> {
        if mode == PostAlgebraicMode::HashOnlyEmergency && expected_signer_pq_root.is_none() {
            return Ok(false);
        }
        match self {
            Self::IdentityBinding(b) => {
                if let Some(req_root) = expected_signer_pq_root {
                    let authorizing_root = b.previous_pq_root.as_ref().unwrap_or(&b.pq_root);
                    if !ct_eq_32(authorizing_root, req_root) {
                        return Ok(false);
                    }
                }
                b.verify(mode)
            }
            Self::Attestation(a) => {
                if let Some(req_root) = expected_signer_pq_root {
                    if !ct_eq_32(&a.issuer_pq_root, req_root) {
                        return Ok(false);
                    }
                }
                a.verify(mode)
            }
            Self::BondDelegation(d) => d.verify(mode, expected_signer_pq_root),
            Self::BondRevocation(r) => r.verify(mode, expected_signer_pq_root),
        }
    }
}

/// Parse a bounded JSON string into a [`PqWotArtifact`], validating structural invariants.
pub fn parse_pq_wot_artifact_json(raw: &str) -> Result<PqWotArtifact, String> {
    if raw.len() > MAX_PQ_ARTIFACT_JSON_BYTES {
        return Err(format!(
            "PQ artifact JSON exceeds {} byte limit",
            MAX_PQ_ARTIFACT_JSON_BYTES
        ));
    }
    let fields = crate::wot_store::parse_json_root_object(raw)?;
    let kind = crate::wot_store::field_unique_str(&fields, "kind")?
        .ok_or_else(|| "missing required 'kind' field".to_string())?;
    match kind {
        "pq_identity_binding" => {
            PqIdentityBinding::from_json_fields(&fields).map(PqWotArtifact::IdentityBinding)
        }
        "pq_wot_attestation" => {
            PqWotAttestation::from_json_fields(&fields).map(PqWotArtifact::Attestation)
        }
        "bond_delegation" => {
            BondDelegationProof::from_json_fields(&fields).map(PqWotArtifact::BondDelegation)
        }
        "bond_revocation" => {
            BondRevocationProof::from_json_fields(&fields).map(PqWotArtifact::BondRevocation)
        }
        other => Err(format!("unknown PQ WoT artifact kind '{}'", other)),
    }
}

/// Pin `(kp.root(), leaf)` to `digest` in the persistent store before signing, so a
/// leaf can never sign a second digest across processes or crashes. The store is
/// monotonic: there is deliberately no unwind path.
fn pin_leaf_before_sign(
    store: &SingleUseStore,
    kp: &HashMerkleKeypair,
    leaf: u32,
    digest: &[u8; 32],
) -> Result<(), String> {
    if leaf >= kp.max_signatures() {
        return Err(format!(
            "pq_leaf {} >= tree capacity {}",
            leaf,
            kp.max_signatures()
        ));
    }
    store
        .claim_pin_digest(WotsLeafKey::new(kp.root(), leaf), *digest)
        .map_err(|e| e.to_string())
}

impl PqIdentityBinding {
    /// Guarded variant of [`Self::create_initial_at_leaf`]: pin the leaf in `store`
    /// (synced before signing). Same-digest retry is idempotent; a second digest
    /// at the leaf is refused by the store, across separate process runs.
    pub fn create_initial_at_leaf_guarded(
        store: &SingleUseStore,
        identity_sk: &SecretKey,
        pq_kp: &HashMerkleKeypair,
        pq_leaf: u32,
        role: WotRole,
        bound_at: u64,
    ) -> Result<Self, String> {
        let digest = compute_pq_identity_bind_digest(
            1,
            &identity_sk.compressed_pubkey(),
            role,
            McqrScheme::HashMerkleWotsSha256,
            &pq_kp.root(),
            None,
            bound_at,
        );
        pin_leaf_before_sign(store, pq_kp, pq_leaf, &digest)?;
        Self::create_initial_at_leaf(identity_sk, pq_kp, pq_leaf, role, bound_at)
    }

    /// Guarded variant of [`Self::create_rotation_at_leaves`]: pin both leaves first.
    #[allow(clippy::too_many_arguments)]
    pub fn create_rotation_at_leaves_guarded(
        store: &SingleUseStore,
        identity_pubkey: [u8; 33],
        identity_sk: Option<&SecretKey>,
        prev_pq_kp: &HashMerkleKeypair,
        prev_leaf: u32,
        new_pq_kp: &HashMerkleKeypair,
        new_leaf: u32,
        role: WotRole,
        bound_at: u64,
    ) -> Result<Self, String> {
        Self::create_rotation_at_leaves_guarded_two_stores(
            store,
            store,
            identity_pubkey,
            identity_sk,
            prev_pq_kp,
            prev_leaf,
            new_pq_kp,
            new_leaf,
            role,
            bound_at,
        )
    }

    /// Two-store guarded rotation (703-F2/709-F4): pin the previous leaf in the
    /// previous seed's store AND the new leaf in the **new seed's own store**,
    /// both synced before any signing. Pinning only in the previous store left
    /// the rotated leaf free to sign a second message through the new seed's
    /// (then still empty) registry.
    #[allow(clippy::too_many_arguments)]
    pub fn create_rotation_at_leaves_guarded_two_stores(
        prev_store: &SingleUseStore,
        new_store: &SingleUseStore,
        identity_pubkey: [u8; 33],
        identity_sk: Option<&SecretKey>,
        prev_pq_kp: &HashMerkleKeypair,
        prev_leaf: u32,
        new_pq_kp: &HashMerkleKeypair,
        new_leaf: u32,
        role: WotRole,
        bound_at: u64,
    ) -> Result<Self, String> {
        let digest = compute_pq_identity_bind_digest(
            1,
            &identity_pubkey,
            role,
            McqrScheme::HashMerkleWotsSha256,
            &new_pq_kp.root(),
            Some(&prev_pq_kp.root()),
            bound_at,
        );
        pin_leaf_before_sign(prev_store, prev_pq_kp, prev_leaf, &digest)?;
        pin_leaf_before_sign(new_store, new_pq_kp, new_leaf, &digest)?;
        Self::create_rotation_at_leaves(
            identity_pubkey,
            identity_sk,
            prev_pq_kp,
            prev_leaf,
            new_pq_kp,
            new_leaf,
            role,
            bound_at,
        )
    }

    /// Stateless CLI variant of [`Self::create_initial`] signing at an explicit `leaf_index`.
    pub fn create_initial_at_leaf(
        identity_sk: &SecretKey,
        pq_kp: &HashMerkleKeypair,
        pq_leaf: u32,
        role: WotRole,
        bound_at: u64,
    ) -> Result<Self, String> {
        if pq_leaf >= pq_kp.max_signatures() {
            return Err(format!(
                "pq_leaf {} >= tree capacity {}",
                pq_leaf,
                pq_kp.max_signatures()
            ));
        }
        let identity_pubkey = identity_sk.compressed_pubkey();
        let pq_root = pq_kp.root();
        let digest = compute_pq_identity_bind_digest(
            1,
            &identity_pubkey,
            role,
            McqrScheme::HashMerkleWotsSha256,
            &pq_root,
            None,
            bound_at,
        );
        let ecdsa_sig = identity_sk.sign_ecdsa_der(&digest);
        let pq_sig = pq_kp
            .sign_at_leaf(pq_leaf, &digest)
            .map_err(|e| format!("HashMerkle sign failed: {}", e))?;
        let binding = Self {
            version: 1,
            identity_pubkey,
            role,
            scheme: McqrScheme::HashMerkleWotsSha256,
            pq_root,
            previous_pq_root: None,
            bound_at,
            ecdsa_signature: Some(ecdsa_sig),
            pq_signature: pq_sig,
            previous_pq_signature: None,
        };
        if !binding.verify(PostAlgebraicMode::HybridDual)? {
            return Err("internal self-verify failed for initial PqIdentityBinding".to_string());
        }
        Ok(binding)
    }

    /// Stateless CLI variant of [`Self::create_rotation`] signing at explicit `(prev_leaf, new_leaf)`.
    pub fn create_rotation_at_leaves(
        identity_pubkey: [u8; 33],
        identity_sk: Option<&SecretKey>,
        prev_pq_kp: &HashMerkleKeypair,
        prev_leaf: u32,
        new_pq_kp: &HashMerkleKeypair,
        new_leaf: u32,
        role: WotRole,
        bound_at: u64,
    ) -> Result<Self, String> {
        validate_compressed_pubkey(&identity_pubkey)?;
        if let Some(sk) = identity_sk {
            if sk.compressed_pubkey() != identity_pubkey {
                return Err("identity_sk does not match identity_pubkey".to_string());
            }
        }
        let prev_root = prev_pq_kp.root();
        let new_root = new_pq_kp.root();
        if ct_eq_32(&prev_root, &new_root) {
            return Err("new_pq_kp root must differ from prev_pq_kp root".to_string());
        }
        if prev_leaf >= prev_pq_kp.max_signatures() {
            return Err(format!(
                "prev_leaf {} >= prev_pq_kp tree capacity {}",
                prev_leaf,
                prev_pq_kp.max_signatures()
            ));
        }
        if new_leaf >= new_pq_kp.max_signatures() {
            return Err(format!(
                "new_leaf {} >= new_pq_kp tree capacity {}",
                new_leaf,
                new_pq_kp.max_signatures()
            ));
        }
        let digest = compute_pq_identity_bind_digest(
            1,
            &identity_pubkey,
            role,
            McqrScheme::HashMerkleWotsSha256,
            &new_root,
            Some(&prev_root),
            bound_at,
        );
        let ecdsa_signature = identity_sk.map(|sk| sk.sign_ecdsa_der(&digest));
        let prev_sig = prev_pq_kp
            .sign_at_leaf(prev_leaf, &digest)
            .map_err(|e| format!("previous HashMerkle sign failed: {}", e))?;
        let new_sig = new_pq_kp
            .sign_at_leaf(new_leaf, &digest)
            .map_err(|e| format!("new HashMerkle sign failed: {}", e))?;
        let mode = if ecdsa_signature.is_some() {
            PostAlgebraicMode::HybridDual
        } else {
            PostAlgebraicMode::HashOnlyEmergency
        };
        let binding = Self {
            version: 1,
            identity_pubkey,
            role,
            scheme: McqrScheme::HashMerkleWotsSha256,
            pq_root: new_root,
            previous_pq_root: Some(prev_root),
            bound_at,
            ecdsa_signature,
            pq_signature: new_sig,
            previous_pq_signature: Some(prev_sig),
        };
        if !binding.verify(mode)? {
            return Err("internal self-verify failed for rotated PqIdentityBinding".to_string());
        }
        Ok(binding)
    }

    pub fn from_json(raw: &str) -> Result<Self, String> {
        if raw.len() > MAX_PQ_ARTIFACT_JSON_BYTES {
            return Err(format!(
                "PqIdentityBinding JSON exceeds {} byte limit",
                MAX_PQ_ARTIFACT_JSON_BYTES
            ));
        }
        let fields = crate::wot_store::parse_json_root_object(raw)?;
        Self::from_json_fields(&fields)
    }

    fn from_json_fields(
        fields: &[(String, crate::wot_store::JsonVal)],
    ) -> Result<Self, String> {
        check_allowed_json_keys(
            fields,
            &[
                "kind",
                "version",
                "identity_pubkey",
                "role",
                "scheme",
                "pq_root",
                "previous_pq_root",
                "bound_at",
                "ecdsa_signature",
                "pq_signature",
                "previous_pq_signature",
            ],
        )?;
        let kind = crate::wot_store::field_unique_str(fields, "kind")?
            .ok_or_else(|| "missing 'kind'".to_string())?;
        if kind != "pq_identity_binding" {
            return Err(format!("expected kind 'pq_identity_binding', got '{}'", kind));
        }
        let ver_u64 = crate::wot_store::field_unique_u64(fields, "version")?
            .ok_or_else(|| "missing 'version'".to_string())?;
        let version = u8::try_from(ver_u64).map_err(|_| "version out of u8 range".to_string())?;
        let identity_pubkey = crate::wot_store::parse_pubkey_hex(
            crate::wot_store::field_unique_str(fields, "identity_pubkey")?
                .ok_or_else(|| "missing 'identity_pubkey'".to_string())?,
            "identity_pubkey",
        )?;
        let role = WotRole::parse(
            crate::wot_store::field_unique_str(fields, "role")?
                .ok_or_else(|| "missing 'role'".to_string())?,
        )?;
        let scheme_u64 = crate::wot_store::field_unique_u64(fields, "scheme")?
            .ok_or_else(|| "missing 'scheme'".to_string())?;
        let scheme_u8 =
            u8::try_from(scheme_u64).map_err(|_| "scheme out of u8 range".to_string())?;
        let scheme = McqrScheme::from_u8(scheme_u8).map_err(|e| e.to_string())?;
        let pq_root = crate::wot_store::parse_hex_32(
            crate::wot_store::field_unique_str(fields, "pq_root")?
                .ok_or_else(|| "missing 'pq_root'".to_string())?,
            "pq_root",
        )?;
        let previous_pq_root = match crate::wot_store::field_unique_nullable_str(
            fields,
            "previous_pq_root",
        )? {
            Some(s) => Some(crate::wot_store::parse_hex_32(s, "previous_pq_root")?),
            None => None,
        };
        let bound_at = crate::wot_store::field_unique_u64(fields, "bound_at")?
            .ok_or_else(|| "missing 'bound_at'".to_string())?;
        let ecdsa_signature = match crate::wot_store::field_unique_nullable_str(
            fields,
            "ecdsa_signature",
        )? {
            Some(s) => Some(crate::wot_store::parse_der_sig_hex(s, "ecdsa_signature")?),
            None => None,
        };
        let pq_signature = parse_pq_sig_hex(
            crate::wot_store::field_unique_str(fields, "pq_signature")?
                .ok_or_else(|| "missing 'pq_signature'".to_string())?,
            "pq_signature",
        )?;
        let previous_pq_signature = match crate::wot_store::field_unique_nullable_str(
            fields,
            "previous_pq_signature",
        )? {
            Some(s) => Some(parse_pq_sig_hex(s, "previous_pq_signature")?),
            None => None,
        };
        let out = Self {
            version,
            identity_pubkey,
            role,
            scheme,
            pq_root,
            previous_pq_root,
            bound_at,
            ecdsa_signature,
            pq_signature,
            previous_pq_signature,
        };
        out.validate_fields()?;
        Ok(out)
    }
}

impl PqWotAttestation {
    /// Guarded variant of [`Self::create_signed_at_leaf`]: pin the leaf in `store` first.
    #[allow(clippy::too_many_arguments)]
    pub fn create_signed_at_leaf_guarded(
        store: &SingleUseStore,
        issuer_pubkey: [u8; 33],
        issuer_sk: Option<&SecretKey>,
        issuer_pq_kp: &HashMerkleKeypair,
        pq_leaf: u32,
        subject_pubkey: [u8; 33],
        subject_pq_root: Option<[u8; 32]>,
        role: WotRole,
        kind: AttestationKind,
        issued_at: u64,
        note_hash: [u8; 32],
    ) -> Result<Self, String> {
        let digest = compute_pq_attestation_digest(
            1,
            &issuer_pubkey,
            &issuer_pq_kp.root(),
            &subject_pubkey,
            subject_pq_root.as_ref(),
            role,
            kind,
            issued_at,
            &note_hash,
        );
        pin_leaf_before_sign(store, issuer_pq_kp, pq_leaf, &digest)?;
        Self::create_signed_at_leaf(
            issuer_pubkey,
            issuer_sk,
            issuer_pq_kp,
            pq_leaf,
            subject_pubkey,
            subject_pq_root,
            role,
            kind,
            issued_at,
            note_hash,
        )
    }

    /// Stateless CLI variant of [`Self::create_signed`] signing at an explicit `pq_leaf`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_signed_at_leaf(
        issuer_pubkey: [u8; 33],
        issuer_sk: Option<&SecretKey>,
        issuer_pq_kp: &HashMerkleKeypair,
        pq_leaf: u32,
        subject_pubkey: [u8; 33],
        subject_pq_root: Option<[u8; 32]>,
        role: WotRole,
        kind: AttestationKind,
        issued_at: u64,
        note_hash: [u8; 32],
    ) -> Result<Self, String> {
        if let Some(sk) = issuer_sk {
            if sk.compressed_pubkey() != issuer_pubkey {
                return Err("issuer_sk does not match issuer_pubkey".to_string());
            }
        }
        let issuer_pq_root = issuer_pq_kp.root();
        Self::validate_raw_fields(
            1,
            &issuer_pubkey,
            &issuer_pq_root,
            &subject_pubkey,
            subject_pq_root.as_ref(),
            kind,
        )?;
        if pq_leaf >= issuer_pq_kp.max_signatures() {
            return Err(format!(
                "pq_leaf {} >= issuer_pq_kp tree capacity {}",
                pq_leaf,
                issuer_pq_kp.max_signatures()
            ));
        }
        let digest = compute_pq_attestation_digest(
            1,
            &issuer_pubkey,
            &issuer_pq_root,
            &subject_pubkey,
            subject_pq_root.as_ref(),
            role,
            kind,
            issued_at,
            &note_hash,
        );
        let ecdsa_signature = issuer_sk.map(|sk| sk.sign_ecdsa_der(&digest));
        let pq_signature = issuer_pq_kp
            .sign_at_leaf(pq_leaf, &digest)
            .map_err(|e| format!("HashMerkle sign failed: {}", e))?;
        let mode = if ecdsa_signature.is_some() {
            PostAlgebraicMode::HybridDual
        } else {
            PostAlgebraicMode::HashOnlyEmergency
        };
        let att = Self {
            version: 1,
            issuer_pubkey,
            issuer_pq_root,
            subject_pubkey,
            subject_pq_root,
            role,
            kind,
            issued_at,
            note_hash,
            ecdsa_signature,
            pq_signature,
        };
        if !att.verify(mode)? {
            return Err("internal self-verify failed for PqWotAttestation".to_string());
        }
        Ok(att)
    }

    pub fn from_json(raw: &str) -> Result<Self, String> {
        if raw.len() > MAX_PQ_ARTIFACT_JSON_BYTES {
            return Err(format!(
                "PqWotAttestation JSON exceeds {} byte limit",
                MAX_PQ_ARTIFACT_JSON_BYTES
            ));
        }
        let fields = crate::wot_store::parse_json_root_object(raw)?;
        Self::from_json_fields(&fields)
    }

    fn from_json_fields(
        fields: &[(String, crate::wot_store::JsonVal)],
    ) -> Result<Self, String> {
        check_allowed_json_keys(
            fields,
            &[
                "kind",
                "version",
                "issuer_pubkey",
                "issuer_pq_root",
                "subject_pubkey",
                "subject_pq_root",
                "role",
                "attestation",
                "weight",
                "reason_hash",
                "issued_at",
                "note_hash",
                "ecdsa_signature",
                "pq_signature",
            ],
        )?;
        let kind_tag = crate::wot_store::field_unique_str(fields, "kind")?
            .ok_or_else(|| "missing 'kind'".to_string())?;
        if kind_tag != "pq_wot_attestation" {
            return Err(format!("expected kind 'pq_wot_attestation', got '{}'", kind_tag));
        }
        let ver_u64 = crate::wot_store::field_unique_u64(fields, "version")?
            .ok_or_else(|| "missing 'version'".to_string())?;
        let version = u8::try_from(ver_u64).map_err(|_| "version out of u8 range".to_string())?;
        let issuer_pubkey = crate::wot_store::parse_pubkey_hex(
            crate::wot_store::field_unique_str(fields, "issuer_pubkey")?
                .ok_or_else(|| "missing 'issuer_pubkey'".to_string())?,
            "issuer_pubkey",
        )?;
        let issuer_pq_root = crate::wot_store::parse_hex_32(
            crate::wot_store::field_unique_str(fields, "issuer_pq_root")?
                .ok_or_else(|| "missing 'issuer_pq_root'".to_string())?,
            "issuer_pq_root",
        )?;
        let subject_pubkey = crate::wot_store::parse_pubkey_hex(
            crate::wot_store::field_unique_str(fields, "subject_pubkey")?
                .ok_or_else(|| "missing 'subject_pubkey'".to_string())?,
            "subject_pubkey",
        )?;
        let subject_pq_root = match crate::wot_store::field_unique_nullable_str(
            fields,
            "subject_pq_root",
        )? {
            Some(s) => Some(crate::wot_store::parse_hex_32(s, "subject_pq_root")?),
            None => None,
        };
        let role = WotRole::parse(
            crate::wot_store::field_unique_str(fields, "role")?
                .ok_or_else(|| "missing 'role'".to_string())?,
        )?;
        let att_type = crate::wot_store::field_unique_str(fields, "attestation")?
            .ok_or_else(|| "missing 'attestation'".to_string())?;
        let kind = match att_type {
            "vouch" => {
                if fields.iter().any(|(k, _)| k == "reason_hash") {
                    return Err("'reason_hash' is not permitted on a 'vouch' attestation".to_string());
                }
                let w_u64 = crate::wot_store::field_unique_u64(fields, "weight")?
                    .ok_or_else(|| "missing 'weight' on vouch attestation".to_string())?;
                let weight =
                    u8::try_from(w_u64).map_err(|_| "'weight' out of u8 range".to_string())?;
                AttestationKind::Vouch { weight }
            }
            "revoke" => {
                if fields.iter().any(|(k, _)| k == "weight") {
                    return Err("'weight' is not permitted on a 'revoke' attestation".to_string());
                }
                let reason_hash = crate::wot_store::parse_hex_32(
                    crate::wot_store::field_unique_str(fields, "reason_hash")?
                        .ok_or_else(|| "missing 'reason_hash' on revoke attestation".to_string())?,
                    "reason_hash",
                )?;
                AttestationKind::Revoke { reason_hash }
            }
            other => {
                return Err(format!(
                    "unsupported attestation '{}' (expected 'vouch' or 'revoke')",
                    other
                ))
            }
        };
        let issued_at = crate::wot_store::field_unique_u64(fields, "issued_at")?
            .ok_or_else(|| "missing 'issued_at'".to_string())?;
        let note_hash = crate::wot_store::parse_hex_32(
            crate::wot_store::field_unique_str(fields, "note_hash")?
                .ok_or_else(|| "missing 'note_hash'".to_string())?,
            "note_hash",
        )?;
        let ecdsa_signature = match crate::wot_store::field_unique_nullable_str(
            fields,
            "ecdsa_signature",
        )? {
            Some(s) => Some(crate::wot_store::parse_der_sig_hex(s, "ecdsa_signature")?),
            None => None,
        };
        let pq_signature = parse_pq_sig_hex(
            crate::wot_store::field_unique_str(fields, "pq_signature")?
                .ok_or_else(|| "missing 'pq_signature'".to_string())?,
            "pq_signature",
        )?;
        let out = Self {
            version,
            issuer_pubkey,
            issuer_pq_root,
            subject_pubkey,
            subject_pq_root,
            role,
            kind,
            issued_at,
            note_hash,
            ecdsa_signature,
            pq_signature,
        };
        out.validate_fields()?;
        Ok(out)
    }
}

impl BondDelegationProof {
    /// Guarded variant of [`Self::create_signed_at_leaf`]: pin the leaf in `store` first.
    #[allow(clippy::too_many_arguments)]
    pub fn create_signed_at_leaf_guarded(
        store: &SingleUseStore,
        network: &str,
        bond_address: String,
        bond_sk: &SecretKey,
        bond_pq: Option<(&HashMerkleKeypair, u32)>,
        operator_pubkey: [u8; 33],
        role: WotRole,
        share_bps: u16,
        issued_at: u64,
        expires_at: Option<u64>,
    ) -> Result<Self, String> {
        if let Some((kp, leaf)) = bond_pq {
            let (canonical_net, _) = canonical_network_tag(network)?;
            let bond_pubkey = bond_sk.compressed_pubkey();
            let canonical_addr =
                verify_pubkey_controls_bond_address(&bond_pubkey, canonical_net, &bond_address)?;
            let digest = compute_bond_delegation_digest(
                1,
                canonical_net,
                &canonical_addr,
                &bond_pubkey,
                Some(&kp.root()),
                &operator_pubkey,
                role,
                share_bps,
                issued_at,
                expires_at,
            );
            pin_leaf_before_sign(store, kp, leaf, &digest)?;
        }
        Self::create_signed_at_leaf(
            network,
            bond_address,
            bond_sk,
            bond_pq,
            operator_pubkey,
            role,
            share_bps,
            issued_at,
            expires_at,
        )
    }

    /// Stateless CLI variant of [`Self::create_signed`] signing at an explicit `(kp, pq_leaf)`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_signed_at_leaf(
        network: &str,
        bond_address: String,
        bond_sk: &SecretKey,
        bond_pq: Option<(&HashMerkleKeypair, u32)>,
        operator_pubkey: [u8; 33],
        role: WotRole,
        share_bps: u16,
        issued_at: u64,
        expires_at: Option<u64>,
    ) -> Result<Self, String> {
        let (canonical_net, _) = canonical_network_tag(network)?;
        let bond_pubkey = bond_sk.compressed_pubkey();
        validate_compressed_pubkey(&operator_pubkey)?;
        let canonical_addr =
            verify_pubkey_controls_bond_address(&bond_pubkey, canonical_net, &bond_address)?;
        if share_bps == 0 || share_bps > FULL_BOND_SHARE_BPS {
            return Err(format!(
                "share_bps {} must be in 1..={}",
                share_bps, FULL_BOND_SHARE_BPS
            ));
        }
        if let Some(exp) = expires_at {
            if exp <= issued_at {
                return Err("expires_at must be strictly greater than issued_at".to_string());
            }
        }
        if let Some((kp, leaf)) = bond_pq {
            if leaf >= kp.max_signatures() {
                return Err(format!(
                    "pq_leaf {} >= bond_pq_kp tree capacity {}",
                    leaf,
                    kp.max_signatures()
                ));
            }
        }
        let bond_pq_root = bond_pq.map(|(kp, _)| kp.root());
        let digest = compute_bond_delegation_digest(
            1,
            canonical_net,
            &canonical_addr,
            &bond_pubkey,
            bond_pq_root.as_ref(),
            &operator_pubkey,
            role,
            share_bps,
            issued_at,
            expires_at,
        );
        let ecdsa_sig = bond_sk.sign_ecdsa_der(&digest);
        let pq_signature = match bond_pq {
            Some((kp, leaf)) => Some(
                kp.sign_at_leaf(leaf, &digest)
                    .map_err(|e| format!("HashMerkle sign failed: {}", e))?,
            ),
            None => None,
        };
        let proof = Self {
            version: 1,
            network: canonical_net.to_string(),
            bond_address: canonical_addr,
            bond_pubkey,
            bond_pq_root,
            operator_pubkey,
            role,
            share_bps,
            issued_at,
            expires_at,
            ecdsa_signature: Some(ecdsa_sig),
            pq_signature,
        };
        if !proof.verify(PostAlgebraicMode::HybridDual, bond_pq_root.as_ref())? {
            return Err("internal self-verify failed for BondDelegationProof".to_string());
        }
        Ok(proof)
    }

    pub fn from_json(raw: &str) -> Result<Self, String> {
        if raw.len() > MAX_PQ_ARTIFACT_JSON_BYTES {
            return Err(format!(
                "BondDelegationProof JSON exceeds {} byte limit",
                MAX_PQ_ARTIFACT_JSON_BYTES
            ));
        }
        let fields = crate::wot_store::parse_json_root_object(raw)?;
        Self::from_json_fields(&fields)
    }

    fn from_json_fields(
        fields: &[(String, crate::wot_store::JsonVal)],
    ) -> Result<Self, String> {
        check_allowed_json_keys(
            fields,
            &[
                "kind",
                "version",
                "network",
                "bond_address",
                "bond_pubkey",
                "bond_pq_root",
                "operator_pubkey",
                "role",
                "share_bps",
                "issued_at",
                "expires_at",
                "ecdsa_signature",
                "pq_signature",
            ],
        )?;
        let kind_tag = crate::wot_store::field_unique_str(fields, "kind")?
            .ok_or_else(|| "missing 'kind'".to_string())?;
        if kind_tag != "bond_delegation" {
            return Err(format!("expected kind 'bond_delegation', got '{}'", kind_tag));
        }
        let ver_u64 = crate::wot_store::field_unique_u64(fields, "version")?
            .ok_or_else(|| "missing 'version'".to_string())?;
        let version = u8::try_from(ver_u64).map_err(|_| "version out of u8 range".to_string())?;
        let network = crate::wot_store::field_unique_str(fields, "network")?
            .ok_or_else(|| "missing 'network'".to_string())?
            .to_string();
        let bond_address = crate::wot_store::field_unique_str(fields, "bond_address")?
            .ok_or_else(|| "missing 'bond_address'".to_string())?
            .to_string();
        let bond_pubkey = crate::wot_store::parse_pubkey_hex(
            crate::wot_store::field_unique_str(fields, "bond_pubkey")?
                .ok_or_else(|| "missing 'bond_pubkey'".to_string())?,
            "bond_pubkey",
        )?;
        let bond_pq_root = match crate::wot_store::field_unique_nullable_str(
            fields,
            "bond_pq_root",
        )? {
            Some(s) => Some(crate::wot_store::parse_hex_32(s, "bond_pq_root")?),
            None => None,
        };
        let operator_pubkey = crate::wot_store::parse_pubkey_hex(
            crate::wot_store::field_unique_str(fields, "operator_pubkey")?
                .ok_or_else(|| "missing 'operator_pubkey'".to_string())?,
            "operator_pubkey",
        )?;
        let role = WotRole::parse(
            crate::wot_store::field_unique_str(fields, "role")?
                .ok_or_else(|| "missing 'role'".to_string())?,
        )?;
        let bps_u64 = crate::wot_store::field_unique_u64(fields, "share_bps")?
            .ok_or_else(|| "missing 'share_bps'".to_string())?;
        let share_bps =
            u16::try_from(bps_u64).map_err(|_| "'share_bps' out of u16 range".to_string())?;
        let issued_at = crate::wot_store::field_unique_u64(fields, "issued_at")?
            .ok_or_else(|| "missing 'issued_at'".to_string())?;
        let expires_at = field_unique_nullable_u64(fields, "expires_at")?;
        let ecdsa_signature = match crate::wot_store::field_unique_nullable_str(
            fields,
            "ecdsa_signature",
        )? {
            Some(s) => Some(crate::wot_store::parse_der_sig_hex(s, "ecdsa_signature")?),
            None => None,
        };
        let pq_signature = match crate::wot_store::field_unique_nullable_str(
            fields,
            "pq_signature",
        )? {
            Some(s) => Some(parse_pq_sig_hex(s, "pq_signature")?),
            None => None,
        };
        let out = Self {
            version,
            network,
            bond_address,
            bond_pubkey,
            bond_pq_root,
            operator_pubkey,
            role,
            share_bps,
            issued_at,
            expires_at,
            ecdsa_signature,
            pq_signature,
        };
        out.validate_fields()?;
        Ok(out)
    }
}

impl BondRevocationProof {
    /// Guarded variant of [`Self::create_signed_at_leaf`]: pin the leaf in `store` first.
    #[allow(clippy::too_many_arguments)]
    pub fn create_signed_at_leaf_guarded(
        store: &SingleUseStore,
        network: &str,
        bond_address: String,
        bond_sk: Option<&SecretKey>,
        bond_pubkey: [u8; 33],
        bond_pq: Option<(&HashMerkleKeypair, u32)>,
        operator_pubkey: [u8; 33],
        role: WotRole,
        revoked_at: u64,
    ) -> Result<Self, String> {
        if let Some((kp, leaf)) = bond_pq {
            let (canonical_net, _) = canonical_network_tag(network)?;
            let canonical_addr =
                verify_pubkey_controls_bond_address(&bond_pubkey, canonical_net, &bond_address)?;
            let digest = compute_bond_revocation_digest(
                1,
                canonical_net,
                &canonical_addr,
                &bond_pubkey,
                Some(&kp.root()),
                &operator_pubkey,
                role,
                revoked_at,
            );
            pin_leaf_before_sign(store, kp, leaf, &digest)?;
        }
        Self::create_signed_at_leaf(
            network,
            bond_address,
            bond_sk,
            bond_pubkey,
            bond_pq,
            operator_pubkey,
            role,
            revoked_at,
        )
    }

    /// Stateless CLI variant of [`Self::create_signed`] signing at an explicit `(kp, pq_leaf)`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_signed_at_leaf(
        network: &str,
        bond_address: String,
        bond_sk: Option<&SecretKey>,
        bond_pubkey: [u8; 33],
        bond_pq: Option<(&HashMerkleKeypair, u32)>,
        operator_pubkey: [u8; 33],
        role: WotRole,
        revoked_at: u64,
    ) -> Result<Self, String> {
        validate_compressed_pubkey(&bond_pubkey)?;
        validate_compressed_pubkey(&operator_pubkey)?;
        if let Some(sk) = bond_sk {
            if sk.compressed_pubkey() != bond_pubkey {
                return Err("bond_sk does not match bond_pubkey".to_string());
            }
        }
        if bond_sk.is_none() && bond_pq.is_none() {
            return Err(
                "BondRevocationProof requires at least one of bond_sk or bond_pq".to_string(),
            );
        }
        let (canonical_net, _) = canonical_network_tag(network)?;
        let canonical_addr =
            verify_pubkey_controls_bond_address(&bond_pubkey, canonical_net, &bond_address)?;
        if let Some((kp, leaf)) = bond_pq {
            if leaf >= kp.max_signatures() {
                return Err(format!(
                    "pq_leaf {} >= bond_pq_kp tree capacity {}",
                    leaf,
                    kp.max_signatures()
                ));
            }
        }
        let bond_pq_root = bond_pq.map(|(kp, _)| kp.root());
        let digest = compute_bond_revocation_digest(
            1,
            canonical_net,
            &canonical_addr,
            &bond_pubkey,
            bond_pq_root.as_ref(),
            &operator_pubkey,
            role,
            revoked_at,
        );
        let ecdsa_signature = bond_sk.map(|sk| sk.sign_ecdsa_der(&digest));
        let pq_signature = match bond_pq {
            Some((kp, leaf)) => Some(
                kp.sign_at_leaf(leaf, &digest)
                    .map_err(|e| format!("HashMerkle sign failed: {}", e))?,
            ),
            None => None,
        };
        let rev = Self {
            version: 1,
            network: canonical_net.to_string(),
            bond_address: canonical_addr,
            bond_pubkey,
            bond_pq_root,
            operator_pubkey,
            role,
            revoked_at,
            ecdsa_signature,
            pq_signature,
        };
        let mode = if rev.ecdsa_signature.is_some() {
            PostAlgebraicMode::HybridDual
        } else {
            PostAlgebraicMode::HashOnlyEmergency
        };
        if !rev.verify(mode, bond_pq_root.as_ref())? {
            return Err("internal self-verify failed for BondRevocationProof".to_string());
        }
        Ok(rev)
    }

    pub fn from_json(raw: &str) -> Result<Self, String> {
        if raw.len() > MAX_PQ_ARTIFACT_JSON_BYTES {
            return Err(format!(
                "BondRevocationProof JSON exceeds {} byte limit",
                MAX_PQ_ARTIFACT_JSON_BYTES
            ));
        }
        let fields = crate::wot_store::parse_json_root_object(raw)?;
        Self::from_json_fields(&fields)
    }

    fn from_json_fields(
        fields: &[(String, crate::wot_store::JsonVal)],
    ) -> Result<Self, String> {
        check_allowed_json_keys(
            fields,
            &[
                "kind",
                "version",
                "network",
                "bond_address",
                "bond_pubkey",
                "bond_pq_root",
                "operator_pubkey",
                "role",
                "revoked_at",
                "ecdsa_signature",
                "pq_signature",
            ],
        )?;
        let kind_tag = crate::wot_store::field_unique_str(fields, "kind")?
            .ok_or_else(|| "missing 'kind'".to_string())?;
        if kind_tag != "bond_revocation" {
            return Err(format!("expected kind 'bond_revocation', got '{}'", kind_tag));
        }
        let ver_u64 = crate::wot_store::field_unique_u64(fields, "version")?
            .ok_or_else(|| "missing 'version'".to_string())?;
        let version = u8::try_from(ver_u64).map_err(|_| "version out of u8 range".to_string())?;
        let network = crate::wot_store::field_unique_str(fields, "network")?
            .ok_or_else(|| "missing 'network'".to_string())?
            .to_string();
        let bond_address = crate::wot_store::field_unique_str(fields, "bond_address")?
            .ok_or_else(|| "missing 'bond_address'".to_string())?
            .to_string();
        let bond_pubkey = crate::wot_store::parse_pubkey_hex(
            crate::wot_store::field_unique_str(fields, "bond_pubkey")?
                .ok_or_else(|| "missing 'bond_pubkey'".to_string())?,
            "bond_pubkey",
        )?;
        let bond_pq_root = match crate::wot_store::field_unique_nullable_str(
            fields,
            "bond_pq_root",
        )? {
            Some(s) => Some(crate::wot_store::parse_hex_32(s, "bond_pq_root")?),
            None => None,
        };
        let operator_pubkey = crate::wot_store::parse_pubkey_hex(
            crate::wot_store::field_unique_str(fields, "operator_pubkey")?
                .ok_or_else(|| "missing 'operator_pubkey'".to_string())?,
            "operator_pubkey",
        )?;
        let role = WotRole::parse(
            crate::wot_store::field_unique_str(fields, "role")?
                .ok_or_else(|| "missing 'role'".to_string())?,
        )?;
        let revoked_at = crate::wot_store::field_unique_u64(fields, "revoked_at")?
            .ok_or_else(|| "missing 'revoked_at'".to_string())?;
        let ecdsa_signature = match crate::wot_store::field_unique_nullable_str(
            fields,
            "ecdsa_signature",
        )? {
            Some(s) => Some(crate::wot_store::parse_der_sig_hex(s, "ecdsa_signature")?),
            None => None,
        };
        let pq_signature = match crate::wot_store::field_unique_nullable_str(
            fields,
            "pq_signature",
        )? {
            Some(s) => Some(parse_pq_sig_hex(s, "pq_signature")?),
            None => None,
        };
        let out = Self {
            version,
            network,
            bond_address,
            bond_pubkey,
            bond_pq_root,
            operator_pubkey,
            role,
            revoked_at,
            ecdsa_signature,
            pq_signature,
        };
        out.validate_fields()?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pq_wot_shor_rotation_lock_and_hash_only_emergency_revocation() {
        let seed_sk = SecretKey::from_bytes([0x11; 32], Network::Mainnet).unwrap();
        let op_sk = SecretKey::from_bytes([0x22; 32], Network::Mainnet).unwrap();
        let mut seed_pq_1 = HashMerkleKeypair::from_seed([0xa1; 32], 3).unwrap();
        let mut seed_pq_2 = HashMerkleKeypair::from_seed([0xa2; 32], 3).unwrap();
        let mut op_pq = HashMerkleKeypair::from_seed([0xb1; 32], 3).unwrap();
        let mut attacker_pq = HashMerkleKeypair::from_seed([0xff; 32], 2).unwrap();

        let mut overlay = PqWotOverlay::new();

        // 1. Register initial HybridDual PQ bindings for trusted seed and operator
        let seed_bind = PqIdentityBinding::create_initial(
            &seed_sk,
            &mut seed_pq_1,
            WotRole::Arbiter,
            1_700_000_000,
        )
        .unwrap();
        assert_eq!(seed_bind.pq_signature.leaf_index, 0);
        overlay
            .ingest_identity_binding(seed_bind, PostAlgebraicMode::HybridDual)
            .unwrap();

        let op_bind = PqIdentityBinding::create_initial(
            &op_sk,
            &mut op_pq,
            WotRole::PoolOperator,
            1_700_000_010,
        )
        .unwrap();
        overlay
            .ingest_identity_binding(op_bind, PostAlgebraicMode::HybridDual)
            .unwrap();

        // 2. Simulated Shor ECDSA compromise of `seed_sk`!
        //    Attacker possesses `seed_sk` and tries to overwrite `seed_pq_1` with `attacker_pq`
        //    using `create_initial` at a newer timestamp -> MUST FAIL CLOSED!
        let shor_hijack = PqIdentityBinding::create_initial(
            &seed_sk,
            &mut attacker_pq,
            WotRole::Arbiter,
            1_700_000_500,
        )
        .unwrap();
        let hijack_err = overlay
            .ingest_identity_binding(shor_hijack, PostAlgebraicMode::HybridDual)
            .unwrap_err();
        assert!(
            hijack_err.contains("Shor key-hijack protection"),
            "got: {hijack_err}"
        );

        // 3. Seed issues a post-algebraic Vouch (weight 80) for Operator
        let vouch = PqWotAttestation::create_signed(
            seed_sk.compressed_pubkey(),
            Some(&seed_sk),
            &mut seed_pq_1,
            op_sk.compressed_pubkey(),
            Some(op_pq.root()),
            WotRole::PoolOperator,
            AttestationKind::Vouch { weight: 80 },
            1_700_000_100,
            [0x01; 32],
        )
        .unwrap();
        overlay
            .ingest_attestation(vouch, WotRole::Arbiter, PostAlgebraicMode::HybridDual)
            .unwrap();

        let seeds = vec![(seed_sk.compressed_pubkey(), WotRole::Arbiter)];
        assert_eq!(
            overlay.evaluate_seed_posture(&seeds, &op_sk.compressed_pubkey(), WotRole::PoolOperator),
            (80, false)
        );

        // 4. Tier-3 Emergency (`HashOnlyEmergency`, zero ECDSA signatures!):
        //    Seed rotates `seed_pq_1 -> seed_pq_2` using ONLY pure-SHA256 WOTS+-Merkle signatures
        //    (`identity_sk = None`) and then revokes Operator in `HashOnlyEmergency` mode!
        let pq_only_rot = PqIdentityBinding::create_rotation(
            seed_sk.compressed_pubkey(),
            None,
            &mut seed_pq_1,
            &mut seed_pq_2,
            WotRole::Arbiter,
            1_700_001_000,
        )
        .unwrap();
        overlay
            .ingest_identity_binding(pq_only_rot, PostAlgebraicMode::HashOnlyEmergency)
            .unwrap();
        assert_eq!(
            overlay.active_pq_root(&seed_sk.compressed_pubkey(), WotRole::Arbiter),
            Some(seed_pq_2.root())
        );

        let pq_only_revoke = PqWotAttestation::create_signed(
            seed_sk.compressed_pubkey(),
            None,
            &mut seed_pq_2,
            op_sk.compressed_pubkey(),
            Some(op_pq.root()),
            WotRole::PoolOperator,
            AttestationKind::Revoke {
                reason_hash: [0xee; 32],
            },
            1_700_001_100,
            [0x02; 32],
        )
        .unwrap();
        overlay
            .ingest_attestation(
                pq_only_revoke,
                WotRole::Arbiter,
                PostAlgebraicMode::HashOnlyEmergency,
            )
            .unwrap();
        assert_eq!(
            overlay.evaluate_seed_posture(&seeds, &op_sk.compressed_pubkey(), WotRole::PoolOperator),
            (0, true)
        );
    }

    #[test]
    fn test_bond_delegation_anti_whale_spoofing_split_cap_revocation_and_mcqr_anchor() {
        let og_whale_sk = SecretKey::from_bytes([0x31; 32], Network::Mainnet).unwrap();
        let sybil_sk = SecretKey::from_bytes([0x32; 32], Network::Mainnet).unwrap();
        let op_a_sk = SecretKey::from_bytes([0x33; 32], Network::Mainnet).unwrap();
        let op_b_sk = SecretKey::from_bytes([0x34; 32], Network::Mainnet).unwrap();
        let op_c_sk = SecretKey::from_bytes([0x35; 32], Network::Mainnet).unwrap();
        let mut og_pq = HashMerkleKeypair::from_seed([0xc1; 32], 3).unwrap();
        let og_mcqr_root = og_pq.root();

        let whale_p2wpkh =
            Address::p2wpkh_from_pubkey(&og_whale_sk.compressed_pubkey(), Network::Mainnet)
                .encode();
        let whale_p2tr =
            Address::p2tr_from_xonly(&og_whale_sk.taproot_output_xonly(), Network::Mainnet)
                .encode();
        let whale_balance_willets = 1_000_0000_0000u64; // 1,000.00000000 MSC (#1)

        let mut ledger = BondCapacityLedger::new();

        // 1. Self-asserted whale `bond_address` without a delegation proof gets ZERO credit!
        assert_eq!(
            ledger.credited_bond_willets(
                "mainnet",
                &whale_p2wpkh,
                &sybil_sk.compressed_pubkey(),
                WotRole::Arbiter,
                whale_balance_willets,
                1_700_000_000,
                None,
            ),
            0
        );

        // 2. 0-MSC Sybil attempting to sign a delegation for `whale_p2wpkh` using `sybil_sk`
        //    MUST fail closed (`bond_pubkey does not control bond_address`)!
        assert!(BondDelegationProof::create_signed(
            "mainnet",
            whale_p2wpkh.clone(),
            &sybil_sk,
            None,
            sybil_sk.compressed_pubkey(),
            WotRole::Arbiter,
            10_000,
            1_700_000_000,
            None,
        )
        .is_err());

        // 3. Raw-key-at-rest Taproot (`P2TR`) bond address MUST be rejected!
        assert!(BondDelegationProof::create_signed(
            "mainnet",
            whale_p2tr,
            &og_whale_sk,
            None,
            op_a_sk.compressed_pubkey(),
            WotRole::Arbiter,
            10_000,
            1_700_000_000,
            None,
        )
        .is_err());

        // 4. OG holder co-bonds Operator A (60% = 6,000 bps) and Operator B (40% = 4,000 bps),
        //    dual-signed with OG's L1 `MCQR` pure-SHA256 `HashMerkleKeypair`!
        let del_a = BondDelegationProof::create_signed(
            "mainnet",
            whale_p2wpkh.clone(),
            &og_whale_sk,
            Some(&mut og_pq),
            op_a_sk.compressed_pubkey(),
            WotRole::Arbiter,
            6_000,
            1_700_000_100,
            Some(1_700_100_000),
        )
        .unwrap();
        let del_b = BondDelegationProof::create_signed(
            "mainnet",
            whale_p2wpkh.clone(),
            &og_whale_sk,
            Some(&mut og_pq),
            op_b_sk.compressed_pubkey(),
            WotRole::PoolOperator,
            4_000,
            1_700_000_100,
            Some(1_700_100_000),
        )
        .unwrap();

        ledger
            .ingest_delegation(
                del_a,
                1_700_000_200,
                PostAlgebraicMode::HybridDual,
                Some(&og_mcqr_root),
            )
            .unwrap();
        ledger
            .ingest_delegation(
                del_b,
                1_700_000_200,
                PostAlgebraicMode::HybridDual,
                Some(&og_mcqr_root),
            )
            .unwrap();

        // 5. Attempting to over-allocate even 1 extra bps (0.01%) to Operator C (`10_001 > 10_000`)
        //    MUST fail closed (defeating 1-to-N double-counting)!
        let del_c_overflow = BondDelegationProof::create_signed(
            "mainnet",
            whale_p2wpkh.clone(),
            &og_whale_sk,
            Some(&mut og_pq),
            op_c_sk.compressed_pubkey(),
            WotRole::SponsorRelay,
            1,
            1_700_000_150,
            None,
        )
        .unwrap();
        let over_err = ledger
            .ingest_delegation(
                del_c_overflow,
                1_700_000_200,
                PostAlgebraicMode::HybridDual,
                Some(&og_mcqr_root),
            )
            .unwrap_err();
        assert!(over_err.contains("over-allocated"), "got: {over_err}");

        // 6. Verify exact proportional bond credit & conservative alpha=0.25 (`2_500 bps`) trade cap,
        //    verified against L1 `MCQR` root!
        assert_eq!(
            ledger.credited_bond_willets(
                "mainnet",
                &whale_p2wpkh,
                &op_a_sk.compressed_pubkey(),
                WotRole::Arbiter,
                whale_balance_willets,
                1_700_000_500,
                Some(&og_mcqr_root),
            ),
            600_0000_0000
        );
        assert_eq!(
            ledger.max_trade_exposure_willets(
                "mainnet",
                &whale_p2wpkh,
                &op_a_sk.compressed_pubkey(),
                WotRole::Arbiter,
                whale_balance_willets,
                2_500, // alpha = 0.25x
                1_700_000_500,
                Some(&og_mcqr_root),
            ),
            150_0000_0000
        );

        // Wrong L1 MCQR root requirement -> 0 credit
        assert_eq!(
            ledger.credited_bond_willets(
                "mainnet",
                &whale_p2wpkh,
                &op_a_sk.compressed_pubkey(),
                WotRole::Arbiter,
                whale_balance_willets,
                1_700_000_500,
                Some(&[0x99; 32]),
            ),
            0
        );

        // 7. Pure-SHA256 emergency revocation (`HashOnlyEmergency`, `bond_sk = None`) by OG underwriter
        //    immediately strips Operator A's 6,000 bps and frees capacity for Operator C!
        let rev_a = BondRevocationProof::create_signed(
            "mainnet",
            whale_p2wpkh.clone(),
            None,
            og_whale_sk.compressed_pubkey(),
            Some(&mut og_pq),
            op_a_sk.compressed_pubkey(),
            WotRole::Arbiter,
            1_700_000_600,
        )
        .unwrap();
        ledger
            .ingest_revocation(
                rev_a,
                PostAlgebraicMode::HashOnlyEmergency,
                Some(&og_mcqr_root),
            )
            .unwrap();
        assert_eq!(
            ledger.credited_bond_willets(
                "mainnet",
                &whale_p2wpkh,
                &op_a_sk.compressed_pubkey(),
                WotRole::Arbiter,
                whale_balance_willets,
                1_700_000_601,
                Some(&og_mcqr_root),
            ),
            0
        );
    }

    #[test]
    fn test_qa_hardening_revocation_pairing_bech32_case_regtest_base58_lineage_and_leaf_safety() {
        // 1. `BondRevocationProof` forged `(bond_pq_root = Some(mcqr_root), pq_signature = None)`
        //    bypass attempt in `HybridDual` MUST fail `verify` / `ingest_revocation`!
        let bond_sk = SecretKey::from_bytes([0x41; 32], Network::Mainnet).unwrap();
        let op_a_sk = SecretKey::from_bytes([0x42; 32], Network::Mainnet).unwrap();
        let op_b_sk = SecretKey::from_bytes([0x43; 32], Network::Mainnet).unwrap();
        let mut bond_pq = HashMerkleKeypair::from_seed([0xd1; 32], 3).unwrap();
        let mcqr_root = bond_pq.root();
        let p2wpkh_lower =
            Address::p2wpkh_from_pubkey(&bond_sk.compressed_pubkey(), Network::Mainnet).encode();
        let p2wpkh_upper = p2wpkh_lower.to_ascii_uppercase();

        // Pre-validation before `sign_next()` must NOT burn a WOTS+ leaf on caller input errors
        let leaves_before = bond_pq.remaining_signatures();
        assert!(BondDelegationProof::create_signed(
            "mainnet",
            p2wpkh_lower.clone(),
            &bond_sk,
            Some(&mut bond_pq),
            op_a_sk.compressed_pubkey(),
            WotRole::Arbiter,
            0, // invalid share_bps
            1_700_000_100,
            None,
        )
        .is_err());
        assert_eq!(bond_pq.remaining_signatures(), leaves_before);

        // 2. BIP-173 Bech32 uppercase vs lowercase canonicalization:
        //    `create_signed` with uppercase `BC1Q...` normalizes to lowercase `bc1q...`,
        //    a tampered struct carrying non-canonical `BC1Q...` is rejected by `verify()`,
        //    and delegating 60% via `BC1Q...` + 50% via `bc1q...` is blocked at `11_000 > 10_000`!
        let del_via_upper = BondDelegationProof::create_signed(
            "mainnet",
            p2wpkh_upper.clone(),
            &bond_sk,
            Some(&mut bond_pq),
            op_a_sk.compressed_pubkey(),
            WotRole::Arbiter,
            6_000,
            1_700_000_100,
            None,
        )
        .unwrap();
        assert_eq!(del_via_upper.bond_address, p2wpkh_lower);
        assert!(del_via_upper.to_json().contains("\"kind\":\"bond_delegation\""));

        let mut tampered_upper = del_via_upper.clone();
        tampered_upper.bond_address = p2wpkh_upper.clone();
        assert!(tampered_upper
            .verify(PostAlgebraicMode::HybridDual, Some(&mcqr_root))
            .is_err());

        let mut ledger = BondCapacityLedger::new();
        ledger
            .ingest_delegation(
                del_via_upper,
                1_700_000_200,
                PostAlgebraicMode::HybridDual,
                Some(&mcqr_root),
            )
            .unwrap();
        // Querying `credited_bond_willets` with uppercase `BC1Q...` normalizes and returns exact credit
        assert_eq!(
            ledger.credited_bond_willets(
                "mainnet",
                &p2wpkh_upper,
                &op_a_sk.compressed_pubkey(),
                WotRole::Arbiter,
                100_0000_0000,
                1_700_000_200,
                Some(&mcqr_root),
            ),
            60_0000_0000
        );

        let del_b_over = BondDelegationProof::create_signed(
            "mainnet",
            p2wpkh_lower.clone(),
            &bond_sk,
            Some(&mut bond_pq),
            op_b_sk.compressed_pubkey(),
            WotRole::PoolOperator,
            5_000,
            1_700_000_110,
            None,
        )
        .unwrap();
        assert!(ledger
            .ingest_delegation(
                del_b_over,
                1_700_000_200,
                PostAlgebraicMode::HybridDual,
                Some(&mcqr_root),
            )
            .is_err());

        // Forged revocation with `bond_pq_root = Some(mcqr_root)` and `pq_signature = None` MUST fail!
        let forged_digest = compute_bond_revocation_digest(
            1,
            "mainnet",
            &p2wpkh_lower,
            &bond_sk.compressed_pubkey(),
            Some(&mcqr_root),
            &op_a_sk.compressed_pubkey(),
            WotRole::Arbiter,
            1_700_000_300,
        );
        let forged_rev = BondRevocationProof {
            version: 1,
            network: "mainnet".to_string(),
            bond_address: p2wpkh_lower.clone(),
            bond_pubkey: bond_sk.compressed_pubkey(),
            bond_pq_root: Some(mcqr_root),
            operator_pubkey: op_a_sk.compressed_pubkey(),
            role: WotRole::Arbiter,
            revoked_at: 1_700_000_300,
            ecdsa_signature: Some(bond_sk.sign_ecdsa_der(&forged_digest)),
            pq_signature: None,
        };
        assert!(forged_rev
            .verify(PostAlgebraicMode::HybridDual, Some(&mcqr_root))
            .is_err());
        assert!(ledger
            .ingest_revocation(forged_rev, PostAlgebraicMode::HybridDual, Some(&mcqr_root))
            .is_err());

        // Stale revocation (`revoked_at < existing.issued_at`) MUST NOT consume `used_wots_leaves`,
        // and valid revocation of the sole delegation prunes `ledger.delegations`!
        let leaves_used_before = ledger.used_wots_leaves.len();
        let stale_rev = BondRevocationProof::create_signed(
            "mainnet",
            p2wpkh_lower.clone(),
            Some(&bond_sk),
            bond_sk.compressed_pubkey(),
            Some(&mut bond_pq),
            op_a_sk.compressed_pubkey(),
            WotRole::Arbiter,
            1_700_000_050, // < 1_700_000_100
        )
        .unwrap();
        assert!(stale_rev.to_json().contains("\"kind\":\"bond_revocation\""));
        assert!(ledger
            .ingest_revocation(stale_rev, PostAlgebraicMode::HybridDual, Some(&mcqr_root))
            .is_err());
        assert_eq!(ledger.used_wots_leaves.len(), leaves_used_before);

        let valid_rev = BondRevocationProof::create_signed(
            "mainnet",
            p2wpkh_upper,
            Some(&bond_sk),
            bond_sk.compressed_pubkey(),
            Some(&mut bond_pq),
            op_a_sk.compressed_pubkey(),
            WotRole::Arbiter,
            1_700_000_400,
        )
        .unwrap();
        ledger
            .ingest_revocation(valid_rev, PostAlgebraicMode::HybridDual, Some(&mcqr_root))
            .unwrap();
        assert!(ledger.delegations.is_empty());

        // 3. Regtest Base58 `P2PKH` (`m...`/`n...`) and `P2SH-P2WPKH` (`2...`) MUST succeed on `"regtest"`,
        //    whereas Testnet Bech32 (`tb1q...`) MUST fail on `"regtest"`!
        let reg_sk = SecretKey::from_bytes([0x51; 32], Network::Regtest).unwrap();
        let reg_p2pkh =
            Address::p2pkh_from_pubkey(&reg_sk.compressed_pubkey(), Network::Regtest).encode();
        let reg_p2sh =
            Address::p2sh_p2wpkh_from_pubkey(&reg_sk.compressed_pubkey(), Network::Regtest)
                .encode();
        let tb_p2wpkh =
            Address::p2wpkh_from_pubkey(&reg_sk.compressed_pubkey(), Network::Testnet).encode();
        assert!(BondDelegationProof::create_signed(
            "regtest",
            reg_p2pkh,
            &reg_sk,
            None,
            op_a_sk.compressed_pubkey(),
            WotRole::Arbiter,
            5_000,
            1_700_000_100,
            None,
        )
        .is_ok());
        assert!(BondDelegationProof::create_signed(
            "regtest",
            reg_p2sh,
            &reg_sk,
            None,
            op_a_sk.compressed_pubkey(),
            WotRole::Arbiter,
            5_000,
            1_700_000_100,
            None,
        )
        .is_ok());
        assert!(BondDelegationProof::create_signed(
            "regtest",
            tb_p2wpkh,
            &reg_sk,
            None,
            op_a_sk.compressed_pubkey(),
            WotRole::Arbiter,
            5_000,
            1_700_000_100,
            None,
        )
        .is_err());

        // 4. `HashOnlyEmergency` MUST reject initial ECDSA-bootstrapped `PqIdentityBinding`,
        //    and `evaluate_seed_posture` MUST enforce `subject_pq_root` lineage & deduplicate seeds!
        let seed_sk = SecretKey::from_bytes([0x61; 32], Network::Mainnet).unwrap();
        let subj_sk = SecretKey::from_bytes([0x62; 32], Network::Mainnet).unwrap();
        let mut seed_pq = HashMerkleKeypair::from_seed([0xe1; 32], 3).unwrap();
        let mut subj_pq_1 = HashMerkleKeypair::from_seed([0xe2; 32], 3).unwrap();
        let mut subj_pq_2 = HashMerkleKeypair::from_seed([0xe3; 32], 3).unwrap();
        let mut hijacker_pq = HashMerkleKeypair::from_seed([0xe4; 32], 2).unwrap();

        let init_seed = PqIdentityBinding::create_initial(
            &seed_sk,
            &mut seed_pq,
            WotRole::Arbiter,
            1_700_000_000,
        )
        .unwrap();
        assert!(!init_seed
            .verify(PostAlgebraicMode::HashOnlyEmergency)
            .unwrap());

        let mut overlay = PqWotOverlay::new();
        assert!(overlay
            .ingest_identity_binding(init_seed.clone(), PostAlgebraicMode::HashOnlyEmergency)
            .is_err());
        overlay
            .ingest_identity_binding(init_seed, PostAlgebraicMode::HybridDual)
            .unwrap();

        // Seed vouches for `subj_sk` pinned to `subj_pq_1.root()`
        let vouch = PqWotAttestation::create_signed(
            seed_sk.compressed_pubkey(),
            Some(&seed_sk),
            &mut seed_pq,
            subj_sk.compressed_pubkey(),
            Some(subj_pq_1.root()),
            WotRole::PoolOperator,
            AttestationKind::Vouch { weight: 75 },
            1_700_000_100,
            [0x11; 32],
        )
        .unwrap();
        assert!(vouch.to_json().contains("\"kind\":\"pq_wot_attestation\""));
        overlay
            .ingest_attestation(vouch, WotRole::Arbiter, PostAlgebraicMode::HybridDual)
            .unwrap();

        // Duplicate seed list `[(seed, Arbiter), (seed, Arbiter)]`
        let dup_seeds = vec![
            (seed_sk.compressed_pubkey(), WotRole::Arbiter),
            (seed_sk.compressed_pubkey(), WotRole::Arbiter),
        ];
        // Before `subj_sk` registers `subj_pq_1`, pinned vouch yields 0 weight!
        assert_eq!(
            overlay.evaluate_seed_posture(
                &dup_seeds,
                &subj_sk.compressed_pubkey(),
                WotRole::PoolOperator
            ),
            (0, false)
        );

        // If hijacker binds `subj_sk` to `hijacker_pq` first on an isolated node, pinned vouch STILL yields 0!
        let mut hijacked_overlay = overlay.clone();
        let hijack_bind = PqIdentityBinding::create_initial(
            &subj_sk,
            &mut hijacker_pq,
            WotRole::PoolOperator,
            1_700_000_150,
        )
        .unwrap();
        hijacked_overlay
            .ingest_identity_binding(hijack_bind, PostAlgebraicMode::HybridDual)
            .unwrap();
        assert_eq!(
            hijacked_overlay.evaluate_seed_posture(
                &dup_seeds,
                &subj_sk.compressed_pubkey(),
                WotRole::PoolOperator
            ),
            (0, false)
        );

        // Once honest `subj_sk` binds `subj_pq_1` AND rotates `subj_pq_1 -> subj_pq_2`,
        // `evaluate_seed_posture` credits 75 (NOT 150 from duplicate seed!) across both!
        let subj_bind_1 = PqIdentityBinding::create_initial(
            &subj_sk,
            &mut subj_pq_1,
            WotRole::PoolOperator,
            1_700_000_150,
        )
        .unwrap();
        overlay
            .ingest_identity_binding(subj_bind_1, PostAlgebraicMode::HybridDual)
            .unwrap();
        assert_eq!(
            overlay.evaluate_seed_posture(
                &dup_seeds,
                &subj_sk.compressed_pubkey(),
                WotRole::PoolOperator
            ),
            (75, false)
        );

        let subj_rot_2 = PqIdentityBinding::create_rotation(
            subj_sk.compressed_pubkey(),
            None,
            &mut subj_pq_1,
            &mut subj_pq_2,
            WotRole::PoolOperator,
            1_700_000_200,
        )
        .unwrap();
        overlay
            .ingest_identity_binding(subj_rot_2, PostAlgebraicMode::HashOnlyEmergency)
            .unwrap();
        assert_eq!(
            overlay.evaluate_seed_posture(
                &dup_seeds,
                &subj_sk.compressed_pubkey(),
                WotRole::PoolOperator
            ),
            (75, false)
        );
    }

    #[test]
    fn test_pq_wot_json_roundtrip_and_strict_malformed_rejection() {
        let sk1 = SecretKey::from_bytes([0x71; 32], Network::Regtest).unwrap();
        let sk2 = SecretKey::from_bytes([0x72; 32], Network::Regtest).unwrap();
        let kp1 = HashMerkleKeypair::from_seed([0xf1; 32], 2).unwrap();
        let kp2 = HashMerkleKeypair::from_seed([0xf2; 32], 2).unwrap();
        let bond_addr =
            Address::p2wpkh_from_pubkey(&sk1.compressed_pubkey(), Network::Regtest).encode();

        let b_init = PqIdentityBinding::create_initial_at_leaf(
            &sk1,
            &kp1,
            0,
            WotRole::Arbiter,
            1_700_000_000,
        )
        .unwrap();
        let b_rot = PqIdentityBinding::create_rotation_at_leaves(
            sk1.compressed_pubkey(),
            None,
            &kp1,
            1,
            &kp2,
            0,
            WotRole::Arbiter,
            1_700_000_100,
        )
        .unwrap();
        let att_vouch = PqWotAttestation::create_signed_at_leaf(
            sk1.compressed_pubkey(),
            Some(&sk1),
            &kp2,
            1,
            sk2.compressed_pubkey(),
            None,
            WotRole::Seller,
            AttestationKind::Vouch { weight: 90 },
            1_700_000_200,
            [0x33; 32],
        )
        .unwrap();
        let att_rev = PqWotAttestation::create_signed_at_leaf(
            sk1.compressed_pubkey(),
            None,
            &kp2,
            2,
            sk2.compressed_pubkey(),
            None,
            WotRole::Seller,
            AttestationKind::Revoke {
                reason_hash: [0x44; 32],
            },
            1_700_000_300,
            [0x34; 32],
        )
        .unwrap();
        let del = BondDelegationProof::create_signed_at_leaf(
            "regtest",
            bond_addr.clone(),
            &sk1,
            Some((&kp1, 2)),
            sk2.compressed_pubkey(),
            WotRole::PoolOperator,
            7_500,
            1_700_000_400,
            Some(1_700_010_000),
        )
        .unwrap();
        let rev = BondRevocationProof::create_signed_at_leaf(
            "regtest",
            bond_addr,
            None,
            sk1.compressed_pubkey(),
            Some((&kp1, 3)),
            sk2.compressed_pubkey(),
            WotRole::PoolOperator,
            1_700_000_500,
        )
        .unwrap();

        assert_eq!(PqIdentityBinding::from_json(&b_init.to_json()).unwrap(), b_init);
        assert_eq!(PqIdentityBinding::from_json(&b_rot.to_json()).unwrap(), b_rot);
        assert_eq!(PqWotAttestation::from_json(&att_vouch.to_json()).unwrap(), att_vouch);
        assert_eq!(PqWotAttestation::from_json(&att_rev.to_json()).unwrap(), att_rev);
        assert_eq!(BondDelegationProof::from_json(&del.to_json()).unwrap(), del);
        assert_eq!(BondRevocationProof::from_json(&rev.to_json()).unwrap(), rev);

        // Unified parser round-trips and enforces expected_signer_pq_root anchor fail-closed
        let parsed_rot = parse_pq_wot_artifact_json(&b_rot.to_json()).unwrap();
        assert!(!parsed_rot
            .verify(PostAlgebraicMode::HashOnlyEmergency, None)
            .unwrap());
        assert!(!parsed_rot
            .verify(PostAlgebraicMode::HashOnlyEmergency, Some(&kp2.root()))
            .unwrap());
        assert!(parsed_rot
            .verify(PostAlgebraicMode::HashOnlyEmergency, Some(&kp1.root()))
            .unwrap());

        let parsed_att = parse_pq_wot_artifact_json(&att_rev.to_json()).unwrap();
        assert!(!parsed_att
            .verify(PostAlgebraicMode::HashOnlyEmergency, None)
            .unwrap());
        assert!(!parsed_att
            .verify(PostAlgebraicMode::HashOnlyEmergency, Some(&kp1.root()))
            .unwrap());
        assert!(parsed_att
            .verify(PostAlgebraicMode::HashOnlyEmergency, Some(&kp2.root()))
            .unwrap());

        let parsed_del = parse_pq_wot_artifact_json(&del.to_json()).unwrap();
        assert!(parsed_del
            .verify(PostAlgebraicMode::HashOnlyEmergency, Some(&kp1.root()))
            .unwrap());

        // Reject unknown fields, duplicate fields, and oversized JSON
        let with_extra = b_init.to_json().replacen('{', "{\"extra\":1,", 1);
        assert!(parse_pq_wot_artifact_json(&with_extra).is_err());
        let with_dup = b_init.to_json().replacen('{', "{\"version\":1,", 1);
        assert!(parse_pq_wot_artifact_json(&with_dup).is_err());
        let huge = " ".repeat(MAX_PQ_ARTIFACT_JSON_BYTES + 1);
        assert!(parse_pq_wot_artifact_json(&huge).is_err());

        // Wave 3B: per-parser strict negatives for EVERY type, not only the
        // unified parser / PqIdentityBinding path above. Each parser must
        // fail closed on unknown fields, duplicate keys, and malformed hashes.
        fn corrupt_hex_after(json: &str, key: &str) -> String {
            let pat = format!("\"{}\":\"", key);
            let start = json.find(&pat).expect("key present") + pat.len();
            let mut out = json.to_string();
            out.replace_range(start..start + 1, "z");
            out
        }
        // PqWotAttestation
        let att_json = att_vouch.to_json();
        assert!(PqWotAttestation::from_json(
            &att_json.replacen('{', "{\"extra\":1,", 1)
        )
        .is_err());
        assert!(PqWotAttestation::from_json(
            &att_json.replacen('{', "{\"kind\":\"pq_wot_attestation\",", 1)
        )
        .is_err());
        assert!(
            PqWotAttestation::from_json(&corrupt_hex_after(&att_json, "issuer_pq_root")).is_err()
        );
        // BondDelegationProof
        let del_json = del.to_json();
        assert!(BondDelegationProof::from_json(
            &del_json.replacen('{', "{\"extra\":1,", 1)
        )
        .is_err());
        assert!(BondDelegationProof::from_json(
            &del_json.replacen('{', "{\"kind\":\"bond_delegation\",", 1)
        )
        .is_err());
        assert!(
            BondDelegationProof::from_json(&corrupt_hex_after(&del_json, "bond_pq_root")).is_err()
        );
        // share_bps above the 10,000 cap must be rejected, never coerced
        assert!(BondDelegationProof::from_json(
            &del_json.replacen("\"share_bps\":7500", "\"share_bps\":10001", 1)
        )
        .is_err());
        // BondRevocationProof
        let rev_json = rev.to_json();
        assert!(BondRevocationProof::from_json(
            &rev_json.replacen('{', "{\"extra\":1,", 1)
        )
        .is_err());
        assert!(BondRevocationProof::from_json(
            &rev_json.replacen('{', "{\"kind\":\"bond_revocation\",", 1)
        )
        .is_err());
        assert!(
            BondRevocationProof::from_json(&corrupt_hex_after(&rev_json, "bond_pubkey")).is_err()
        );
        // PqIdentityBinding via its own from_json (not only the unified parser)
        let bind_json = b_init.to_json();
        assert!(
            PqIdentityBinding::from_json(&corrupt_hex_after(&bind_json, "pq_root")).is_err()
        );
    }
}
