//! Production Rust Shielded Wallet Engine & Localhost HTTP Daemon (`ShieldedWallet` +
//! `ShieldedWalletServer`) retiring CPython (`poc/qt_proxy.py`) from live secret paths.
//!
//! - Holds user spend + Hybrid PQ (`ML-KEM-768 + X25519`) view keys in `Drop`-zeroized
//!   memory (`SecretScalar` / `SecretBytes` / volatile `zeroize_bytes` on `mlkem768_dk`).
//! - Encrypts/decrypts block-padded Hybrid PQ note envelopes (`env_version = 2`) with
//!   FIPS 203 ML-KEM-768 + X25519 KEM, SHAKE-256 stream cipher, and constant-time SHA3-256 MAC.
//! - Exports read-only PQ auditor view keys (`AuditorViewKey`) without exposing `spend_sk`.
//! - Syncs with `ShieldedPoolServer`, selects power-of-two Triptych decoy rings, proves
//!   M2 transfers natively in Rust, and serves a localhost Bearer-authenticated JSON API
//!   for Mastercoin-Qt and web/CLI wallets.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::{Duration, Instant};

use mastercoin_wire::hex;

use crate::keccak::{sha3_256, shake256};
use crate::pool_server::PoolNoteRecord;
use crate::pq_kem::{
    derive_hybrid_pq_keypair, hybrid_decaps, hybrid_encaps_deterministic, HybridPQKeypair,
    MLKEM768_CT_BYTES,
};
use crate::secp256k1::{
    asset_generator, hash_scalar, mul_g_ct, pedersen_commit_asset, point_add,
    random_scalar_from_urandom, AffinePoint, Scalar,
};
use crate::shielded_m2::{
    prove_transfer_m2, BlindedOutputSpecM2, DecoyInputWitnessM2,
};
use crate::subaddress::{
    encrypt_subaddress_note_envelope, ShieldedNetwork, ShieldedSubaddress, SubaddressIndex,
    SubaddressViewKey, SubaddressWallet, ENV_VERSION_SUBADDR_V3,
};
use crate::timing::{
    drain_and_shed_overload, read_http_request_with_deadline, write_http_json_graceful,
    ConcurrencyCap, HttpReadOutcome, ResponsePacer, WalletTimingPolicy, WorkerTracker,
    DEFAULT_HTTP_BODY_READ_TIMEOUT, DEFAULT_HTTP_HEADER_READ_TIMEOUT,
    DEFAULT_MAX_CONCURRENT_HTTP_CONNS, DEFAULT_MAX_CONNS_PER_PEER, DEFAULT_MAX_HTTP_INTAKE_CONNS,
};
use crate::triptych::compute_triptych_nullifier;
use crate::zeroize::{ct_eq_bytes, zeroize_bytes, zeroize_u64s, SecretBytes, SecretScalar};

pub const ENV_VERSION_HYBRID_PQ: u8 = 2;
const ENVELOPE_BLOCK_SIZE: usize = 80;
const MAX_TRACKED_ISSUED_SUBADDRESSES: usize = 1_024;

/// Public Hybrid PQ shielded receiving address (v1 primary).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridShieldedAddress {
    pub spend_pk: [u8; 33],
    pub x25519_pk: [u8; 32],
    pub mlkem768_ek: Vec<u8>,
}

/// Unified shielded recipient accepting either a v1 primary `msc1...` address or a
/// v2 PQ-safe Monero-style `msc1...` subaddress.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShieldedRecipient {
    Primary(HybridShieldedAddress),
    Subaddress(ShieldedSubaddress),
}

impl ShieldedRecipient {
    /// Decode either a version-2 PQ subaddress `msc1...` or a version-1 primary `msc1...` (mainnet).
    pub fn decode_unified(raw: &str) -> Result<Self, String> {
        Self::decode_unified_for_network(raw, ShieldedNetwork::Mainnet)
    }

    /// Decode either a v2 subaddress or v1 primary address for `expected` network,
    /// rejecting addresses belonging to a different network.
    pub fn decode_unified_for_network(
        raw: &str,
        expected: ShieldedNetwork,
    ) -> Result<Self, String> {
        let (detected, recipient) = Self::decode_unified_any(raw)?;
        if !expected.hrp_matches(detected) {
            return Err(format!(
                "shielded address network mismatch: expected '{}...' ({}) but got '{}...' ({})",
                expected.prefix(),
                expected.as_str(),
                detected.prefix(),
                detected.as_str()
            ));
        }
        Ok(recipient)
    }

    /// Decode either a v2 subaddress or v1 primary address for any known network (`msc1`, `tmsc1`, `rmsc1`).
    pub fn decode_unified_any(raw: &str) -> Result<(ShieldedNetwork, Self), String> {
        match ShieldedSubaddress::decode_unified_any(raw) {
            Ok((net, sub)) => Ok((net, Self::Subaddress(sub))),
            Err(v2_err) => match HybridShieldedAddress::decode_unified_any(raw) {
                Ok((net, prim)) => Ok((net, Self::Primary(prim))),
                Err(v1_err) => {
                    if (v1_err.contains("decoded length") && !v2_err.contains("decoded length"))
                        || v2_err.contains("checksum mismatch")
                        || v2_err.contains("invalid secp256k1")
                        || v2_err.contains("ML-KEM")
                    {
                        Err(v2_err)
                    } else {
                        Err(v1_err)
                    }
                }
            },
        }
    }
}

const BECH32_ALPHABET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const SHIELDED_ADDR_HRP: &str = "msc";
const SHIELDED_ADDR_VERSION: u8 = 1;
const SHIELDED_ADDR_DOMAIN: &[u8] = b"Mastercoin:ShieldedAddr:v1:";
const MLKEM768_EK_BYTES: usize = 1184;
const SHIELDED_ADDR_PAYLOAD_BYTES: usize = 1 + 33 + 32 + MLKEM768_EK_BYTES; // 1250

fn shielded_addr_checksum_for_hrp(payload: &[u8], hrp: &str) -> [u8; 4] {
    let extra = if hrp == SHIELDED_ADDR_HRP { 0 } else { hrp.len() + 1 };
    let mut pre = Vec::with_capacity(SHIELDED_ADDR_DOMAIN.len() + extra + payload.len());
    pre.extend_from_slice(SHIELDED_ADDR_DOMAIN);
    if hrp != SHIELDED_ADDR_HRP {
        pre.extend_from_slice(hrp.as_bytes());
        pre.push(b':');
    }
    pre.extend_from_slice(payload);
    let h1 = crate::sha256::sha256(&pre);
    let h2 = crate::sha256::sha256(&h1);
    [h2[0], h2[1], h2[2], h2[3]]
}

fn encode_bech32_alphabet_bytes(raw: &[u8]) -> String {
    let mut out = String::with_capacity((raw.len() * 8 + 4) / 5);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in raw {
        acc = (acc << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BECH32_ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BECH32_ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn decode_bech32_alphabet_bytes(data: &str) -> Result<Vec<u8>, String> {
    if data.is_empty() {
        return Err("empty base32 payload".into());
    }
    let mut rev = [-1i8; 128];
    for (i, &c) in BECH32_ALPHABET.iter().enumerate() {
        rev[c as usize] = i as i8;
    }
    let mut out = Vec::with_capacity((data.len() * 5) / 8);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for b in data.bytes() {
        if b >= 128 || rev[b as usize] < 0 {
            return Err("invalid base32 character in shielded address".into());
        }
        acc = (acc << 5) | (rev[b as usize] as u32);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits >= 5 || (acc & ((1u32 << bits) - 1)) != 0 {
        return Err("non-canonical trailing padding in shielded address".into());
    }
    Ok(out)
}

impl HybridShieldedAddress {
    /// Encode this Hybrid PQ receiving address as a single checksummed mainnet `msc1...` string (zero JSON).
    pub fn encode_unified(&self) -> Result<String, String> {
        self.encode_unified_for_network(ShieldedNetwork::Mainnet)
    }

    /// Encode this Hybrid PQ receiving address for a specific network (`msc1...` mainnet, `tmsc1...` signet/testnet, `rmsc1...` regtest).
    pub fn encode_unified_for_network(&self, network: ShieldedNetwork) -> Result<String, String> {
        if self.spend_pk[0] != 0x02 && self.spend_pk[0] != 0x03 {
            return Err("spend_pk must be a 33-byte compressed secp256k1 point".into());
        }
        if self.x25519_pk.iter().all(|&b| b == 0) {
            return Err("x25519_pk cannot be all zeros".into());
        }
        if self.mlkem768_ek.len() != MLKEM768_EK_BYTES
            || self.mlkem768_ek.iter().all(|&b| b == 0)
        {
            return Err(format!(
                "mlkem768_ek must be {} non-zero bytes",
                MLKEM768_EK_BYTES
            ));
        }
        let hrp = network.hrp();
        let mut wire = Vec::with_capacity(SHIELDED_ADDR_PAYLOAD_BYTES + 4);
        wire.push(SHIELDED_ADDR_VERSION);
        wire.extend_from_slice(&self.spend_pk);
        wire.extend_from_slice(&self.x25519_pk);
        wire.extend_from_slice(&self.mlkem768_ek);
        let cksum = shielded_addr_checksum_for_hrp(&wire, hrp);
        wire.extend_from_slice(&cksum);
        Ok(format!("{hrp}1{}", encode_bech32_alphabet_bytes(&wire)))
    }

    /// Decode and verify a checksummed mainnet `msc1...` unified Hybrid PQ shielded address.
    pub fn decode_unified(raw: &str) -> Result<Self, String> {
        Self::decode_unified_for_network(raw, ShieldedNetwork::Mainnet)
    }

    /// Decode and verify a checksummed unified Hybrid PQ shielded address for `expected` network,
    /// rejecting addresses belonging to a different network.
    pub fn decode_unified_for_network(
        raw: &str,
        expected: ShieldedNetwork,
    ) -> Result<Self, String> {
        let (detected, addr) = Self::decode_unified_any(raw)?;
        if !expected.hrp_matches(detected) {
            return Err(format!(
                "shielded address network mismatch: expected '{}...' ({}) but got '{}...' ({})",
                expected.prefix(),
                expected.as_str(),
                detected.prefix(),
                detected.as_str()
            ));
        }
        Ok(addr)
    }

    /// Decode and verify a checksummed unified Hybrid PQ shielded address for any known network (`msc1`, `tmsc1`, `rmsc1`).
    pub fn decode_unified_any(raw: &str) -> Result<(ShieldedNetwork, Self), String> {
        let s = raw.trim();
        if s.len() > 2200 {
            return Err("shielded address exceeds maximum length".into());
        }
        let has_lower = s.bytes().any(|b| b.is_ascii_lowercase());
        let has_upper = s.bytes().any(|b| b.is_ascii_uppercase());
        if has_lower && has_upper {
            return Err("shielded address must not mix uppercase and lowercase".into());
        }
        let lower = s.to_ascii_lowercase();
        let Some((network, data_part)) = ShieldedNetwork::split_prefix(&lower) else {
            return Err("shielded address must start with 'msc1', 'tmsc1', or 'rmsc1'".into());
        };
        let wire = decode_bech32_alphabet_bytes(data_part)?;
        if wire.len() != SHIELDED_ADDR_PAYLOAD_BYTES + 4 {
            return Err(format!(
                "shielded address decoded length {} != expected {}",
                wire.len(),
                SHIELDED_ADDR_PAYLOAD_BYTES + 4
            ));
        }
        let (payload, cksum) = wire.split_at(SHIELDED_ADDR_PAYLOAD_BYTES);
        let expected = shielded_addr_checksum_for_hrp(payload, network.hrp());
        if !ct_eq_bytes(cksum, &expected) {
            return Err("shielded address checksum mismatch (corrupted or mistyped)".into());
        }
        if payload[0] != SHIELDED_ADDR_VERSION {
            return Err(format!("unsupported shielded address version {}", payload[0]));
        }
        let mut spend_pk = [0u8; 33];
        spend_pk.copy_from_slice(&payload[1..34]);
        if spend_pk[0] != 0x02 && spend_pk[0] != 0x03 {
            return Err("invalid compressed spend_pk prefix".into());
        }
        let mut x25519_pk = [0u8; 32];
        x25519_pk.copy_from_slice(&payload[34..66]);
        if x25519_pk.iter().all(|&b| b == 0) {
            return Err("x25519_pk cannot be all zeros".into());
        }
        let mlkem768_ek = payload[66..SHIELDED_ADDR_PAYLOAD_BYTES].to_vec();
        if mlkem768_ek.iter().all(|&b| b == 0) {
            return Err("mlkem768_ek cannot be all zeros".into());
        }
        Ok((
            network,
            Self {
                spend_pk,
                x25519_pk,
                mlkem768_ek,
            },
        ))
    }
}

/// Read-only Hybrid PQ auditor view key (can decrypt incoming notes & memos, CANNOT spend).
pub struct AuditorViewKey {
    pub spend_pk: [u8; 33],
    pq_kp: HybridPQKeypair,
}

impl Drop for AuditorViewKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.pq_kp.x25519_sk);
        zeroize_bytes(&mut self.pq_kp.mlkem768_dk);
    }
}

impl AuditorViewKey {
    pub fn x25519_sk_bytes(&self) -> &[u8; 32] {
        &self.pq_kp.x25519_sk
    }

    pub fn mlkem768_dk_bytes(&self) -> &[u8] {
        &self.pq_kp.mlkem768_dk
    }

    /// Decrypt an incoming Hybrid PQ envelope (`env_version = 2`), returning
    /// `(asset_id, amount, total_blinding, memo, stealth_tweak)` if addressed to this wallet.
    pub fn try_decrypt_note(
        &self,
        expected_note_pk: &[u8; 33],
        envelope: &[u8],
    ) -> Option<DecryptedNote> {
        let (note, _tweak) = decrypt_hybrid_envelope_inner(&self.spend_pk, &self.pq_kp, expected_note_pk, envelope)?;
        Some(note)
    }
}

/// Decrypted incoming note payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecryptedNote {
    pub asset_id: u32,
    pub amount: u64,
    pub total_blinding: [u8; 32],
    pub memo: Vec<u8>,
}

/// Owned note tracked by [`ShieldedWallet`] (includes derived one-time stealth `note_sk`).
pub struct OwnedNote {
    pub pool_index: usize,
    pub subaddress: Option<SubaddressIndex>,
    pub asset_id: u32,
    pub amount: u64,
    pub total_blinding: SecretScalar,
    pub note_sk: SecretScalar,
    pub nullifier: [u8; 33],
    pub spent: bool,
    pub memo: Vec<u8>,
}

fn read_urandom_32() -> [u8; 32] {
    let mut buf = [0u8; 32];
    crate::secp256k1::fill_os_random(&mut buf);
    buf
}

fn envelope_mac(key: &[u8; 32], eph_pk: &[u8; 32], mlkem_ct: &[u8], ct: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(32 + 32 + 32 + mlkem_ct.len() + ct.len());
    buf.extend_from_slice(b"Mastercoin:HybridEnvMAC:v2");
    buf.extend_from_slice(key);
    buf.extend_from_slice(eph_pk);
    buf.extend_from_slice(mlkem_ct);
    buf.extend_from_slice(ct);
    sha3_256(&buf)
}

/// Encrypt a shielded note `(asset_id, amount, total_blinding, memo)` to `recipient`
/// using Hybrid ML-KEM-768 + X25519, returning `(one_time_note_pk, envelope_bytes)`.
pub fn encrypt_hybrid_note_envelope(
    recipient: &HybridShieldedAddress,
    asset_id: u32,
    amount: u64,
    total_blinding: Scalar,
    memo: &[u8],
) -> Result<([u8; 33], Vec<u8>), String> {
    if memo.len() > 65_000 {
        return Err("memo exceeds max length".to_string());
    }
    let eph_sk = read_urandom_32();
    let mlkem_msg = read_urandom_32();
    let (mut ss_hybrid, eph_pk, mlkem_ct) = hybrid_encaps_deterministic(
        &recipient.x25519_pk,
        &recipient.mlkem768_ek,
        &eph_sk,
        &mlkem_msg,
    )?;

    let tweak = hash_scalar(b"Mastercoin:StealthTweak:v2", &[&ss_hybrid]);
    let spend_pt = AffinePoint::from_bytes(&recipient.spend_pk).map_err(|e| e.to_string())?;
    let note_pk = point_add(spend_pt, mul_g_ct(tweak)).to_bytes();

    // Plaintext: asset_id(4) || amount(8) || total_blinding(32) || memo_len(2) || memo || zero-pad to 80B multiple
    let raw_len = 4 + 8 + 32 + 2 + memo.len();
    let padded_len = raw_len.div_ceil(ENVELOPE_BLOCK_SIZE) * ENVELOPE_BLOCK_SIZE;
    let mut pt = vec![0u8; padded_len];
    pt[0..4].copy_from_slice(&asset_id.to_be_bytes());
    pt[4..12].copy_from_slice(&amount.to_be_bytes());
    pt[12..44].copy_from_slice(&total_blinding.to_be_bytes());
    pt[44..46].copy_from_slice(&(memo.len() as u16).to_be_bytes());
    pt[46..46 + memo.len()].copy_from_slice(memo);

    // Derive stream key and MAC key from ss_hybrid
    let mut enc_in = b"Mastercoin:HybridEnvEnc:v2".to_vec();
    enc_in.extend_from_slice(&ss_hybrid);
    let keystream = shake256(&enc_in, padded_len);
    let mut ct = vec![0u8; padded_len];
    for i in 0..padded_len {
        ct[i] = pt[i] ^ keystream[i];
    }
    let mut mac_in = b"Mastercoin:HybridEnvMacKey:v2".to_vec();
    mac_in.extend_from_slice(&ss_hybrid);
    let mut mac_key = sha3_256(&mac_in);
    let mac = envelope_mac(&mac_key, &eph_pk, &mlkem_ct, &ct);

    zeroize_bytes(&mut ss_hybrid);
    zeroize_bytes(&mut mac_key);
    zeroize_bytes(&mut pt);

    // Wire: version(1) || eph_pk(32) || mlkem_ct(1088) || mac(32) || ct(padded_len)
    let mut env = Vec::with_capacity(1 + 32 + MLKEM768_CT_BYTES + 32 + ct.len());
    env.push(ENV_VERSION_HYBRID_PQ);
    env.extend_from_slice(&eph_pk);
    env.extend_from_slice(&mlkem_ct);
    env.extend_from_slice(&mac);
    env.extend_from_slice(&ct);
    Ok((note_pk, env))
}

fn decrypt_hybrid_envelope_inner(
    spend_pk: &[u8; 33],
    pq_kp: &HybridPQKeypair,
    expected_note_pk: &[u8; 33],
    envelope: &[u8],
) -> Option<(DecryptedNote, Scalar)> {
    let min_len = 1 + 32 + MLKEM768_CT_BYTES + 32 + ENVELOPE_BLOCK_SIZE;
    if envelope.len() < min_len || envelope[0] != ENV_VERSION_HYBRID_PQ {
        return None;
    }
    let eph_pk: [u8; 32] = envelope[1..33].try_into().ok()?;
    let mlkem_ct = &envelope[33..33 + MLKEM768_CT_BYTES];
    let mac_stored = &envelope[33 + MLKEM768_CT_BYTES..33 + MLKEM768_CT_BYTES + 32];
    let ct = &envelope[33 + MLKEM768_CT_BYTES + 32..];
    if ct.len() % ENVELOPE_BLOCK_SIZE != 0 {
        return None;
    }

    let mut ss_hybrid = hybrid_decaps(pq_kp, &eph_pk, mlkem_ct).ok()?;
    let mut mac_in = b"Mastercoin:HybridEnvMacKey:v2".to_vec();
    mac_in.extend_from_slice(&ss_hybrid);
    let mut mac_key = sha3_256(&mac_in);
    let mac_expected = envelope_mac(&mac_key, &eph_pk, mlkem_ct, ct);
    let mac_ok = ct_eq_bytes(mac_stored, &mac_expected);
    zeroize_bytes(&mut mac_key);
    if !mac_ok {
        zeroize_bytes(&mut ss_hybrid);
        return None;
    }

    let tweak = hash_scalar(b"Mastercoin:StealthTweak:v2", &[&ss_hybrid]);
    let spend_pt = AffinePoint::from_bytes(spend_pk).ok()?;
    let derived_note_pk = point_add(spend_pt, mul_g_ct(tweak)).to_bytes();
    if !ct_eq_bytes(&derived_note_pk, expected_note_pk) {
        zeroize_bytes(&mut ss_hybrid);
        return None;
    }

    let mut enc_in = b"Mastercoin:HybridEnvEnc:v2".to_vec();
    enc_in.extend_from_slice(&ss_hybrid);
    let keystream = shake256(&enc_in, ct.len());
    zeroize_bytes(&mut ss_hybrid);

    let mut pt = vec![0u8; ct.len()];
    for i in 0..ct.len() {
        pt[i] = ct[i] ^ keystream[i];
    }
    let asset_id = u32::from_be_bytes(pt[0..4].try_into().ok()?);
    let amount = u64::from_be_bytes(pt[4..12].try_into().ok()?);
    let total_blinding: [u8; 32] = pt[12..44].try_into().ok()?;
    let memo_len = u16::from_be_bytes(pt[44..46].try_into().ok()?) as usize;
    if 46 + memo_len > pt.len() {
        zeroize_bytes(&mut pt);
        return None;
    }
    let memo = pt[46..46 + memo_len].to_vec();
    zeroize_bytes(&mut pt);

    Some((
        DecryptedNote {
            asset_id,
            amount,
            total_blinding,
            memo,
        },
        tweak,
    ))
}

/// Production Rust shielded wallet holding spend & Hybrid PQ keys in zeroized memory.
pub struct ShieldedWallet {
    root_seed: SecretBytes<32>,
    spend_sk: SecretScalar,
    pub spend_pk: [u8; 33],
    pq_kp: HybridPQKeypair,
    subaddresses: Option<SubaddressWallet>,
    issued_subaddresses: Vec<(SubaddressIndex, String)>,
    pub pool_addr: String,
    /// Active network determining the shielded address HRP (`msc1` mainnet, `tmsc1` signet/testnet, `rmsc1` regtest).
    pub network: ShieldedNetwork,
    /// Optional path to the encrypted `MCW1` wallet file backing this daemon (None = ephemeral).
    persistent_path: Option<std::path::PathBuf>,
    /// Optional RFC 1928 SOCKS5 proxy (e.g. `"127.0.0.1:9050"` for Tor `.onion` privacy transport).
    pub socks5_proxy: Option<String>,
    /// Per-session Tor stream-isolation token (RFC 1929 password), if any.
    pub isolation_token: Option<String>,
    /// Maximum client-side submission jitter in milliseconds (0 = disabled,
    /// the deterministic default used by tests).
    pub max_jitter_ms: u64,
    /// Fresh-note exit guard: warn/block exits of notes received fewer than
    /// this many pool epochs ago (0 = disabled).
    pub min_exit_epochs: u64,
    pub owned_notes: Vec<OwnedNote>,
    /// Monotonic global note index cursor used for incremental `GET /v2/notes?since=<N>` syncs.
    pub synced_note_count: usize,
    /// Cached `(commitment, note_pk)` curve points for all synced pool notes so decoy ring
    /// construction never needs to re-download historical Hybrid PQ envelopes.
    cached_ring_points: Vec<(AffinePoint, AffinePoint)>,
}

impl Drop for ShieldedWallet {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.pq_kp.x25519_sk);
        zeroize_bytes(&mut self.pq_kp.mlkem768_dk);
    }
}

impl ShieldedWallet {
    pub fn generate(pool_addr: impl Into<String>) -> Self {
        let mut seed = read_urandom_32();
        let wallet = Self::from_seed(&seed, pool_addr);
        zeroize_bytes(&mut seed);
        wallet
    }

    pub fn from_seed(seed: &[u8; 32], pool_addr: impl Into<String>) -> Self {
        let spend_sk = hash_scalar(b"Mastercoin:WalletSpend:v2", &[seed]);
        let spend_pk = mul_g_ct(spend_sk).to_bytes();
        let pq_kp = derive_hybrid_pq_keypair(seed);
        let subaddresses = SubaddressWallet::from_seed(seed).ok();
        Self {
            root_seed: SecretBytes::new(*seed),
            spend_sk: SecretScalar::new(spend_sk),
            spend_pk,
            pq_kp,
            subaddresses,
            issued_subaddresses: Vec::new(),
            pool_addr: pool_addr.into(),
            network: ShieldedNetwork::Mainnet,
            persistent_path: None,
            socks5_proxy: None,
            isolation_token: None,
            max_jitter_ms: 0,
            min_exit_epochs: 0,
            owned_notes: Vec::new(),
            synced_note_count: 0,
            cached_ring_points: Vec::new(),
        }
    }

    pub fn with_wallet_file(mut self, path: std::path::PathBuf) -> Self {
        self.persistent_path = Some(path);
        self
    }

    pub fn with_network(mut self, network: ShieldedNetwork) -> Self {
        self.network = network;
        self
    }

    pub fn persistent_path(&self) -> Option<&std::path::Path> {
        self.persistent_path.as_deref()
    }

    pub fn is_persistent(&self) -> bool {
        self.persistent_path.is_some()
    }

    pub fn seed_fingerprint(&self) -> String {
        crate::wallet_store::seed_fingerprint_hex(self.root_seed.as_bytes())
    }

    pub fn recovery_code(&self) -> String {
        crate::wallet_store::encode_recovery_code(self.root_seed.as_bytes())
    }

    pub fn export_seed_hex(&self) -> String {
        hex::encode(self.root_seed.as_bytes())
    }

    /// Encrypt the wallet's root seed and pool address as an authenticated `MCW1` backup blob.
    pub fn export_encrypted_backup_bytes(&self, passphrase: &str) -> Result<Vec<u8>, String> {
        if passphrase.len() < crate::wallet_store::MIN_BACKUP_PASSPHRASE_LEN {
            return Err(format!(
                "backup passphrase must be at least {} characters",
                crate::wallet_store::MIN_BACKUP_PASSPHRASE_LEN
            ));
        }
        crate::wallet_store::encrypt_wallet_bytes(
            self.root_seed.as_bytes(),
            &self.pool_addr,
            passphrase,
            crate::wallet_store::DEFAULT_KDF_ROUNDS,
        )
    }

    /// Replace the live wallet's deterministic keys from a restored 32-byte seed, scrubbing old
    /// key material and resetting sync state so the next `Sync Pool` rescans all notes cleanly.
    pub fn restore_from_seed(&mut self, seed: &[u8; 32], new_pool_addr: Option<String>) {
        zeroize_bytes(&mut self.pq_kp.x25519_sk);
        zeroize_bytes(&mut self.pq_kp.mlkem768_dk);
        let spend_sk = hash_scalar(b"Mastercoin:WalletSpend:v2", &[seed]);
        let spend_pk = mul_g_ct(spend_sk).to_bytes();
        let pq_kp = derive_hybrid_pq_keypair(seed);
        self.root_seed = SecretBytes::new(*seed);
        self.spend_sk = SecretScalar::new(spend_sk);
        self.spend_pk = spend_pk;
        self.pq_kp = pq_kp;
        if let Some(p) = new_pool_addr {
            if !p.trim().is_empty() {
                self.pool_addr = p;
            }
        }
        self.owned_notes.clear();
        self.synced_note_count = 0;
        self.cached_ring_points.clear();
    }

    pub fn with_socks5_proxy(mut self, proxy: impl Into<String>) -> Self {
        self.socks5_proxy = Some(proxy.into());
        self
    }

    /// Set the per-session Tor stream-isolation token (e.g. `wallet:<op>`).
    pub fn with_isolation_token(mut self, token: impl Into<String>) -> Self {
        self.isolation_token = Some(token.into());
        self
    }

    /// Set the maximum client-side submission jitter in milliseconds.
    pub fn with_max_jitter_ms(mut self, max_jitter_ms: u64) -> Self {
        self.max_jitter_ms = max_jitter_ms;
        self
    }

    /// Set the fresh-note exit guard threshold in pool epochs.
    pub fn with_min_exit_epochs(mut self, min_exit_epochs: u64) -> Self {
        self.min_exit_epochs = min_exit_epochs;
        self
    }

    pub fn address(&self) -> HybridShieldedAddress {
        HybridShieldedAddress {
            spend_pk: self.spend_pk,
            x25519_pk: self.pq_kp.x25519_pk,
            mlkem768_ek: self.pq_kp.mlkem768_ek.clone(),
        }
    }

    /// Derive and register a specific PQ-safe Monero-style subaddress `(major, minor)`.
    pub fn subaddress(&mut self, index: SubaddressIndex) -> Result<ShieldedSubaddress, String> {
        let net = self.network;
        let sub_w = self
            .subaddresses
            .as_mut()
            .ok_or_else(|| "subaddress wallet unavailable".to_string())?;
        let addr = sub_w.subaddress(index)?;
        let encoded = addr.encode_unified_for_network(net)?;
        self.record_issued_subaddress(index, encoded);
        Ok(addr)
    }

    /// Issue the next fresh external receiving subaddress for `account` (`minor = 1, 2, 3, ...`),
    /// registering it in the O(1) scan table.
    pub fn next_receiving_subaddress(
        &mut self,
        account: u32,
    ) -> Result<(SubaddressIndex, ShieldedSubaddress), String> {
        let net = self.network;
        let sub_w = self
            .subaddresses
            .as_mut()
            .ok_or_else(|| "subaddress wallet unavailable".to_string())?;
        let (idx, addr) = sub_w.next_receiving_subaddress(account)?;
        let encoded = addr.encode_unified_for_network(net)?;
        self.record_issued_subaddress(idx, encoded);
        Ok((idx, addr))
    }

    fn record_issued_subaddress(&mut self, index: SubaddressIndex, encoded: String) {
        if self
            .issued_subaddresses
            .iter()
            .any(|(existing, _)| *existing == index)
        {
            return;
        }
        if self.issued_subaddresses.len() >= MAX_TRACKED_ISSUED_SUBADDRESSES {
            self.issued_subaddresses.remove(0);
        }
        self.issued_subaddresses.push((index, encoded));
    }

    /// Return all subaddresses issued/derived during this session (bounded to
    /// `MAX_TRACKED_ISSUED_SUBADDRESSES`).
    pub fn issued_subaddresses(&self) -> &[(SubaddressIndex, String)] {
        &self.issued_subaddresses
    }

    /// Return the total count of `(major, minor)` subaddresses precomputed in the O(1) scan table.
    pub fn registered_subaddress_lookahead(&self) -> usize {
        self.subaddresses
            .as_ref()
            .map(|s| s.registered_subaddress_count())
            .unwrap_or(0)
    }

    /// Export a read-only PQ-safe subaddress view key (never exposes `spend_sk`).
    pub fn export_subaddress_view_key(&self) -> Result<SubaddressViewKey, String> {
        let sub_w = self
            .subaddresses
            .as_ref()
            .ok_or_else(|| "subaddress wallet unavailable".to_string())?;
        sub_w.export_view_key()
    }

    /// Export a read-only Hybrid PQ auditor view key (never exposes `spend_sk`).
    pub fn export_auditor_view_key(&self) -> AuditorViewKey {
        AuditorViewKey {
            spend_pk: self.spend_pk,
            pq_kp: self.pq_kp.clone(),
        }
    }

    /// Return unspent balances grouped by `asset_id` across both primary and subaddress notes.
    pub fn balances(&self) -> BTreeMap<u32, u64> {
        let mut out = BTreeMap::new();
        for n in &self.owned_notes {
            if !n.spent {
                let entry = out.entry(n.asset_id).or_insert(0u64);
                *entry = entry.saturating_add(n.amount);
            }
        }
        out
    }

    /// Return unspent subaddress balances grouped by `major` account -> `asset_id`.
    pub fn subaddress_balances_by_account(&self) -> BTreeMap<u32, BTreeMap<u32, u64>> {
        let mut out: BTreeMap<u32, BTreeMap<u32, u64>> = BTreeMap::new();
        for n in &self.owned_notes {
            if !n.spent {
                if let Some(sub_idx) = n.subaddress {
                    let acct = out.entry(sub_idx.major).or_default();
                    let bal = acct.entry(n.asset_id).or_insert(0u64);
                    *bal = bal.saturating_add(n.amount);
                }
            }
        }
        out
    }

    /// Scan `pool_notes` starting at global index `0` and mark any spent nullifiers.
    pub fn scan_notes(
        &mut self,
        pool_notes: &[PoolNoteRecord],
        spent_nullifiers: &BTreeSet<[u8; 33]>,
    ) -> usize {
        self.scan_notes_from(0, pool_notes, spent_nullifiers)
    }

    /// Scan an incremental slice of `pool_notes` beginning at global pool index `start_index`,
    /// decrypting both Envelope v3 (PQ subaddress) and Envelope v2 (Hybrid PQ primary) notes
    /// locally and updating spent flags across all owned notes.
    pub fn scan_notes_from(
        &mut self,
        start_index: usize,
        pool_notes: &[PoolNoteRecord],
        spent_nullifiers: &BTreeSet<[u8; 33]>,
    ) -> usize {
        let mut known_indices: BTreeSet<usize> =
            self.owned_notes.iter().map(|n| n.pool_index).collect();
        let mut newly_found = 0usize;

        for (offset, rec) in pool_notes.iter().enumerate() {
            let Some(idx) = start_index.checked_add(offset) else {
                break;
            };
            if known_indices.contains(&idx) {
                continue;
            }
            if rec.envelope_bytes.first().copied() == Some(ENV_VERSION_SUBADDR_V3) {
                if let Some(sub_w) = self.subaddresses.as_mut() {
                    if let Some(owned_sub) = sub_w.scan_pool_note(
                        idx,
                        &rec.commitment,
                        &rec.note_pk,
                        &rec.envelope_bytes,
                        spent_nullifiers,
                    ) {
                        self.owned_notes.push(OwnedNote {
                            pool_index: owned_sub.pool_index,
                            subaddress: Some(owned_sub.subaddress),
                            asset_id: owned_sub.asset_id,
                            amount: owned_sub.amount,
                            total_blinding: owned_sub.total_blinding,
                            note_sk: owned_sub.note_sk,
                            nullifier: owned_sub.nullifier,
                            spent: owned_sub.spent,
                            memo: owned_sub.memo,
                        });
                        known_indices.insert(idx);
                        newly_found += 1;
                    }
                }
                continue;
            }
            if let Some((dec, tweak)) = decrypt_hybrid_envelope_inner(
                &self.spend_pk,
                &self.pq_kp,
                &rec.note_pk,
                &rec.envelope_bytes,
            ) {
                if let Some(mut bl) = Scalar::from_be_bytes_exact(&dec.total_blinding) {
                    // Verify commitment matches decrypted (asset_id, amount, total_blinding)
                    let expected_c = pedersen_commit_asset(dec.amount, bl, dec.asset_id).to_bytes();
                    if expected_c == rec.commitment && dec.amount > 0 {
                        let mut note_sk = self.spend_sk.expose_ref().add(tweak);
                        let nf = compute_triptych_nullifier(note_sk).to_bytes();
                        self.owned_notes.push(OwnedNote {
                            pool_index: idx,
                            subaddress: None,
                            asset_id: dec.asset_id,
                            amount: dec.amount,
                            total_blinding: SecretScalar::new(bl),
                            note_sk: SecretScalar::new(note_sk),
                            nullifier: nf,
                            spent: spent_nullifiers.contains(&nf),
                            memo: dec.memo,
                        });
                        zeroize_u64s(&mut note_sk.0);
                        known_indices.insert(idx);
                        newly_found += 1;
                    }
                    zeroize_u64s(&mut bl.0);
                }
            }
        }

        for n in &mut self.owned_notes {
            if spent_nullifiers.contains(&n.nullifier) {
                n.spent = true;
            }
        }
        newly_found
    }

    /// Incrementally sync new notes (`GET /v2/notes?since=<synced_note_count>`) and spent nullifiers
    /// from the configured `ShieldedPoolServer` (optionally via SOCKS5/Tor). Preserves full-scan
    /// privacy (pool never learns which notes belong to the wallet) while avoiding redundant
    /// re-downloads of already-scanned Hybrid PQ envelopes.
    pub fn sync_from_pool(&mut self) -> Result<usize, String> {
        self.sync_from_pool_with_count()
            .map(|(newly_found, _)| newly_found)
    }

    /// Same as [`Self::sync_from_pool`], also returning the public count of pool notes fetched
    /// in this sync batch (`(newly_found_owned, fetched_pool_notes)`) so `ShieldedWalletServer`
    /// can size its public per-note timing budget without depending on the secret hit count.
    pub fn sync_from_pool_with_count(&mut self) -> Result<(usize, usize), String> {
        let path = if self.synced_note_count == 0 {
            "/v2/notes".to_string()
        } else {
            format!("/v2/notes?since={}", self.synced_note_count)
        };
        let body = http_request_via_isolated(
            &self.pool_addr,
            self.socks5_proxy.as_deref(),
            self.isolation_token.as_deref(),
            "GET",
            &path,
            None,
            None,
        )?;
        let total_notes = match extract_json_u64(&body, "total_notes") {
            Some(v) => Some(
                usize::try_from(v).map_err(|_| "total_notes exceeds usize::MAX".to_string())?,
            ),
            None => None,
        };
        if let Some(total) = total_notes {
            if total < self.synced_note_count {
                // Pool state reset or rewound -> reset cursor and perform full resync
                self.synced_note_count = 0;
                self.cached_ring_points.clear();
                self.owned_notes.clear();
                return self.sync_from_pool_with_count();
            }
        }
        let (indexed_notes, nfs) = parse_pool_notes_json_indexed(&body)?;
        let start_index = self.synced_note_count;
        if let Some(total) = total_notes {
            if start_index.checked_add(indexed_notes.len()) != Some(total) {
                return Err(format!(
                    "pool incremental sync length mismatch: start={start_index}, received={}, total_notes={total}",
                    indexed_notes.len()
                ));
            }
        }
        let mut notes = Vec::with_capacity(indexed_notes.len());
        let mut new_pts = Vec::with_capacity(indexed_notes.len());
        for (offset, (reported_idx, n)) in indexed_notes.into_iter().enumerate() {
            let expected_idx = start_index
                .checked_add(offset)
                .ok_or_else(|| "note index overflow during sync".to_string())?;
            if reported_idx != expected_idx {
                return Err(format!(
                    "pool returned non-contiguous note index {reported_idx}, expected {expected_idx}"
                ));
            }
            let c = AffinePoint::from_bytes(&n.commitment).map_err(|e| e.to_string())?;
            let p = AffinePoint::from_bytes(&n.note_pk).map_err(|e| e.to_string())?;
            new_pts.push((c, p));
            notes.push(n);
        }
        let fetched_count = notes.len();
        let newly_found = self.scan_notes_from(start_index, &notes, &nfs);
        self.cached_ring_points.extend(new_pts);
        self.synced_note_count = start_index
            .checked_add(fetched_count)
            .ok_or_else(|| "synced_note_count overflow".to_string())?;
        Ok((newly_found, fetched_count))
    }

    /// Build, prove (single-nullifier M2 Triptych + 64-bit Bulletproofs + Asset Surjection),
    /// and submit a private shielded transfer immediately to `POST /v2/transfer`.
    pub fn send_private(
        &mut self,
        recipient: &HybridShieldedAddress,
        asset_id: u32,
        amount: u64,
        memo: &[u8],
    ) -> Result<String, String> {
        self.send_private_recipient(
            &ShieldedRecipient::Primary(recipient.clone()),
            asset_id,
            amount,
            memo,
            false,
        )
    }

    /// Build, prove, and queue a private shielded transfer into the pool's shuffled epoch batch
    /// (`POST /v2/epoch/submit`), breaking submission-time <-> output-index metadata correlation.
    pub fn send_private_batched(
        &mut self,
        recipient: &HybridShieldedAddress,
        asset_id: u32,
        amount: u64,
        memo: &[u8],
    ) -> Result<String, String> {
        self.send_private_recipient(
            &ShieldedRecipient::Primary(recipient.clone()),
            asset_id,
            amount,
            memo,
            true,
        )
    }

    /// Build, prove, and submit a private shielded transfer to either a v1 primary `msc1...`
    /// address (Envelope v2) or a v2 PQ-safe Monero-style `msc1...` subaddress (uniform Envelope v3
    /// for both recipient and change outputs so change cannot be distinguished from payment).
    pub fn send_private_recipient(
        &mut self,
        recipient: &ShieldedRecipient,
        asset_id: u32,
        amount: u64,
        memo: &[u8],
        batched: bool,
    ) -> Result<String, String> {
        let path = if batched {
            "/v2/epoch/submit"
        } else {
            "/v2/transfer"
        };
        self.send_private_recipient_to_path(recipient, asset_id, amount, memo, path)
    }

    /// Generate and queue a valid full-note dummy self-send + 0-willet blinded change output into
    /// `/v2/epoch/submit` as cover traffic. Always emits a uniform 2-output M2 transfer (zero
    /// output-count distinguishability, zero 1-willet dust fragmentation) and preserves 100% of
    /// the sender's net balance once the epoch flushes. When covering a subaddress note, emits
    /// uniform Envelope v3 outputs back to that account's `(major, 0)` subaddress so the Envelope
    /// v3 anonymity set, per-account balance, and `SubaddressViewKey` auditability are preserved.
    pub fn send_cover_traffic(&mut self, asset_id: u32) -> Result<String, String> {
        self.sync_from_pool()?;
        let (note_amount, note_subaddr) = self
            .owned_notes
            .iter()
            .find(|n| !n.spent && n.asset_id == asset_id && n.amount > 0)
            .map(|n| (n.amount, n.subaddress))
            .ok_or_else(|| format!("insufficient unspent balance for asset {asset_id}"))?;
        if let Some(sub_idx) = note_subaddr {
            let cover_sub = self
                .subaddresses
                .as_mut()
                .ok_or_else(|| "subaddress wallet unavailable".to_string())?
                .subaddress(SubaddressIndex::new(sub_idx.major, 0))?;
            self.send_private_recipient(
                &ShieldedRecipient::Subaddress(cover_sub),
                asset_id,
                note_amount,
                b"cover",
                true,
            )
        } else {
            let self_addr = self.address();
            self.send_private_batched(&self_addr, asset_id, note_amount, b"cover")
        }
    }

    fn send_private_recipient_to_path(
        &mut self,
        recipient: &ShieldedRecipient,
        asset_id: u32,
        amount: u64,
        memo: &[u8],
        submit_path: &str,
    ) -> Result<String, String> {
        if amount == 0 {
            return Err("amount must be > 0".to_string());
        }
        // Client-side submission timing jitter (default 0 = no delay, so
        // tests stay fast and deterministic; operators opt in via
        // --max-jitter-ms).
        crate::timing::apply_submission_jitter(self.max_jitter_ms);
        // Fetch live pool status & incrementally sync any new notes (optionally via SOCKS5/Tor)
        let status_body = http_request_via_isolated(
            &self.pool_addr,
            self.socks5_proxy.as_deref(),
            self.isolation_token.as_deref(),
            "GET",
            "/v2/status",
            None,
            None,
        )?;
        let pool_id_hex = extract_json_str(&status_body, "pool_id")
            .ok_or_else(|| "missing pool_id in /v2/status".to_string())?;
        let pool_id: [u8; 32] = hex::decode(&pool_id_hex)
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "pool_id not 32 bytes")?;
        let decoy_ring_size = extract_json_u64(&status_body, "decoy_ring_size")
            .ok_or_else(|| "missing decoy_ring_size".to_string())?
            as usize;
        let allowed_assets = extract_json_u32_array(&status_body, "allowed_assets");

        self.sync_from_pool()?;

        let pool_len = self.cached_ring_points.len();
        if pool_len < decoy_ring_size {
            return Err(format!(
                "pool has {} notes, need at least {} for decoy ring",
                pool_len,
                decoy_ring_size
            ));
        }

        // Select an unspent note of `asset_id` with balance >= amount
        let note_pos = self
            .owned_notes
            .iter()
            .position(|n| !n.spent && n.asset_id == asset_id && n.amount >= amount)
            .ok_or_else(|| format!("insufficient unspent balance for asset {asset_id}"))?;

        let real_idx = self.owned_notes[note_pos].pool_index;
        let in_amount = self.owned_notes[note_pos].amount;
        let mut in_blinding = *self.owned_notes[note_pos].total_blinding.expose_ref();
        let mut in_sk = *self.owned_notes[note_pos].note_sk.expose_ref();

        // Build strictly ascending recency-weighted decoy ring containing `real_idx`
        // (avoids the naive oldest-note [0,1,2,...] age-correlation leak).
        let (ring_indices, secret_pos_in_ring) =
            select_decoy_ring_recency_weighted(pool_len, real_idx, decoy_ring_size)?;
        let ring_pts = self.cached_ring_points.clone();

        // Always emit uniform 2 outputs (recipient + change/0-willet blinded dummy self-output)
        // with uniform envelope version across both outputs so neither output count nor envelope
        // version leaks which output is payment vs. change.
        let mut out_specs = Vec::with_capacity(2);
        let build_out = |target: &ShieldedRecipient,
                         val: u64,
                         m: &[u8]|
         -> Result<BlindedOutputSpecM2, String> {
            let r_a = random_scalar_from_urandom();
            let r_v = random_scalar_from_urandom();
            let total_bl = Scalar::from_u64(val).mul(r_a).add(r_v);
            let (note_pk, env) = match target {
                ShieldedRecipient::Primary(addr) => {
                    encrypt_hybrid_note_envelope(addr, asset_id, val, total_bl, m)?
                }
                ShieldedRecipient::Subaddress(sub) => {
                    encrypt_subaddress_note_envelope(sub, asset_id, val, total_bl, m)?
                }
            };
            Ok(BlindedOutputSpecM2 {
                amount: val,
                asset_id,
                note_pk,
                envelope_bytes: env,
                r_a: Some(r_a),
                r_v: Some(r_v),
            })
        };

        out_specs.push(build_out(recipient, amount, memo)?);
        let change = in_amount - amount;
        let change_target = match recipient {
            ShieldedRecipient::Primary(_) => ShieldedRecipient::Primary(self.address()),
            ShieldedRecipient::Subaddress(_) => {
                let change_sub = self
                    .subaddresses
                    .as_ref()
                    .ok_or_else(|| "subaddress wallet unavailable".to_string())?
                    .primary_subaddress()?;
                ShieldedRecipient::Subaddress(change_sub)
            }
        };
        out_specs.push(build_out(&change_target, change, b"change")?);

        let mut witnesses = [DecoyInputWitnessM2 {
            ring_indices,
            secret_pos_in_ring,
            amount: in_amount,
            asset_id,
            blinding: in_blinding,
            note_sk: in_sk,
        }];
        zeroize_u64s(&mut in_blinding.0);
        zeroize_u64s(&mut in_sk.0);

        let prove_res =
            prove_transfer_m2(&ring_pts, pool_id, &allowed_assets, &witnesses, &out_specs, &[]);
        zeroize_u64s(&mut witnesses[0].blinding.0);
        zeroize_u64s(&mut witnesses[0].note_sk.0);
        let (tx, _out_blindings) = prove_res?;
        let tx_hex = hex::encode(&tx.serialize());

        let submit_body = format!(r#"{{"tx_hex":"{tx_hex}"}}"#);
        let resp = http_request_via_isolated(
            &self.pool_addr,
            self.socks5_proxy.as_deref(),
            self.isolation_token.as_deref(),
            "POST",
            submit_path,
            None,
            Some(&submit_body),
        )?;
        let digest = extract_json_str(&resp, "tx_digest")
            .ok_or_else(|| format!("pool rejected transfer: {resp}"))?;
        self.owned_notes[note_pos].spent = true;
        Ok(digest)
    }

    /// Build, prove, and submit a dual-branch [`crate::swap_lock::ShieldedAdaptorLockM2`] to
    /// `POST /v2/swap/lock` for **any** shielded asset (`0` = Shielded BTC, `1` = Shielded MSC,
    /// `31` = Shielded USDT, or any issued Smart Property) and either a primary `msc1...`
    /// Hybrid-PQ address or a Monero-style PQ `msc1...` subaddress.
    pub fn lock_adaptor_swap(
        &mut self,
        taker_recipient: &ShieldedRecipient,
        asset_id: u32,
        amount: u64,
        t_secp: &[u8; 33],
        refund_epoch: u32,
        memo: &[u8],
    ) -> Result<crate::swap_lock::ShieldedAdaptorLockM2, String> {
        if amount == 0 {
            return Err("swap amount must be > 0".into());
        }
        let t_pt = AffinePoint::from_bytes(t_secp).map_err(|e| format!("invalid t_secp: {e}"))?;
        if t_pt.infinity || !t_pt.is_on_curve() {
            return Err("t_secp must be a valid non-infinity secp256k1 point".into());
        }

        let status_body = http_request_via_isolated(
            &self.pool_addr,
            self.socks5_proxy.as_deref(),
            self.isolation_token.as_deref(),
            "GET",
            "/v2/status",
            None,
            None,
        )?;
        let pool_id_hex = extract_json_str(&status_body, "pool_id")
            .ok_or_else(|| "missing pool_id in /v2/status".to_string())?;
        let pool_id: [u8; 32] = hex::decode(&pool_id_hex)
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "pool_id not 32 bytes")?;
        let raw_epoch = extract_json_u64(&status_body, "epoch")
            .ok_or_else(|| "missing epoch in /v2/status".to_string())?;
        let current_epoch =
            u32::try_from(raw_epoch).map_err(|_| "pool epoch exceeds u32::MAX".to_string())?;
        if refund_epoch <= current_epoch {
            return Err(format!(
                "refund_epoch ({refund_epoch}) must be after current pool epoch ({current_epoch})"
            ));
        }
        let decoy_ring_size = extract_json_u64(&status_body, "decoy_ring_size")
            .ok_or_else(|| "missing decoy_ring_size".to_string())?
            as usize;
        let allowed_assets = extract_json_u32_array(&status_body, "allowed_assets");

        self.sync_from_pool()?;
        let pool_len = self.cached_ring_points.len();
        if pool_len < decoy_ring_size {
            return Err(format!(
                "pool has {} notes, need at least {} for decoy ring",
                pool_len, decoy_ring_size
            ));
        }

        let note_pos = self
            .owned_notes
            .iter()
            .position(|n| !n.spent && n.asset_id == asset_id && n.amount >= amount)
            .ok_or_else(|| format!("insufficient unspent balance for asset {asset_id}"))?;

        let real_idx = self.owned_notes[note_pos].pool_index;
        let in_amount = self.owned_notes[note_pos].amount;
        let mut in_blinding = *self.owned_notes[note_pos].total_blinding.expose_ref();
        let mut in_sk = *self.owned_notes[note_pos].note_sk.expose_ref();
        let note_subaddr = self.owned_notes[note_pos].subaddress;
        let ring_pts = self.cached_ring_points.clone();

        let scrub_specs = |specs: &mut [BlindedOutputSpecM2]| {
            for sp in specs.iter_mut() {
                if let Some(ra) = sp.r_a.as_mut() {
                    zeroize_u64s(&mut ra.0);
                }
                if let Some(rv) = sp.r_v.as_mut() {
                    zeroize_u64s(&mut rv.0);
                }
            }
        };

        let build_out = |target: &ShieldedRecipient,
                         val: u64,
                         m: &[u8]|
         -> Result<BlindedOutputSpecM2, String> {
            let r_a = random_scalar_from_urandom();
            let r_v = random_scalar_from_urandom();
            let mut total_bl = Scalar::from_u64(val).mul(r_a).add(r_v);
            let enc_res = match target {
                ShieldedRecipient::Primary(addr) => {
                    encrypt_hybrid_note_envelope(addr, asset_id, val, total_bl, m)
                }
                ShieldedRecipient::Subaddress(sub) => {
                    encrypt_subaddress_note_envelope(sub, asset_id, val, total_bl, m)
                }
            };
            zeroize_u64s(&mut total_bl.0);
            let (note_pk, env) = enc_res?;
            Ok(BlindedOutputSpecM2 {
                amount: val,
                asset_id,
                note_pk,
                envelope_bytes: env,
                r_a: Some(r_a),
                r_v: Some(r_v),
            })
        };

        let res = (|| -> Result<crate::swap_lock::ShieldedAdaptorLockM2, String> {
            // 1. Claim branch: uniform 2 outputs (Taker + Maker change matching Taker's envelope version)
            let (claim_ring, claim_pos) =
                select_decoy_ring_recency_weighted(pool_len, real_idx, decoy_ring_size)?;
            let claim_change_target = match taker_recipient {
                ShieldedRecipient::Primary(_) => ShieldedRecipient::Primary(self.address()),
                ShieldedRecipient::Subaddress(_) => {
                    let change_sub = self
                        .subaddresses
                        .as_ref()
                        .ok_or_else(|| "subaddress wallet unavailable".to_string())?
                        .primary_subaddress()?;
                    ShieldedRecipient::Subaddress(change_sub)
                }
            };
            let mut claim_outputs = vec![
                build_out(taker_recipient, amount, memo)?,
                build_out(&claim_change_target, in_amount - amount, b"swap:change")?,
            ];
            let mut claim_witness = [DecoyInputWitnessM2 {
                ring_indices: claim_ring,
                secret_pos_in_ring: claim_pos,
                amount: in_amount,
                asset_id,
                blinding: in_blinding,
                note_sk: in_sk,
            }];
            let claim_prove_res = crate::swap_lock::prove_transfer_m2_adaptor(
                &ring_pts,
                pool_id,
                &allowed_assets,
                &claim_witness,
                &claim_outputs,
                &[],
                t_pt,
            );
            zeroize_u64s(&mut claim_witness[0].blinding.0);
            zeroize_u64s(&mut claim_witness[0].note_sk.0);
            scrub_specs(&mut claim_outputs);
            let (claim_tx_unsigned, presig, mut out_bls_claim) = claim_prove_res?;
            for b in out_bls_claim.iter_mut() {
                zeroize_u64s(&mut b.0);
            }

            // 2. Refund branch: independent decoy ring + uniform 2 outputs back to Maker
            let (refund_ring, refund_pos) =
                select_decoy_ring_recency_weighted(pool_len, real_idx, decoy_ring_size)?;
            let maker_refund_target = if let Some(sub_idx) = note_subaddr {
                let sub = self
                    .subaddresses
                    .as_mut()
                    .ok_or_else(|| "subaddress wallet unavailable".to_string())?
                    .subaddress(SubaddressIndex::new(sub_idx.major, 0))?;
                ShieldedRecipient::Subaddress(sub)
            } else {
                ShieldedRecipient::Primary(self.address())
            };
            let mut refund_outputs = vec![
                build_out(&maker_refund_target, in_amount, b"swap:refund")?,
                build_out(&maker_refund_target, 0, b"swap:dummy")?,
            ];
            let mut refund_witness = [DecoyInputWitnessM2 {
                ring_indices: refund_ring,
                secret_pos_in_ring: refund_pos,
                amount: in_amount,
                asset_id,
                blinding: in_blinding,
                note_sk: in_sk,
            }];
            let refund_prove_res = prove_transfer_m2(
                &ring_pts,
                pool_id,
                &allowed_assets,
                &refund_witness,
                &refund_outputs,
                &[],
            );
            zeroize_u64s(&mut refund_witness[0].blinding.0);
            zeroize_u64s(&mut refund_witness[0].note_sk.0);
            scrub_specs(&mut refund_outputs);
            let (refund_tx, mut out_bls_refund) = refund_prove_res?;
            for b in out_bls_refund.iter_mut() {
                zeroize_u64s(&mut b.0);
            }

            let lock = crate::swap_lock::ShieldedAdaptorLockM2::new(
                &ring_pts,
                *t_secp,
                refund_epoch,
                presig,
                claim_tx_unsigned,
                refund_tx,
            )?;
            let lock_hex = hex::encode(&lock.serialize());
            let body = format!(r#"{{"lock_hex":"{lock_hex}"}}"#);
            let resp = http_request_via_isolated(
                &self.pool_addr,
                self.socks5_proxy.as_deref(),
            self.isolation_token.as_deref(),
                "POST",
                "/v2/swap/lock",
                None,
                Some(&body),
            )?;
            let returned_id = extract_json_str(&resp, "swap_id")
                .ok_or_else(|| format!("pool rejected swap lock: {resp}"))?;
            if returned_id != hex::encode(&lock.swap_id) {
                return Err("pool returned mismatched swap_id".into());
            }
            Ok(lock)
        })();

        zeroize_u64s(&mut in_blinding.0);
        zeroize_u64s(&mut in_sk.0);
        let lock = res?;
        self.owned_notes[note_pos].spent = true;
        Ok(lock)
    }

    /// Zero-trust Taker verification of a locked [`crate::swap_lock::ShieldedAdaptorLockM2`]:
    /// decrypts Taker's Hybrid-PQ primary (`env_version = 2`) or subaddress (`env_version = 3`)
    /// output envelope inside `lock.claim_tx_unsigned` and verifies that its Pedersen commitment
    /// commits to `(expected_asset_id, expected_amount)`.
    pub fn verify_locked_swap_output(
        &mut self,
        lock: &crate::swap_lock::ShieldedAdaptorLockM2,
        expected_asset_id: u32,
        expected_amount: u64,
    ) -> bool {
        if expected_amount == 0 {
            return false;
        }
        self.decrypt_and_verify_expected_output(
            &lock.claim_tx_unsigned.outputs,
            expected_asset_id,
            expected_amount,
        )
    }

    fn decrypt_and_verify_expected_output(
        &mut self,
        outputs: &[crate::shielded_m2::BlindedOutputM2],
        expected_asset_id: u32,
        expected_amount: u64,
    ) -> bool {
        if expected_amount == 0 {
            return false;
        }
        let empty_spent = BTreeSet::new();
        for out in outputs {
            if out.envelope_bytes.first().copied() == Some(ENV_VERSION_SUBADDR_V3) {
                if let Some(sub_w) = self.subaddresses.as_mut() {
                    if let Some(owned) = sub_w.scan_pool_note(
                        0,
                        &out.commitment,
                        &out.note_pk,
                        &out.envelope_bytes,
                        &empty_spent,
                    ) {
                        if owned.asset_id == expected_asset_id && owned.amount == expected_amount {
                            return true;
                        }
                    }
                }
                continue;
            }
            if let Some((dec, _tweak)) = decrypt_hybrid_envelope_inner(
                &self.spend_pk,
                &self.pq_kp,
                &out.note_pk,
                &out.envelope_bytes,
            ) {
                if dec.asset_id == expected_asset_id && dec.amount == expected_amount {
                    if let Some(mut bl) = Scalar::from_be_bytes_exact(&dec.total_blinding) {
                        let expected_c =
                            pedersen_commit_asset(dec.amount, bl, dec.asset_id).to_bytes();
                        zeroize_u64s(&mut bl.0);
                        if ct_eq_bytes(&expected_c, &out.commitment) {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    /// Decrypt and verify that a counterparty's [`crate::swap_lock::DexPartyPublicHalfM2`] outputs
    /// pay this wallet at least one valid blinded note committing to `(expected_asset_id, expected_amount)`,
    /// returning an unforgeable [`crate::swap_lock::DexCounterpartyPayoutVerified`] token required
    /// by [`crate::swap_lock::dex_party_round2_sign`].
    pub fn verify_dex_counterparty_payout(
        &mut self,
        counterparty_half: &crate::swap_lock::DexPartyPublicHalfM2,
        expected_asset_id: u32,
        expected_amount: u64,
    ) -> Result<crate::swap_lock::DexCounterpartyPayoutVerified, String> {
        if expected_amount == 0 {
            return Err("expected DEX incoming amount must be > 0".into());
        }
        if !self.decrypt_and_verify_expected_output(
            &counterparty_half.outputs,
            expected_asset_id,
            expected_amount,
        ) {
            return Err(format!(
                "counterparty DEX public half does not contain a valid encrypted note paying asset_id={} amount={}",
                expected_asset_id, expected_amount
            ));
        }
        Ok(crate::swap_lock::DexCounterpartyPayoutVerified {
            counterparty_nullifier: counterparty_half.input_shell.nullifier,
            counterparty_outputs_hash: crate::swap_lock::hash_dex_party_outputs(
                &counterparty_half.outputs,
            ),
            verified_asset_id: expected_asset_id,
            verified_amount: expected_amount,
        })
    }

    /// Fetch `/v2/status` + sync `/v2/notes`, then select an unspent note of `send_asset_id`
    /// (`>= send_amount`) and build the witness + output specs for a 2-party in-pool DEX swap.
    pub fn prepare_dex_swap_inputs_and_outputs(
        &mut self,
        counterparty: &ShieldedRecipient,
        send_asset_id: u32,
        send_amount: u64,
        memo: &[u8],
    ) -> Result<
        (
            [u8; 32],
            Vec<u32>,
            usize,
            Vec<(AffinePoint, AffinePoint)>,
            usize,
            [u8; 33],
            DecoyInputWitnessM2,
            Vec<BlindedOutputSpecM2>,
        ),
        String,
    > {
        let status_body = http_request_via_isolated(
            &self.pool_addr,
            self.socks5_proxy.as_deref(),
            self.isolation_token.as_deref(),
            "GET",
            "/v2/status",
            None,
            None,
        )?;
        let pool_id_hex = extract_json_str(&status_body, "pool_id")
            .ok_or_else(|| "missing pool_id in /v2/status".to_string())?;
        let pool_id: [u8; 32] = hex::decode(&pool_id_hex)
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "pool_id not 32 bytes")?;
        let decoy_ring_size = extract_json_u64(&status_body, "decoy_ring_size")
            .ok_or_else(|| "missing decoy_ring_size".to_string())?
            as usize;
        let allowed_assets = extract_json_u32_array(&status_body, "allowed_assets");

        self.sync_from_pool()?;
        let ring_pts = self.cached_ring_points.clone();
        let (note_pos, nf, witness, out_specs) = self.prepare_dex_swap_on_snapshot(
            pool_id,
            &allowed_assets,
            decoy_ring_size,
            &ring_pts,
            counterparty,
            send_asset_id,
            send_amount,
            memo,
        )?;
        Ok((
            pool_id,
            allowed_assets,
            decoy_ring_size,
            ring_pts,
            note_pos,
            nf,
            witness,
            out_specs,
        ))
    }

    /// Sync wallet notes and build a 2-party DEX swap witness + output specs pinned against an
    /// agreed pool snapshot `(expected_pool_id, expected_allowed_assets, decoy_ring_size, snapshot_ring_pts)`
    /// so concurrent pool arrivals between Maker's sync and Taker's sync can never cause out-of-bounds
    /// decoy ring indices.
    pub fn prepare_dex_swap_on_snapshot(
        &mut self,
        expected_pool_id: [u8; 32],
        expected_allowed_assets: &[u32],
        decoy_ring_size: usize,
        snapshot_ring_pts: &[(AffinePoint, AffinePoint)],
        counterparty: &ShieldedRecipient,
        send_asset_id: u32,
        send_amount: u64,
        memo: &[u8],
    ) -> Result<(usize, [u8; 33], DecoyInputWitnessM2, Vec<BlindedOutputSpecM2>), String> {
        if send_amount == 0 {
            return Err("send_amount must be > 0".into());
        }
        let status_body = http_request_via_isolated(
            &self.pool_addr,
            self.socks5_proxy.as_deref(),
            self.isolation_token.as_deref(),
            "GET",
            "/v2/status",
            None,
            None,
        )?;
        let pool_id_hex = extract_json_str(&status_body, "pool_id")
            .ok_or_else(|| "missing pool_id in /v2/status".to_string())?;
        let pool_id: [u8; 32] = hex::decode(&pool_id_hex)
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "pool_id not 32 bytes")?;
        let allowed_assets = extract_json_u32_array(&status_body, "allowed_assets");
        if pool_id != expected_pool_id || allowed_assets != expected_allowed_assets {
            return Err("wallet connected to mismatched shielded pool_id or allowed_assets".into());
        }

        self.sync_from_pool()?;
        let snapshot_len = snapshot_ring_pts.len();
        if snapshot_len < decoy_ring_size {
            return Err(format!(
                "pool snapshot has {} notes, need at least {} for decoy ring",
                snapshot_len, decoy_ring_size
            ));
        }
        if self.cached_ring_points.len() < snapshot_len
            || &self.cached_ring_points[..snapshot_len] != snapshot_ring_pts
        {
            return Err("pool note prefix does not match agreed DEX snapshot".into());
        }

        let note_pos = self
            .owned_notes
            .iter()
            .position(|n| {
                !n.spent
                    && n.pool_index < snapshot_len
                    && n.asset_id == send_asset_id
                    && n.amount >= send_amount
            })
            .ok_or_else(|| format!("insufficient unspent balance for asset {send_asset_id}"))?;

        let real_idx = self.owned_notes[note_pos].pool_index;
        let in_amount = self.owned_notes[note_pos].amount;
        let in_blinding = *self.owned_notes[note_pos].total_blinding.expose_ref();
        let in_sk = *self.owned_notes[note_pos].note_sk.expose_ref();
        let nf = self.owned_notes[note_pos].nullifier;
        let (ring_indices, secret_pos_in_ring) =
            select_decoy_ring_recency_weighted(snapshot_len, real_idx, decoy_ring_size)?;

        let build_out = |target: &ShieldedRecipient,
                         val: u64,
                         m: &[u8]|
         -> Result<BlindedOutputSpecM2, String> {
            let r_a = random_scalar_from_urandom();
            let r_v = random_scalar_from_urandom();
            let mut total_bl = Scalar::from_u64(val).mul(r_a).add(r_v);
            let enc_res = match target {
                ShieldedRecipient::Primary(addr) => {
                    encrypt_hybrid_note_envelope(addr, send_asset_id, val, total_bl, m)
                }
                ShieldedRecipient::Subaddress(sub) => {
                    encrypt_subaddress_note_envelope(sub, send_asset_id, val, total_bl, m)
                }
            };
            zeroize_u64s(&mut total_bl.0);
            let (note_pk, env) = enc_res?;
            Ok(BlindedOutputSpecM2 {
                amount: val,
                asset_id: send_asset_id,
                note_pk,
                envelope_bytes: env,
                r_a: Some(r_a),
                r_v: Some(r_v),
            })
        };

        let change_target = match counterparty {
            ShieldedRecipient::Primary(_) => ShieldedRecipient::Primary(self.address()),
            ShieldedRecipient::Subaddress(_) => {
                let change_sub = self
                    .subaddresses
                    .as_ref()
                    .ok_or_else(|| "subaddress wallet unavailable".to_string())?
                    .primary_subaddress()?;
                ShieldedRecipient::Subaddress(change_sub)
            }
        };
        let out_specs = vec![
            build_out(counterparty, send_amount, memo)?,
            build_out(&change_target, in_amount - send_amount, b"dex:change")?,
        ];
        let witness = DecoyInputWitnessM2 {
            ring_indices,
            secret_pos_in_ring,
            amount: in_amount,
            asset_id: send_asset_id,
            blinding: in_blinding,
            note_sk: in_sk,
        };
        Ok((note_pos, nf, witness, out_specs))
    }

    /// Mark an owned note as spent after a 2-party atomic DEX swap confirms on the pool.
    pub fn mark_note_spent(&mut self, owned_note_pos: usize) {
        if let Some(n) = self.owned_notes.get_mut(owned_note_pos) {
            n.spent = true;
        }
    }
}

/// Running localhost Bearer-authenticated Rust Shielded Wallet HTTP Daemon.
pub struct ShieldedWalletServer {
    pub bind_addr: String,
    pub wallet: Arc<Mutex<ShieldedWallet>>,
    stop: Arc<AtomicBool>,
    workers: Arc<WorkerTracker>,
    handle: Option<thread::JoinHandle<()>>,
}

impl ShieldedWalletServer {
    pub fn start(
        bind_addr: &str,
        wallet: ShieldedWallet,
        auth_token: [u8; 32],
    ) -> Result<Self, String> {
        Self::start_with_timing(
            bind_addr,
            wallet,
            auth_token,
            WalletTimingPolicy::default(),
        )
    }

    pub fn start_with_timing(
        bind_addr: &str,
        wallet: ShieldedWallet,
        auth_token: [u8; 32],
        timing: WalletTimingPolicy,
    ) -> Result<Self, String> {
        let listener =
            TcpListener::bind(bind_addr).map_err(|e| format!("bind {bind_addr}: {e}"))?;
        let actual_addr = listener
            .local_addr()
            .map_err(|e| format!("local_addr: {e}"))?
            .to_string();
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking: {e}"))?;

        let shared_wallet = Arc::new(Mutex::new(wallet));
        let bg_wallet = shared_wallet.clone();
        let token = Arc::new(SecretBytes::new(auth_token));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let conn_cap = ConcurrencyCap::with_per_peer(
            DEFAULT_MAX_CONCURRENT_HTTP_CONNS,
            DEFAULT_MAX_CONNS_PER_PEER,
        );
        let intake_cap = ConcurrencyCap::new(DEFAULT_MAX_HTTP_INTAKE_CONNS);
        let workers = Arc::new(WorkerTracker::new());
        let workers_bg = workers.clone();

        let handle = thread::spawn(move || {
            let server_origin = Instant::now();
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, peer_addr)) => {
                        let _ = stream.set_nonblocking(false);
                        if let Some(intake_permit) = intake_cap.try_acquire() {
                            let w_c = bg_wallet.clone();
                            let tok_c = token.clone();
                            let cap_c = conn_cap.clone();
                            let stop_w = stop_bg.clone();
                            let peer_ip = Some(peer_addr.ip());
                            let _ = workers_bg.spawn(move || {
                                let _intake = intake_permit;
                                handle_wallet_http(
                                    &mut stream,
                                    peer_ip,
                                    &w_c,
                                    &tok_c,
                                    timing,
                                    server_origin,
                                    &cap_c,
                                    &stop_w,
                                );
                            });
                        } else {
                            drain_and_shed_overload(
                                &mut stream,
                                WALLET_CORS_HEADERS,
                                timing.fast_pad_ms,
                                &stop_bg,
                            );
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            bind_addr: actual_addr,
            wallet: shared_wallet,
            stop,
            workers,
            handle: Some(handle),
        })
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        self.workers.join_all();
    }
}

impl Drop for ShieldedWalletServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn wallet_endpoint_base_pad_ms(req_line: &str, timing: WalletTimingPolicy) -> u64 {
    if req_line.starts_with("POST /wallet/send ") || req_line.starts_with("POST /wallet/cover ") {
        timing.send_pad_ms
    } else if req_line.starts_with("POST /wallet/sync ") {
        timing.sync_pad_ms
    } else if req_line.starts_with("POST /wallet/backup ")
        || req_line.starts_with("POST /wallet/restore ")
    {
        timing.kdf_pad_ms
    } else {
        timing.fast_pad_ms
    }
}

fn wallet_error_json(msg: &str) -> String {
    format!(r#"{{"error":"{}"}}"#, json_escape_str(msg))
}

const WALLET_CORS_HEADERS: &str = concat!(
    "Access-Control-Allow-Origin: *\r\n",
    "Access-Control-Allow-Headers: Authorization, Content-Type\r\n",
    "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
);

const WALLET_POISONED_JSON: &str = r#"{"error":"internal state lock poisoned"}"#;

fn handle_wallet_http(
    stream: &mut TcpStream,
    peer_ip: Option<std::net::IpAddr>,
    wallet: &Arc<Mutex<ShieldedWallet>>,
    auth_token: &SecretBytes<32>,
    timing: WalletTimingPolicy,
    server_origin: Instant,
    conn_cap: &ConcurrencyCap,
    stop: &AtomicBool,
) {
    const MAX_WALLET_BODY_BYTES: usize = 256 * 1024;
    let (headers, body) = match read_http_request_with_deadline(
        stream,
        DEFAULT_HTTP_HEADER_READ_TIMEOUT,
        DEFAULT_HTTP_BODY_READ_TIMEOUT,
        MAX_WALLET_BODY_BYTES,
    ) {
        HttpReadOutcome::Ok { headers, body } => (headers, body),
        HttpReadOutcome::Timeout => {
            write_wallet_json(stream, "408 Request Timeout", r#"{"error":"request read timeout"}"#);
            return;
        }
        HttpReadOutcome::PayloadTooLarge => {
            write_wallet_json(stream, "413 Payload Too Large", r#"{"error":"body too large"}"#);
            return;
        }
        HttpReadOutcome::MalformedOrEof => {
            write_wallet_json(stream, "400 Bad Request", r#"{"error":"malformed http"}"#);
            return;
        }
    };

    let req_line = headers.lines().next().unwrap_or("");

    // Handle browser CORS preflight before Bearer auth check (browsers omit Authorization on OPTIONS)
    if req_line.starts_with("OPTIONS ") {
        let resp = concat!(
            "HTTP/1.1 204 No Content\r\n",
            "Access-Control-Allow-Origin: *\r\n",
            "Access-Control-Allow-Headers: Authorization, Content-Type\r\n",
            "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n",
            "Access-Control-Max-Age: 600\r\n",
            "Content-Length: 0\r\n",
            "Connection: close\r\n\r\n"
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
        let _ = stream.shutdown(std::net::Shutdown::Write);
        return;
    }

    let started_at = Instant::now();
    let base_pad_ms = wallet_endpoint_base_pad_ms(req_line, timing);
    let pacer = ResponsePacer::new(server_origin, base_pad_ms, timing.tick_ms);
    let Some(_permit) = conn_cap.try_acquire_for_peer(peer_ip) else {
        pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
        let extra_hdrs = format!("Retry-After: 1\r\n{WALLET_CORS_HEADERS}");
        write_http_json_graceful(
            stream,
            "503 Service Unavailable",
            &extra_hdrs,
            r#"{"error":"server busy"}"#,
        );
        return;
    };
    let (status, resp, zeroize_resp, public_fetched_notes) =
        dispatch_wallet_http_inner(req_line, &headers, &body, wallet, auth_token);

    let extra = timing.sync_extra_duration(public_fetched_notes);
    pacer.wait_from_until_stopped(started_at, extra, stop);
    write_wallet_json(stream, status, &resp);
    if zeroize_resp {
        let mut resp_bytes = resp.into_bytes();
        zeroize_bytes(&mut resp_bytes);
    }
}

/// Dispatch an authenticated wallet HTTP request, returning
/// `(http_status, json_body, should_zeroize_response, public_fetched_note_count)`.
fn dispatch_wallet_http_inner(
    req_line: &str,
    headers: &str,
    body: &str,
    wallet: &Arc<Mutex<ShieldedWallet>>,
    auth_token: &SecretBytes<32>,
) -> (&'static str, String, bool, usize) {
    // Constant-time Bearer auth required on ALL wallet endpoints
    let presented = headers.lines().find_map(|line| {
        if line.to_ascii_lowercase().starts_with("authorization:") {
            let val = line.split_once(':')?.1.trim();
            val.strip_prefix("Bearer ").map(|t| t.trim().to_string())
        } else {
            None
        }
    });
    let auth_ok = presented
        .and_then(|h| hex::decode(&h).ok())
        .map(|b| ct_eq_bytes(&b, auth_token.as_bytes()))
        .unwrap_or(false);
    if !auth_ok {
        return ("401 Unauthorized", r#"{"error":"unauthorized"}"#.to_string(), false, 0);
    }

    if req_line.starts_with("GET /wallet/address ") {
        let Ok(w) = wallet.lock() else {
            return ("500 Internal Server Error", WALLET_POISONED_JSON.to_string(), false, 0);
        };
        let addr = w.address();
        let unified = addr.encode_unified_for_network(w.network).unwrap_or_default();
        let resp = format!(
            r#"{{"address":"{}","network":"{}","spend_pk":"{}","x25519_pk":"{}","mlkem768_ek":"{}"}}"#,
            unified,
            w.network.as_str(),
            hex::encode(&addr.spend_pk),
            hex::encode(&addr.x25519_pk),
            hex::encode(&addr.mlkem768_ek)
        );
        return ("200 OK", resp, false, 0);
    }

    if req_line.starts_with("POST /wallet/subaddress ") {
        let trimmed = body.trim();
        let fields = if trimmed.is_empty() {
            BTreeMap::new()
        } else {
            match parse_flat_json_object(trimmed) {
                Ok(m) => m,
                Err(e) => return ("400 Bad Request", wallet_error_json(&e), false, 0),
            }
        };
        for k in fields.keys() {
            if k != "account" && k != "index" {
                return (
                    "400 Bad Request",
                    wallet_error_json(&format!("unknown field '{k}' in /wallet/subaddress")),
                    false,
                    0,
                );
            }
        }
        let account = match fields.get("account") {
            None => 0u32,
            Some(raw) => match parse_strict_json_u32(raw, "account") {
                Ok(v) => v,
                Err(e) => return ("400 Bad Request", wallet_error_json(&e), false, 0),
            },
        };
        let explicit_index = match fields.get("index") {
            None => None,
            Some(raw) => match parse_strict_json_u32(raw, "index") {
                Ok(v) => Some(v),
                Err(e) => return ("400 Bad Request", wallet_error_json(&e), false, 0),
            },
        };

        let Ok(mut w) = wallet.lock() else {
            return ("500 Internal Server Error", WALLET_POISONED_JSON.to_string(), false, 0);
        };
        let derived = match explicit_index {
            Some(minor) => {
                let idx = SubaddressIndex::new(account, minor);
                w.subaddress(idx).map(|addr| (idx, addr))
            }
            None => w.next_receiving_subaddress(account),
        };
        return match derived {
            Ok((idx, addr)) => match addr.encode_unified_for_network(w.network) {
                Ok(unified) => {
                    let resp = format!(
                        r#"{{"ok":true,"version":2,"network":"{}","account":{},"index":{},"address":"{}","spend_pk":"{}","view_pk":"{}"}}"#,
                        w.network.as_str(),
                        idx.major,
                        idx.minor,
                        unified,
                        hex::encode(&addr.spend_pk),
                        hex::encode(&addr.view_pk)
                    );
                    ("200 OK", resp, false, 0)
                }
                Err(e) => ("500 Internal Server Error", wallet_error_json(&e), false, 0),
            },
            Err(e) => ("400 Bad Request", wallet_error_json(&e), false, 0),
        };
    }

    if req_line.starts_with("GET /wallet/subaddresses ") {
        let Ok(w) = wallet.lock() else {
            return ("500 Internal Server Error", WALLET_POISONED_JSON.to_string(), false, 0);
        };
        let issued_json: Vec<String> = w
            .issued_subaddresses()
            .iter()
            .map(|(idx, addr)| {
                format!(
                    r#"{{"account":{},"index":{},"address":"{}"}}"#,
                    idx.major, idx.minor, addr
                )
            })
            .collect();
        let acct_bals = w.subaddress_balances_by_account();
        let acct_entries: Vec<String> = acct_bals
            .iter()
            .map(|(acct, assets)| {
                let asset_entries: Vec<String> = assets
                    .iter()
                    .map(|(aid, amt)| format!(r#""{}":{}"#, aid, amt))
                    .collect();
                format!(r#""{}":{{{}}}"#, acct, asset_entries.join(","))
            })
            .collect();
        let total_bals = w.balances();
        let total_entries: Vec<String> = total_bals
            .iter()
            .map(|(aid, amt)| format!(r#""{}":{}"#, aid, amt))
            .collect();
        let resp = format!(
            r#"{{"ok":true,"registered_lookahead":{},"issued_subaddresses":[{}],"account_balances":{{{}}},"total_balances":{{{}}}}}"#,
            w.registered_subaddress_lookahead(),
            issued_json.join(","),
            acct_entries.join(","),
            total_entries.join(",")
        );
        return ("200 OK", resp, false, 0);
    }

    if req_line.starts_with("GET /wallet/audit-key ") {
        let Ok(w) = wallet.lock() else {
            return ("500 Internal Server Error", WALLET_POISONED_JSON.to_string(), false, 0);
        };
        let ak = w.export_auditor_view_key();
        let sub_fields = match w.export_subaddress_view_key() {
            Ok(sub_vk) => {
                let mut vsk = sub_vk.view_sk_bytes();
                let mut vsk_hex = hex::encode(&vsk).into_bytes();
                zeroize_bytes(&mut vsk);
                let mut prf_hex = hex::encode(sub_vk.view_prf_key_bytes()).into_bytes();
                let formatted = format!(
                    r#","subaddress_view_sk":"{}","subaddress_view_prf_key":"{}""#,
                    String::from_utf8_lossy(&vsk_hex),
                    String::from_utf8_lossy(&prf_hex)
                );
                zeroize_bytes(&mut vsk_hex);
                zeroize_bytes(&mut prf_hex);
                formatted
            }
            Err(_) => String::new(),
        };
        let mut x25519_hex = hex::encode(ak.x25519_sk_bytes()).into_bytes();
        let mut mlkem_hex = hex::encode(ak.mlkem768_dk_bytes()).into_bytes();
        let resp = format!(
            r#"{{"spend_pk":"{}","x25519_sk":"{}","mlkem768_dk":"{}"{}}}"#,
            hex::encode(&ak.spend_pk),
            String::from_utf8_lossy(&x25519_hex),
            String::from_utf8_lossy(&mlkem_hex),
            sub_fields
        );
        zeroize_bytes(&mut x25519_hex);
        zeroize_bytes(&mut mlkem_hex);
        let mut sub_fields_bytes = sub_fields.into_bytes();
        zeroize_bytes(&mut sub_fields_bytes);
        return ("200 OK", resp, true, 0);
    }

    if req_line.starts_with("GET /wallet/balance ") {
        let Ok(w) = wallet.lock() else {
            return ("500 Internal Server Error", WALLET_POISONED_JSON.to_string(), false, 0);
        };
        let bals = w.balances();
        let entries: Vec<String> = bals
            .iter()
            .map(|(aid, amt)| format!(r#""{}":{}"#, aid, amt))
            .collect();
        let sub_note_count = w
            .owned_notes
            .iter()
            .filter(|n| n.subaddress.is_some())
            .count();
        let resp = format!(
            r#"{{"balances":{{{}}},"owned_note_count":{},"subaddress_note_count":{}}}"#,
            entries.join(","),
            w.owned_notes.len(),
            sub_note_count
        );
        return ("200 OK", resp, false, 0);
    }

    if req_line.starts_with("POST /wallet/sync ") {
        let Ok(mut w) = wallet.lock() else {
            return ("500 Internal Server Error", WALLET_POISONED_JSON.to_string(), false, 0);
        };
        return match w.sync_from_pool_with_count() {
            Ok((new_cnt, fetched_cnt)) => {
                let bals = w.balances();
                let entries: Vec<String> = bals
                    .iter()
                    .map(|(aid, amt)| format!(r#""{}":{}"#, aid, amt))
                    .collect();
                let resp = format!(
                    r#"{{"ok":true,"new_notes":{},"balances":{{{}}}}}"#,
                    new_cnt,
                    entries.join(",")
                );
                ("200 OK", resp, false, fetched_cnt)
            }
            Err(e) => ("502 Bad Gateway", wallet_error_json(&e), false, 0),
        };
    }

    if req_line.starts_with("POST /wallet/send ") {
        let (Some(aid), Some(amt)) = (
            extract_json_u64(body, "asset_id"),
            extract_json_u64(body, "amount"),
        ) else {
            return ("400 Bad Request", r#"{"error":"missing send fields"}"#.to_string(), false, 0);
        };
        let Ok(aid_u32) = u32::try_from(aid) else {
            return (
                "400 Bad Request",
                r#"{"error":"asset_id exceeds u32::MAX"}"#.to_string(),
                false,
                0,
            );
        };
        let memo_str = extract_json_str(body, "memo").unwrap_or_default();
        let batched = extract_json_bool(body, "batched").unwrap_or(false);

        let expected_net = {
            let w = wallet.lock().unwrap_or_else(|e| e.into_inner());
            w.network
        };
        let recipient = if let Some(addr_str) = extract_json_str(body, "address") {
            match ShieldedRecipient::decode_unified_for_network(&addr_str, expected_net) {
                Ok(r) => r,
                Err(e) => return ("400 Bad Request", wallet_error_json(&e), false, 0),
            }
        } else {
            let (Some(sp_hex), Some(xp_hex), Some(ek_hex)) = (
                extract_json_str(body, "spend_pk"),
                extract_json_str(body, "x25519_pk"),
                extract_json_str(body, "mlkem768_ek"),
            ) else {
                return (
                    "400 Bad Request",
                    r#"{"error":"missing recipient address or key fields"}"#.to_string(),
                    false,
                    0,
                );
            };
            let (Ok(sp_v), Ok(xp_v), Ok(ek_v)) =
                (hex::decode(&sp_hex), hex::decode(&xp_hex), hex::decode(&ek_hex))
            else {
                return ("400 Bad Request", r#"{"error":"invalid recipient hex"}"#.to_string(), false, 0);
            };
            let (Ok(spend_pk), Ok(x25519_pk)) = (
                <[u8; 33]>::try_from(sp_v),
                <[u8; 32]>::try_from(xp_v),
            ) else {
                return (
                    "400 Bad Request",
                    r#"{"error":"invalid recipient key lengths"}"#.to_string(),
                    false,
                    0,
                );
            };
            ShieldedRecipient::Primary(HybridShieldedAddress {
                spend_pk,
                x25519_pk,
                mlkem768_ek: ek_v,
            })
        };
        let Ok(mut w) = wallet.lock() else {
            return ("500 Internal Server Error", WALLET_POISONED_JSON.to_string(), false, 0);
        };
        let res = w.send_private_recipient(&recipient, aid_u32, amt, memo_str.as_bytes(), batched);
        return match res {
            Ok(digest) => (
                "200 OK",
                format!(r#"{{"ok":true,"tx_digest":"{digest}","batched":{batched}}}"#),
                false,
                0,
            ),
            Err(e) => ("400 Bad Request", wallet_error_json(&e), false, 0),
        };
    }

    if req_line.starts_with("POST /wallet/cover ") {
        let Some(aid) = extract_json_u64(body, "asset_id") else {
            return ("400 Bad Request", r#"{"error":"missing asset_id"}"#.to_string(), false, 0);
        };
        let Ok(aid_u32) = u32::try_from(aid) else {
            return (
                "400 Bad Request",
                r#"{"error":"asset_id exceeds u32::MAX"}"#.to_string(),
                false,
                0,
            );
        };
        let Ok(mut w) = wallet.lock() else {
            return ("500 Internal Server Error", WALLET_POISONED_JSON.to_string(), false, 0);
        };
        return match w.send_cover_traffic(aid_u32) {
            Ok(digest) => (
                "200 OK",
                format!(r#"{{"ok":true,"tx_digest":"{digest}","cover":true,"batched":true}}"#),
                false,
                0,
            ),
            Err(e) => ("400 Bad Request", wallet_error_json(&e), false, 0),
        };
    }

    if req_line.starts_with("POST /wallet/pegin-payload ") {
        let fields = match parse_flat_json_object(body.trim()) {
            Ok(m) => m,
            Err(e) => return ("400 Bad Request", wallet_error_json(&e), false, 0),
        };
        for k in fields.keys() {
            if !matches!(
                k.as_str(),
                "asset_id" | "amount" | "memo" | "address" | "account" | "index"
            ) {
                return (
                    "400 Bad Request",
                    wallet_error_json(&format!("unknown field '{k}' in /wallet/pegin-payload")),
                    false,
                    0,
                );
            }
        }
        let (Some(aid_raw), Some(amt_raw)) = (fields.get("asset_id"), fields.get("amount")) else {
            return (
                "400 Bad Request",
                r#"{"error":"missing asset_id or amount"}"#.to_string(),
                false,
                0,
            );
        };
        let aid_u32 = match parse_strict_json_u32(aid_raw, "asset_id") {
            Ok(v) => v,
            Err(e) => return ("400 Bad Request", wallet_error_json(&e), false, 0),
        };
        let amt = match parse_strict_json_u64(amt_raw, "amount") {
            Ok(v) => v,
            Err(e) => return ("400 Bad Request", wallet_error_json(&e), false, 0),
        };
        if amt == 0 {
            return ("400 Bad Request", r#"{"error":"amount must be > 0"}"#.to_string(), false, 0);
        }
        let memo_str = match fields.get("memo") {
            None => String::new(),
            Some(raw) => match parse_strict_json_string(raw, "memo") {
                Ok(s) => s,
                Err(e) => return ("400 Bad Request", wallet_error_json(&e), false, 0),
            },
        };
        let has_addr = fields.contains_key("address");
        let has_acct_or_idx = fields.contains_key("account") || fields.contains_key("index");
        if has_addr && has_acct_or_idx {
            return (
                "400 Bad Request",
                r#"{"error":"cannot specify both address and account/index"}"#.to_string(),
                false,
                0,
            );
        }

        let mut bl = random_scalar_from_urandom();
        let enc_res = if let Some(addr_raw) = fields.get("address") {
            let addr_str = match parse_strict_json_string(addr_raw, "address") {
                Ok(s) => s,
                Err(e) => {
                    zeroize_u64s(&mut bl.0);
                    return ("400 Bad Request", wallet_error_json(&e), false, 0);
                }
            };
            let expected_net = {
                let w = wallet.lock().unwrap_or_else(|e| e.into_inner());
                w.network
            };
            match ShieldedRecipient::decode_unified_for_network(&addr_str, expected_net) {
                Ok(ShieldedRecipient::Primary(addr)) => {
                    encrypt_hybrid_note_envelope(&addr, aid_u32, amt, bl, memo_str.as_bytes())
                }
                Ok(ShieldedRecipient::Subaddress(sub)) => {
                    encrypt_subaddress_note_envelope(&sub, aid_u32, amt, bl, memo_str.as_bytes())
                }
                Err(e) => {
                    zeroize_u64s(&mut bl.0);
                    return ("400 Bad Request", wallet_error_json(&e), false, 0);
                }
            }
        } else if has_acct_or_idx {
            let account = match fields.get("account") {
                None => 0u32,
                Some(raw) => match parse_strict_json_u32(raw, "account") {
                    Ok(v) => v,
                    Err(e) => {
                        zeroize_u64s(&mut bl.0);
                        return ("400 Bad Request", wallet_error_json(&e), false, 0);
                    }
                },
            };
            let index = match fields.get("index") {
                None => 0u32,
                Some(raw) => match parse_strict_json_u32(raw, "index") {
                    Ok(v) => v,
                    Err(e) => {
                        zeroize_u64s(&mut bl.0);
                        return ("400 Bad Request", wallet_error_json(&e), false, 0);
                    }
                },
            };
            let Ok(mut w) = wallet.lock() else {
                zeroize_u64s(&mut bl.0);
                return ("500 Internal Server Error", WALLET_POISONED_JSON.to_string(), false, 0);
            };
            match w.subaddress(SubaddressIndex::new(account, index)) {
                Ok(sub) => {
                    encrypt_subaddress_note_envelope(&sub, aid_u32, amt, bl, memo_str.as_bytes())
                }
                Err(e) => Err(e),
            }
        } else {
            let Ok(w) = wallet.lock() else {
                zeroize_u64s(&mut bl.0);
                return ("500 Internal Server Error", WALLET_POISONED_JSON.to_string(), false, 0);
            };
            let addr = w.address();
            encrypt_hybrid_note_envelope(&addr, aid_u32, amt, bl, memo_str.as_bytes())
        };

        return match enc_res {
            Ok((note_pk, env)) => {
                let commit = pedersen_commit_asset(amt, bl, aid_u32);
                zeroize_u64s(&mut bl.0);
                let resp = format!(
                    r#"{{"commitment":"{}","note_pk":"{}","envelope_hex":"{}"}}"#,
                    hex::encode(&commit.to_bytes()),
                    hex::encode(&note_pk),
                    hex::encode(&env)
                );
                ("200 OK", resp, false, 0)
            }
            Err(e) => {
                zeroize_u64s(&mut bl.0);
                ("400 Bad Request", wallet_error_json(&e), false, 0)
            }
        };
    }

    if req_line.starts_with("GET /wallet/status ") {
        let Ok(w) = wallet.lock() else {
            return ("500 Internal Server Error", WALLET_POISONED_JSON.to_string(), false, 0);
        };
        let addr = w.address();
        let unified = addr.encode_unified_for_network(w.network).unwrap_or_default();
        let wf = w
            .persistent_path()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let resp = format!(
            r#"{{"persistent":{},"network":"{}","address_prefix":"{}","wallet_file":"{}","pool_addr":"{}","address":"{}","seed_fingerprint":"{}","owned_note_count":{},"synced_note_count":{}}}"#,
            w.is_persistent(),
            w.network.as_str(),
            w.network.prefix(),
            json_escape_str(&wf),
            json_escape_str(&w.pool_addr),
            json_escape_str(&unified),
            w.seed_fingerprint(),
            w.owned_notes.len(),
            w.synced_note_count
        );
        return ("200 OK", resp, false, 0);
    }

    if req_line.starts_with("POST /wallet/backup ") {
        if extract_json_bool(body, "confirm") != Some(true) {
            return (
                "400 Bad Request",
                wallet_error_json("backup requires explicit confirm=true"),
                false,
                0,
            );
        }
        let Some(passphrase) = extract_json_str(body, "passphrase") else {
            return (
                "400 Bad Request",
                wallet_error_json("missing required 'passphrase' (min 8 characters)"),
                false,
                0,
            );
        };
        let Ok(w) = wallet.lock() else {
            return ("500 Internal Server Error", WALLET_POISONED_JSON.to_string(), false, 0);
        };
        return match w.export_encrypted_backup_bytes(&passphrase) {
            Ok(raw_mcw) => {
                let b64 = crate::wallet_store::encode_base64(&raw_mcw);
                let sha = hex::encode(&crate::sha256::sha256(&raw_mcw));
                let fp = w.seed_fingerprint();
                let resp = format!(
                    r#"{{"ok":true,"format":"MCW1","filename":"mastercoin-shielded-{fp}.mcw","mcw_base64":"{b64}","bytes":{},"sha256":"{sha}","seed_fingerprint":"{fp}","persistent":{}}}"#,
                    raw_mcw.len(),
                    w.is_persistent()
                );
                ("200 OK", resp, false, 0)
            }
            Err(e) => ("400 Bad Request", wallet_error_json(&e), false, 0),
        };
    }

    if req_line.starts_with("POST /wallet/export-seed ") {
        if extract_json_bool(body, "confirm_reveal_secret") != Some(true) {
            return (
                "400 Bad Request",
                wallet_error_json("export-seed requires explicit confirm_reveal_secret=true"),
                false,
                0,
            );
        }
        let Ok(w) = wallet.lock() else {
            return ("500 Internal Server Error", WALLET_POISONED_JSON.to_string(), false, 0);
        };
        let code = w.recovery_code();
        let seed_hex = w.export_seed_hex();
        let fp = w.seed_fingerprint();
        let resp = format!(
            r#"{{"ok":true,"recovery_code":"{code}","seed_hex":"{seed_hex}","seed_fingerprint":"{fp}","persistent":{},"warning":"KEEP OFFLINE — anyone with this recovery code or hex seed can spend all your shielded funds."}}"#,
            w.is_persistent()
        );
        return ("200 OK", resp, true, 0);
    }

    if req_line.starts_with("POST /wallet/restore ") {
        if extract_json_bool(body, "confirm_overwrite") != Some(true) {
            return (
                "400 Bad Request",
                wallet_error_json("restore requires explicit confirm_overwrite=true"),
                false,
                0,
            );
        }
        let mcw_b64 = extract_json_str(body, "mcw_base64").filter(|s| !s.trim().is_empty());
        let recovery_code =
            extract_json_str(body, "recovery_code").filter(|s| !s.trim().is_empty());
        let seed_hex_opt = extract_json_str(body, "seed_hex").filter(|s| !s.trim().is_empty());
        let supplied_count = [mcw_b64.is_some(), recovery_code.is_some(), seed_hex_opt.is_some()]
            .iter()
            .filter(|&&b| b)
            .count();
        if supplied_count != 1 {
            return (
                "400 Bad Request",
                wallet_error_json("provide exactly one of 'mcw_base64', 'recovery_code', or 'seed_hex'"),
                false,
                0,
            );
        }

        let passphrase_opt = extract_json_str(body, "passphrase");
        let (restored_seed, restored_pool) = if let Some(b64) = mcw_b64 {
            let Some(ref pass) = passphrase_opt else {
                return (
                    "400 Bad Request",
                    wallet_error_json("restoring from mcw_base64 requires 'passphrase'"),
                    false,
                    0,
                );
            };
            let raw = match crate::wallet_store::decode_base64(
                &b64,
                crate::wallet_store::MAX_WALLET_FILE_BYTES,
            ) {
                Ok(r) => r,
                Err(e) => return ("400 Bad Request", wallet_error_json(&e), false, 0),
            };
            match crate::wallet_store::decrypt_wallet_bytes(&raw, pass) {
                Ok(stored) => (stored.seed, Some(stored.pool_addr)),
                Err(e) => return ("400 Bad Request", wallet_error_json(&e), false, 0),
            }
        } else if let Some(code) = recovery_code {
            match crate::wallet_store::decode_recovery_code(&code) {
                Ok(s) => (s, None),
                Err(e) => return ("400 Bad Request", wallet_error_json(&e), false, 0),
            }
        } else {
            let sh = seed_hex_opt.unwrap();
            let trimmed = sh.trim();
            if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                return (
                    "400 Bad Request",
                    wallet_error_json("seed_hex must be exactly 64 hex characters"),
                    false,
                    0,
                );
            }
            let Ok(v) = hex::decode(trimmed) else {
                return ("400 Bad Request", wallet_error_json("invalid seed_hex"), false, 0);
            };
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&v);
            (SecretBytes::new(arr), None)
        };

        let Ok(mut w) = wallet.lock() else {
            return ("500 Internal Server Error", WALLET_POISONED_JSON.to_string(), false, 0);
        };
        let preserve_pool = extract_json_bool(body, "keep_current_pool").unwrap_or(true);
        let next_pool = if preserve_pool { None } else { restored_pool };
        w.restore_from_seed(restored_seed.as_bytes(), next_pool);

        let save_pass = extract_json_str(body, "save_passphrase")
            .filter(|s| !s.is_empty())
            .or_else(|| passphrase_opt.filter(|s| !s.is_empty()));
        let mut persisted_to_disk = false;
        if let (Some(path), Some(pass)) = (w.persistent_path().map(|p| p.to_path_buf()), save_pass)
        {
            if let Err(e) = crate::wallet_store::save_encrypted_wallet(
                &path,
                restored_seed.as_bytes(),
                &w.pool_addr,
                &pass,
                crate::wallet_store::DEFAULT_KDF_ROUNDS,
            ) {
                return (
                    "500 Internal Server Error",
                    wallet_error_json(&format!(
                        "restored in memory, but failed to update wallet file: {e}"
                    )),
                    false,
                    0,
                );
            }
            persisted_to_disk = true;
        }

        let unified = w
            .address()
            .encode_unified_for_network(w.network)
            .unwrap_or_default();
        let fp = w.seed_fingerprint();
        let resp = format!(
            r#"{{"ok":true,"network":"{}","address":"{}","seed_fingerprint":"{fp}","persistent":{},"persisted_to_disk":{persisted_to_disk}}}"#,
            w.network.as_str(),
            json_escape_str(&unified),
            w.is_persistent()
        );
        return ("200 OK", resp, false, 0);
    }

    ("404 Not Found", r#"{"error":"not found"}"#.to_string(), false, 0)
}

fn is_valid_json_number(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0usize;
    if i < b.len() && b[i] == b'-' {
        i += 1;
    }
    if i >= b.len() {
        return false;
    }
    if b[i] == b'0' {
        i += 1;
    } else if matches!(b[i], b'1'..=b'9') {
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
    } else {
        return false;
    }
    if i < b.len() && b[i] == b'.' {
        i += 1;
        let frac_start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == frac_start {
            return false;
        }
    }
    if i < b.len() && matches!(b[i], b'e' | b'E') {
        i += 1;
        if i < b.len() && matches!(b[i], b'+' | b'-') {
            i += 1;
        }
        let exp_start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == exp_start {
            return false;
        }
    }
    i == b.len()
}

/// Strictly parse a flat JSON object (`{"k": v, ...}`) into raw value slices, rejecting
/// malformed syntax, mismatched brackets, invalid literals, trailing garbage, and duplicate keys.
fn parse_flat_json_object(input: &str) -> Result<BTreeMap<String, String>, String> {
    const MAX_JSON_NESTING: usize = 32;
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let skip_ws = |idx: &mut usize| {
        while *idx < bytes.len() && matches!(bytes[*idx], b' ' | b'\t' | b'\r' | b'\n') {
            *idx += 1;
        }
    };
    let parse_str_token = |idx: &mut usize| -> Result<String, String> {
        if *idx >= bytes.len() || bytes[*idx] != b'"' {
            return Err("expected JSON string".to_string());
        }
        let start = *idx;
        *idx += 1;
        while *idx < bytes.len() {
            match bytes[*idx] {
                b'\\' => {
                    *idx += 1;
                    if *idx >= bytes.len() {
                        return Err("unterminated escape in JSON string".to_string());
                    }
                    *idx += 1;
                }
                b'"' => {
                    *idx += 1;
                    let tok = &input[start..*idx];
                    let _ = parse_strict_json_string(tok, "string")?;
                    return Ok(tok.to_string());
                }
                c if c < 0x20 => return Err("unescaped control character in JSON string".to_string()),
                _ => *idx += 1,
            }
        }
        Err("unterminated JSON string".to_string())
    };

    skip_ws(&mut i);
    if i >= bytes.len() || bytes[i] != b'{' {
        return Err("expected JSON object".to_string());
    }
    i += 1;
    let mut map = BTreeMap::new();
    skip_ws(&mut i);
    if i < bytes.len() && bytes[i] == b'}' {
        i += 1;
        skip_ws(&mut i);
        if i != bytes.len() {
            return Err("trailing characters after JSON object".to_string());
        }
        return Ok(map);
    }

    loop {
        skip_ws(&mut i);
        let key_token = parse_str_token(&mut i)?;
        let key = parse_strict_json_string(&key_token, "key")?;
        skip_ws(&mut i);
        if i >= bytes.len() || bytes[i] != b':' {
            return Err("expected ':' after JSON object key".to_string());
        }
        i += 1;
        skip_ws(&mut i);
        if i >= bytes.len() {
            return Err("unexpected end of JSON value".to_string());
        }
        let val = if bytes[i] == b'"' {
            parse_str_token(&mut i)?
        } else if matches!(bytes[i], b'{' | b'[') {
            let start = i;
            let mut stack: Vec<u8> = Vec::new();
            while i < bytes.len() {
                match bytes[i] {
                    b'"' => {
                        let _ = parse_str_token(&mut i)?;
                    }
                    b'{' => {
                        if stack.len() >= MAX_JSON_NESTING {
                            return Err("JSON nesting depth exceeded".to_string());
                        }
                        stack.push(b'}');
                        i += 1;
                    }
                    b'[' => {
                        if stack.len() >= MAX_JSON_NESTING {
                            return Err("JSON nesting depth exceeded".to_string());
                        }
                        stack.push(b']');
                        i += 1;
                    }
                    b'}' | b']' => {
                        let Some(expected) = stack.pop() else {
                            return Err("unexpected closing delimiter in JSON value".to_string());
                        };
                        if bytes[i] != expected {
                            return Err("mismatched JSON delimiter".to_string());
                        }
                        i += 1;
                        if stack.is_empty() {
                            break;
                        }
                    }
                    c if c < 0x20 && !matches!(c, b'\t' | b'\r' | b'\n') => {
                        return Err("unescaped control character in JSON value".to_string());
                    }
                    _ => i += 1,
                }
            }
            if !stack.is_empty() {
                return Err("unterminated nested JSON value".to_string());
            }
            input[start..i].to_string()
        } else {
            let start = i;
            while i < bytes.len()
                && !matches!(bytes[i], b',' | b'}' | b' ' | b'\t' | b'\r' | b'\n')
            {
                if bytes[i] < 0x20 {
                    return Err("control character in JSON literal".to_string());
                }
                i += 1;
            }
            let raw = &input[start..i];
            if raw.is_empty() {
                return Err(format!("empty JSON value for '{key}'"));
            }
            if raw != "true" && raw != "false" && raw != "null" && !is_valid_json_number(raw) {
                return Err(format!("invalid JSON literal for '{key}'"));
            }
            raw.to_string()
        };
        if map.insert(key.clone(), val).is_some() {
            return Err(format!("duplicate JSON key '{key}'"));
        }
        skip_ws(&mut i);
        if i >= bytes.len() {
            return Err("unterminated JSON object".to_string());
        }
        match bytes[i] {
            b',' => {
                i += 1;
            }
            b'}' => {
                i += 1;
                skip_ws(&mut i);
                if i != bytes.len() {
                    return Err("trailing characters after JSON object".to_string());
                }
                return Ok(map);
            }
            _ => return Err("expected ',' or '}' in JSON object".to_string()),
        }
    }
}

fn parse_strict_json_u64(raw: &str, field: &str) -> Result<u64, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {field}: expected non-negative integer"));
    }
    if raw.len() > 1 && raw.starts_with('0') {
        return Err(format!("invalid {field}: leading zeros not allowed"));
    }
    raw.parse::<u64>()
        .map_err(|_| format!("invalid {field}: exceeds u64::MAX"))
}

fn parse_strict_json_u32(raw: &str, field: &str) -> Result<u32, String> {
    let v = parse_strict_json_u64(raw, field)?;
    u32::try_from(v).map_err(|_| format!("{field} exceeds u32::MAX"))
}

fn parse_strict_json_string(raw: &str, field: &str) -> Result<String, String> {
    if raw.len() < 2 || !raw.starts_with('"') || !raw.ends_with('"') {
        return Err(format!("invalid {field}: expected JSON string"));
    }
    let inner = &raw[1..raw.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if (ch as u32) < 0x20 {
            return Err(format!("invalid {field}: unescaped control character"));
        }
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        let Some(esc) = chars.next() else {
            return Err(format!("invalid {field}: trailing backslash"));
        };
        match esc {
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            '/' => out.push('/'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'b' => out.push('\u{0008}'),
            'f' => out.push('\u{000c}'),
            'u' => {
                let mut hex_buf = String::with_capacity(4);
                for _ in 0..4 {
                    let Some(h) = chars.next() else {
                        return Err(format!("invalid {field}: truncated unicode escape"));
                    };
                    hex_buf.push(h);
                }
                if !hex_buf.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!("invalid {field}: invalid unicode escape"));
                }
                let code = u32::from_str_radix(&hex_buf, 16)
                    .map_err(|_| format!("invalid {field}: invalid unicode escape"))?;
                let c = char::from_u32(code)
                    .ok_or_else(|| format!("invalid {field}: invalid unicode scalar"))?;
                out.push(c);
            }
            _ => return Err(format!("invalid {field}: unsupported JSON escape '\\{esc}'")),
        }
    }
    Ok(out)
}

fn json_escape_str(s: &str) -> String {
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

fn write_wallet_json(stream: &mut TcpStream, status: &str, body: &str) {
    write_http_json_graceful(stream, status, WALLET_CORS_HEADERS, body);
}

/// Connect directly or through an RFC 1928 SOCKS5 proxy (e.g. Tor `127.0.0.1:9050` for `.onion`).
/// Host part of a `host:port` target.
pub fn target_host(target: &str) -> &str {
    match target.rsplit_once(':') {
        Some((host, _)) => host,
        None => target,
    }
}

/// True when the target host is a Tor `.onion` name.
pub fn is_onion_target(target: &str) -> bool {
    target_host(target).to_ascii_lowercase().ends_with(".onion")
}

/// Connect directly or through a SOCKS5 proxy, with optional RFC 1929
/// username/password authentication carrying a per-session isolation token
/// (Tor `IsolateSOCKSAuth`: the token is the RFC 1929 password, username
/// `mastercoin`, so each token gets a distinct Tor circuit). A `.onion`
/// target with no proxy configured is refused fail-closed against clearnet
/// DNS leaks.
pub fn connect_tcp_or_socks5_isolated(
    target: &str,
    socks5_proxy: Option<&str>,
    timeout_secs: u64,
    isolation_token: Option<&str>,
) -> Result<TcpStream, String> {
    let timeout = Duration::from_secs(timeout_secs);
    let Some(proxy_addr) = socks5_proxy else {
        if is_onion_target(target) {
            return Err(format!(
                "refusing .onion target '{target}' without a SOCKS5 proxy (clearnet DNS leak)"
            ));
        }
        let stream = TcpStream::connect(target).map_err(|e| format!("connect {target}: {e}"))?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        return Ok(stream);
    };

    let (host, port_str) = target
        .rsplit_once(':')
        .ok_or_else(|| format!("invalid host:port '{target}'"))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port in '{target}'"))?;

    let mut stream =
        TcpStream::connect(proxy_addr).map_err(|e| format!("connect SOCKS5 {proxy_addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let greeting: &[u8] = if isolation_token.is_some() {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    stream
        .write_all(greeting)
        .map_err(|e| format!("SOCKS5 greeting write: {e}"))?;
    let mut greet = [0u8; 2];
    stream
        .read_exact(&mut greet)
        .map_err(|e| format!("SOCKS5 greeting read: {e}"))?;
    if greet[0] != 0x05 {
        return Err(format!("SOCKS5 auth failed: {greet:?}"));
    }
    match greet[1] {
        0x00 => {}
        0x02 => {
            let token = isolation_token.ok_or(
                "SOCKS5 proxy requires RFC 1929 auth but no isolation token was supplied",
            )?;
            let uname: &[u8] = b"mastercoin";
            let passwd = token.as_bytes();
            if passwd.is_empty() || passwd.len() > 255 {
                return Err("SOCKS5 RFC 1929 credential length invalid".to_string());
            }
            let mut auth = vec![0x01, uname.len() as u8];
            auth.extend_from_slice(uname);
            auth.push(passwd.len() as u8);
            auth.extend_from_slice(passwd);
            stream
                .write_all(&auth)
                .map_err(|e| format!("SOCKS5 RFC1929 auth write: {e}"))?;
            let mut auth_resp = [0u8; 2];
            stream
                .read_exact(&mut auth_resp)
                .map_err(|e| format!("SOCKS5 RFC1929 auth read: {e}"))?;
            if auth_resp != [0x01, 0x00] {
                return Err(format!(
                    "SOCKS5 RFC 1929 authentication rejected: {auth_resp:?}"
                ));
            }
        }
        other => {
            return Err(format!(
                "SOCKS5 proxy selected unsupported auth method 0x{other:02x}"
            ));
        }
    }

    let mut req = vec![0x05, 0x01, 0x00];
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&ip.octets());
    } else {
        let hb = host.as_bytes();
        if hb.len() > 255 {
            return Err("SOCKS5 hostname too long".to_string());
        }
        req.push(0x03);
        req.push(hb.len() as u8);
        req.extend_from_slice(hb);
    }
    req.extend_from_slice(&port.to_be_bytes());
    stream
        .write_all(&req)
        .map_err(|e| format!("SOCKS5 connect write: {e}"))?;

    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| format!("SOCKS5 connect read: {e}"))?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(format!("SOCKS5 CONNECT rejected (rep=0x{:02x})", hdr[1]));
    }
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream
                .read_exact(&mut skip)
                .map_err(|e| format!("SOCKS5 ipv4 tail: {e}"))?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .map_err(|e| format!("SOCKS5 domain len: {e}"))?;
            let mut skip = vec![0u8; (len[0] as usize) + 2];
            stream
                .read_exact(&mut skip)
                .map_err(|e| format!("SOCKS5 domain tail: {e}"))?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream
                .read_exact(&mut skip)
                .map_err(|e| format!("SOCKS5 ipv6 tail: {e}"))?;
        }
        other => return Err(format!("SOCKS5 unknown atyp 0x{other:02x}")),
    }
    Ok(stream)
}

/// Backwards-compatible wrapper: no isolation token (see
/// [`connect_tcp_or_socks5_isolated`]). `.onion` targets without a proxy are
/// refused fail-closed, exactly as in the isolated variant.
pub fn connect_tcp_or_socks5(
    target: &str,
    socks5_proxy: Option<&str>,
    timeout_secs: u64,
) -> Result<TcpStream, String> {
    connect_tcp_or_socks5_isolated(target, socks5_proxy, timeout_secs, None)
}

/// Minimal zero-dependency HTTP/1.1 client (optionally routed through a SOCKS5/Tor proxy).
pub fn http_request_via(
    addr: &str,
    socks5_proxy: Option<&str>,
    method: &str,
    path: &str,
    bearer_hex: Option<&str>,
    body: Option<&str>,
) -> Result<String, String> {
    http_request_via_isolated(addr, socks5_proxy, None, method, path, bearer_hex, body)
}

/// HTTP client variant carrying a per-session Tor stream-isolation token.
pub fn http_request_via_isolated(
    addr: &str,
    socks5_proxy: Option<&str>,
    isolation_token: Option<&str>,
    method: &str,
    path: &str,
    bearer_hex: Option<&str>,
    body: Option<&str>,
) -> Result<String, String> {
    let mut stream = connect_tcp_or_socks5_isolated(addr, socks5_proxy, 60, isolation_token)?;
    let payload = body.unwrap_or("");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        payload.len()
    );
    if let Some(tok) = bearer_hex {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(payload);
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write: {e}"))?;

    const MAX_HTTP_CLIENT_RESP_BYTES: u64 = 32 * 1024 * 1024;
    let mut resp = Vec::new();
    stream
        .take(MAX_HTTP_CLIENT_RESP_BYTES + 1)
        .read_to_end(&mut resp)
        .map_err(|e| format!("read: {e}"))?;
    if (resp.len() as u64) > MAX_HTTP_CLIENT_RESP_BYTES {
        return Err(format!(
            "HTTP response exceeded maximum size limit ({} bytes)",
            MAX_HTTP_CLIENT_RESP_BYTES
        ));
    }
    let resp_str = String::from_utf8(resp).map_err(|e| format!("utf8: {e}"))?;
    let (headers, resp_body) = resp_str
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed http response".to_string())?;
    let status = headers.lines().next().unwrap_or("");
    if !status.contains(" 200 ") {
        return Err(format!("HTTP {status}: {resp_body}"));
    }
    Ok(resp_body.to_string())
}

/// Direct HTTP/1.1 client convenience wrapper.
pub fn http_request(
    addr: &str,
    method: &str,
    path: &str,
    bearer_hex: Option<&str>,
    body: Option<&str>,
) -> Result<String, String> {
    http_request_via(addr, None, method, path, bearer_hex, body)
}

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let after_colon = rest.trim_start().strip_prefix(':')?;
    let after = after_colon.trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let mut out = String::new();
    let mut chars = after[1..].chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'b' => out.push('\u{0008}'),
                'f' => out.push('\u{000C}'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let mut hex4 = String::with_capacity(4);
                    for _ in 0..4 {
                        hex4.push(chars.next()?);
                    }
                    let cp = u32::from_str_radix(&hex4, 16).ok()?;
                    out.push(char::from_u32(cp)?);
                }
                _ => return None,
            },
            c => out.push(c),
        }
    }
    None
}

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    if let Some(next_ch) = after[digits.len()..].chars().next() {
        if !matches!(next_ch, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n') {
            return None;
        }
    }
    digits.parse::<u64>().ok()
}

fn extract_json_bool(json: &str, key: &str) -> Option<bool> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let after_colon = rest.trim_start().strip_prefix(':')?;
    let val = after_colon.trim_start();
    if val.starts_with("true") {
        let next = val[4..].chars().next();
        if next.map_or(true, |c| matches!(c, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n')) {
            return Some(true);
        }
    } else if val.starts_with("false") {
        let next = val[5..].chars().next();
        if next.map_or(true, |c| matches!(c, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n')) {
            return Some(false);
        }
    }
    None
}

fn extract_json_u32_array(json: &str, key: &str) -> Vec<u32> {
    let needle = format!(r#""{key}""#);
    let Some(idx) = json.find(&needle) else {
        return Vec::new();
    };
    let rest = &json[idx + needle.len()..];
    let Some(lb) = rest.find('[') else {
        return Vec::new();
    };
    let after = &rest[lb + 1..];
    let Some(rb) = after.find(']') else {
        return Vec::new();
    };
    after[..rb]
        .split(',')
        .filter_map(|s| s.trim().parse::<u32>().ok())
        .collect()
}

fn parse_pool_notes_json_indexed(
    json: &str,
) -> Result<(Vec<(usize, PoolNoteRecord)>, BTreeSet<[u8; 33]>), String> {
    let mut notes = Vec::new();
    let notes_pos = json
        .find(r#""notes""#)
        .ok_or_else(|| "missing notes array in /v2/notes response".to_string())?;
    let rest_notes = &json[notes_pos..];
    let lb = rest_notes
        .find('[')
        .ok_or_else(|| "malformed notes array in /v2/notes response".to_string())?;
    let after_lb = &rest_notes[lb + 1..];
    let rb = after_lb
        .find(']')
        .ok_or_else(|| "unterminated notes array in /v2/notes response".to_string())?;
    let mut search = &after_lb[..rb];
    while let Some(open) = search.find('{') {
        let slice = &search[open..];
        let close = slice
            .find('}')
            .ok_or_else(|| "unterminated note object in /v2/notes response".to_string())?;
        let obj = &slice[..close + 1];
        let idx_u64 = extract_json_u64(obj, "index")
            .ok_or_else(|| "missing or invalid note index in /v2/notes response".to_string())?;
        let idx = usize::try_from(idx_u64)
            .map_err(|_| "note index exceeds usize::MAX".to_string())?;
        let c_hex = extract_json_str(obj, "commitment")
            .ok_or_else(|| "missing commitment in note object".to_string())?;
        let p_hex = extract_json_str(obj, "note_pk")
            .ok_or_else(|| "missing note_pk in note object".to_string())?;
        let e_hex = extract_json_str(obj, "envelope_hex")
            .ok_or_else(|| "missing envelope_hex in note object".to_string())?;
        let c: [u8; 33] = hex::decode(&c_hex)
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "bad commitment len")?;
        let p: [u8; 33] = hex::decode(&p_hex)
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "bad note_pk len")?;
        let env = hex::decode(&e_hex).map_err(|e| e.to_string())?;
        notes.push((
            idx,
            PoolNoteRecord {
                commitment: c,
                note_pk: p,
                envelope_bytes: env,
            },
        ));
        search = &slice[close + 1..];
    }

    let mut nfs = BTreeSet::new();
    if let Some(pos) = json.find(r#""nullifiers""#) {
        let rest = &json[pos..];
        if let (Some(lb), Some(rb)) = (rest.find('['), rest.find(']')) {
            for tok in rest[lb + 1..rb].split(',') {
                let t = tok.trim().trim_matches('"');
                if t.len() == 66 {
                    if let Ok(v) = hex::decode(t) {
                        if let Ok(arr) = <[u8; 33]>::try_from(v) {
                            nfs.insert(arr);
                        }
                    }
                }
            }
        }
    }
    Ok((notes, nfs))
}

/// Helper to build a valid peg-in `(commitment, note_pk, envelope_bytes)` for a recipient.
pub fn build_hybrid_pegin_note(
    recipient: &HybridShieldedAddress,
    asset_id: u32,
    amount: u64,
    memo: &[u8],
) -> Result<([u8; 33], [u8; 33], Vec<u8>), String> {
    let bl = random_scalar_from_urandom();
    let commitment = pedersen_commit_asset(amount, bl, asset_id).to_bytes();
    let (note_pk, env) = encrypt_hybrid_note_envelope(recipient, asset_id, amount, bl, memo)?;
    let _ = asset_generator(asset_id);
    Ok((commitment, note_pk, env))
}

/// Select a strictly ascending, unique decoy ring of size `ring_size` containing `real_idx`
/// using recency-weighted randomized sampling from the OS CSPRNG (`BCryptGenRandom` on Windows,
/// `/dev/urandom` on Unix): 75% quadratic recency concentration toward recent pool notes + 25%
/// uniform history coverage.
///
/// Prevents the classic oldest-note-decoy heuristic where picking `[0, 1, 2, ...]` lets an
/// observer identify the real input as the newest note in the ring.
pub fn select_decoy_ring_recency_weighted(
    pool_size: usize,
    real_idx: usize,
    ring_size: usize,
) -> Result<(Vec<u32>, usize), String> {
    if ring_size < 2 || pool_size < ring_size || real_idx >= pool_size {
        return Err(format!(
            "invalid decoy ring parameters: pool_size={pool_size}, real_idx={real_idx}, ring_size={ring_size}"
        ));
    }
    if pool_size == ring_size {
        let ring: Vec<u32> = (0..pool_size as u32).collect();
        return Ok((ring, real_idx));
    }

    let mut selected = BTreeSet::new();
    selected.insert(real_idx as u32);

    let mut rbuf = [0u8; 16];
    let mut attempts = 0usize;
    let max_attempts = ring_size * 64;

    while selected.len() < ring_size && attempts < max_attempts {
        attempts += 1;
        crate::secp256k1::fill_os_random(&mut rbuf);
        let r_mode = rbuf[0] & 0x03; // 0,1,2 -> recency-weighted (75%); 3 -> uniform (25%)
        let r_val = u64::from_le_bytes(rbuf[8..16].try_into().unwrap());
        let candidate = if r_mode < 3 {
            // Quadratic recency bias: u in [0, 1), age = floor(u^2 * pool_size), idx = pool_size - 1 - age
            let u = (r_val as f64) / ((u64::MAX as f64) + 1.0);
            let age = ((u * u) * (pool_size as f64)) as usize;
            (pool_size - 1).saturating_sub(age.min(pool_size - 1))
        } else {
            (r_val as usize) % pool_size
        };
        selected.insert(candidate as u32);
    }

    // Fallback scan from newest downward if rejection sampling hit collision cap
    if selected.len() < ring_size {
        for i in (0..pool_size).rev() {
            selected.insert(i as u32);
            if selected.len() == ring_size {
                break;
            }
        }
    }

    let ring: Vec<u32> = selected.into_iter().collect();
    let secret_pos = ring
        .iter()
        .position(|&x| x == real_idx as u32)
        .ok_or_else(|| "real_idx missing from ring".to_string())?;
    Ok((ring, secret_pos))
}

#[cfg(test)]
mod unified_addr_tests {
    use super::*;

    fn sample_addr() -> HybridShieldedAddress {
        let mut spend_pk = [0x22u8; 33];
        spend_pk[0] = 0x02;
        let x25519_pk = [0x33u8; 32];
        let mlkem768_ek = vec![0x44u8; MLKEM768_EK_BYTES];
        HybridShieldedAddress {
            spend_pk,
            x25519_pk,
            mlkem768_ek,
        }
    }

    #[test]
    fn unified_address_roundtrip_and_case_handling() {
        let addr = sample_addr();
        let encoded = addr.encode_unified().expect("encode");
        assert!(encoded.starts_with("msc1"));
        assert!(!encoded.starts_with("msc1:"));
        assert_eq!(encoded.len(), 2011);
        assert!(encoded.starts_with("msc1qypzyg3zyg3zyg3zyg3zyg3zyg3"));
        assert!(encoded.ends_with("yg3zyg3zyg3zyg3zyg3zyg3zyhnqzn9g"));
        assert!(!encoded.contains('{'));
        assert!(!encoded.contains('"'));
        let decoded = HybridShieldedAddress::decode_unified(&encoded).expect("decode lower");
        assert_eq!(decoded, addr);
        let upper = encoded.to_ascii_uppercase();
        let decoded_upper = HybridShieldedAddress::decode_unified(&upper).expect("decode upper");
        assert_eq!(decoded_upper, addr);
    }

    #[test]
    fn unified_address_rejects_corruption_and_mixed_case() {
        let addr = sample_addr();
        let encoded = addr.encode_unified().expect("encode");

        // Flip a character in the data section -> checksum must reject
        let mut bytes = encoded.clone().into_bytes();
        bytes[10] = if bytes[10] == b'q' { b'p' } else { b'q' };
        let corrupted = String::from_utf8(bytes).unwrap();
        assert!(HybridShieldedAddress::decode_unified(&corrupted).is_err());

        // Mixed case must be rejected
        let mut mixed = encoded.clone().into_bytes();
        mixed[0] = b'M';
        assert!(HybridShieldedAddress::decode_unified(&String::from_utf8(mixed).unwrap()).is_err());

        // Wrong prefixes (including old mscs1 and colon msc1:) must be rejected
        for wrong in [
            encoded.replacen("msc1", "qsb1", 1),
            encoded.replacen("msc1", "mscs1", 1),
            encoded.replacen("msc1", "msc1:", 1),
        ] {
            assert!(HybridShieldedAddress::decode_unified(&wrong).is_err());
        }

        // Truncated must be rejected
        assert!(HybridShieldedAddress::decode_unified(&encoded[..100]).is_err());
    }

    #[test]
    fn wallet_http_backup_export_seed_and_restore_roundtrip() {
        let token = [0x77u8; 32];
        let tok_hex = hex::encode(&token);
        let orig_seed = [0x3au8; 32];
        let w1 = ShieldedWallet::from_seed(&orig_seed, "127.0.0.1:18700");
        let orig_addr = w1.address().encode_unified().unwrap();
        let orig_fp = w1.seed_fingerprint();
        let mut srv1 = ShieldedWalletServer::start("127.0.0.1:0", w1, token).unwrap();

        // Status reports ephemeral when no wallet_file is attached
        let st_json = http_request(&srv1.bind_addr, "GET", "/wallet/status", Some(&tok_hex), None).unwrap();
        assert!(st_json.contains("\"persistent\":false"), "got: {st_json}");
        assert!(st_json.contains(&orig_fp), "got: {st_json}");

        // Fail-closed: backup without confirm or short passphrase rejected
        assert!(http_request(
            &srv1.bind_addr,
            "POST",
            "/wallet/backup",
            Some(&tok_hex),
            Some(r#"{"passphrase":"strong-passphrase"}"#),
        )
        .is_err());
        assert!(http_request(
            &srv1.bind_addr,
            "POST",
            "/wallet/backup",
            Some(&tok_hex),
            Some(r#"{"passphrase":"short","confirm":true}"#),
        )
        .is_err());

        // Backup with passphrase containing escaped quote & backslash works cleanly
        let backup_resp = http_request(
            &srv1.bind_addr,
            "POST",
            "/wallet/backup",
            Some(&tok_hex),
            Some(r#"{"passphrase":"my\"pass\\phrase!","confirm":true}"#),
        )
        .unwrap();
        assert!(backup_resp.contains("\"format\":\"MCW1\""), "got: {backup_resp}");
        let mcw_b64 = extract_json_str(&backup_resp, "mcw_base64").unwrap();

        // Fail-closed: export-seed without confirm_reveal_secret rejected
        assert!(http_request(
            &srv1.bind_addr,
            "POST",
            "/wallet/export-seed",
            Some(&tok_hex),
            Some(r#"{}"#),
        )
        .is_err());
        let seed_resp = http_request(
            &srv1.bind_addr,
            "POST",
            "/wallet/export-seed",
            Some(&tok_hex),
            Some(r#"{"confirm_reveal_secret":true}"#),
        )
        .unwrap();
        let rec_code = extract_json_str(&seed_resp, "recovery_code").unwrap();
        assert!(rec_code.starts_with("mscseed1"), "got: {rec_code}");

        // Start a fresh second wallet with a different seed, then restore via MCW1 backup
        let w2 = ShieldedWallet::from_seed(&[0x99u8; 32], "127.0.0.1:18700");
        assert_ne!(w2.seed_fingerprint(), orig_fp);
        let mut srv2 = ShieldedWalletServer::start("127.0.0.1:0", w2, token).unwrap();

        // Wrong passphrase must fail
        let bad_restore = format!(
            r#"{{"mcw_base64":"{mcw_b64}","passphrase":"wrong-passphrase","confirm_overwrite":true}}"#
        );
        assert!(http_request(
            &srv2.bind_addr,
            "POST",
            "/wallet/restore",
            Some(&tok_hex),
            Some(&bad_restore),
        )
        .is_err());

        // Correct passphrase with escaped quote & backslash restores exact address & fingerprint
        let ok_restore = format!(
            r#"{{"mcw_base64":"{mcw_b64}","passphrase":"my\"pass\\phrase!","confirm_overwrite":true}}"#
        );
        let r_resp = http_request(
            &srv2.bind_addr,
            "POST",
            "/wallet/restore",
            Some(&tok_hex),
            Some(&ok_restore),
        )
        .unwrap();
        assert!(r_resp.contains(&orig_addr), "got: {r_resp}");
        assert!(r_resp.contains(&orig_fp), "got: {r_resp}");

        // Also restore via mscseed1... recovery code into a third wallet
        let w3 = ShieldedWallet::from_seed(&[0x11u8; 32], "127.0.0.1:18700");
        let mut srv3 = ShieldedWalletServer::start("127.0.0.1:0", w3, token).unwrap();
        let rc_restore = format!(
            r#"{{"recovery_code":"{rec_code}","confirm_overwrite":true}}"#
        );
        let r3 = http_request(
            &srv3.bind_addr,
            "POST",
            "/wallet/restore",
            Some(&tok_hex),
            Some(&rc_restore),
        )
        .unwrap();
        assert!(r3.contains(&orig_addr), "got: {r3}");
        assert!(r3.contains(&orig_fp), "got: {r3}");

        srv1.stop();
        srv2.stop();
        srv3.stop();
    }

    #[test]
    fn test_network_scoped_hrps_and_cross_network_rejection() {
        let w_main = ShieldedWallet::from_seed(&[0x55u8; 32], "127.0.0.1:18700")
            .with_network(ShieldedNetwork::Mainnet);
        let w_signet = ShieldedWallet::from_seed(&[0x55u8; 32], "127.0.0.1:18700")
            .with_network(ShieldedNetwork::Signet);
        let w_regtest = ShieldedWallet::from_seed(&[0x55u8; 32], "127.0.0.1:18700")
            .with_network(ShieldedNetwork::Regtest);

        let a_main = w_main
            .address()
            .encode_unified_for_network(ShieldedNetwork::Mainnet)
            .unwrap();
        let a_signet = w_signet
            .address()
            .encode_unified_for_network(ShieldedNetwork::Signet)
            .unwrap();
        let a_testnet = w_signet
            .address()
            .encode_unified_for_network(ShieldedNetwork::Testnet)
            .unwrap();
        let a_regtest = w_regtest
            .address()
            .encode_unified_for_network(ShieldedNetwork::Regtest)
            .unwrap();

        assert!(a_main.starts_with("msc1"));
        assert!(a_signet.starts_with("tmsc1"));
        assert_eq!(a_signet, a_testnet);
        assert!(a_regtest.starts_with("rmsc1"));

        // Same-network decode passes
        assert_eq!(
            HybridShieldedAddress::decode_unified_for_network(&a_main, ShieldedNetwork::Mainnet)
                .unwrap(),
            w_main.address()
        );
        assert_eq!(
            HybridShieldedAddress::decode_unified_for_network(&a_signet, ShieldedNetwork::Signet)
                .unwrap(),
            w_signet.address()
        );
        assert_eq!(
            HybridShieldedAddress::decode_unified_for_network(&a_signet, ShieldedNetwork::Testnet)
                .unwrap(),
            w_signet.address()
        );
        assert_eq!(
            HybridShieldedAddress::decode_unified_for_network(&a_regtest, ShieldedNetwork::Regtest)
                .unwrap(),
            w_regtest.address()
        );

        // Cross-network decode MUST fail
        assert!(
            HybridShieldedAddress::decode_unified_for_network(&a_signet, ShieldedNetwork::Mainnet)
                .is_err()
        );
        assert!(
            HybridShieldedAddress::decode_unified_for_network(&a_main, ShieldedNetwork::Signet)
                .is_err()
        );
        assert!(
            HybridShieldedAddress::decode_unified_for_network(&a_regtest, ShieldedNetwork::Signet)
                .is_err()
        );
        // Stripping 't' from tmsc1... MUST fail mainnet checksum (HRP-bound domain)
        assert!(
            HybridShieldedAddress::decode_unified_for_network(
                &a_signet[1..],
                ShieldedNetwork::Mainnet
            )
            .is_err()
        );

        // HTTP server on Signet emits tmsc1... for primary + subaddress and rejects msc1... on send
        let token = [0x99u8; 32];
        let tok_hex = hex::encode(&token);
        let mut srv = ShieldedWalletServer::start("127.0.0.1:0", w_signet, token).unwrap();
        let addr_resp =
            http_request(&srv.bind_addr, "GET", "/wallet/address", Some(&tok_hex), None).unwrap();
        assert!(addr_resp.contains("\"network\":\"signet\""), "got: {addr_resp}");
        assert!(addr_resp.contains(&a_signet), "got: {addr_resp}");

        let sub_resp = http_request(
            &srv.bind_addr,
            "POST",
            "/wallet/subaddress",
            Some(&tok_hex),
            Some(r#"{"account":0,"index":1}"#),
        )
        .unwrap();
        assert!(sub_resp.contains("\"network\":\"signet\""), "got: {sub_resp}");
        assert!(sub_resp.contains("\"address\":\"tmsc1"), "got: {sub_resp}");

        // Sending to a mainnet msc1... address from a Signet wallet MUST fail with 400
        let cross_send = format!(
            r#"{{"address":"{a_main}","asset_id":1,"amount":100,"batched":true}}"#
        );
        let err = http_request(
            &srv.bind_addr,
            "POST",
            "/wallet/send",
            Some(&tok_hex),
            Some(&cross_send),
        )
        .unwrap_err();
        assert!(err.contains("network mismatch"), "expected network mismatch, got: {err}");

        srv.stop();
    }
}

/// Fresh-note exit guard: returns `Err` when a note received at pool index
/// `received_pool_index` would be exited at `current_pool_index` fewer than
/// `min_exit_epochs` epochs later. Pool indices advance monotonically with
/// epochs in the pool's accounting, so the index delta is the epoch delta
/// the wallet can observe locally. `min_exit_epochs == 0` disables the guard.
pub fn fresh_note_exit_guard(
    received_pool_index: usize,
    current_pool_index: usize,
    min_exit_epochs: u64,
) -> Result<(), String> {
    if min_exit_epochs == 0 {
        return Ok(());
    }
    let age = current_pool_index.saturating_sub(received_pool_index) as u64;
    if age < min_exit_epochs {
        return Err(format!(
            "fresh-note exit guard: note received {age} epochs ago (< --min-exit-epochs {min_exit_epochs}); immediate peg-in -> peg-out exits are linkable"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod socks5_isolation_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    fn mock_socks5(method: u8) -> (String, thread::JoinHandle<Option<(String, String)>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock socks5");
        let addr = listener.local_addr().expect("local addr").to_string();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut greet = [0u8; 2];
            stream.read_exact(&mut greet).expect("greet hdr");
            assert_eq!(greet[0], 0x05);
            let mut methods = vec![0u8; greet[1] as usize];
            stream.read_exact(&mut methods).expect("greet methods");
            assert!(methods.contains(&method));
            stream.write_all(&[0x05, method]).expect("greet resp");
            let mut creds = None;
            if method == 0x02 {
                let mut hdr = [0u8; 2];
                stream.read_exact(&mut hdr).expect("rfc1929 hdr");
                assert_eq!(hdr[0], 0x01);
                let mut uname = vec![0u8; hdr[1] as usize];
                stream.read_exact(&mut uname).expect("uname");
                let mut plen = [0u8; 1];
                stream.read_exact(&mut plen).expect("plen");
                let mut passwd = vec![0u8; plen[0] as usize];
                stream.read_exact(&mut passwd).expect("passwd");
                stream.write_all(&[0x01, 0x00]).expect("rfc1929 resp");
                creds = Some((
                    String::from_utf8(uname).expect("uname utf8"),
                    String::from_utf8(passwd).expect("passwd utf8"),
                ));
            }
            let mut hdr = [0u8; 4];
            stream.read_exact(&mut hdr).expect("connect hdr");
            match hdr[3] {
                0x01 => {
                    let mut skip = [0u8; 6];
                    stream.read_exact(&mut skip).expect("ipv4 tail");
                }
                0x03 => {
                    let mut len = [0u8; 1];
                    stream.read_exact(&mut len).expect("domain len");
                    let mut skip = vec![0u8; (len[0] as usize) + 2];
                    stream.read_exact(&mut skip).expect("domain tail");
                }
                other => panic!("unexpected atyp {other}"),
            }
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .expect("connect resp");
            creds
        });
        (addr, handle)
    }

    #[test]
    fn socks5_no_auth_still_works() {
        let (proxy, handle) = mock_socks5(0x00);
        let stream = connect_tcp_or_socks5("127.0.0.1:18700", Some(&proxy), 5);
        assert!(stream.is_ok(), "no-auth connect failed: {:?}", stream.err());
        assert_eq!(handle.join().expect("join"), None);
    }

    #[test]
    fn socks5_rfc1929_isolation_token_sent_as_password() {
        let (proxy, handle) = mock_socks5(0x02);
        let stream = connect_tcp_or_socks5_isolated(
            "poolnode.onion:18700",
            Some(&proxy),
            5,
            Some("wallet:send-1"),
        );
        assert!(stream.is_ok(), "rfc1929 connect failed: {:?}", stream.err());
        let creds = handle.join().expect("join").expect("creds recorded");
        assert_eq!(creds.0, "mastercoin");
        assert_eq!(creds.1, "wallet:send-1");
    }

    #[test]
    fn onion_target_refused_without_proxy() {
        let err = connect_tcp_or_socks5("abcdefghijklmnop.onion:18700", None, 1)
            .expect_err("onion without proxy must be refused");
        assert!(err.contains(".onion"), "unexpected error: {err}");
    }

    #[test]
    fn fresh_note_guard_blocks_young_notes_only() {
        assert!(fresh_note_exit_guard(100, 100, 0).is_ok());
        assert!(fresh_note_exit_guard(100, 102, 3).is_err());
        assert!(fresh_note_exit_guard(100, 103, 3).is_ok());
        assert!(fresh_note_exit_guard(100, 250, 3).is_ok());
    }
}
