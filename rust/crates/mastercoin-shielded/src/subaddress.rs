//! Post-Quantum Monero-Style Shielded Subaddresses (`msc1...` v2 + Envelope v3).
//!
//! Solves off-chain address correlation while preserving **O(1)** scanning, a single parent
//! seed, a single read-only [`SubaddressViewKey`], and full FIPS 203 **ML-KEM-768**
//! "harvest now, decrypt later" confidentiality:
//!
//! - **Deterministic subaddress derivation** for `(major: u32, minor: u32)`:
//!   - `m_i = H("Mastercoin:SubaddrTweak:v1", view_sk, major, minor)`
//!   - `D_i = spend_pk + m_i * G` (secp256k1 diversified spend pubkey; secret is `spend_sk + m_i`)
//!   - `C_i = view_sk * D_i` (Monero-style diversified view pubkey on prime-order secp256k1)
//!   - `(mlkem768_ek_i, mlkem768_dk_i) = ML-KEM-768.KeyGen(PRF(view_prf_key, major, minor))`
//!   Every subaddress `(D_i, C_i, mlkem768_ek_i)` is off-chain unlinkable from every other
//!   subaddress and from the parent wallet.
//!
//! - **O(1) scanning with zero ML-KEM work on non-owned outputs**:
//!   - Sender picks ephemeral `r`, computes `R = r * D_i`, `S_classical = r * C_i`, and
//!     `(ss_pq, mlkem_ct) = ML-KEM-768.Encaps(mlkem768_ek_i)`.
//!   - Sender masks `key_id(D_i) = SHA3-256("Mastercoin:SubaddrKeyId:v3" || D_i)[..8]` with
//!     `pad = SHA3-256("Mastercoin:SubaddrPad:v3" || S_classical || R)[..8]` (`masked_key_id`).
//!   - Sender binds all public/ephemeral inputs into `ss_hybrid = SHA3-256(... || S_classical || ss_pq || ...)`
//!     for stealth tweak (`note_pk = D_i + H(ss_hybrid) * G`), stream encryption, and MAC.
//!   - Receiver computes `S_classical = view_sk * R` (**1 secp256k1 scalar mul**), unmasks
//!     `key_id`, and looks it up in an **O(1)** precomputed `key_id -> SubaddressIndex` table.
//!     Non-owned notes reject immediately with **0 ML-KEM-768 decapsulations**; owned notes
//!     derive `mlkem768_dk_i` on-demand, run **1 ML-KEM-768 decapsulation**, verify MAC and
//!     `note_pk`, and derive `note_sk = spend_sk + m_i + tweak` (100% compatible with
//!     Triptych + Bulletproofs + Surjection `ShieldedPool` spends).
//!
//! - **Post-quantum security boundary**:
//!   Note payload confidentiality (`asset_id`, `amount`, `total_blinding`, `memo`) and stealth
//!   `note_pk` derivation are protected against "harvest now, decrypt later" (HNDL) adversaries
//!   by FIPS 203 ML-KEM-768 (`ss_pq` mixed into `ss_hybrid`). The O(1) scanning shortcut
//!   (`C_i = view_sk * D_i` and `masked_key_id`) relies on classical secp256k1 hardness: a
//!   future CRQC that also obtained a public subaddress could recover `view_sk` and link
//!   recipient metadata tags, while still remaining unable to decrypt any note payload.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use crate::keccak::{sha3_256, shake256};
use crate::pq_kem::{
    mlkem768_decaps, mlkem768_encaps, mlkem768_keygen, validate_mlkem768_ek, MLKEM768_CT_BYTES,
    MLKEM768_EK_BYTES,
};
use crate::secp256k1::{
    fill_os_random, hash_scalar, mul_g_ct, pedersen_commit_asset, point_add,
    random_scalar_from_urandom, scalar_mul_ct, AffinePoint, Scalar,
};
use crate::triptych::compute_triptych_nullifier;
use crate::zeroize::{ct_eq_bytes, zeroize_bytes, zeroize_u64s, SecretBytes, SecretScalar};

const BECH32_ALPHABET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// Network selector for Mastercoin shielded addresses (v1 primary & v2 subaddresses).
///
/// - `Mainnet` → `msc1...`
/// - `Signet` / `Testnet` → `tmsc1...`
/// - `Regtest` → `rmsc1...`
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum ShieldedNetwork {
    #[default]
    Mainnet,
    Signet,
    Testnet,
    Regtest,
}

impl ShieldedNetwork {
    /// Bech32 human-readable part (HRP) for this network.
    pub const fn hrp(self) -> &'static str {
        match self {
            Self::Mainnet => "msc",
            Self::Signet | Self::Testnet => "tmsc",
            Self::Regtest => "rmsc",
        }
    }

    /// Full address prefix including the `1` separator (`msc1`, `tmsc1`, `rmsc1`).
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Mainnet => "msc1",
            Self::Signet | Self::Testnet => "tmsc1",
            Self::Regtest => "rmsc1",
        }
    }

    /// Canonical lowercase network name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Signet => "signet",
            Self::Testnet => "testnet",
            Self::Regtest => "regtest",
        }
    }

    /// Parse a CLI / config network string (`mainnet`, `signet`, `testnet`, `regtest`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "mainnet" | "main" => Ok(Self::Mainnet),
            "signet" => Ok(Self::Signet),
            "testnet" | "test" | "testnet3" => Ok(Self::Testnet),
            "regtest" => Ok(Self::Regtest),
            other => Err(format!(
                "invalid shielded network '{other}' (expected mainnet, signet, testnet, or regtest)"
            )),
        }
    }

    /// Detect the network from a lowercase Bech32 prefix (`msc1`, `tmsc1`, `rmsc1`).
    pub fn split_prefix(lower: &str) -> Option<(Self, &str)> {
        if let Some(rest) = lower.strip_prefix("msc1") {
            Some((Self::Mainnet, rest))
        } else if let Some(rest) = lower.strip_prefix("tmsc1") {
            Some((Self::Signet, rest))
        } else if let Some(rest) = lower.strip_prefix("rmsc1") {
            Some((Self::Regtest, rest))
        } else {
            None
        }
    }

    /// True if `other` shares the same address HRP (`Signet` and `Testnet` both use `tmsc1`).
    pub const fn hrp_matches(self, other: Self) -> bool {
        matches!(
            (self, other),
            (Self::Mainnet, Self::Mainnet)
                | (Self::Signet | Self::Testnet, Self::Signet | Self::Testnet)
                | (Self::Regtest, Self::Regtest)
        )
    }
}

impl fmt::Display for ShieldedNetwork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Universal Mastercoin shielded address HRP for mainnet (matches unified `msc1...` format).
pub const SHIELDED_SUBADDR_HRP: &str = "msc";
/// Testnet / Signet Mastercoin shielded address HRP (`tmsc1...`).
pub const SHIELDED_SUBADDR_HRP_TESTNET: &str = "tmsc";
/// Regtest Mastercoin shielded address HRP (`rmsc1...`).
pub const SHIELDED_SUBADDR_HRP_REGTEST: &str = "rmsc";
/// Address wire version `2` = PQ-safe Monero-style Subaddress `(D_i, C_i, mlkem768_ek_i)`.
pub const SHIELDED_SUBADDR_VERSION: u8 = 2;
const SHIELDED_SUBADDR_DOMAIN: &[u8] = b"Mastercoin:ShieldedSubaddr:v2:";

/// Payload bytes before the 4-byte SHA3-256 checksum:
/// `version(1) || spend_pk(33) || view_pk(33) || mlkem768_ek(1184) = 1251`.
pub const SHIELDED_SUBADDR_PAYLOAD_BYTES: usize = 1 + 33 + 33 + MLKEM768_EK_BYTES;
/// Maximum encoded `msc1...` string length accepted by decoder.
pub const MAX_SUBADDR_ENCODED_LEN: usize = 2200;

/// Envelope wire version `3` = PQ-safe Subaddress Hybrid Envelope.
pub const ENV_VERSION_SUBADDR_V3: u8 = 3;
/// Classical-masked key identifier length in bytes (8 bytes = 64 bits).
pub const SUBADDR_KEY_ID_BYTES: usize = 8;
/// Plaintext padding block granularity (matches v2 hybrid envelopes to resist length leakage).
pub const ENVELOPE_BLOCK_SIZE: usize = 80;
/// Maximum memo size in bytes.
pub const MAX_MEMO_BYTES: usize = 65_000;
/// Fixed envelope header bytes: `version(1) || R(33) || masked_key_id(8) || mlkem_ct(1088) || mac(32)`.
pub const SUBADDR_ENVELOPE_HEADER_BYTES: usize =
    1 + 33 + SUBADDR_KEY_ID_BYTES + MLKEM768_CT_BYTES + 32;
/// Maximum accepted envelope byte length (header + padded 65 KiB memo plaintext).
pub const MAX_SUBADDR_ENVELOPE_BYTES: usize =
    SUBADDR_ENVELOPE_HEADER_BYTES + ((46 + MAX_MEMO_BYTES).div_ceil(ENVELOPE_BLOCK_SIZE) * ENVELOPE_BLOCK_SIZE);

/// Default account lookahead count (major indices `0..4`).
pub const DEFAULT_MAJOR_LOOKAHEAD: u32 = 4;
/// Default subaddress index lookahead per account (minor indices `0..50`).
pub const DEFAULT_MINOR_LOOKAHEAD: u32 = 50;
/// Default Monero-style gap limit for automatic lookahead expansion when a payment is received.
pub const DEFAULT_SUBADDR_GAP_LIMIT: u32 = 20;
/// Hard ceiling on total precomputed lookahead table entries to prevent memory exhaustion.
pub const MAX_LOOKAHEAD_ENTRIES: usize = 100_000;

/// Monero-style `(major, minor)` subaddress coordinate (`major` = account, `minor` = address).
/// `(0, 0)` is the default primary/change subaddress; `(account, 1..)` are external receiving
/// subaddresses handed out per invoice or counterparty.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubaddressIndex {
    pub major: u32,
    pub minor: u32,
}

impl SubaddressIndex {
    pub const PRIMARY: Self = Self { major: 0, minor: 0 };

    pub const fn new(major: u32, minor: u32) -> Self {
        Self { major, minor }
    }
}

impl fmt::Display for SubaddressIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.major, self.minor)
    }
}

/// Public PQ-safe Monero-style shielded subaddress (`msc1...`, wire version `2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShieldedSubaddress {
    /// Diversified secp256k1 spend public key `D_i = B + m_i * G` (33B compressed).
    pub spend_pk: [u8; 33],
    /// Diversified secp256k1 view public key `C_i = a * D_i` (33B compressed).
    pub view_pk: [u8; 33],
    /// Deterministic per-subaddress FIPS 203 ML-KEM-768 encapsulation key (1,184 bytes).
    pub mlkem768_ek: Vec<u8>,
}

fn subaddr_checksum_for_hrp(payload: &[u8], hrp: &str) -> [u8; 4] {
    let extra = if hrp == SHIELDED_SUBADDR_HRP { 0 } else { hrp.len() + 1 };
    let mut pre = Vec::with_capacity(SHIELDED_SUBADDR_DOMAIN.len() + extra + payload.len());
    pre.extend_from_slice(SHIELDED_SUBADDR_DOMAIN);
    if hrp != SHIELDED_SUBADDR_HRP {
        pre.extend_from_slice(hrp.as_bytes());
        pre.push(b':');
    }
    pre.extend_from_slice(payload);
    let h = sha3_256(&pre);
    [h[0], h[1], h[2], h[3]]
}

fn encode_bech32_alphabet_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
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
            return Err("invalid base32 character in shielded subaddress".into());
        }
        acc = (acc << 5) | (rev[b as usize] as u32);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits >= 5 || (acc & ((1u32 << bits) - 1)) != 0 {
        return Err("non-canonical trailing padding in shielded subaddress".into());
    }
    Ok(out)
}

fn validate_compressed_secp256k1(bytes: &[u8; 33], label: &str) -> Result<AffinePoint, String> {
    if bytes[0] != 0x02 && bytes[0] != 0x03 {
        return Err(format!("{label} must be a 33-byte compressed secp256k1 point"));
    }
    let pt = AffinePoint::from_bytes(bytes)
        .map_err(|e| format!("invalid secp256k1 point for {label}: {e}"))?;
    if pt.infinity {
        return Err(format!("{label} cannot be point at infinity"));
    }
    Ok(pt)
}

impl ShieldedSubaddress {
    /// Validate that both secp256k1 keys are valid non-infinity curve points and `mlkem768_ek`
    /// satisfies FIPS 203 §7.2 encapsulation-key checks.
    pub fn validate(&self) -> Result<(AffinePoint, AffinePoint), String> {
        let d_pt = validate_compressed_secp256k1(&self.spend_pk, "spend_pk")?;
        let c_pt = validate_compressed_secp256k1(&self.view_pk, "view_pk")?;
        validate_mlkem768_ek(&self.mlkem768_ek)?;
        if self.mlkem768_ek.iter().all(|&b| b == 0) {
            return Err("mlkem768_ek cannot be all zeros".into());
        }
        Ok((d_pt, c_pt))
    }

    /// Encode this PQ-safe subaddress as a universal checksummed mainnet `msc1...` string (version `2`).
    pub fn encode_unified(&self) -> Result<String, String> {
        self.encode_unified_for_network(ShieldedNetwork::Mainnet)
    }

    /// Encode this PQ-safe subaddress for a specific network (`msc1...` mainnet, `tmsc1...` signet/testnet, `rmsc1...` regtest).
    pub fn encode_unified_for_network(&self, network: ShieldedNetwork) -> Result<String, String> {
        self.validate()?;
        let hrp = network.hrp();
        let mut wire = Vec::with_capacity(SHIELDED_SUBADDR_PAYLOAD_BYTES + 4);
        wire.push(SHIELDED_SUBADDR_VERSION);
        wire.extend_from_slice(&self.spend_pk);
        wire.extend_from_slice(&self.view_pk);
        wire.extend_from_slice(&self.mlkem768_ek);
        let cksum = subaddr_checksum_for_hrp(&wire, hrp);
        wire.extend_from_slice(&cksum);
        Ok(format!(
            "{hrp}1{}",
            encode_bech32_alphabet_bytes(&wire)
        ))
    }

    /// Decode and validate a checksummed mainnet `msc1...` PQ-safe subaddress (version `2`).
    pub fn decode_unified(raw: &str) -> Result<Self, String> {
        Self::decode_unified_for_network(raw, ShieldedNetwork::Mainnet)
    }

    /// Decode and validate a checksummed PQ-safe subaddress for `expected` network,
    /// rejecting addresses belonging to a different network.
    pub fn decode_unified_for_network(
        raw: &str,
        expected: ShieldedNetwork,
    ) -> Result<Self, String> {
        let (detected, addr) = Self::decode_unified_any(raw)?;
        if !expected.hrp_matches(detected) {
            return Err(format!(
                "shielded subaddress network mismatch: expected '{}...' ({}) but got '{}...' ({})",
                expected.prefix(),
                expected.as_str(),
                detected.prefix(),
                detected.as_str()
            ));
        }
        Ok(addr)
    }

    /// Decode and validate a checksummed PQ-safe subaddress for any known network (`msc1`, `tmsc1`, `rmsc1`).
    pub fn decode_unified_any(raw: &str) -> Result<(ShieldedNetwork, Self), String> {
        let s = raw.trim();
        if s.is_empty() || s.len() > MAX_SUBADDR_ENCODED_LEN {
            return Err("shielded subaddress length out of bounds".into());
        }
        let has_lower = s.bytes().any(|b| b.is_ascii_lowercase());
        let has_upper = s.bytes().any(|b| b.is_ascii_uppercase());
        if has_lower && has_upper {
            return Err("shielded subaddress must not mix uppercase and lowercase".into());
        }
        let lower = s.to_ascii_lowercase();
        let Some((network, data_part)) = ShieldedNetwork::split_prefix(&lower) else {
            return Err("shielded subaddress must start with 'msc1', 'tmsc1', or 'rmsc1'".into());
        };
        let wire = decode_bech32_alphabet_bytes(data_part)?;
        if wire.len() != SHIELDED_SUBADDR_PAYLOAD_BYTES + 4 {
            return Err(format!(
                "shielded subaddress decoded length {} != expected {}",
                wire.len(),
                SHIELDED_SUBADDR_PAYLOAD_BYTES + 4
            ));
        }
        let (payload, cksum) = wire.split_at(SHIELDED_SUBADDR_PAYLOAD_BYTES);
        let expected = subaddr_checksum_for_hrp(payload, network.hrp());
        if !ct_eq_bytes(cksum, &expected) {
            return Err("shielded subaddress checksum mismatch (corrupted or mistyped)".into());
        }
        if payload[0] != SHIELDED_SUBADDR_VERSION {
            return Err(format!(
                "unsupported shielded subaddress version {} (expected {})",
                payload[0], SHIELDED_SUBADDR_VERSION
            ));
        }
        let mut spend_pk = [0u8; 33];
        spend_pk.copy_from_slice(&payload[1..34]);
        let mut view_pk = [0u8; 33];
        view_pk.copy_from_slice(&payload[34..67]);
        let mlkem768_ek = payload[67..SHIELDED_SUBADDR_PAYLOAD_BYTES].to_vec();

        let addr = Self {
            spend_pk,
            view_pk,
            mlkem768_ek,
        };
        addr.validate()?;
        Ok((network, addr))
    }
}

fn subaddr_key_id(spend_pk: &[u8; 33]) -> [u8; SUBADDR_KEY_ID_BYTES] {
    let mut buf = Vec::with_capacity(28 + 33);
    buf.extend_from_slice(b"Mastercoin:SubaddrKeyId:v3");
    buf.extend_from_slice(spend_pk);
    let h = sha3_256(&buf);
    [h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]
}

fn subaddr_key_id_pad(
    s_classical: &[u8; 33],
    r_pub: &[u8; 33],
) -> [u8; SUBADDR_KEY_ID_BYTES] {
    let mut buf = Vec::with_capacity(25 + 33 + 33);
    buf.extend_from_slice(b"Mastercoin:SubaddrPad:v3");
    buf.extend_from_slice(s_classical);
    buf.extend_from_slice(r_pub);
    let h = sha3_256(&buf);
    [h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]
}

fn combine_subaddr_hybrid_ss(
    s_classical: &[u8; 33],
    ss_pq: &[u8; 32],
    r_pub: &[u8; 33],
    mlkem_ct: &[u8],
    spend_pk: &[u8; 33],
    view_pk: &[u8; 33],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(30 + 33 + 32 + 33 + mlkem_ct.len() + 33 + 33);
    buf.extend_from_slice(b"Mastercoin:SubaddrHybridSS:v3");
    buf.extend_from_slice(s_classical);
    buf.extend_from_slice(ss_pq);
    buf.extend_from_slice(r_pub);
    buf.extend_from_slice(mlkem_ct);
    buf.extend_from_slice(spend_pk);
    buf.extend_from_slice(view_pk);
    let out = sha3_256(&buf);
    zeroize_bytes(&mut buf);
    out
}

fn subaddr_envelope_mac(
    mac_key: &[u8; 32],
    r_pub: &[u8; 33],
    masked_key_id: &[u8; SUBADDR_KEY_ID_BYTES],
    mlkem_ct: &[u8],
    ct: &[u8],
) -> [u8; 32] {
    let mut buf =
        Vec::with_capacity(28 + 32 + 1 + 33 + SUBADDR_KEY_ID_BYTES + mlkem_ct.len() + ct.len());
    buf.extend_from_slice(b"Mastercoin:SubaddrEnvMAC:v3");
    buf.extend_from_slice(mac_key);
    buf.push(ENV_VERSION_SUBADDR_V3);
    buf.extend_from_slice(r_pub);
    buf.extend_from_slice(masked_key_id);
    buf.extend_from_slice(mlkem_ct);
    buf.extend_from_slice(ct);
    let mac = sha3_256(&buf);
    zeroize_bytes(&mut buf);
    mac
}

fn derive_subaddr_tweak(view_sk: &Scalar, index: SubaddressIndex) -> Scalar {
    let mut sk_bytes = view_sk.to_be_bytes();
    let maj = index.major.to_be_bytes();
    let min = index.minor.to_be_bytes();
    let t = hash_scalar(b"Mastercoin:SubaddrTweak:v1", &[&sk_bytes, &maj, &min]);
    zeroize_bytes(&mut sk_bytes);
    if t == Scalar::ZERO {
        Scalar::ONE
    } else {
        t
    }
}

fn derive_subaddr_mlkem768_keypair(
    view_prf_key: &[u8; 32],
    index: SubaddressIndex,
) -> (Vec<u8>, Vec<u8>) {
    let maj = index.major.to_be_bytes();
    let min = index.minor.to_be_bytes();

    let mut d_in = Vec::with_capacity(28 + 32 + 8);
    d_in.extend_from_slice(b"Mastercoin:SubaddrMLKEM:d:v1");
    d_in.extend_from_slice(view_prf_key);
    d_in.extend_from_slice(&maj);
    d_in.extend_from_slice(&min);
    let mut seed_d = sha3_256(&d_in);
    zeroize_bytes(&mut d_in);

    let mut z_in = Vec::with_capacity(28 + 32 + 8);
    z_in.extend_from_slice(b"Mastercoin:SubaddrMLKEM:z:v1");
    z_in.extend_from_slice(view_prf_key);
    z_in.extend_from_slice(&maj);
    z_in.extend_from_slice(&min);
    let mut seed_z = sha3_256(&z_in);
    zeroize_bytes(&mut z_in);

    let kp = mlkem768_keygen(&seed_d, &seed_z);
    zeroize_bytes(&mut seed_d);
    zeroize_bytes(&mut seed_z);
    kp
}

/// Encrypt a shielded note `(asset_id, amount, total_blinding, memo)` to a PQ-safe
/// [`ShieldedSubaddress`] using Envelope v3 (`R = r * D_i`, `S_classical = r * C_i`,
/// FIPS 203 ML-KEM-768, and classical-masked `key_id`), returning `(one_time_note_pk, envelope_bytes)`.
pub fn encrypt_subaddress_note_envelope(
    recipient: &ShieldedSubaddress,
    asset_id: u32,
    amount: u64,
    total_blinding: Scalar,
    memo: &[u8],
) -> Result<([u8; 33], Vec<u8>), String> {
    let mut r = random_scalar_from_urandom();
    if r == Scalar::ZERO {
        r = Scalar::ONE;
    }
    let mut mlkem_msg = [0u8; 32];
    fill_os_random(&mut mlkem_msg);
    let res = encrypt_subaddress_note_envelope_deterministic(
        recipient,
        asset_id,
        amount,
        total_blinding,
        memo,
        r,
        &mlkem_msg,
    );
    zeroize_u64s(&mut r.0);
    zeroize_bytes(&mut mlkem_msg);
    res
}

/// Deterministic variant of [`encrypt_subaddress_note_envelope`] for reproducible cryptographic
/// test vectors (callers in production MUST use [`encrypt_subaddress_note_envelope`]).
pub fn encrypt_subaddress_note_envelope_deterministic(
    recipient: &ShieldedSubaddress,
    asset_id: u32,
    amount: u64,
    total_blinding: Scalar,
    memo: &[u8],
    ephemeral_r: Scalar,
    mlkem_msg: &[u8; 32],
) -> Result<([u8; 33], Vec<u8>), String> {
    if memo.len() > MAX_MEMO_BYTES {
        return Err(format!("memo exceeds max length ({MAX_MEMO_BYTES} bytes)"));
    }
    if ephemeral_r == Scalar::ZERO {
        return Err("ephemeral scalar r must be non-zero".into());
    }
    let (d_pt, c_pt) = recipient.validate()?;

    let r_pt = scalar_mul_ct(ephemeral_r, d_pt);
    let s_pt = scalar_mul_ct(ephemeral_r, c_pt);
    if r_pt.infinity || s_pt.infinity {
        return Err("ephemeral ECDH produced point at infinity".into());
    }
    let r_pub = r_pt.to_bytes();
    let mut s_classical = s_pt.to_bytes();

    let (mut ss_pq, mlkem_ct) = match mlkem768_encaps(&recipient.mlkem768_ek, mlkem_msg) {
        Ok(pair) => pair,
        Err(e) => {
            zeroize_bytes(&mut s_classical);
            return Err(e);
        }
    };

    let key_id = subaddr_key_id(&recipient.spend_pk);
    let mut pad = subaddr_key_id_pad(&s_classical, &r_pub);
    let mut masked_key_id = [0u8; SUBADDR_KEY_ID_BYTES];
    for i in 0..SUBADDR_KEY_ID_BYTES {
        masked_key_id[i] = key_id[i] ^ pad[i];
    }
    zeroize_bytes(&mut pad);

    let mut ss_hybrid = combine_subaddr_hybrid_ss(
        &s_classical,
        &ss_pq,
        &r_pub,
        &mlkem_ct,
        &recipient.spend_pk,
        &recipient.view_pk,
    );
    zeroize_bytes(&mut s_classical);
    zeroize_bytes(&mut ss_pq);

    let tweak = hash_scalar(b"Mastercoin:StealthTweak:v3", &[&ss_hybrid]);
    let note_pt = point_add(d_pt, mul_g_ct(tweak));
    if note_pt.infinity {
        zeroize_bytes(&mut ss_hybrid);
        return Err("derived one-time note_pk is point at infinity".into());
    }
    let note_pk = note_pt.to_bytes();

    // Plaintext: asset_id(4) || amount(8) || total_blinding(32) || memo_len(2) || memo || zero-pad
    let raw_len = 4 + 8 + 32 + 2 + memo.len();
    let padded_len = raw_len.div_ceil(ENVELOPE_BLOCK_SIZE) * ENVELOPE_BLOCK_SIZE;
    let mut pt = vec![0u8; padded_len];
    pt[0..4].copy_from_slice(&asset_id.to_be_bytes());
    pt[4..12].copy_from_slice(&amount.to_be_bytes());
    pt[12..44].copy_from_slice(&total_blinding.to_be_bytes());
    let memo_len_u16 =
        u16::try_from(memo.len()).map_err(|_| "memo length exceeds u16::MAX".to_string())?;
    pt[44..46].copy_from_slice(&memo_len_u16.to_be_bytes());
    pt[46..46 + memo.len()].copy_from_slice(memo);

    let mut enc_in = Vec::with_capacity(28 + 32);
    enc_in.extend_from_slice(b"Mastercoin:SubaddrEnvEnc:v3");
    enc_in.extend_from_slice(&ss_hybrid);
    let mut keystream = shake256(&enc_in, padded_len);
    zeroize_bytes(&mut enc_in);
    let mut ct = vec![0u8; padded_len];
    for i in 0..padded_len {
        ct[i] = pt[i] ^ keystream[i];
    }
    zeroize_bytes(&mut keystream);
    zeroize_bytes(&mut pt);

    let mut mac_in = Vec::with_capacity(30 + 32);
    mac_in.extend_from_slice(b"Mastercoin:SubaddrEnvMacKey:v3");
    mac_in.extend_from_slice(&ss_hybrid);
    let mut mac_key = sha3_256(&mac_in);
    zeroize_bytes(&mut mac_in);
    zeroize_bytes(&mut ss_hybrid);

    let mac = subaddr_envelope_mac(&mac_key, &r_pub, &masked_key_id, &mlkem_ct, &ct);
    zeroize_bytes(&mut mac_key);

    let mut env = Vec::with_capacity(SUBADDR_ENVELOPE_HEADER_BYTES + ct.len());
    env.push(ENV_VERSION_SUBADDR_V3);
    env.extend_from_slice(&r_pub);
    env.extend_from_slice(&masked_key_id);
    env.extend_from_slice(&mlkem_ct);
    env.extend_from_slice(&mac);
    env.extend_from_slice(&ct);
    Ok((note_pk, env))
}

/// Decrypted incoming subaddress note payload (returned by both [`SubaddressViewKey`] and
/// [`SubaddressWallet`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecryptedSubaddressNote {
    pub index: SubaddressIndex,
    pub asset_id: u32,
    pub amount: u64,
    pub total_blinding: [u8; 32],
    pub memo: Vec<u8>,
}

/// Owned note credited to a specific [`SubaddressIndex`], including its spendable `note_sk`
/// (`spend_sk + m_i + stealth_tweak`) and Triptych nullifier.
pub struct OwnedSubaddressNote {
    pub pool_index: usize,
    pub subaddress: SubaddressIndex,
    pub asset_id: u32,
    pub amount: u64,
    pub total_blinding: SecretScalar,
    pub note_sk: SecretScalar,
    pub nullifier: [u8; 33],
    pub spent: bool,
    pub memo: Vec<u8>,
}

impl fmt::Debug for OwnedSubaddressNote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedSubaddressNote")
            .field("pool_index", &self.pool_index)
            .field("subaddress", &self.subaddress)
            .field("asset_id", &self.asset_id)
            .field("amount", &self.amount)
            .field("spent", &self.spent)
            .field("memo_len", &self.memo.len())
            .finish()
    }
}

/// Read-only PQ-safe subaddress view key (watch-only / auditor).
///
/// Can derive every subaddress `(major, minor)` and decrypt every incoming Envelope v3 note
/// in **O(1)** time using its precomputed `key_id` table, while **never holding `spend_sk`**.
pub struct SubaddressViewKey {
    pub spend_pk: [u8; 33],
    view_sk: SecretScalar,
    view_prf_key: SecretBytes<32>,
    /// O(1) lookup table from 8-byte `key_id(D_i)` to matching `(major, minor)` indices.
    key_id_index: HashMap<[u8; SUBADDR_KEY_ID_BYTES], Vec<SubaddressIndex>>,
    /// Highest precomputed `minor` (exclusive) tracked per `major` account.
    account_watermarks: BTreeMap<u32, u32>,
    /// Total registered `(major, minor)` entries across all accounts.
    registered_count: usize,
    /// Monero-style gap limit for automatic lookahead expansion.
    gap_limit: u32,
}

impl fmt::Debug for SubaddressViewKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubaddressViewKey")
            .field("spend_pk_prefix", &self.spend_pk[0])
            .field("registered_subaddresses", &self.registered_count)
            .field("gap_limit", &self.gap_limit)
            .finish()
    }
}

impl SubaddressViewKey {
    /// Reconstruct a read-only view key from its exported components (validating `spend_pk`,
    /// `view_sk != 0`, and non-zero `view_prf_key`) and precompute the default lookahead table.
    pub fn from_parts(
        spend_pk: [u8; 33],
        view_sk: Scalar,
        view_prf_key: [u8; 32],
    ) -> Result<Self, String> {
        Self::from_secret_parts(
            spend_pk,
            SecretScalar::new(view_sk),
            SecretBytes::new(view_prf_key),
        )
    }

    pub fn from_secret_parts(
        spend_pk: [u8; 33],
        view_sk: SecretScalar,
        view_prf_key: SecretBytes<32>,
    ) -> Result<Self, String> {
        validate_compressed_secp256k1(&spend_pk, "spend_pk")?;
        if *view_sk.expose_ref() == Scalar::ZERO {
            return Err("view_sk must be non-zero".into());
        }
        if view_prf_key.as_bytes().iter().all(|&b| b == 0) {
            return Err("view_prf_key cannot be all zeros".into());
        }
        let mut vk = Self {
            spend_pk,
            view_sk,
            view_prf_key,
            key_id_index: HashMap::new(),
            account_watermarks: BTreeMap::new(),
            registered_count: 0,
            gap_limit: DEFAULT_SUBADDR_GAP_LIMIT,
        };
        vk.precompute_lookahead(DEFAULT_MAJOR_LOOKAHEAD, DEFAULT_MINOR_LOOKAHEAD)?;
        Ok(vk)
    }

    pub fn view_sk_bytes(&self) -> [u8; 32] {
        self.view_sk.expose_ref().to_be_bytes()
    }

    pub fn view_prf_key_bytes(&self) -> &[u8; 32] {
        self.view_prf_key.as_bytes()
    }

    pub fn registered_subaddress_count(&self) -> usize {
        self.registered_count
    }

    pub fn lookup_table_bucket_count(&self) -> usize {
        self.key_id_index.len()
    }

    /// Derive `(m_i, D_i, C_i)` for `index` without generating ML-KEM-768 keys (fast path for
    /// lookahead table construction).
    fn derive_curve_keys(
        &self,
        index: SubaddressIndex,
    ) -> Result<(Scalar, AffinePoint, AffinePoint), String> {
        let spend_pt = validate_compressed_secp256k1(&self.spend_pk, "spend_pk")?;
        let m_i = derive_subaddr_tweak(self.view_sk.expose_ref(), index);
        let d_pt = point_add(spend_pt, mul_g_ct(m_i));
        if d_pt.infinity {
            return Err(format!("subaddress {index} produced spend point at infinity"));
        }
        let c_pt = scalar_mul_ct(*self.view_sk.expose_ref(), d_pt);
        if c_pt.infinity {
            return Err(format!("subaddress {index} produced view point at infinity"));
        }
        Ok((m_i, d_pt, c_pt))
    }

    /// Derive the full PQ-safe [`ShieldedSubaddress`] (`D_i, C_i, mlkem768_ek_i`) for `index`.
    pub fn derive_subaddress(&self, index: SubaddressIndex) -> Result<ShieldedSubaddress, String> {
        let (_m_i, d_pt, c_pt) = self.derive_curve_keys(index)?;
        let (mlkem768_ek, mut mlkem768_dk) =
            derive_subaddr_mlkem768_keypair(self.view_prf_key.as_bytes(), index);
        zeroize_bytes(&mut mlkem768_dk);
        Ok(ShieldedSubaddress {
            spend_pk: d_pt.to_bytes(),
            view_pk: c_pt.to_bytes(),
            mlkem768_ek,
        })
    }

    /// Register a single [`SubaddressIndex`] in the O(1) scan table (idempotent, capped by
    /// [`MAX_LOOKAHEAD_ENTRIES`]).
    ///
    /// Maintains the strict invariant that `account_watermarks[major]` equals the contiguous
    /// registered prefix `[0..wm)`, so sparse out-of-order registrations never cause
    /// `precompute_lookahead` or `expand_account_gap` to skip unregistered indices.
    pub fn register_index(&mut self, index: SubaddressIndex) -> Result<(), String> {
        let (_m_i, d_pt, _c_pt) = self.derive_curve_keys(index)?;
        let kid = subaddr_key_id(&d_pt.to_bytes());
        let already_present = self
            .key_id_index
            .get(&kid)
            .is_some_and(|bucket| bucket.contains(&index));
        if !already_present {
            // Check cap BEFORE touching HashMap so rejected calls never leak empty buckets.
            if self.registered_count >= MAX_LOOKAHEAD_ENTRIES {
                return Err(format!(
                    "subaddress lookahead table reached max cap ({MAX_LOOKAHEAD_ENTRIES})"
                ));
            }
            self.key_id_index.entry(kid).or_default().push(index);
            self.registered_count += 1;
        }
        let wm = self.account_watermarks.entry(index.major).or_insert(0);
        if index.minor == *wm {
            *wm = wm.saturating_add(1);
        }
        Ok(())
    }

    /// Precompute O(1) scan entries for accounts `0..major_count` and subaddresses
    /// `0..minor_count`. Uses only secp256k1 math (no ML-KEM keygen overhead).
    pub fn precompute_lookahead(
        &mut self,
        major_count: u32,
        minor_count: u32,
    ) -> Result<usize, String> {
        let total = (major_count as usize)
            .checked_mul(minor_count as usize)
            .ok_or_else(|| "lookahead dimensions overflow".to_string())?;
        if total > MAX_LOOKAHEAD_ENTRIES {
            return Err(format!(
                "requested lookahead {total} exceeds MAX_LOOKAHEAD_ENTRIES ({MAX_LOOKAHEAD_ENTRIES})"
            ));
        }
        for major in 0..major_count {
            let start = self.account_watermarks.get(&major).copied().unwrap_or(0);
            for minor in start..minor_count {
                self.register_index(SubaddressIndex::new(major, minor))?;
            }
        }
        Ok(self.registered_count)
    }

    fn expand_account_gap(&mut self, matched: SubaddressIndex) {
        let target_end = matched
            .minor
            .saturating_add(self.gap_limit)
            .saturating_add(1);
        let cur = self
            .account_watermarks
            .get(&matched.major)
            .copied()
            .unwrap_or(0);
        if target_end <= cur {
            return;
        }
        for minor in cur..target_end {
            if self.registered_count >= MAX_LOOKAHEAD_ENTRIES {
                break;
            }
            if self
                .register_index(SubaddressIndex::new(matched.major, minor))
                .is_err()
            {
                break;
            }
        }
    }

    /// Internal decrypt returning `(DecryptedSubaddressNote, subaddress_tweak m_i, stealth_tweak)`
    /// so [`SubaddressWallet`] can derive `note_sk = spend_sk + m_i + stealth_tweak`.
    fn try_decrypt_inner(
        &mut self,
        expected_note_pk: &[u8; 33],
        envelope: &[u8],
        expand_gap: bool,
    ) -> Option<(DecryptedSubaddressNote, Scalar, Scalar)> {
        let min_len = SUBADDR_ENVELOPE_HEADER_BYTES + ENVELOPE_BLOCK_SIZE;
        if envelope.len() < min_len
            || envelope.len() > MAX_SUBADDR_ENVELOPE_BYTES
            || envelope[0] != ENV_VERSION_SUBADDR_V3
        {
            return None;
        }
        let r_pub: [u8; 33] = envelope[1..34].try_into().ok()?;
        let masked_key_id: [u8; SUBADDR_KEY_ID_BYTES] =
            envelope[34..34 + SUBADDR_KEY_ID_BYTES].try_into().ok()?;
        let ct_off = 34 + SUBADDR_KEY_ID_BYTES;
        let mlkem_ct = &envelope[ct_off..ct_off + MLKEM768_CT_BYTES];
        let mac_off = ct_off + MLKEM768_CT_BYTES;
        let mac_stored = &envelope[mac_off..mac_off + 32];
        let ct = &envelope[mac_off + 32..];
        if ct.is_empty() || ct.len() % ENVELOPE_BLOCK_SIZE != 0 {
            return None;
        }

        // O(1) classical DH: S_classical = view_sk * R = r * C_i
        let r_pt = validate_compressed_secp256k1(&r_pub, "R").ok()?;
        let s_pt = scalar_mul_ct(*self.view_sk.expose_ref(), r_pt);
        if s_pt.infinity {
            return None;
        }
        let mut s_classical = s_pt.to_bytes();

        // Unmask 8-byte key_id and probe O(1) lookup table (0 ML-KEM decaps on non-owned notes!)
        let mut pad = subaddr_key_id_pad(&s_classical, &r_pub);
        let mut candidate_kid = [0u8; SUBADDR_KEY_ID_BYTES];
        for i in 0..SUBADDR_KEY_ID_BYTES {
            candidate_kid[i] = masked_key_id[i] ^ pad[i];
        }
        zeroize_bytes(&mut pad);

        let Some(candidates) = self.key_id_index.get(&candidate_kid).cloned() else {
            zeroize_bytes(&mut s_classical);
            return None;
        };

        for idx in candidates {
            let Ok((m_i, d_pt, c_pt)) = self.derive_curve_keys(idx) else {
                continue;
            };
            let d_bytes = d_pt.to_bytes();
            let c_bytes = c_pt.to_bytes();

            // Lazy on-demand ML-KEM-768 decapsulation (only runs on key_id match!)
            let (_ek, mut dk) =
                derive_subaddr_mlkem768_keypair(self.view_prf_key.as_bytes(), idx);
            let decaps_res = mlkem768_decaps(&dk, mlkem_ct);
            zeroize_bytes(&mut dk);
            let Ok(mut ss_pq) = decaps_res else {
                continue;
            };

            let mut ss_hybrid = combine_subaddr_hybrid_ss(
                &s_classical,
                &ss_pq,
                &r_pub,
                mlkem_ct,
                &d_bytes,
                &c_bytes,
            );
            zeroize_bytes(&mut ss_pq);

            let mut mac_in = Vec::with_capacity(30 + 32);
            mac_in.extend_from_slice(b"Mastercoin:SubaddrEnvMacKey:v3");
            mac_in.extend_from_slice(&ss_hybrid);
            let mut mac_key = sha3_256(&mac_in);
            zeroize_bytes(&mut mac_in);

            let mac_expected =
                subaddr_envelope_mac(&mac_key, &r_pub, &masked_key_id, mlkem_ct, ct);
            zeroize_bytes(&mut mac_key);
            if !ct_eq_bytes(mac_stored, &mac_expected) {
                zeroize_bytes(&mut ss_hybrid);
                continue;
            }

            let stealth_tweak = hash_scalar(b"Mastercoin:StealthTweak:v3", &[&ss_hybrid]);
            let derived_note_pt = point_add(d_pt, mul_g_ct(stealth_tweak));
            if derived_note_pt.infinity
                || !ct_eq_bytes(&derived_note_pt.to_bytes(), expected_note_pk)
            {
                zeroize_bytes(&mut ss_hybrid);
                continue;
            }

            let mut enc_in = Vec::with_capacity(28 + 32);
            enc_in.extend_from_slice(b"Mastercoin:SubaddrEnvEnc:v3");
            enc_in.extend_from_slice(&ss_hybrid);
            let mut keystream = shake256(&enc_in, ct.len());
            zeroize_bytes(&mut enc_in);
            zeroize_bytes(&mut ss_hybrid);
            zeroize_bytes(&mut s_classical);

            let mut pt = vec![0u8; ct.len()];
            for i in 0..ct.len() {
                pt[i] = ct[i] ^ keystream[i];
            }
            zeroize_bytes(&mut keystream);

            let asset_id = u32::from_be_bytes(pt[0..4].try_into().ok()?);
            let amount = u64::from_be_bytes(pt[4..12].try_into().ok()?);
            let total_blinding: [u8; 32] = pt[12..44].try_into().ok()?;
            let memo_len = u16::from_be_bytes(pt[44..46].try_into().ok()?) as usize;
            if memo_len > MAX_MEMO_BYTES || 46 + memo_len > pt.len() {
                zeroize_bytes(&mut pt);
                return None;
            }
            // Enforce canonical zero-padding bytes after the memo
            if pt[46 + memo_len..].iter().any(|&b| b != 0) {
                zeroize_bytes(&mut pt);
                return None;
            }
            let memo = pt[46..46 + memo_len].to_vec();
            zeroize_bytes(&mut pt);

            if expand_gap && amount > 0 {
                self.expand_account_gap(idx);
            }
            return Some((
                DecryptedSubaddressNote {
                    index: idx,
                    asset_id,
                    amount,
                    total_blinding,
                    memo,
                },
                m_i,
                stealth_tweak,
            ));
        }

        zeroize_bytes(&mut s_classical);
        None
    }

    /// Attempt to decrypt an incoming Envelope v3 note for any tracked subaddress.
    /// Automatically expands the matched account's lookahead window by `gap_limit` when `amount > 0`.
    pub fn try_decrypt_note(
        &mut self,
        expected_note_pk: &[u8; 33],
        envelope: &[u8],
    ) -> Option<DecryptedSubaddressNote> {
        let (note, _m_i, _stealth_tweak) =
            self.try_decrypt_inner(expected_note_pk, envelope, true)?;
        Some(note)
    }
}

/// Parent shielded subaddress wallet backed by a single 32-byte seed.
///
/// Issues unlimited unlinkable `msc1...` (v2) subaddresses across `(major, minor)` accounts,
/// scans incoming Envelope v3 outputs in **O(1)** time, exports a read-only
/// [`SubaddressViewKey`], and derives full Triptych-spendable `note_sk` keys.
pub struct SubaddressWallet {
    spend_sk: SecretScalar,
    view: SubaddressViewKey,
    /// Next external `minor` index to issue per `major` account (starts at `1`; `0` is primary/change).
    next_minor_by_account: BTreeMap<u32, u32>,
}

impl fmt::Debug for SubaddressWallet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubaddressWallet")
            .field("view", &self.view)
            .field("accounts", &self.next_minor_by_account)
            .finish()
    }
}

fn derive_root_keys_from_seed(seed: &[u8; 32]) -> (SecretScalar, [u8; 33], SecretScalar, SecretBytes<32>) {
    let mut spend_sk = hash_scalar(b"Mastercoin:WalletSpend:v2", &[seed]);
    if spend_sk == Scalar::ZERO {
        spend_sk = Scalar::ONE;
    }
    let spend_pk = mul_g_ct(spend_sk).to_bytes();
    let spend_secret = SecretScalar::new(spend_sk);
    zeroize_u64s(&mut spend_sk.0);

    let mut view_sk = hash_scalar(b"Mastercoin:SubaddrView:v1", &[seed]);
    if view_sk == Scalar::ZERO {
        view_sk = Scalar::ONE;
    }
    let view_secret = SecretScalar::new(view_sk);
    zeroize_u64s(&mut view_sk.0);

    let mut prf_in = Vec::with_capacity(28 + 32);
    prf_in.extend_from_slice(b"Mastercoin:SubaddrPQSeed:v1");
    prf_in.extend_from_slice(seed);
    let mut view_prf_key = sha3_256(&prf_in);
    zeroize_bytes(&mut prf_in);
    let prf_secret = SecretBytes::new(view_prf_key);
    zeroize_bytes(&mut view_prf_key);

    (spend_secret, spend_pk, view_secret, prf_secret)
}

impl SubaddressWallet {
    /// Deterministically derive a single [`ShieldedSubaddress`] directly from a 32-byte seed
    /// without precomputing the 200-entry scanning lookahead table (fast path for one-shot CLI use).
    pub fn derive_subaddress_from_seed(
        seed: &[u8; 32],
        index: SubaddressIndex,
    ) -> Result<ShieldedSubaddress, String> {
        let (_spend_secret, spend_pk, view_secret, prf_secret) = derive_root_keys_from_seed(seed);
        let spend_pt = validate_compressed_secp256k1(&spend_pk, "spend_pk")?;
        let m_i = derive_subaddr_tweak(view_secret.expose_ref(), index);
        let d_pt = point_add(spend_pt, mul_g_ct(m_i));
        if d_pt.infinity {
            return Err(format!("subaddress {index} produced spend point at infinity"));
        }
        let c_pt = scalar_mul_ct(*view_secret.expose_ref(), d_pt);
        if c_pt.infinity {
            return Err(format!("subaddress {index} produced view point at infinity"));
        }
        let (mlkem768_ek, mut mlkem768_dk) =
            derive_subaddr_mlkem768_keypair(prf_secret.as_bytes(), index);
        zeroize_bytes(&mut mlkem768_dk);
        Ok(ShieldedSubaddress {
            spend_pk: d_pt.to_bytes(),
            view_pk: c_pt.to_bytes(),
            mlkem768_ek,
        })
    }

    /// Deterministically derive a parent [`SubaddressWallet`] from a 32-byte wallet seed
    /// (shares the exact `spend_sk` derivation domain `"Mastercoin:WalletSpend:v2"` with
    /// `ShieldedWallet::from_seed`).
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, String> {
        let (spend_secret, spend_pk, view_secret, prf_secret) = derive_root_keys_from_seed(seed);
        let view = SubaddressViewKey::from_secret_parts(spend_pk, view_secret, prf_secret)?;

        Ok(Self {
            spend_sk: spend_secret,
            view,
            next_minor_by_account: BTreeMap::new(),
        })
    }

    /// Generate a fresh random [`SubaddressWallet`] from OS entropy.
    pub fn generate() -> Result<Self, String> {
        let mut seed = [0u8; 32];
        fill_os_random(&mut seed);
        let res = Self::from_seed(&seed);
        zeroize_bytes(&mut seed);
        res
    }

    /// Return the default primary/change subaddress `(0, 0)`.
    pub fn primary_subaddress(&self) -> Result<ShieldedSubaddress, String> {
        self.view.derive_subaddress(SubaddressIndex::PRIMARY)
    }

    /// Derive the PQ-safe subaddress at `(major, minor)` and ensure it is registered for scanning.
    pub fn subaddress(&mut self, index: SubaddressIndex) -> Result<ShieldedSubaddress, String> {
        self.view.register_index(index)?;
        self.view.derive_subaddress(index)
    }

    /// Issue the next fresh external receiving subaddress for `account` (`minor = 1, 2, 3, ...`),
    /// registering it in the O(1) scan table.
    pub fn next_receiving_subaddress(
        &mut self,
        account: u32,
    ) -> Result<(SubaddressIndex, ShieldedSubaddress), String> {
        let next_minor = self
            .next_minor_by_account
            .get(&account)
            .copied()
            .unwrap_or(1);
        let bumped = next_minor
            .checked_add(1)
            .ok_or_else(|| format!("subaddress index overflow on account {account}"))?;
        let idx = SubaddressIndex::new(account, next_minor);
        let addr = self.subaddress(idx)?;
        self.next_minor_by_account.insert(account, bumped);
        Ok((idx, addr))
    }

    /// Precompute additional O(1) scan lookahead entries (`0..major_count`, `0..minor_count`).
    pub fn precompute_lookahead(
        &mut self,
        major_count: u32,
        minor_count: u32,
    ) -> Result<usize, String> {
        self.view.precompute_lookahead(major_count, minor_count)
    }

    /// Export a read-only [`SubaddressViewKey`] (auditor / watch-only; never exposes `spend_sk`).
    pub fn export_view_key(&self) -> Result<SubaddressViewKey, String> {
        SubaddressViewKey::from_secret_parts(
            self.view.spend_pk,
            self.view.view_sk.clone(),
            self.view.view_prf_key.clone(),
        )
    }

    pub fn registered_subaddress_count(&self) -> usize {
        self.view.registered_subaddress_count()
    }

    pub fn lookup_table_bucket_count(&self) -> usize {
        self.view.lookup_table_bucket_count()
    }

    /// Scan a single pool note `(pool_index, commitment, note_pk, envelope)` and, if addressed to
    /// any tracked subaddress of this wallet, verify its Pedersen commitment and derive its full
    /// spendable `note_sk = spend_sk + m_i + stealth_tweak` and Triptych nullifier.
    pub fn scan_pool_note(
        &mut self,
        pool_index: usize,
        commitment: &[u8; 33],
        expected_note_pk: &[u8; 33],
        envelope: &[u8],
        spent_nullifiers: &BTreeSet<[u8; 33]>,
    ) -> Option<OwnedSubaddressNote> {
        let (dec, m_i, stealth_tweak) =
            self.view.try_decrypt_inner(expected_note_pk, envelope, false)?;
        if dec.amount == 0 {
            return None;
        }
        let mut bl = Scalar::from_be_bytes_exact(&dec.total_blinding)?;
        let expected_c = pedersen_commit_asset(dec.amount, bl, dec.asset_id).to_bytes();
        if !ct_eq_bytes(&expected_c, commitment) {
            zeroize_u64s(&mut bl.0);
            return None;
        }
        let mut note_sk = self.spend_sk.expose_ref().add(m_i).add(stealth_tweak);
        if note_sk == Scalar::ZERO {
            zeroize_u64s(&mut bl.0);
            return None;
        }
        if !ct_eq_bytes(&mul_g_ct(note_sk).to_bytes(), expected_note_pk) {
            zeroize_u64s(&mut note_sk.0);
            zeroize_u64s(&mut bl.0);
            return None;
        }
        // Only expand account gap AFTER amount, commitment, and spend key are all verified.
        self.view.expand_account_gap(dec.index);
        let nullifier = compute_triptych_nullifier(note_sk).to_bytes();
        let spent = spent_nullifiers.contains(&nullifier);
        let out = OwnedSubaddressNote {
            pool_index,
            subaddress: dec.index,
            asset_id: dec.asset_id,
            amount: dec.amount,
            total_blinding: SecretScalar::new(bl),
            note_sk: SecretScalar::new(note_sk),
            nullifier,
            spent,
            memo: dec.memo,
        };
        zeroize_u64s(&mut bl.0);
        zeroize_u64s(&mut note_sk.0);
        Some(out)
    }
}

/// Sum unspent balances across ALL accounts and subaddresses, grouped by `asset_id`.
pub fn total_unspent_balances(notes: &[OwnedSubaddressNote]) -> BTreeMap<u32, u64> {
    let mut totals = BTreeMap::new();
    for n in notes {
        if !n.spent {
            let entry = totals.entry(n.asset_id).or_insert(0u64);
            *entry = entry.saturating_add(n.amount);
        }
    }
    totals
}

/// Sum unspent balances per `(account, asset_id)` for per-account accounting.
pub fn account_unspent_balances(notes: &[OwnedSubaddressNote]) -> BTreeMap<(u32, u32), u64> {
    let mut totals = BTreeMap::new();
    for n in notes {
        if !n.spent {
            let entry = totals.entry((n.subaddress.major, n.asset_id)).or_insert(0u64);
            *entry = entry.saturating_add(n.amount);
        }
    }
    totals
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subaddress_unified_encoding_roundtrip_and_negative_cases() {
        let mut wallet = SubaddressWallet::from_seed(&[0x11; 32]).unwrap();
        let addr = wallet.subaddress(SubaddressIndex::new(0, 1)).unwrap();
        let encoded = addr.encode_unified().unwrap();
        assert!(encoded.starts_with("msc1"));
        assert!(!encoded.starts_with("msc1:"));
        assert!(!encoded.starts_with("mscs1"));

        let decoded = ShieldedSubaddress::decode_unified(&encoded).unwrap();
        assert_eq!(decoded, addr);

        // Full uppercase accepted
        let upper = encoded.to_ascii_uppercase();
        assert_eq!(ShieldedSubaddress::decode_unified(&upper).unwrap(), addr);

        // Mixed case rejected
        let mut mixed = encoded.clone().into_bytes();
        mixed[0] = b'M';
        assert!(ShieldedSubaddress::decode_unified(&String::from_utf8(mixed).unwrap()).is_err());

        // Single-char checksum corruption rejected
        let mut bad = encoded.clone().into_bytes();
        let last = bad.len() - 1;
        bad[last] = if bad[last] == b'q' { b'p' } else { b'q' };
        assert!(ShieldedSubaddress::decode_unified(&String::from_utf8(bad).unwrap()).is_err());

        // Wrong prefixes rejected
        for wrong in [
            encoded.replacen("msc1", "mscs1", 1),
            encoded.replacen("msc1", "msc1:", 1),
            encoded.replacen("msc1", "qsb1", 1),
        ] {
            assert!(ShieldedSubaddress::decode_unified(&wrong).is_err());
        }

        // Invalid secp256k1 point rejected
        let mut bad_pt = addr.clone();
        bad_pt.view_pk = [0x04; 33];
        assert!(bad_pt.encode_unified().is_err());

        // Out-of-range ML-KEM-768 ek coefficient (>= 3329) rejected
        let mut bad_ek = addr.clone();
        bad_ek.mlkem768_ek[0] = 0xff;
        bad_ek.mlkem768_ek[1] |= 0x0f;
        assert!(bad_ek.encode_unified().is_err());
    }

    #[test]
    fn subaddresses_are_offchain_unlinkable_and_decrypt_in_o1() {
        let mut bob = SubaddressWallet::from_seed(&[0x22; 32]).unwrap();
        let mut eve = SubaddressWallet::from_seed(&[0x99; 32]).unwrap();
        let mut auditor = bob.export_view_key().unwrap();

        let (idx1, a1) = bob.next_receiving_subaddress(0).unwrap();
        let (idx2, a2) = bob.next_receiving_subaddress(0).unwrap();
        let (idx3, a3) = bob.next_receiving_subaddress(1).unwrap();
        assert_eq!(idx1, SubaddressIndex::new(0, 1));
        assert_eq!(idx2, SubaddressIndex::new(0, 2));
        assert_eq!(idx3, SubaddressIndex::new(1, 1));

        // All three subaddresses have completely distinct D_i, C_i, and ML-KEM-768 keys
        assert_ne!(a1.spend_pk, a2.spend_pk);
        assert_ne!(a1.view_pk, a2.view_pk);
        assert_ne!(a1.mlkem768_ek, a2.mlkem768_ek);
        assert_ne!(a1.spend_pk, a3.spend_pk);
        assert_ne!(a1.mlkem768_ek, a3.mlkem768_ek);

        let bl = Scalar::from_be_bytes_exact(&[0x33; 32]).unwrap();
        let (note_pk, mut env) =
            encrypt_subaddress_note_envelope(&a2, 3, 250_000_000, bl, b"invoice #42").unwrap();
        let comm = pedersen_commit_asset(250_000_000, bl, 3).to_bytes();

        // Eve cannot decrypt
        assert!(eve
            .scan_pool_note(0, &comm, &note_pk, &env, &BTreeSet::new())
            .is_none());

        // Bob's read-only auditor view key decrypts & identifies exact subaddress (0, 2)
        let aud = auditor.try_decrypt_note(&note_pk, &env).unwrap();
        assert_eq!(aud.index, idx2);
        assert_eq!(aud.asset_id, 3);
        assert_eq!(aud.amount, 250_000_000);
        assert_eq!(aud.memo, b"invoice #42");

        // Bob's spending wallet derives spendable note_sk matching note_pk
        let owned = bob
            .scan_pool_note(7, &comm, &note_pk, &env, &BTreeSet::new())
            .unwrap();
        assert_eq!(owned.subaddress, idx2);
        assert_eq!(mul_g_ct(*owned.note_sk.expose_ref()).to_bytes(), note_pk);

        // Tampering any byte of R, masked_key_id, mlkem_ct, mac, or ct fails authentication
        for pos in [1usize, 34, 42, SUBADDR_ENVELOPE_HEADER_BYTES - 1, env.len() - 1] {
            env[pos] ^= 0x01;
            assert!(
                auditor.try_decrypt_note(&note_pk, &env).is_none(),
                "tampered byte at {pos} must fail decryption"
            );
            env[pos] ^= 0x01;
        }
    }

    #[test]
    fn qa_regression_sparse_watermark_gap_expansion_and_cap_invariants() {
        let seed = [0x44u8; 32];
        let mut wallet = SubaddressWallet::from_seed(&seed).unwrap();
        let sender_view = wallet.export_view_key().unwrap();

        // 1. Direct seed derivation matches full SubaddressWallet derivation byte-for-byte
        let direct = SubaddressWallet::derive_subaddress_from_seed(&seed, SubaddressIndex::new(3, 17))
            .unwrap();
        assert_eq!(direct, sender_view.derive_subaddress(SubaddressIndex::new(3, 17)).unwrap());

        // 2. All-zero view_prf_key rejected by SubaddressViewKey::from_parts
        let valid_spend = mul_g_ct(Scalar::ONE).to_bytes();
        assert!(SubaddressViewKey::from_parts(valid_spend, Scalar::ONE, [0u8; 32]).is_err());

        // 3. Sparse registration of (0, 100) and (5, 10) MUST NOT corrupt contiguous watermarks:
        //    - gap expansion on (0, 45) must still register (0, 50..66)
        //    - precompute_lookahead(6, 110) must still register (0, 66..100) and (5, 0..10)
        let _sparse_a = wallet.subaddress(SubaddressIndex::new(0, 100)).unwrap();
        let _sparse_b = wallet.subaddress(SubaddressIndex::new(5, 10)).unwrap();
        let addr_45 = sender_view.derive_subaddress(SubaddressIndex::new(0, 45)).unwrap();
        let addr_55 = sender_view.derive_subaddress(SubaddressIndex::new(0, 55)).unwrap();
        let addr_5_3 = sender_view.derive_subaddress(SubaddressIndex::new(5, 3)).unwrap();

        // Mismatched commitment on (0, 45) MUST NOT expand gap
        let bl_bad = Scalar::from_be_bytes_exact(&[0x55; 32]).unwrap();
        let (pk45_bad, env45_bad) =
            encrypt_subaddress_note_envelope(&addr_45, 3, 100, bl_bad, b"bad-comm").unwrap();
        let wrong_comm = pedersen_commit_asset(999, bl_bad, 3).to_bytes();
        let before_bad = wallet.registered_subaddress_count();
        assert!(wallet
            .scan_pool_note(0, &wrong_comm, &pk45_bad, &env45_bad, &BTreeSet::new())
            .is_none());
        assert_eq!(
            wallet.registered_subaddress_count(),
            before_bad,
            "mismatched commitment must not expand account gap"
        );

        // Valid payment to (0, 45) expands gap across (0, 50..66) EVEN THOUGH (0, 100) was sparsely registered!
        let good_comm = pedersen_commit_asset(100, bl_bad, 3).to_bytes();
        let got45 = wallet
            .scan_pool_note(1, &good_comm, &pk45_bad, &env45_bad, &BTreeSet::new())
            .expect("valid (0, 45) payment");
        assert_eq!(got45.subaddress, SubaddressIndex::new(0, 45));

        let (pk55, env55) =
            encrypt_subaddress_note_envelope(&addr_55, 3, 200, bl_bad, b"in-gap-55").unwrap();
        let comm55 = pedersen_commit_asset(200, bl_bad, 3).to_bytes();
        let got55 = wallet
            .scan_pool_note(2, &comm55, &pk55, &env55, &BTreeSet::new())
            .expect("(0, 55) must NOT be skipped after sparse (0, 100)");
        assert_eq!(got55.subaddress, SubaddressIndex::new(0, 55));

        // precompute_lookahead(6, 110) must NOT skip (5, 0..10) after sparse (5, 10)!
        wallet.precompute_lookahead(6, 110).unwrap();
        let (pk_5_3, env_5_3) =
            encrypt_subaddress_note_envelope(&addr_5_3, 3, 300, bl_bad, b"acct5-idx3").unwrap();
        let comm_5_3 = pedersen_commit_asset(300, bl_bad, 3).to_bytes();
        let got_5_3 = wallet
            .scan_pool_note(3, &comm_5_3, &pk_5_3, &env_5_3, &BTreeSet::new())
            .expect("(5, 3) must NOT be skipped after sparse (5, 10)");
        assert_eq!(got_5_3.subaddress, SubaddressIndex::new(5, 3));

        // 4. Cap invariant: rejecting register_index at MAX_LOOKAHEAD_ENTRIES must NOT grow key_id_index map
        wallet.view.registered_count = MAX_LOOKAHEAD_ENTRIES;
        let buckets_before = wallet.lookup_table_bucket_count();
        for k in 10_000..10_032u32 {
            assert!(wallet.view.register_index(SubaddressIndex::new(99, k)).is_err());
        }
        assert_eq!(
            wallet.lookup_table_bucket_count(),
            buckets_before,
            "rejected register_index calls leaked empty buckets into key_id_index"
        );
    }
}
