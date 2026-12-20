//! L2 Non-Custodial Conditional Contracts (Mode A1 `P2SH-P2WSH` ECDSA Adaptor DLCs)
//! and `t`-of-`n` Schnorr Oracle Quorums with automatic equivocation key extraction.
//!
//! Normative specification: `doc/mastercoin/L2-CONDITIONAL-CONTRACTS.md`
//! (§2, §3.1–§3.3, §5; OPEN-1/2/3 defaults A).
//!
//! Zero L1 consensus changes (`FEATURE_BETTING` / Type 40 remains permanently retired on L1):
//! - Mode A1 uses canonical BIP-67 `2-of-2` **`P2SH-P2WSH`** (`3...` mainnet / `2...` testnet),
//!   which is accepted by Omni mainnet `v0.12.0.1` (`SCRIPTHASH_BLOCK = 322000`) AND keeps witness
//!   signatures out of `txid`, preventing txid malleability on chained split-payout CETs.
//! - Every CET and refund leg places the Mastercoin recipient reference output at the **highest
//!   non-Exodus `vout`** (`src/omnicore/omnicore.cpp`), with any continuation/change strictly lower.

use std::collections::BTreeSet;

use mastercoin_tx::crypto::{
    ecdsa_adaptor_decrypt, ecdsa_adaptor_sign, ecdsa_adaptor_verify, secp_extract_equivocation_key,
    secp_point_add, secp_point_from_scalar, secp_scalar_add_mod_n, secp_schnorr_attest_scalar,
    secp_schnorr_outcome_point, tagged_hash, validate_compressed_pubkey, verify_ecdsa_der,
    EcdsaAdaptorSig, SecretKey,
};
use mastercoin_tx::sighash::{bip143_p2wsh_sighash, SIGHASH_ALL};
use mastercoin_wire::address::{Address, AddressKind, Network};
use mastercoin_wire::dust::{omni_dust_threshold, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB};
use mastercoin_wire::hash::{hash160, sha256};
use mastercoin_wire::hex;
use mastercoin_wire::payload::OmniPayload;
use mastercoin_wire::script::omni_class_c_script;
use mastercoin_wire::single_use::{NoncePoint33, SingleUseStore};
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut, MAX_MONEY_SATS};

use crate::flow::LOCKTIME_ENABLED_SEQUENCE;
use crate::wot_store::{field_unique_str, field_unique_u64, parse_json_root_object, JsonVal};

const OP_0: u8 = 0x00;
const OP_2: u8 = 0x52;
const OP_CHECKMULTISIG: u8 = 0xae;

/// Mainnet Exodus HASH160 (`1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P`).
const EXODUS_MAINNET_PKH: [u8; 20] = [
    0x94, 0x6c, 0xb2, 0xe0, 0x80, 0x75, 0xbc, 0xba, 0xf1, 0x57, 0xe4, 0x7b, 0xcb, 0x67, 0xeb, 0x2b,
    0x23, 0x39, 0xd2, 0x42,
];
/// Testnet/regtest Exodus HASH160 (`mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv`).
const EXODUS_TESTNET_PKH: [u8; 20] = [
    0x64, 0x3c, 0xe1, 0x2b, 0x15, 0x90, 0x63, 0x30, 0x77, 0xb8, 0x62, 0x03, 0x16, 0xf4, 0x3a, 0x93,
    0x62, 0xef, 0x18, 0xe5,
];
/// Omni consensus signed 64-bit token amount ceiling (`MAX_INT_8_BYTES`).
const OMNI_MAX_AMOUNT: u64 = i64::MAX as u64;

fn validate_dlc_recipient(
    addr: &Address,
    funding: &DlcFundingScript,
    label: &str,
) -> Result<(), String> {
    let is_witness = matches!(
        addr.kind,
        AddressKind::P2wpkh(_) | AddressKind::P2wsh(_) | AddressKind::P2tr(_)
    );
    // Bech32/Bech32m HRPs distinguish testnet (`tb`) vs regtest (`bcrt`), whereas Base58 P2PKH/P2SH
    // share version bytes (0x6f / 0xc4) across testnet and regtest (`Address::parse` yields Testnet).
    let net_ok = if is_witness {
        addr.network == funding.address.network
    } else {
        (addr.network == Network::Mainnet) == (funding.address.network == Network::Mainnet)
    };
    if !net_ok {
        return Err(format!(
            "{} network {:?} does not match DLC funding network {:?}",
            label, addr.network, funding.address.network
        ));
    }
    if addr.script_pubkey() == funding.address.script_pubkey() {
        return Err(format!(
            "{} must not equal the DLC 2-of-2 funding address (would self-send/trap tokens)",
            label
        ));
    }
    if let AddressKind::P2pkh(h) = addr.kind {
        if h == EXODUS_MAINNET_PKH || h == EXODUS_TESTNET_PKH {
            return Err(format!(
                "{} must not be the Omni Exodus address (skipped by Class C reference selection)",
                label
            ));
        }
    }
    if funding.address.network == Network::Mainnet && is_witness {
        return Err(format!(
            "{} uses native SegWit/Taproot on mainnet, which Omni v0.12.0.1 ignores during Class C reference selection (use P2PKH or P2SH-P2WPKH)",
            label
        ));
    }
    Ok(())
}

fn validate_omni_amount(amount: u64, label: &str) -> Result<(), String> {
    if amount == 0 || amount > OMNI_MAX_AMOUNT {
        return Err(format!(
            "{} {} out of Omni consensus range 1..={}",
            label, amount, OMNI_MAX_AMOUNT
        ));
    }
    Ok(())
}

fn validate_btc_sats(sats: u64, label: &str) -> Result<(), String> {
    if sats > MAX_MONEY_SATS {
        return Err(format!(
            "{} {} exceeds Bitcoin MAX_MONEY_SATS ({})",
            label, sats, MAX_MONEY_SATS
        ));
    }
    Ok(())
}

/// Domain tag for deterministic DLC anticipated outcome points (`L2-CONDITIONAL-CONTRACTS.md` §3.1).
pub const DLC_OUTCOME_TAG: &str = "Mastercoin:DLC:Outcome:v1";

/// Minimum number of mutually exclusive enumerated outcomes per announcement (`OPEN-2` A).
pub const MIN_DLC_OUTCOMES: usize = 2;
/// Maximum number of enumerated outcomes per announcement.
pub const MAX_DLC_OUTCOMES: usize = 64;
/// Maximum byte length of `event_id` or an outcome label.
pub const MAX_DLC_LABEL_BYTES: usize = 256;
/// Maximum byte length accepted by public DLC JSON parsers (`OracleAnnouncement::from_json`,
/// `OracleAttestation::from_json`).
pub const MAX_DLC_JSON_BYTES: usize = 128 * 1024;
/// Big-endian secp256k1 group order `n`.
const SECP256K1_N_BE: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
];

/// Off-chain, reusable Schnorr oracle event announcement (`L2-CONDITIONAL-CONTRACTS.md` §3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OracleAnnouncement {
    /// Full 33-byte compressed secp256k1 oracle public key `P_O = sk_O * G`.
    pub oracle_pubkey: [u8; 33],
    /// Unique one-time 33-byte compressed Schnorr nonce commitment `R_O = r_O * G`.
    pub nonce_pubkey: [u8; 33],
    /// Canonical event identifier (e.g. `"BTCUSD-2026-12-31T00:00Z"`).
    pub event_id: String,
    /// Mutually exclusive enumerated outcome labels `O = {o_1, ..., o_k}` (`2..=64`).
    pub outcomes: Vec<String>,
    /// Bitcoin maturity block height `H_mature`.
    pub maturity_height: u32,
}

impl OracleAnnouncement {
    /// Validate announcement points, event ID, and outcome labels.
    pub fn validate(&self) -> Result<(), String> {
        validate_compressed_pubkey(&self.oracle_pubkey)
            .map_err(|e| format!("invalid oracle_pubkey: {}", e))?;
        validate_compressed_pubkey(&self.nonce_pubkey)
            .map_err(|e| format!("invalid nonce_pubkey: {}", e))?;
        if self.event_id.is_empty() || self.event_id.len() > MAX_DLC_LABEL_BYTES {
            return Err(format!(
                "event_id length {} out of range 1..={}",
                self.event_id.len(),
                MAX_DLC_LABEL_BYTES
            ));
        }
        if !(MIN_DLC_OUTCOMES..=MAX_DLC_OUTCOMES).contains(&self.outcomes.len()) {
            return Err(format!(
                "outcomes count {} out of range {}..={}",
                self.outcomes.len(),
                MIN_DLC_OUTCOMES,
                MAX_DLC_OUTCOMES
            ));
        }
        let mut seen = BTreeSet::new();
        for o in &self.outcomes {
            if o.is_empty() || o.len() > MAX_DLC_LABEL_BYTES {
                return Err(format!(
                    "outcome label length {} out of range 1..={}",
                    o.len(),
                    MAX_DLC_LABEL_BYTES
                ));
            }
            if !seen.insert(o.as_str()) {
                return Err(format!("duplicate outcome label '{}'", o));
            }
        }
        Ok(())
    }

    /// Compute the deterministic outcome challenge `e_i` (`L2-CONDITIONAL-CONTRACTS.md` §3.1):
    ///
    /// ```text
    /// H_tag("Mastercoin:DLC:Outcome:v1",
    ///     R_O (33B) || P_O (33B) || len_u16_be(event_id) || event_id || len_u16_be(o_i) || o_i)
    /// ```
    pub fn outcome_challenge(&self, outcome: &str) -> Result<[u8; 32], String> {
        self.validate()?;
        if !self.outcomes.iter().any(|o| o == outcome) {
            return Err(format!(
                "outcome '{}' not declared in event '{}'",
                outcome, self.event_id
            ));
        }
        let ev_bytes = self.event_id.as_bytes();
        let out_bytes = outcome.as_bytes();
        let mut preimage = Vec::with_capacity(33 + 33 + 2 + ev_bytes.len() + 2 + out_bytes.len());
        preimage.extend_from_slice(&self.nonce_pubkey);
        preimage.extend_from_slice(&self.oracle_pubkey);
        preimage.extend_from_slice(&(ev_bytes.len() as u16).to_be_bytes());
        preimage.extend_from_slice(ev_bytes);
        preimage.extend_from_slice(&(out_bytes.len() as u16).to_be_bytes());
        preimage.extend_from_slice(out_bytes);
        Ok(tagged_hash(DLC_OUTCOME_TAG, &preimage))
    }

    /// Compute the deterministic **Anticipated Outcome Point** `S_i = R_O + e_i * P_O`
    /// without contacting the oracle.
    pub fn anticipated_outcome_point(&self, outcome: &str) -> Result<[u8; 33], String> {
        let e = self.outcome_challenge(outcome)?;
        secp_schnorr_outcome_point(&self.nonce_pubkey, &self.oracle_pubkey, &e)
    }

    /// Canonical JSON representation of this `OracleAnnouncement` (including `anticipated_points`
    /// omitted so the file stays minimal and round-trippable).
    pub fn to_json(&self) -> Result<String, String> {
        self.validate()?;
        let outcomes_json: Vec<String> = self
            .outcomes
            .iter()
            .map(|o| format!("\"{}\"", escape_json_str(o)))
            .collect();
        Ok(format!(
            "{{\"event_id\":\"{}\",\"maturity_height\":{},\"nonce_pubkey\":\"{}\",\"oracle_pubkey\":\"{}\",\"outcomes\":[{}]}}",
            escape_json_str(&self.event_id),
            self.maturity_height,
            hex::encode(&self.nonce_pubkey),
            hex::encode(&self.oracle_pubkey),
            outcomes_json.join(","),
        ))
    }

    /// Strictly parse and validate an `OracleAnnouncement` from JSON.
    pub fn from_json(json: &str) -> Result<Self, String> {
        if json.len() > MAX_DLC_JSON_BYTES {
            return Err(format!(
                "OracleAnnouncement JSON exceeds maximum size of {} bytes",
                MAX_DLC_JSON_BYTES
            ));
        }
        let fields = parse_json_root_object(json)?;
        for (k, _) in &fields {
            if !matches!(
                k.as_str(),
                "event_id"
                    | "maturity_height"
                    | "nonce_pubkey"
                    | "oracle_pubkey"
                    | "outcomes"
                    | "anticipated_points"
            ) {
                return Err(format!("unknown OracleAnnouncement JSON field '{}'", k));
            }
        }
        let event_id = field_unique_str(&fields, "event_id")?
            .ok_or("missing 'event_id'")?
            .to_string();
        let maturity_u64 =
            field_unique_u64(&fields, "maturity_height")?.ok_or("missing 'maturity_height'")?;
        let maturity_height = u32::try_from(maturity_u64)
            .map_err(|_| "maturity_height exceeds u32::MAX".to_string())?;
        let oracle_pubkey = parse_strict_hex_33(
            field_unique_str(&fields, "oracle_pubkey")?.ok_or("missing 'oracle_pubkey'")?,
            "oracle_pubkey",
        )?;
        let nonce_pubkey = parse_strict_hex_33(
            field_unique_str(&fields, "nonce_pubkey")?.ok_or("missing 'nonce_pubkey'")?,
            "nonce_pubkey",
        )?;
        let mut outcomes: Option<Vec<String>> = None;
        let mut anticipated_points_val: Option<&Vec<(String, JsonVal)>> = None;
        for (k, v) in &fields {
            if k == "outcomes" {
                if outcomes.is_some() {
                    return Err("duplicate 'outcomes' field".to_string());
                }
                match v {
                    JsonVal::Array(items) => {
                        if items.len() > MAX_DLC_OUTCOMES {
                            return Err(format!(
                                "outcomes count {} exceeds maximum {}",
                                items.len(),
                                MAX_DLC_OUTCOMES
                            ));
                        }
                        let mut out = Vec::with_capacity(items.len());
                        for item in items {
                            match item {
                                JsonVal::Str(s) => out.push(s.clone()),
                                _ => {
                                    return Err("'outcomes' entries must be JSON strings".to_string())
                                }
                            }
                        }
                        outcomes = Some(out);
                    }
                    _ => return Err("'outcomes' must be a JSON array".to_string()),
                }
            } else if k == "anticipated_points" {
                if anticipated_points_val.is_some() {
                    return Err("duplicate 'anticipated_points' field".to_string());
                }
                match v {
                    JsonVal::Object(entries) => anticipated_points_val = Some(entries),
                    _ => return Err("'anticipated_points' must be a JSON object".to_string()),
                }
            }
        }
        let ann = Self {
            oracle_pubkey,
            nonce_pubkey,
            event_id,
            outcomes: outcomes.ok_or("missing 'outcomes'")?,
            maturity_height,
        };
        ann.validate()?;

        // If `anticipated_points` is present, verify exact 1-to-1 outcome coverage and
        // cryptographic consistency against `ann.anticipated_outcome_point(outcome)`.
        if let Some(entries) = anticipated_points_val {
            if entries.len() != ann.outcomes.len() {
                return Err(format!(
                    "'anticipated_points' has {} entries but 'outcomes' has {}",
                    entries.len(),
                    ann.outcomes.len()
                ));
            }
            let mut seen_outcomes = BTreeSet::new();
            for (ok_label, ok_val) in entries {
                if !seen_outcomes.insert(ok_label.as_str()) {
                    return Err(format!(
                        "duplicate key '{}' in 'anticipated_points'",
                        ok_label
                    ));
                }
                let pt_hex = match ok_val {
                    JsonVal::Str(s) => s.as_str(),
                    _ => {
                        return Err(format!(
                            "'anticipated_points[\"{}\"]' must be a JSON string",
                            ok_label
                        ))
                    }
                };
                let claimed_pt = parse_strict_hex_33(pt_hex, "anticipated_points entry")?;
                let expected_pt = ann.anticipated_outcome_point(ok_label)?;
                if claimed_pt != expected_pt {
                    return Err(format!(
                        "forged or inconsistent anticipated_point for outcome '{}'",
                        ok_label
                    ));
                }
            }
        }

        Ok(ann)
    }
}

fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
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

fn parse_strict_hex_bytes(s: &str, expected_bytes: usize, label: &str) -> Result<Vec<u8>, String> {
    let expected_chars = expected_bytes * 2;
    if s.len() != expected_chars || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "{} must be exactly {} raw ASCII hex characters (no 0x prefix or whitespace)",
            label, expected_chars
        ));
    }
    let raw = hex::decode(s).map_err(|e| format!("invalid {} hex: {}", label, e))?;
    if raw.len() != expected_bytes {
        return Err(format!(
            "{} must be {} bytes, got {}",
            label,
            expected_bytes,
            raw.len()
        ));
    }
    Ok(raw)
}

fn parse_strict_hex_33(s: &str, label: &str) -> Result<[u8; 33], String> {
    let raw = parse_strict_hex_bytes(s, 33, label)?;
    let mut out = [0u8; 33];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn parse_strict_hex_32(s: &str, label: &str) -> Result<[u8; 32], String> {
    let raw = parse_strict_hex_bytes(s, 32, label)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn validate_secp256k1_scalar(scalar: &[u8; 32], label: &str) -> Result<(), String> {
    if scalar.iter().all(|&b| b == 0) || *scalar >= SECP256K1_N_BE {
        return Err(format!("{} out of secp256k1 scalar range [1, n-1]", label));
    }
    Ok(())
}

/// Fixed 162-byte binary encoding for [`EcdsaAdaptorSig`]:
/// `r_point (33B) || r_adapted (33B) || s_hat (32B) || dleq_c (32B) || dleq_z (32B)`.
pub const ADAPTOR_SIG_BYTES: usize = 162;

pub fn encode_adaptor_sig(sig: &EcdsaAdaptorSig) -> [u8; ADAPTOR_SIG_BYTES] {
    let mut out = [0u8; ADAPTOR_SIG_BYTES];
    out[0..33].copy_from_slice(&sig.r_point);
    out[33..66].copy_from_slice(&sig.r_adapted);
    out[66..98].copy_from_slice(&sig.s_hat);
    out[98..130].copy_from_slice(&sig.dleq_c);
    out[130..162].copy_from_slice(&sig.dleq_z);
    out
}

pub fn decode_adaptor_sig(bytes: &[u8]) -> Result<EcdsaAdaptorSig, String> {
    if bytes.len() != ADAPTOR_SIG_BYTES {
        return Err(format!(
            "adaptor signature must be {} bytes, got {}",
            ADAPTOR_SIG_BYTES,
            bytes.len()
        ));
    }
    let mut r_point = [0u8; 33];
    let mut r_adapted = [0u8; 33];
    let mut s_hat = [0u8; 32];
    let mut dleq_c = [0u8; 32];
    let mut dleq_z = [0u8; 32];
    r_point.copy_from_slice(&bytes[0..33]);
    r_adapted.copy_from_slice(&bytes[33..66]);
    s_hat.copy_from_slice(&bytes[66..98]);
    dleq_c.copy_from_slice(&bytes[98..130]);
    dleq_z.copy_from_slice(&bytes[130..162]);
    validate_compressed_pubkey(&r_point).map_err(|e| format!("invalid r_point: {}", e))?;
    validate_compressed_pubkey(&r_adapted).map_err(|e| format!("invalid r_adapted: {}", e))?;
    validate_secp256k1_scalar(&s_hat, "s_hat")?;
    validate_secp256k1_scalar(&dleq_c, "dleq_c")?;
    validate_secp256k1_scalar(&dleq_z, "dleq_z")?;
    Ok(EcdsaAdaptorSig {
        r_point,
        r_adapted,
        s_hat,
        dleq_c,
        dleq_z,
    })
}

/// Oracle Schnorr attestation `s_i = r_O + e_i * sk_O mod n` for an announced event outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OracleAttestation {
    pub oracle_pubkey: [u8; 33],
    pub nonce_pubkey: [u8; 33],
    pub event_id: String,
    pub outcome: String,
    pub scalar_s: [u8; 32],
}

impl OracleAttestation {
    /// Sign an outcome attestation using the oracle's secret key and event nonce secret `r_O`.
    ///
    /// **CRITICAL:** Never sign two distinct outcomes with the same `nonce_sk_r` — doing so
    /// leaks `oracle_sk` immediately via [`extract_equivocated_oracle_key`].
    pub fn sign(
        announcement: &OracleAnnouncement,
        nonce_sk_r: &[u8; 32],
        oracle_sk: &SecretKey,
        outcome: &str,
    ) -> Result<Self, String> {
        announcement.validate()?;
        if oracle_sk.compressed_pubkey() != announcement.oracle_pubkey {
            return Err("oracle_sk does not match announcement.oracle_pubkey".to_string());
        }
        let derived_r = secp_point_from_scalar(nonce_sk_r)?;
        if derived_r != announcement.nonce_pubkey {
            return Err("nonce_sk_r does not match announcement.nonce_pubkey".to_string());
        }
        let e = announcement.outcome_challenge(outcome)?;
        let scalar_s = secp_schnorr_attest_scalar(nonce_sk_r, oracle_sk, &e)?;
        let att = Self {
            oracle_pubkey: announcement.oracle_pubkey,
            nonce_pubkey: announcement.nonce_pubkey,
            event_id: announcement.event_id.clone(),
            outcome: outcome.to_string(),
            scalar_s,
        };
        att.verify(announcement)?;
        Ok(att)
    }

    /// Guarded sign: burn `R = nonce_scalar*G` in `store` before computing `s`, so one
    /// nonce can never sign two outcomes (which would leak `oracle_sk`).
    pub fn sign_guarded(
        store: &SingleUseStore,
        announcement: &OracleAnnouncement,
        nonce_scalar: &[u8; 32],
        oracle_sk: &SecretKey,
        outcome: &str,
    ) -> Result<Self, String> {
        announcement.validate()?;
        if oracle_sk.compressed_pubkey() != announcement.oracle_pubkey {
            return Err("oracle_sk does not match announcement.oracle_pubkey".to_string());
        }
        let derived_r = secp_point_from_scalar(nonce_scalar)?;
        if derived_r != announcement.nonce_pubkey {
            return Err("nonce_sk_r does not match announcement.nonce_pubkey".to_string());
        }
        let r = NoncePoint33::from_array(derived_r).map_err(|e| e.to_string())?;
        store.claim_burn_once(r).map_err(|e| e.to_string())?;
        Self::sign(announcement, nonce_scalar, oracle_sk, outcome)
    }

    /// Independently verify `s_i * G == S_i = R_O + e_i * P_O`.
    pub fn verify(&self, announcement: &OracleAnnouncement) -> Result<(), String> {
        announcement.validate()?;
        if self.oracle_pubkey != announcement.oracle_pubkey
            || self.nonce_pubkey != announcement.nonce_pubkey
            || self.event_id != announcement.event_id
        {
            return Err("attestation does not match announcement metadata".to_string());
        }
        let expected_pt = announcement.anticipated_outcome_point(&self.outcome)?;
        let actual_pt = secp_point_from_scalar(&self.scalar_s)?;
        if actual_pt != expected_pt {
            return Err("oracle attestation scalar does not match anticipated outcome point".to_string());
        }
        Ok(())
    }

    /// Canonical JSON representation of this `OracleAttestation`.
    pub fn to_json(&self) -> String {
        format!(
            "{{\"event_id\":\"{}\",\"nonce_pubkey\":\"{}\",\"oracle_pubkey\":\"{}\",\"outcome\":\"{}\",\"scalar_s\":\"{}\"}}",
            escape_json_str(&self.event_id),
            hex::encode(&self.nonce_pubkey),
            hex::encode(&self.oracle_pubkey),
            escape_json_str(&self.outcome),
            hex::encode(&self.scalar_s),
        )
    }

    /// Strictly parse and validate an `OracleAttestation` from JSON.
    pub fn from_json(json: &str) -> Result<Self, String> {
        if json.len() > MAX_DLC_JSON_BYTES {
            return Err(format!(
                "OracleAttestation JSON exceeds maximum size of {} bytes",
                MAX_DLC_JSON_BYTES
            ));
        }
        let fields = parse_json_root_object(json)?;
        for (k, _) in &fields {
            if !matches!(
                k.as_str(),
                "event_id" | "nonce_pubkey" | "oracle_pubkey" | "outcome" | "scalar_s"
            ) {
                return Err(format!("unknown OracleAttestation JSON field '{}'", k));
            }
        }
        let event_id = field_unique_str(&fields, "event_id")?
            .ok_or("missing 'event_id'")?
            .to_string();
        let outcome = field_unique_str(&fields, "outcome")?
            .ok_or("missing 'outcome'")?
            .to_string();
        if event_id.is_empty() || event_id.len() > MAX_DLC_LABEL_BYTES {
            return Err("attestation event_id length out of bounds".to_string());
        }
        if outcome.is_empty() || outcome.len() > MAX_DLC_LABEL_BYTES {
            return Err("attestation outcome length out of bounds".to_string());
        }
        let oracle_pubkey = parse_strict_hex_33(
            field_unique_str(&fields, "oracle_pubkey")?.ok_or("missing 'oracle_pubkey'")?,
            "oracle_pubkey",
        )?;
        let nonce_pubkey = parse_strict_hex_33(
            field_unique_str(&fields, "nonce_pubkey")?.ok_or("missing 'nonce_pubkey'")?,
            "nonce_pubkey",
        )?;
        let scalar_s = parse_strict_hex_32(
            field_unique_str(&fields, "scalar_s")?.ok_or("missing 'scalar_s'")?,
            "scalar_s",
        )?;
        validate_compressed_pubkey(&oracle_pubkey)
            .map_err(|e| format!("invalid oracle_pubkey: {}", e))?;
        validate_compressed_pubkey(&nonce_pubkey)
            .map_err(|e| format!("invalid nonce_pubkey: {}", e))?;
        validate_secp256k1_scalar(&scalar_s, "scalar_s")?;
        Ok(Self {
            oracle_pubkey,
            nonce_pubkey,
            event_id,
            outcome,
            scalar_s,
        })
    }
}

/// Cryptographically extract a dishonest oracle's private key `sk_O` if it signs two conflicting
/// valid outcomes `o_1 != o_2` under the same event nonce `R_O` (`L2-CONDITIONAL-CONTRACTS.md` §5.2).
pub fn extract_equivocated_oracle_key(
    announcement: &OracleAnnouncement,
    att1: &OracleAttestation,
    att2: &OracleAttestation,
) -> Result<[u8; 32], String> {
    att1.verify(announcement)?;
    att2.verify(announcement)?;
    if att1.outcome == att2.outcome {
        return Err("attestations are for the same outcome; no equivocation".to_string());
    }
    let e1 = announcement.outcome_challenge(&att1.outcome)?;
    let e2 = announcement.outcome_challenge(&att2.outcome)?;
    secp_extract_equivocation_key(
        &e1,
        &att1.scalar_s,
        &e2,
        &att2.scalar_s,
        &announcement.oracle_pubkey,
    )
}

/// `t`-of-`n` threshold oracle quorum (`L2-CONDITIONAL-CONTRACTS.md` §5.1, `OPEN-3` A).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OracleQuorum {
    pub threshold: usize,
    pub announcements: Vec<OracleAnnouncement>,
}

impl OracleQuorum {
    /// Construct and validate a `t`-of-`n` oracle quorum (distinct oracle keys, matching event & outcomes).
    pub fn new(threshold: usize, announcements: Vec<OracleAnnouncement>) -> Result<Self, String> {
        if announcements.is_empty() {
            return Err("oracle quorum requires at least 1 announcement".to_string());
        }
        if threshold == 0 || threshold > announcements.len() {
            return Err(format!(
                "invalid quorum threshold {} for {} oracles",
                threshold,
                announcements.len()
            ));
        }
        let mut seen_pks = BTreeSet::new();
        let ref_event = announcements[0].event_id.clone();
        let ref_outcomes: BTreeSet<&str> = announcements[0].outcomes.iter().map(String::as_str).collect();
        for ann in &announcements {
            ann.validate()?;
            if !seen_pks.insert(ann.oracle_pubkey) {
                return Err("duplicate oracle_pubkey in quorum".to_string());
            }
            if ann.event_id != ref_event {
                return Err("all quorum announcements must share event_id".to_string());
            }
            let cur_outcomes: BTreeSet<&str> = ann.outcomes.iter().map(String::as_str).collect();
            if cur_outcomes != ref_outcomes {
                return Err("all quorum announcements must declare the same outcome set".to_string());
            }
        }
        Ok(Self {
            threshold,
            announcements,
        })
    }

    /// `OPEN-3` A: returns `true` when `threshold == 1` so wallet UIs display an explicit
    /// single-oracle liveness/collusion warning (2-of-3 recommended by default).
    pub fn has_single_oracle_warning(&self) -> bool {
        self.threshold == 1
    }

    /// Compute the combined anticipated outcome point `S_subset = sum_{j in subset} S_{j, outcome}`
    /// for a strictly ascending subset of `threshold` distinct oracle indices.
    pub fn subset_anticipated_point(
        &self,
        oracle_indices: &[usize],
        outcome: &str,
    ) -> Result<[u8; 33], String> {
        if oracle_indices.len() != self.threshold {
            return Err(format!(
                "expected {} oracle indices for quorum subset, got {}",
                self.threshold,
                oracle_indices.len()
            ));
        }
        for w in oracle_indices.windows(2) {
            if w[0] >= w[1] {
                return Err("oracle_indices must be strictly ascending and unique".to_string());
            }
        }
        let mut acc: Option<[u8; 33]> = None;
        for &idx in oracle_indices {
            let ann = self
                .announcements
                .get(idx)
                .ok_or_else(|| format!("oracle index {} out of range", idx))?;
            let pt = ann.anticipated_outcome_point(outcome)?;
            acc = Some(match acc {
                None => pt,
                Some(prev) => secp_point_add(&prev, &pt)?,
            });
        }
        acc.ok_or_else(|| "empty oracle subset".to_string())
    }

    /// Verify and aggregate `threshold` distinct valid attestations for the same outcome into
    /// `(sorted_oracle_indices, outcome, combined_scalar_s)` matching `subset_anticipated_point`.
    pub fn combine_attestations(
        &self,
        attestations: &[OracleAttestation],
    ) -> Result<(Vec<usize>, String, [u8; 32]), String> {
        if self.threshold == 0 || self.threshold > self.announcements.len() {
            return Err("invalid oracle quorum threshold".to_string());
        }
        if attestations.is_empty() || attestations.len() != self.threshold {
            return Err(format!(
                "expected {} attestations for quorum, got {}",
                self.threshold,
                attestations.len()
            ));
        }
        let outcome = attestations[0].outcome.clone();
        let mut matched: Vec<(usize, [u8; 32])> = Vec::with_capacity(self.threshold);
        let mut used_indices = BTreeSet::new();

        for att in attestations {
            if att.outcome != outcome {
                return Err("quorum attestations disagree on outcome".to_string());
            }
            let Some(idx) = self
                .announcements
                .iter()
                .position(|a| a.oracle_pubkey == att.oracle_pubkey)
            else {
                return Err("attestation oracle_pubkey is not a member of this quorum".to_string());
            };
            if !used_indices.insert(idx) {
                return Err("duplicate oracle attestation in quorum".to_string());
            }
            att.verify(&self.announcements[idx])?;
            matched.push((idx, att.scalar_s));
        }
        matched.sort_by_key(|(idx, _)| *idx);
        let indices: Vec<usize> = matched.iter().map(|(i, _)| *i).collect();
        let scalars: Vec<[u8; 32]> = matched.iter().map(|(_, s)| *s).collect();
        let combined_s = secp_scalar_add_mod_n(&scalars)?;

        let expected_pt = self.subset_anticipated_point(&indices, &outcome)?;
        let actual_pt = secp_point_from_scalar(&combined_s)?;
        if actual_pt != expected_pt {
            return Err("combined quorum scalar does not match subset anticipated point".to_string());
        }
        Ok((indices, outcome, combined_s))
    }
}

/// Canonical BIP-67 `2-of-2` **`P2SH-P2WSH`** DLC funding script (`L2-CONDITIONAL-CONTRACTS.md` §3.2 Mode A1).
///
/// Mainnet `v0.12.0.1` compatible (`3...` P2SH) and immune to `scriptSig` txid malleability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DlcFundingScript {
    /// Canonical BIP-67 lexicographically sorted 33-byte compressed pubkeys `[pk_low, pk_high]`.
    pub sorted_pubkeys: [[u8; 33]; 2],
    /// 71-byte `OP_2 <pk0> <pk1> OP_2 OP_CHECKMULTISIG` witnessScript.
    pub witness_script: Vec<u8>,
    /// 32-byte `SHA256(witness_script)`.
    pub witness_program_hash: [u8; 32],
    /// 34-byte P2SH redeemScript (`OP_0 <32-byte witness_program_hash>`).
    pub p2sh_redeem_script: Vec<u8>,
    /// 20-byte `HASH160(p2sh_redeem_script)`.
    pub p2sh_hash: [u8; 20],
    /// Canonical P2SH funding address (`3...` mainnet / `2...` testnet & regtest).
    pub address: Address,
}

impl DlcFundingScript {
    /// Build a canonical BIP-67 `2-of-2` `P2SH-P2WSH` funding script from two distinct compressed pubkeys.
    pub fn new(pk_a: [u8; 33], pk_b: [u8; 33], network: Network) -> Result<Self, String> {
        validate_compressed_pubkey(&pk_a).map_err(|e| format!("invalid pk_a: {}", e))?;
        validate_compressed_pubkey(&pk_b).map_err(|e| format!("invalid pk_b: {}", e))?;
        if pk_a == pk_b {
            return Err("DLC 2-of-2 funding requires two distinct public keys".to_string());
        }
        let sorted_pubkeys = if pk_a < pk_b {
            [pk_a, pk_b]
        } else {
            [pk_b, pk_a]
        };

        let mut witness_script = Vec::with_capacity(71);
        witness_script.push(OP_2);
        witness_script.push(33);
        witness_script.extend_from_slice(&sorted_pubkeys[0]);
        witness_script.push(33);
        witness_script.extend_from_slice(&sorted_pubkeys[1]);
        witness_script.push(OP_2);
        witness_script.push(OP_CHECKMULTISIG);
        debug_assert_eq!(witness_script.len(), 71);

        let witness_program_hash = sha256(&witness_script);
        let mut p2sh_redeem_script = Vec::with_capacity(34);
        p2sh_redeem_script.push(OP_0);
        p2sh_redeem_script.push(32);
        p2sh_redeem_script.extend_from_slice(&witness_program_hash);
        debug_assert_eq!(p2sh_redeem_script.len(), 34);

        let p2sh_hash = hash160(&p2sh_redeem_script);
        let address = Address {
            network,
            kind: AddressKind::P2sh(p2sh_hash),
        };

        // Issue #271 Tier-1 enforcement: DLC funding is P2SH-P2WSH by construction;
        // assert it stays hash-locked so a future script change cannot silently
        // move long-lived DLC locks into raw-key-at-rest outputs.
        crate::funding_policy::ensure_long_lived_funding_address_allowed(&address, false)?;
        Ok(Self {
            sorted_pubkeys,
            witness_script,
            witness_program_hash,
            p2sh_redeem_script,
            p2sh_hash,
            address,
        })
    }

    /// Return the 35-byte `scriptSig` pushing the 34-byte P2SH-P2WSH redeemScript.
    pub fn script_sig(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(35);
        out.push(self.p2sh_redeem_script.len() as u8);
        out.extend_from_slice(&self.p2sh_redeem_script);
        out
    }

    /// Return the BIP-67 slot index (`0` or `1`) of `pubkey`, or an error if not a participant.
    pub fn pubkey_slot(&self, pubkey: &[u8; 33]) -> Result<usize, String> {
        if *pubkey == self.sorted_pubkeys[0] {
            Ok(0)
        } else if *pubkey == self.sorted_pubkeys[1] {
            Ok(1)
        } else {
            Err("pubkey is not one of the two 2-of-2 DLC participants".to_string())
        }
    }

    /// Verify that `tx.inputs[input_index]` carries a valid `P2SH-P2WSH` `2-of-2` witness
    /// with strict BIP-66 low-S DER signatures from both sorted keys against BIP-143 sighash.
    pub fn verify_input(
        &self,
        tx: &Transaction,
        input_index: usize,
        amount_sats: u64,
    ) -> Result<(), String> {
        if input_index >= tx.inputs.len() {
            return Err("input_index out of bounds".to_string());
        }
        let inp = &tx.inputs[input_index];
        if inp.script_sig != self.script_sig() {
            return Err("P2SH-P2WSH scriptSig mismatch".to_string());
        }
        if inp.witness.len() != 4 {
            return Err(format!(
                "expected 4 P2SH-P2WSH multisig witness elements, got {}",
                inp.witness.len()
            ));
        }
        if !inp.witness[0].is_empty() {
            return Err("OP_CHECKMULTISIG dummy witness element must be empty (BIP-147)".to_string());
        }
        if inp.witness[3] != self.witness_script {
            return Err("witness[3] does not match 2-of-2 witnessScript".to_string());
        }
        let sighash = bip143_p2wsh_sighash(tx, input_index, &self.witness_script, amount_sats)?;
        for slot in 0..2 {
            let sig_wt = &inp.witness[slot + 1];
            if sig_wt.len() < 9 || *sig_wt.last().unwrap() != (SIGHASH_ALL as u8) {
                return Err(format!("witness signature slot {} missing SIGHASH_ALL", slot));
            }
            let der = &sig_wt[..sig_wt.len() - 1];
            if !verify_ecdsa_der(&self.sorted_pubkeys[slot], &sighash, der)? {
                return Err(format!(
                    "ECDSA verification failed for BIP-67 pubkey slot {}",
                    slot
                ));
            }
        }
        Ok(())
    }
}

/// Funded UTXO sitting at the `2-of-2` `P2SH-P2WSH` DLC funding address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DlcFundingOutpoint {
    pub outpoint: OutPoint,
    pub value_sats: u64,
}

/// Build an abort-proof single-party `nLockTime` timeout refund transaction (`§3.2` step 2).
///
/// Spends ONE party's funding outpoint back to their `refund_address` via Type 0 `SimpleSend`,
/// setting `nLockTime = refund_locktime`, `nSequence = 0xFFFF_FFFE`, and pre-populating the
/// deterministic `P2SH-P2WSH` `script_sig` so `txid_bytes()` is invariant to witness attachment.
pub fn build_single_party_refund_tx(
    property_id: u32,
    collateral_willets: u64,
    funding: &DlcFundingScript,
    funding_utxo: &DlcFundingOutpoint,
    refund_address: &Address,
    refund_locktime: u32,
    fee_sats: u64,
) -> Result<Transaction, String> {
    if property_id == 0 {
        return Err("property_id must be non-zero".to_string());
    }
    validate_omni_amount(collateral_willets, "collateral_willets")?;
    validate_dlc_recipient(refund_address, funding, "refund_address")?;
    validate_btc_sats(funding_utxo.value_sats, "funding_utxo.value_sats")?;
    validate_btc_sats(fee_sats, "fee_sats")?;
    if refund_locktime == 0 {
        return Err("refund_locktime must be non-zero".to_string());
    }
    let min_ref = omni_dust_threshold(
        &refund_address.script_pubkey(),
        DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
    );
    let payout_sats = funding_utxo
        .value_sats
        .checked_sub(fee_sats)
        .ok_or("fee_sats exceeds funding_utxo value")?;
    if payout_sats < min_ref {
        return Err(format!(
            "refund output {} sats below Omni 3x dust threshold {}",
            payout_sats, min_ref
        ));
    }

    let payload = OmniPayload::SimpleSend {
        property_id,
        amount: collateral_willets,
    };
    let op_return = omni_class_c_script(&payload.encode(), true).map_err(|e| e.to_string())?;

    // Mandatory Omni Class C rule: recipient reference output sits at highest non-Exodus vout (vout 1).
    Ok(Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: funding_utxo.outpoint.clone(),
            script_sig: funding.script_sig(),
            sequence: LOCKTIME_ENABLED_SEQUENCE,
            witness: Vec::new(),
        }],
        outputs: vec![
            TxOut {
                value: 0,
                script_pubkey: op_return,
            },
            TxOut {
                value: payout_sats,
                script_pubkey: refund_address.script_pubkey(),
            },
        ],
        lock_time: refund_locktime,
    })
}

/// Build a winner-take-all Class C Type 0 `SimpleSend` CET spending both funded UTXOs at `F`.
///
/// Enforces the mandatory Omni Class C rule (`L2-CONDITIONAL-CONTRACTS.md` §3.2) and pre-populates
/// the deterministic `P2SH-P2WSH` `script_sig` so `txid_bytes()` is invariant to witness attachment.
pub fn build_winner_take_all_cet(
    property_id: u32,
    total_willets: u64,
    funding: &DlcFundingScript,
    fund_a: &DlcFundingOutpoint,
    fund_b: &DlcFundingOutpoint,
    winner_address: &Address,
    fee_sats: u64,
) -> Result<Transaction, String> {
    if property_id == 0 {
        return Err("property_id must be non-zero".to_string());
    }
    validate_omni_amount(total_willets, "total_willets")?;
    validate_dlc_recipient(winner_address, funding, "winner_address")?;
    validate_btc_sats(fund_a.value_sats, "fund_a.value_sats")?;
    validate_btc_sats(fund_b.value_sats, "fund_b.value_sats")?;
    validate_btc_sats(fee_sats, "fee_sats")?;
    if fund_a.outpoint == fund_b.outpoint {
        return Err("fund_a and fund_b must be distinct outpoints".to_string());
    }
    let total_in = fund_a
        .value_sats
        .checked_add(fund_b.value_sats)
        .ok_or("funding input sats overflow")?;
    validate_btc_sats(total_in, "combined funding sats")?;
    let payout_sats = total_in
        .checked_sub(fee_sats)
        .ok_or("fee_sats exceeds combined funding sats")?;
    let min_ref = omni_dust_threshold(
        &winner_address.script_pubkey(),
        DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
    );
    if payout_sats < min_ref {
        return Err(format!(
            "winner output {} sats below Omni 3x dust threshold {}",
            payout_sats, min_ref
        ));
    }

    let payload = OmniPayload::SimpleSend {
        property_id,
        amount: total_willets,
    };
    let op_return = omni_class_c_script(&payload.encode(), true).map_err(|e| e.to_string())?;
    let p2sh_p2wsh_ss = funding.script_sig();

    Ok(Transaction {
        version: 2,
        inputs: vec![
            TxIn {
                previous_output: fund_a.outpoint.clone(),
                script_sig: p2sh_p2wsh_ss.clone(),
                sequence: LOCKTIME_ENABLED_SEQUENCE,
                witness: Vec::new(),
            },
            TxIn {
                previous_output: fund_b.outpoint.clone(),
                script_sig: p2sh_p2wsh_ss,
                sequence: LOCKTIME_ENABLED_SEQUENCE,
                witness: Vec::new(),
            },
        ],
        outputs: vec![
            TxOut {
                value: 0,
                script_pubkey: op_return,
            },
            TxOut {
                value: payout_sats,
                script_pubkey: winner_address.script_pubkey(),
            },
        ],
        lock_time: 0,
    })
}

/// Build a two-leg chained `P2SH-P2WSH` Type 0 `SimpleSend` split-payout CET pair
/// (`L2-CONDITIONAL-CONTRACTS.md` §3.2 — 100% Omni mainnet `v0.12.0.1` valid, zero txid malleability).
///
/// - **Leg 1:** spends `[fund_a, fund_b]`, pays `payout_a` to `addr_a` at `vout 2` (highest non-Exodus!),
///   and sends BTC continuation back to `funding.address` at `vout 1` (strictly lower `vout`!).
/// - **Leg 2:** spends `(leg1.txid(), vout = 1)` (invariant to Leg 1's SegWit witness!),
///   and pays `payout_b` to `addr_b` at `vout 1` (highest non-Exodus!).
///
/// Returns `(leg1_tx, leg2_tx, leg1_continuation_sats)`.
#[allow(clippy::too_many_arguments)]
pub fn build_split_payout_cets(
    property_id: u32,
    payout_a: u64,
    payout_b: u64,
    funding: &DlcFundingScript,
    fund_a: &DlcFundingOutpoint,
    fund_b: &DlcFundingOutpoint,
    addr_a: &Address,
    addr_b: &Address,
    leg1_fee_sats: u64,
    leg2_fee_sats: u64,
) -> Result<(Transaction, Transaction, u64), String> {
    if property_id == 0 {
        return Err("split payout requires non-zero property_id".to_string());
    }
    validate_omni_amount(payout_a, "payout_a")?;
    validate_omni_amount(payout_b, "payout_b")?;
    let combined_payout = payout_a
        .checked_add(payout_b)
        .ok_or("payout_a + payout_b overflow")?;
    validate_omni_amount(combined_payout, "payout_a + payout_b")?;
    validate_dlc_recipient(addr_a, funding, "addr_a")?;
    validate_dlc_recipient(addr_b, funding, "addr_b")?;
    validate_btc_sats(fund_a.value_sats, "fund_a.value_sats")?;
    validate_btc_sats(fund_b.value_sats, "fund_b.value_sats")?;
    validate_btc_sats(leg1_fee_sats, "leg1_fee_sats")?;
    validate_btc_sats(leg2_fee_sats, "leg2_fee_sats")?;
    if fund_a.outpoint == fund_b.outpoint {
        return Err("fund_a and fund_b must be distinct outpoints".to_string());
    }
    let total_in = fund_a
        .value_sats
        .checked_add(fund_b.value_sats)
        .ok_or("funding input sats overflow")?;
    validate_btc_sats(total_in, "combined funding sats")?;
    let ref_a_sats = omni_dust_threshold(
        &addr_a.script_pubkey(),
        DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
    );
    let min_ref_b_sats = omni_dust_threshold(
        &addr_b.script_pubkey(),
        DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
    );
    let min_cont_sats = omni_dust_threshold(
        &funding.address.script_pubkey(),
        DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
    );

    let leg1_cont_sats = total_in
        .checked_sub(leg1_fee_sats)
        .and_then(|v| v.checked_sub(ref_a_sats))
        .ok_or("insufficient funding sats for leg 1 fee + recipient dust")?;
    if leg1_cont_sats < min_cont_sats {
        return Err("leg 1 continuation output below dust threshold".to_string());
    }
    let ref_b_sats = leg1_cont_sats
        .checked_sub(leg2_fee_sats)
        .ok_or("insufficient continuation sats for leg 2 fee")?;
    if ref_b_sats < min_ref_b_sats {
        return Err("leg 2 recipient output below Omni 3x dust threshold".to_string());
    }

    let op_ret_1 = omni_class_c_script(
        &OmniPayload::SimpleSend {
            property_id,
            amount: payout_a,
        }
        .encode(),
        true,
    )
    .map_err(|e| e.to_string())?;

    // Leg 1: vout 0 = OP_RETURN, vout 1 = continuation to F, vout 2 (HIGHEST!) = addr_a.
    // Populate static P2SH-P2WSH scriptSig now so `leg1.txid_bytes()` is 100% invariant
    // to witness signatures attached later during adaptor decryption!
    let p2sh_p2wsh_ss = funding.script_sig();
    let leg1 = Transaction {
        version: 2,
        inputs: vec![
            TxIn {
                previous_output: fund_a.outpoint.clone(),
                script_sig: p2sh_p2wsh_ss.clone(),
                sequence: LOCKTIME_ENABLED_SEQUENCE,
                witness: Vec::new(),
            },
            TxIn {
                previous_output: fund_b.outpoint.clone(),
                script_sig: p2sh_p2wsh_ss.clone(),
                sequence: LOCKTIME_ENABLED_SEQUENCE,
                witness: Vec::new(),
            },
        ],
        outputs: vec![
            TxOut {
                value: 0,
                script_pubkey: op_ret_1,
            },
            TxOut {
                value: leg1_cont_sats,
                script_pubkey: funding.address.script_pubkey(),
            },
            TxOut {
                value: ref_a_sats,
                script_pubkey: addr_a.script_pubkey(),
            },
        ],
        lock_time: 0,
    };

    let op_ret_2 = omni_class_c_script(
        &OmniPayload::SimpleSend {
            property_id,
            amount: payout_b,
        }
        .encode(),
        true,
    )
    .map_err(|e| e.to_string())?;

    // Leg 2 spends (leg1.txid(), vout = 1); P2SH-P2WSH keeps leg1.txid() invariant to witness sigs!
    let leg2 = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: OutPoint {
                txid: leg1.txid_bytes(),
                vout: 1,
            },
            script_sig: p2sh_p2wsh_ss,
            sequence: LOCKTIME_ENABLED_SEQUENCE,
            witness: Vec::new(),
        }],
        outputs: vec![
            TxOut {
                value: 0,
                script_pubkey: op_ret_2,
            },
            TxOut {
                value: ref_b_sats,
                script_pubkey: addr_b.script_pubkey(),
            },
        ],
        lock_time: 0,
    };

    Ok((leg1, leg2, leg1_cont_sats))
}

/// Produce a regular `SIGHASH_ALL` ECDSA DER signature for a `2-of-2` `P2SH-P2WSH` input
/// (used for `nLockTime` refunds and cooperative close).
pub fn sign_dlc_input_regular(
    tx: &Transaction,
    input_index: usize,
    amount_sats: u64,
    funding: &DlcFundingScript,
    sk: &SecretKey,
) -> Result<Vec<u8>, String> {
    let _ = funding.pubkey_slot(&sk.compressed_pubkey())?;
    let sighash = bip143_p2wsh_sighash(tx, input_index, &funding.witness_script, amount_sats)?;
    let der = sk.sign_ecdsa_der(&sighash);
    if !verify_ecdsa_der(&sk.compressed_pubkey(), &sighash, &der)? {
        return Err("internal self-verify failed for DLC input signature".to_string());
    }
    Ok(der)
}

/// Assemble two regular DER signatures (with their respective pubkeys) into `tx.inputs[input_index]`
/// in canonical BIP-67 order and verify the resulting `P2SH-P2WSH` witness.
pub fn finalize_dlc_input_regular(
    tx: &mut Transaction,
    input_index: usize,
    amount_sats: u64,
    funding: &DlcFundingScript,
    pk_a: &[u8; 33],
    der_a: &[u8],
    pk_b: &[u8; 33],
    der_b: &[u8],
) -> Result<(), String> {
    if input_index >= tx.inputs.len() {
        return Err(format!(
            "input_index {} out of bounds (tx has {} inputs)",
            input_index,
            tx.inputs.len()
        ));
    }
    let slot_a = funding.pubkey_slot(pk_a)?;
    let slot_b = funding.pubkey_slot(pk_b)?;
    if slot_a == slot_b {
        return Err(
            "finalize_dlc_input_regular requires signatures from both distinct participants"
                .to_string(),
        );
    }

    // Verify both signatures BEFORE mutating `tx` so a failing call never leaves `tx` corrupted.
    let sighash = bip143_p2wsh_sighash(tx, input_index, &funding.witness_script, amount_sats)?;
    if !verify_ecdsa_der(pk_a, &sighash, der_a)? {
        return Err("ECDSA verification failed for pk_a before finalizing input".to_string());
    }
    if !verify_ecdsa_der(pk_b, &sighash, der_b)? {
        return Err("ECDSA verification failed for pk_b before finalizing input".to_string());
    }

    let mut sigs: [Vec<u8>; 2] = [Vec::new(), Vec::new()];
    let mut sa = der_a.to_vec();
    sa.push(SIGHASH_ALL as u8);
    let mut sb = der_b.to_vec();
    sb.push(SIGHASH_ALL as u8);
    sigs[slot_a] = sa;
    sigs[slot_b] = sb;

    tx.inputs[input_index].script_sig = funding.script_sig();
    tx.inputs[input_index].witness = vec![
        Vec::new(),
        sigs[0].clone(),
        sigs[1].clone(),
        funding.witness_script.clone(),
    ];
    funding.verify_input(tx, input_index, amount_sats)
}

/// Produce an ECDSA adaptor pre-signature (with DLEQ proof) on a `P2SH-P2WSH` CET input,
/// encrypted under the anticipated outcome point `adaptor_point_s` (`S_i` or `S_quorum`).
pub fn sign_dlc_input_adaptor(
    tx: &Transaction,
    input_index: usize,
    amount_sats: u64,
    funding: &DlcFundingScript,
    sk: &SecretKey,
    adaptor_point_s: &[u8; 33],
) -> Result<EcdsaAdaptorSig, String> {
    let _ = funding.pubkey_slot(&sk.compressed_pubkey())?;
    let sighash = bip143_p2wsh_sighash(tx, input_index, &funding.witness_script, amount_sats)?;
    ecdsa_adaptor_sign(sk, &sighash, adaptor_point_s)
}

/// Verify a counterparty's ECDSA adaptor pre-signature on a `P2SH-P2WSH` CET input BEFORE funding.
pub fn verify_dlc_input_adaptor(
    tx: &Transaction,
    input_index: usize,
    amount_sats: u64,
    funding: &DlcFundingScript,
    peer_pubkey: &[u8; 33],
    adaptor_point_s: &[u8; 33],
    sig: &EcdsaAdaptorSig,
) -> Result<bool, String> {
    let _ = funding.pubkey_slot(peer_pubkey)?;
    let sighash = bip143_p2wsh_sighash(tx, input_index, &funding.witness_script, amount_sats)?;
    ecdsa_adaptor_verify(peer_pubkey, &sighash, adaptor_point_s, sig)
}

/// Unilaterally settle a `P2SH-P2WSH` CET input once the oracle (or `t`-of-`n` quorum)
/// reveals `oracle_scalar_s` (`s * G == adaptor_point_s`), decrypting the peer's adaptor signature,
/// adding our own signature, assembling the BIP-67 witness, and verifying the final spend!
#[allow(clippy::too_many_arguments)]
pub fn finalize_dlc_input_with_oracle_scalar(
    tx: &mut Transaction,
    input_index: usize,
    amount_sats: u64,
    funding: &DlcFundingScript,
    my_sk: &SecretKey,
    peer_pubkey: &[u8; 33],
    peer_adaptor_sig: &EcdsaAdaptorSig,
    adaptor_point_s: &[u8; 33],
    oracle_scalar_s: &[u8; 32],
) -> Result<(), String> {
    let my_pk = my_sk.compressed_pubkey();
    let sighash = bip143_p2wsh_sighash(tx, input_index, &funding.witness_script, amount_sats)?;
    let peer_der = ecdsa_adaptor_decrypt(
        peer_pubkey,
        &sighash,
        adaptor_point_s,
        peer_adaptor_sig,
        oracle_scalar_s,
    )?;
    let my_der = sign_dlc_input_regular(tx, input_index, amount_sats, funding, my_sk)?;
    finalize_dlc_input_regular(
        tx,
        input_index,
        amount_sats,
        funding,
        &my_pk,
        &my_der,
        peer_pubkey,
        &peer_der,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_tx::crypto::ecdsa_adaptor_extract;
    use mastercoin_wire::script::extract_tx_omni_class_c_payload;

    fn sk(seed: u8) -> SecretKey {
        let mut b = [0u8; 32];
        b[31] = seed;
        SecretKey::from_bytes(b, Network::Regtest).unwrap()
    }

    fn nonce_scalar(seed: u8) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[0] = 0x55;
        b[31] = seed;
        b
    }

    #[test]
    fn test_oracle_quorum_2of3_settlement_and_equivocation_key_extraction() {
        // 3 independent oracles (2-of-3 quorum)
        let o1_sk = sk(101);
        let o2_sk = sk(102);
        let o3_sk = sk(103);
        let r1 = nonce_scalar(1);
        let r2 = nonce_scalar(2);
        let r3 = nonce_scalar(3);

        let outcomes = vec!["YES".to_string(), "NO".to_string()];
        let ann1 = OracleAnnouncement {
            oracle_pubkey: o1_sk.compressed_pubkey(),
            nonce_pubkey: secp_point_from_scalar(&r1).unwrap(),
            event_id: "BTCUSD-2026-12-31T00:00Z".to_string(),
            outcomes: outcomes.clone(),
            maturity_height: 900_000,
        };
        let ann2 = OracleAnnouncement {
            oracle_pubkey: o2_sk.compressed_pubkey(),
            nonce_pubkey: secp_point_from_scalar(&r2).unwrap(),
            event_id: "BTCUSD-2026-12-31T00:00Z".to_string(),
            outcomes: outcomes.clone(),
            maturity_height: 900_000,
        };
        let ann3 = OracleAnnouncement {
            oracle_pubkey: o3_sk.compressed_pubkey(),
            nonce_pubkey: secp_point_from_scalar(&r3).unwrap(),
            event_id: "BTCUSD-2026-12-31T00:00Z".to_string(),
            outcomes,
            maturity_height: 900_000,
        };

        let quorum_1 = OracleQuorum::new(1, vec![ann1.clone()]).unwrap();
        assert!(quorum_1.has_single_oracle_warning());

        let quorum = OracleQuorum::new(2, vec![ann1.clone(), ann2.clone(), ann3.clone()]).unwrap();
        assert!(!quorum.has_single_oracle_warning());

        // Pre-compute anticipated point for subset {0, 2} & outcome "YES" before attestation!
        let s_subset_yes = quorum.subset_anticipated_point(&[0, 2], "YES").unwrap();

        // Oracles 1 & 3 attest "YES" (Oracle 2 is offline!)
        let att1_yes = OracleAttestation::sign(&ann1, &r1, &o1_sk, "YES").unwrap();
        let att3_yes = OracleAttestation::sign(&ann3, &r3, &o3_sk, "YES").unwrap();
        let (indices, outcome, combined_s) = quorum
            .combine_attestations(&[att3_yes.clone(), att1_yes.clone()])
            .unwrap();
        assert_eq!(indices, vec![0, 2]);
        assert_eq!(outcome, "YES");
        assert_eq!(secp_point_from_scalar(&combined_s).unwrap(), s_subset_yes);

        // Equivocation defense (§5.2): If Oracle 1 dishonestly also signs "NO" with the same r1,
        // anyone instantly recovers Oracle 1's exact secret key!
        let att1_no = OracleAttestation::sign(&ann1, &r1, &o1_sk, "NO").unwrap();
        let extracted_sk = extract_equivocated_oracle_key(&ann1, &att1_yes, &att1_no).unwrap();
        assert_eq!(
            secp_point_from_scalar(&extracted_sk).unwrap(),
            o1_sk.compressed_pubkey()
        );
        // Same-outcome pair is NOT equivocation
        assert!(extract_equivocated_oracle_key(&ann1, &att1_yes, &att1_yes).is_err());
    }

    #[test]
    fn test_mode_a1_p2sh_p2wsh_dlc_refund_winner_cet_and_chained_split_settlement() {
        let alice_sk = sk(11);
        let bob_sk = sk(22);
        let alice_pk = alice_sk.compressed_pubkey();
        let bob_pk = bob_sk.compressed_pubkey();
        let alice_addr = Address::p2pkh_from_pubkey(&alice_pk, Network::Regtest);
        let bob_addr = Address::p2pkh_from_pubkey(&bob_pk, Network::Regtest);

        let funding = DlcFundingScript::new(alice_pk, bob_pk, Network::Regtest).unwrap();
        assert_eq!(funding.witness_script.len(), 71);
        assert_eq!(funding.p2sh_redeem_script.len(), 34);
        assert_eq!(funding.script_sig().len(), 35);
        // Mainnet P2SH check (3... address)
        let mainnet_funding = DlcFundingScript::new(alice_pk, bob_pk, Network::Mainnet).unwrap();
        assert!(mainnet_funding.address.encode().starts_with('3'));

        let fund_a = DlcFundingOutpoint {
            outpoint: OutPoint {
                txid: [0xaa; 32],
                vout: 1,
            },
            value_sats: 10_000,
        };
        let fund_b = DlcFundingOutpoint {
            outpoint: OutPoint {
                txid: [0xbb; 32],
                vout: 1,
            },
            value_sats: 10_000,
        };

        // 1. Abort-proof per-party nLockTime timeout refund (Alice recovers if Bob aborts funding)
        let mut refund_a = build_single_party_refund_tx(
            31,
            500_0000_0000,
            &funding,
            &fund_a,
            &alice_addr,
            900_144,
            1_000,
        )
        .unwrap();
        let refund_txid_before = refund_a.txid_bytes();
        assert_eq!(refund_a.lock_time, 900_144);
        assert_eq!(refund_a.inputs[0].sequence, LOCKTIME_ENABLED_SEQUENCE);
        let ra_alice = sign_dlc_input_regular(&refund_a, 0, fund_a.value_sats, &funding, &alice_sk).unwrap();
        let ra_bob = sign_dlc_input_regular(&refund_a, 0, fund_a.value_sats, &funding, &bob_sk).unwrap();
        finalize_dlc_input_regular(
            &mut refund_a,
            0,
            fund_a.value_sats,
            &funding,
            &alice_pk,
            &ra_alice,
            &bob_pk,
            &ra_bob,
        )
        .unwrap();
        // P2SH-P2WSH script_sig pre-populated -> refund txid invariant before/after signing!
        assert_eq!(refund_a.txid_bytes(), refund_txid_before);

        // 2. Oracle setup (2-of-3 quorum -> subset {0, 1} attests "SPLIT")
        let o1_sk = sk(201);
        let o2_sk = sk(202);
        let r1 = nonce_scalar(11);
        let r2 = nonce_scalar(12);
        let ann1 = OracleAnnouncement {
            oracle_pubkey: o1_sk.compressed_pubkey(),
            nonce_pubkey: secp_point_from_scalar(&r1).unwrap(),
            event_id: "HEDGE-2026-Q4".to_string(),
            outcomes: vec!["ALICE_WINS".into(), "SPLIT".into()],
            maturity_height: 900_000,
        };
        let ann2 = OracleAnnouncement {
            oracle_pubkey: o2_sk.compressed_pubkey(),
            nonce_pubkey: secp_point_from_scalar(&r2).unwrap(),
            event_id: "HEDGE-2026-Q4".to_string(),
            outcomes: vec!["ALICE_WINS".into(), "SPLIT".into()],
            maturity_height: 900_000,
        };
        let quorum = OracleQuorum::new(2, vec![ann1.clone(), ann2.clone()]).unwrap();
        let s_alice_wins = quorum.subset_anticipated_point(&[0, 1], "ALICE_WINS").unwrap();
        let s_split = quorum.subset_anticipated_point(&[0, 1], "SPLIT").unwrap();

        // 3. Winner-take-all CET (unilateral settlement + adaptor secret extraction check)
        let cet_win = build_winner_take_all_cet(
            31,
            1_000_0000_0000,
            &funding,
            &fund_a,
            &fund_b,
            &alice_addr,
            1_500,
        )
        .unwrap();
        let bob_adp_in0 =
            sign_dlc_input_adaptor(&cet_win, 0, fund_a.value_sats, &funding, &bob_sk, &s_alice_wins)
                .unwrap();
        let bob_adp_in1 =
            sign_dlc_input_adaptor(&cet_win, 1, fund_b.value_sats, &funding, &bob_sk, &s_alice_wins)
                .unwrap();
        assert!(verify_dlc_input_adaptor(
            &cet_win,
            0,
            fund_a.value_sats,
            &funding,
            &bob_pk,
            &s_alice_wins,
            &bob_adp_in0
        )
        .unwrap());
        // Wrong outcome point MUST fail adaptor verification!
        assert!(!verify_dlc_input_adaptor(
            &cet_win,
            0,
            fund_a.value_sats,
            &funding,
            &bob_pk,
            &s_split,
            &bob_adp_in0
        )
        .unwrap());

        // 4. Chained split-payout CET pair (Leg 1 -> Leg 2) with ZERO P2SH-P2WSH txid malleability!
        let (mut leg1, mut leg2, cont_sats) = build_split_payout_cets(
            31,
            600_0000_0000,
            400_0000_0000,
            &funding,
            &fund_a,
            &fund_b,
            &alice_addr,
            &bob_addr,
            1_500,
            1_000,
        )
        .unwrap();
        let leg1_txid_before = leg1.txid_bytes();
        // Verify mandatory Class C highest-vout reference output rule on both legs
        assert_eq!(leg1.outputs[1].script_pubkey, funding.address.script_pubkey());
        assert_eq!(leg1.outputs[2].script_pubkey, alice_addr.script_pubkey());
        assert_eq!(leg2.outputs[1].script_pubkey, bob_addr.script_pubkey());

        // Bob sends Alice adaptor pre-signatures for BOTH Leg 1 inputs AND Leg 2 input before funding
        let bob_l1_0 = sign_dlc_input_adaptor(&leg1, 0, fund_a.value_sats, &funding, &bob_sk, &s_split).unwrap();
        let bob_l1_1 = sign_dlc_input_adaptor(&leg1, 1, fund_b.value_sats, &funding, &bob_sk, &s_split).unwrap();
        let bob_l2_0 = sign_dlc_input_adaptor(&leg2, 0, cont_sats, &funding, &bob_sk, &s_split).unwrap();
        assert!(verify_dlc_input_adaptor(&leg1, 0, fund_a.value_sats, &funding, &bob_pk, &s_split, &bob_l1_0).unwrap());
        assert!(verify_dlc_input_adaptor(&leg1, 1, fund_b.value_sats, &funding, &bob_pk, &s_split, &bob_l1_1).unwrap());
        assert!(verify_dlc_input_adaptor(&leg2, 0, cont_sats, &funding, &bob_pk, &s_split, &bob_l2_0).unwrap());

        // Oracles attest "SPLIT" -> Alice unilaterally decrypts & settles BOTH Leg 1 and Leg 2!
        let att1 = OracleAttestation::sign(&ann1, &r1, &o1_sk, "SPLIT").unwrap();
        let att2 = OracleAttestation::sign(&ann2, &r2, &o2_sk, "SPLIT").unwrap();
        let (_, out_lbl, s_split_scalar) = quorum.combine_attestations(&[att1, att2]).unwrap();
        assert_eq!(out_lbl, "SPLIT");

        finalize_dlc_input_with_oracle_scalar(
            &mut leg1,
            0,
            fund_a.value_sats,
            &funding,
            &alice_sk,
            &bob_pk,
            &bob_l1_0,
            &s_split,
            &s_split_scalar,
        )
        .unwrap();
        finalize_dlc_input_with_oracle_scalar(
            &mut leg1,
            1,
            fund_b.value_sats,
            &funding,
            &alice_sk,
            &bob_pk,
            &bob_l1_1,
            &s_split,
            &s_split_scalar,
        )
        .unwrap();

        // CRITICAL INVARIANT: P2SH-P2WSH witness decryption does NOT change leg1's txid,
        // so pre-signed leg2's outpoint still matches leg1.txid_bytes() bit-for-bit!
        assert_eq!(leg1.txid_bytes(), leg1_txid_before);
        assert_eq!(leg2.inputs[0].previous_output.txid, leg1.txid_bytes());

        finalize_dlc_input_with_oracle_scalar(
            &mut leg2,
            0,
            cont_sats,
            &funding,
            &alice_sk,
            &bob_pk,
            &bob_l2_0,
            &s_split,
            &s_split_scalar,
        )
        .unwrap();

        // Verify Class C payloads on both settled legs
        let (_, p1_raw) = extract_tx_omni_class_c_payload(&leg1).unwrap();
        assert_eq!(
            OmniPayload::decode(&p1_raw).unwrap(),
            OmniPayload::SimpleSend {
                property_id: 31,
                amount: 600_0000_0000,
            }
        );
        let (_, p2_raw) = extract_tx_omni_class_c_payload(&leg2).unwrap();
        assert_eq!(
            OmniPayload::decode(&p2_raw).unwrap(),
            OmniPayload::SimpleSend {
                property_id: 31,
                amount: 400_0000_0000,
            }
        );

        // Verify adaptor secret extraction from published final witness signature!
        let bob_slot = funding.pubkey_slot(&bob_pk).unwrap();
        let bob_final_sig_wt = &leg1.inputs[0].witness[bob_slot + 1];
        let bob_final_der = &bob_final_sig_wt[..bob_final_sig_wt.len() - 1];
        let extracted_s = ecdsa_adaptor_extract(&bob_l1_0, bob_final_der, &s_split).unwrap();
        assert_eq!(extracted_s, s_split_scalar);

        // Suppress unused warning on cet_win/bob_adp_in1 by verifying it too
        assert!(verify_dlc_input_adaptor(
            &cet_win,
            1,
            fund_b.value_sats,
            &funding,
            &bob_pk,
            &s_alice_wins,
            &bob_adp_in1
        )
        .unwrap());
    }

    #[test]
    fn test_dlc_qa_safety_guards_exodus_segwit_bounds_and_atomic_finalize() {
        let alice_sk = sk(31);
        let bob_sk = sk(32);
        let alice_pk = alice_sk.compressed_pubkey();
        let bob_pk = bob_sk.compressed_pubkey();

        let funding_main = DlcFundingScript::new(alice_pk, bob_pk, Network::Mainnet).unwrap();
        let funding_reg = DlcFundingScript::new(alice_pk, bob_pk, Network::Regtest).unwrap();

        let exodus_main = Address::parse("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P").unwrap();
        let exodus_reg = Address::parse("mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv").unwrap();
        let native_sw_main = Address::p2wpkh_from_pubkey(&alice_pk, Network::Mainnet);
        let p2pkh_main = Address::p2pkh_from_pubkey(&alice_pk, Network::Mainnet);
        let p2pkh_reg = Address::p2pkh_from_pubkey(&alice_pk, Network::Regtest);

        let fund_a = DlcFundingOutpoint {
            outpoint: OutPoint { txid: [0x11; 32], vout: 0 },
            value_sats: 10_000,
        };
        let fund_b = DlcFundingOutpoint {
            outpoint: OutPoint { txid: [0x22; 32], vout: 0 },
            value_sats: 10_000,
        };

        // Valid Address::parse-decoded Regtest Base58 address (parsed as Network::Testnet) MUST succeed!
        let parsed_reg_base58 = Address::parse(&p2pkh_reg.encode()).unwrap();
        assert_eq!(parsed_reg_base58.network, Network::Testnet);
        assert!(build_single_party_refund_tx(31, 100, &funding_reg, &fund_a, &parsed_reg_base58, 900_000, 1000).is_ok());

        // Reject Exodus addresses (mainnet & regtest) with explicit Exodus reason (not network error)
        let e1 = build_single_party_refund_tx(31, 100, &funding_main, &fund_a, &exodus_main, 900_000, 1000).unwrap_err();
        assert!(e1.contains("Exodus"), "got: {e1}");
        let e2 = build_single_party_refund_tx(31, 100, &funding_reg, &fund_a, &exodus_reg, 900_000, 1000).unwrap_err();
        assert!(e2.contains("Exodus"), "got: {e2}");

        // Reject Mainnet native-SegWit recipient (Omni v0.12.0.1 ignores witness outputs on mainnet!)
        assert!(build_winner_take_all_cet(31, 100, &funding_main, &fund_a, &fund_b, &native_sw_main, 1000).is_err());

        // Reject cross-network recipient and self-send to funding.address (including parsed Base58 Regtest!)
        assert!(build_winner_take_all_cet(31, 100, &funding_main, &fund_a, &fund_b, &p2pkh_reg, 1000).is_err());
        let parsed_funding_reg = Address::parse(&funding_reg.address.encode()).unwrap();
        let e_self = build_winner_take_all_cet(31, 100, &funding_reg, &fund_a, &fund_b, &parsed_funding_reg, 1000).unwrap_err();
        assert!(e_self.contains("self-send") || e_self.contains("funding address"), "got: {e_self}");

        // Reject > i64::MAX Omni token amounts and > MAX_MONEY_SATS BTC inputs
        let over_omni = (i64::MAX as u64) + 1;
        assert!(build_single_party_refund_tx(31, over_omni, &funding_main, &fund_a, &p2pkh_main, 900_000, 1000).is_err());
        assert!(build_split_payout_cets(31, i64::MAX as u64, 1, &funding_main, &fund_a, &fund_b, &p2pkh_main, &p2pkh_main, 1000, 1000).is_err());

        let over_btc = DlcFundingOutpoint {
            outpoint: OutPoint { txid: [0x33; 32], vout: 0 },
            value_sats: MAX_MONEY_SATS + 1,
        };
        assert!(build_single_party_refund_tx(31, 100, &funding_main, &over_btc, &p2pkh_main, 900_000, 1000).is_err());

        // Out-of-bounds input_index returns Err (no panic), and invalid sig leaves tx untouched
        let mut tx = build_single_party_refund_tx(31, 100, &funding_reg, &fund_a, &p2pkh_reg, 900_000, 1000).unwrap();
        let tx_before = tx.clone();
        assert!(finalize_dlc_input_regular(&mut tx, 9, 10_000, &funding_reg, &alice_pk, &[0u8; 70], &bob_pk, &[0u8; 70]).is_err());
        assert!(finalize_dlc_input_regular(&mut tx, 0, 10_000, &funding_reg, &alice_pk, &[0u8; 70], &bob_pk, &[0u8; 70]).is_err());
        assert_eq!(tx, tx_before);

        // Manually constructed threshold == 0 OracleQuorum returns Err (no panic on empty slice)
        let bad_quorum = OracleQuorum {
            threshold: 0,
            announcements: Vec::new(),
        };
        assert!(bad_quorum.combine_attestations(&[]).is_err());
    }

    #[test]
    fn json_and_adaptor_sig_codecs_roundtrip_and_reject_malformed() {
        let oracle_sk = sk(41);
        let r_sk = nonce_scalar(42);
        let ann = OracleAnnouncement {
            oracle_pubkey: oracle_sk.compressed_pubkey(),
            nonce_pubkey: secp_point_from_scalar(&r_sk).unwrap(),
            event_id: "BTC/USD \"2026\"\nclose".to_string(),
            outcomes: vec!["UP".to_string(), "DOWN".to_string()],
            maturity_height: 912_345,
        };
        let ann_json = ann.to_json().unwrap();
        assert_eq!(OracleAnnouncement::from_json(&ann_json).unwrap(), ann);

        // Unknown field rejected
        let bad_ann = ann_json.replace("}", ",\"extra\":1}");
        assert!(OracleAnnouncement::from_json(&bad_ann).is_err());

        // Valid `anticipated_points` roundtrips; forged, duplicate, or wrong-type rejected (H2)
        let up_pt = hex::encode(&ann.anticipated_outcome_point("UP").unwrap());
        let dn_pt = hex::encode(&ann.anticipated_outcome_point("DOWN").unwrap());
        let with_pts = ann_json.replace(
            "}",
            &format!(",\"anticipated_points\":{{\"UP\":\"{}\",\"DOWN\":\"{}\"}}}}", up_pt, dn_pt),
        );
        assert_eq!(OracleAnnouncement::from_json(&with_pts).unwrap(), ann);
        // Forged point (swapped UP/DOWN) MUST be rejected!
        let forged_pts = ann_json.replace(
            "}",
            &format!(",\"anticipated_points\":{{\"UP\":\"{}\",\"DOWN\":\"{}\"}}}}", dn_pt, dn_pt),
        );
        assert!(OracleAnnouncement::from_json(&forged_pts).is_err());
        // Duplicate or non-object anticipated_points MUST be rejected
        let null_pts = ann_json.replace("}", ",\"anticipated_points\":null}");
        assert!(OracleAnnouncement::from_json(&null_pts).is_err());
        // Oversized JSON rejected (M4)
        let huge = " ".repeat(MAX_DLC_JSON_BYTES + 1);
        assert!(OracleAnnouncement::from_json(&huge).is_err());
        assert!(OracleAttestation::from_json(&huge).is_err());
        // 0x-prefixed hex rejected (L1)
        let ox_ann = ann_json.replace(&hex::encode(&ann.oracle_pubkey), &format!("0x{}", hex::encode(&ann.oracle_pubkey)));
        assert!(OracleAnnouncement::from_json(&ox_ann).is_err());

        let att = OracleAttestation::sign(&ann, &r_sk, &oracle_sk, "UP").unwrap();
        let att_json = att.to_json();
        assert_eq!(OracleAttestation::from_json(&att_json).unwrap(), att);
        assert!(OracleAttestation::from_json(&att_json.replace("}", ",\"bogus\":true}")).is_err());
        // Zero and >= n scalars rejected in OracleAttestation::from_json (M1)
        let zero_att = att_json.replace(&hex::encode(&att.scalar_s), &"00".repeat(32));
        assert!(OracleAttestation::from_json(&zero_att).is_err());
        let ge_n_att = att_json.replace(&hex::encode(&att.scalar_s), &hex::encode(&SECP256K1_N_BE));
        assert!(OracleAttestation::from_json(&ge_n_att).is_err());

        // Adaptor sig 162-byte encode/decode roundtrip + length/curve/scalar rejection (M1)
        let alice_sk = sk(51);
        let msg = [0xab; 32];
        let pt = ann.anticipated_outcome_point("UP").unwrap();
        let sig = ecdsa_adaptor_sign(&alice_sk, &msg, &pt).unwrap();
        let enc = encode_adaptor_sig(&sig);
        assert_eq!(decode_adaptor_sig(&enc).unwrap(), sig);
        assert!(decode_adaptor_sig(&enc[..161]).is_err());
        let mut bad_enc = enc;
        bad_enc[0] = 0x05; // invalid compressed prefix
        assert!(decode_adaptor_sig(&bad_enc).is_err());
        let mut zero_shat = enc;
        zero_shat[66..98].fill(0);
        assert!(decode_adaptor_sig(&zero_shat).is_err());
        let mut n_dleq_c = enc;
        n_dleq_c[98..130].copy_from_slice(&SECP256K1_N_BE);
        assert!(decode_adaptor_sig(&n_dleq_c).is_err());
        let mut zero_dleq_z = enc;
        zero_dleq_z[130..162].fill(0);
        assert!(decode_adaptor_sig(&zero_dleq_z).is_err());
    }
}
