//! Hardened `HMAC-SHA256` one-time sponsor change-key ratchet & Tier-1 quantum-hygiene helpers.
//!
//! Why hardened `HMAC-SHA256` instead of unhardened additive key tweaking (`d_i = d + H(P || i)`):
//! - Under an unhardened additive tweak, solving a single spent input's discrete logarithm
//!   `d_1 = log_G(P_1)` immediately reveals `d = d_1 - H(P || 1)` and compromises **every future**
//!   unspent change output `P_2, P_3, ...` before they are ever spent.
//! - Under a hardened `HMAC-SHA256` ratchet (`master_seed = HMAC-SHA256(SEED_DOMAIN, root_sk)`,
//!   `sk_step = HMAC-SHA256(master_seed, KEY_DOMAIN || step_u64_be || ctr_u32_be)`), successive
//!   one-time sponsor keys have **zero algebraic linkage**. Even if an adversary solves
//!   `sk_1 = log_G(P_1)` offline after `step 1` is spent, recovering `master_seed` or `sk_2`
//!   requires inverting 256-bit `HMAC-SHA256` (128-bit Grover post-quantum security), while
//!   `P_2` remains hidden behind `HASH160` (`P2PKH`, `P2SH-P2WPKH`, or `P2WPKH`) at rest.
//! - Operators who keep their `MSC` (#1) bond on the unspent `step 0` root address and fund
//!   their initial BTC fee UTXO at `step 1` (`mastercoin-sponsor derive-ratchet --start-step 1`)
//!   never reveal the root public key on-chain at all.

use std::collections::BTreeSet;
use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};

use mastercoin_tx::crypto::expand_sec1_pubkey_derivations;
use mastercoin_tx::quantum_hygiene::{classify_address_quantum_posture, ScriptQuantumPosture};
use mastercoin_tx::{SecretKey, SpendingKind};
use mastercoin_wire::base58;
use mastercoin_wire::hash::{hash160, hmac_sha256};
use mastercoin_wire::script::{
    p2pkh_script_pubkey, p2sh_p2wpkh_redeem_script, p2sh_script_pubkey, p2tr_script_pubkey,
    p2wpkh_script_pubkey,
};
use mastercoin_wire::{Address, AddressKind, Network};

/// Domain separator deriving the 32-byte hardened ratchet master seed from the root sponsor scalar.
pub const SPONSOR_RATCHET_SEED_DOMAIN: &[u8] = b"Mastercoin:Sponsor:HardenedRatchetSeed:v1";

/// Domain separator deriving per-step one-time `secp256k1` change scalars from the ratchet master seed.
pub const SPONSOR_RATCHET_KEY_DOMAIN: &[u8] = b"Mastercoin:Sponsor:HardenedChangeKey:v1";

/// Domain separator deriving a dedicated off-chain `SponsorCancellationReceipt` signing key from
/// the hardened ratchet master seed so HTTP 422 policy-cancellation responses under `StrictAtRest`
/// never reveal the `step 0` root bond identity public key (`root_pk`).
pub const SPONSOR_RATCHET_RECEIPT_DOMAIN: &[u8] =
    b"Mastercoin:Sponsor:HardenedCancelReceiptKey:v1";

/// Maximum batch size permitted in a single `derive-ratchet` CLI invocation.
pub const MAX_DERIVE_RATCHET_COUNT: u32 = 1_024;

/// Overwrite `buf` with zeros using volatile writes + `SeqCst` compiler fence.
pub(crate) fn zeroize_slice(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, uniquely borrowed mutable reference.
        unsafe { ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

fn derive_hardened_master_seed(root_sponsor_key: &SecretKey) -> Result<[u8; 32], String> {
    let mut wif = root_sponsor_key.to_wif();
    let decode_res = base58::decode_check(&wif);
    // SAFETY: zeroizing ASCII Base58 characters to 0x00 leaves valid UTF-8 before `wif` drops.
    unsafe {
        zeroize_slice(wif.as_bytes_mut());
    }
    let mut raw = decode_res.map_err(|_| "failed to decode root sponsor key".to_string())?;
    if raw.len() != 33 && raw.len() != 34 {
        zeroize_slice(&mut raw);
        return Err("unexpected decoded WIF payload length".to_string());
    }
    let master_seed = hmac_sha256(SPONSOR_RATCHET_SEED_DOMAIN, &raw[1..33]);
    zeroize_slice(&mut raw);
    Ok(master_seed)
}

/// Deterministically derive the hardened off-chain [`SponsorCancellationReceipt`](crate::SponsorCancellationReceipt)
/// signing [`SecretKey`] under `StrictAtRest`.
///
/// Even if an attacker harvests HTTP 422 cancellation receipts and solves `log_G(receipt_pk)`,
/// the one-way `HMAC-SHA256` barrier reveals **zero** information about `master_seed`, the
/// unspent `step 0` `root_bond_address` (`root_sk`), or any ratcheted BTC UTXO key (`step >= 1`).
pub fn derive_sponsor_receipt_key(
    root_sponsor_key: &SecretKey,
    network: Network,
) -> Result<SecretKey, String> {
    let mut master_seed = derive_hardened_master_seed(root_sponsor_key)?;
    let root_pk = root_sponsor_key.compressed_pubkey();
    let domain_len = SPONSOR_RATCHET_RECEIPT_DOMAIN.len();
    let mut msg = [0u8; SPONSOR_RATCHET_RECEIPT_DOMAIN.len() + 4];
    msg[..domain_len].copy_from_slice(SPONSOR_RATCHET_RECEIPT_DOMAIN);

    for ctr in 0u32..256 {
        msg[domain_len..domain_len + 4].copy_from_slice(&ctr.to_be_bytes());
        let mut candidate = hmac_sha256(&master_seed, &msg);
        let sk_res = SecretKey::from_bytes(candidate, network);
        zeroize_slice(&mut candidate);
        if let Ok(sk) = sk_res {
            if sk.compressed_pubkey() != root_pk {
                zeroize_slice(&mut msg);
                zeroize_slice(&mut master_seed);
                return Ok(sk);
            }
        }
    }

    zeroize_slice(&mut msg);
    zeroize_slice(&mut master_seed);
    Err("failed to derive valid secp256k1 receipt signing key within 256 HMAC-SHA256 attempts"
        .to_string())
}

/// Deterministically derive the hardened one-time sponsor change [`SecretKey`] for `step >= 1`.
///
/// `step == 0` is reserved for the unratcheted root `sponsor_key` and is rejected here.
pub fn derive_sponsor_ratchet_key(
    root_sponsor_key: &SecretKey,
    network: Network,
    step: u64,
) -> Result<SecretKey, String> {
    if step == 0 {
        return Err(
            "ratchet step must be >= 1 (step 0 denotes the unratcheted root sponsor key)"
                .to_string(),
        );
    }
    let mut master_seed = derive_hardened_master_seed(root_sponsor_key)?;
    let root_pk = root_sponsor_key.compressed_pubkey();
    let domain_len = SPONSOR_RATCHET_KEY_DOMAIN.len();
    let mut msg = [0u8; SPONSOR_RATCHET_KEY_DOMAIN.len() + 12];
    msg[..domain_len].copy_from_slice(SPONSOR_RATCHET_KEY_DOMAIN);
    msg[domain_len..domain_len + 8].copy_from_slice(&step.to_be_bytes());

    for ctr in 0u32..256 {
        msg[domain_len + 8..domain_len + 12].copy_from_slice(&ctr.to_be_bytes());
        let mut candidate = hmac_sha256(&master_seed, &msg);
        let sk_res = SecretKey::from_bytes(candidate, network);
        zeroize_slice(&mut candidate);
        if let Ok(sk) = sk_res {
            if sk.compressed_pubkey() != root_pk {
                zeroize_slice(&mut msg);
                zeroize_slice(&mut master_seed);
                return Ok(sk);
            }
        }
    }

    zeroize_slice(&mut msg);
    zeroize_slice(&mut master_seed);
    Err("failed to derive valid secp256k1 ratchet key within 256 HMAC-SHA256 attempts".to_string())
}

/// Deterministically derive the hashed-at-rest (`P2PKH`, `P2SH-P2WPKH`, or `P2WPKH`) sponsor
/// change [`Address`] for `step >= 1`, rejecting raw-key-at-rest `SpendingKind::P2tr`.
pub fn derive_sponsor_ratchet_address(
    root_sponsor_key: &SecretKey,
    network: Network,
    kind: SpendingKind,
    step: u64,
) -> Result<Address, String> {
    if kind == SpendingKind::P2tr {
        return Err(
            "quantum-safe-hygiene: sponsor change ratchet forbids P2TR (Taproot exposes raw secp256k1 key on-chain at rest)"
                .to_string(),
        );
    }
    let sk = derive_sponsor_ratchet_key(root_sponsor_key, network, step)?;
    let pubkey = sk.compressed_pubkey();
    match kind {
        SpendingKind::P2pkh => Ok(Address::p2pkh_from_pubkey(&pubkey, network)),
        SpendingKind::P2shP2wpkh => Ok(Address::p2sh_p2wpkh_from_pubkey(&pubkey, network)),
        SpendingKind::P2wpkh => Ok(Address::p2wpkh_from_pubkey(&pubkey, network)),
        SpendingKind::P2tr => Err(
            "quantum-safe-hygiene: sponsor change ratchet forbids P2TR".to_string(),
        ),
    }
}

/// Collect all single-key `scriptPubKey` encodings derivable from a known `SecretKey`
/// (`P2PKH` compressed & uncompressed, `P2WPKH`, `P2SH-P2WPKH`, `P2TR`, and bare `P2PK`).
pub(crate) fn all_spks_for_secret_key(sk: &SecretKey) -> BTreeSet<Vec<u8>> {
    let mut set = BTreeSet::new();
    if let Ok((pk33, pk65, taproot_xonly)) =
        expand_sec1_pubkey_derivations(&sk.sec1_pubkey_bytes())
    {
        let pkh_comp = hash160(&pk33);
        let pkh_uncomp = hash160(&pk65);
        let redeem = p2sh_p2wpkh_redeem_script(&pkh_comp);
        set.insert(p2pkh_script_pubkey(&pkh_comp));
        set.insert(p2pkh_script_pubkey(&pkh_uncomp));
        set.insert(p2wpkh_script_pubkey(&pkh_comp));
        set.insert(p2sh_script_pubkey(&hash160(&redeem)));
        let mut bare_comp = Vec::with_capacity(35);
        bare_comp.push(33);
        bare_comp.extend_from_slice(&pk33);
        bare_comp.push(0xac);
        set.insert(bare_comp);
        let mut bare_uncomp = Vec::with_capacity(67);
        bare_uncomp.push(65);
        bare_uncomp.extend_from_slice(&pk65);
        bare_uncomp.push(0xac);
        set.insert(bare_uncomp);
        if let Some(xonly) = taproot_xonly {
            set.insert(p2tr_script_pubkey(&xonly));
        }
    }
    set
}

/// Collect all `scriptPubKey` encodings statically determinable from an unsigned `sender_addr`
/// during Phase 1 (`prepare`): exact `scriptPubKey`, plus cross-format `P2PKH <-> P2WPKH <-> P2SH-P2WPKH`
/// encodings whenever `sender_addr` exposes a 20-byte `HASH160(pubkey)` (`P2PKH` or `P2WPKH`).
pub(crate) fn statically_known_sender_spks(sender_addr: &Address) -> BTreeSet<Vec<u8>> {
    let mut set = BTreeSet::new();
    set.insert(sender_addr.script_pubkey());
    if let AddressKind::P2pkh(pkh) | AddressKind::P2wpkh(pkh) = sender_addr.kind {
        let redeem = p2sh_p2wpkh_redeem_script(&pkh);
        set.insert(p2pkh_script_pubkey(&pkh));
        set.insert(p2wpkh_script_pubkey(&pkh));
        set.insert(p2sh_script_pubkey(&hash160(&redeem)));
    }
    set
}

/// Validate Phase-1 (`prepare` / `prepare_batch`) sender and recipient addresses under
/// `QuantumHygienePolicy::StrictAtRest`.
pub(crate) fn validate_prepare_quantum_hygiene(
    sender_addr: &Address,
    sender_kind: SpendingKind,
    recipients: &[&Address],
) -> Result<(), String> {
    if sender_kind == SpendingKind::P2tr
        || classify_address_quantum_posture(sender_addr) == ScriptQuantumPosture::ExposedKeyAtRest
    {
        return Err(
            "quantum-safe-hygiene: sender input uses P2TR (Taproot exposes raw secp256k1 key on-chain at rest)"
                .to_string(),
        );
    }
    let sender_spks = statically_known_sender_spks(sender_addr);
    for (idx, rcpt) in recipients.iter().enumerate() {
        if classify_address_quantum_posture(rcpt) == ScriptQuantumPosture::ExposedKeyAtRest {
            return Err(format!(
                "quantum-safe-hygiene: recipient[{}] uses P2TR (exposes raw secp256k1 key on-chain at rest)",
                idx
            ));
        }
        if sender_spks.contains(&rcpt.script_pubkey()) {
            return Err(format!(
                "quantum-safe-hygiene: recipient[{}] reuses sender's spent input key/address (rotate recipient to a fresh hashed-at-rest address)",
                idx
            ));
        }
    }
    Ok(())
}
