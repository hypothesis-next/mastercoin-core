//! Funding-output policy for long-lived locks (issue #271, interim Tier-1 mitigation).
//!
//! `doc/mastercoin/HASH-ONLY-CRYPTO-RESILIENCE.md` §2 requires escrow / DLC funding to stay in
//! **P2SH-P2WSH** rather than P2TR: a P2TR output exposes a raw secp256k1 public key on-chain
//! for the lock's whole lifetime, so a Tier-1/Tier-2 ECC break can steal from a still-locked
//! output retroactively. A P2SH (or P2SH-P2WSH) output exposes only a HASH160 script hash at
//! rest — no raw key — so the funding side stays hash-protected.
//!
//! This module is the enforcement point for that rule in this crate:
//! - [`classify_script_pubkey`] / [`classify_address`] identify an output's script type.
//! - [`ensure_long_lived_funding_address_allowed and ensure_long_lived_funding_script_allowed`] hard-rejects any long-lived lock funding output
//!   that is not hash-locked (P2SH, which covers legacy P2SH multisig and P2SH-P2WSH), and
//!   rejects P2TR with an error naming the Tier-1 exposure reason.
//! - The only escape hatch is the deliberately loud override flag
//!   [`ALLOW_TAPROOT_FUNDING_OVERRIDE_FLAG`] — callers must pass `allow_taproot = true`
//!   explicitly (the CLI spelling exists so a human, never a quiet config default, opts in).
//!
//! Scope notes (inventory, job 20261215-0950):
//! - Escrow multisig funding (`multisig::EscrowScript`) is legacy P2SH — hash-locked, allowed.
//! - DLC funding (`dlc::DlcFundingScript`) is P2SH-P2WSH — hash-locked, allowed.
//! - `flow::SpendingKind::P2tr` inputs are *spend-side fee/change inputs*, not funding
//!   outputs; they are not long-lived locks and are out of scope here.
//! - Swap adaptor legs (`mastercoin-swap` `TaprootLockDescriptor`) are classified
//!   short-lived (BIP-68 CSV-bounded, reference value 144 blocks) and their atomicity is
//!   Taproot-native by construction; they keep current behaviour per the job's
//!   short-lived-path rule and are NOT gated by this module.

use mastercoin_wire::address::{Address, AddressKind};

/// The exact, loudly-named CLI flag that is the only permitted override for P2TR
/// long-lived lock funding. There is intentionally no config-file or default equivalent.
pub const ALLOW_TAPROOT_FUNDING_OVERRIDE_FLAG: &str =
    "--allow-taproot-funding-i-understand-the-quantum-exposure";

/// Script type of a funding output, as relevant to the Tier-1 at-rest exposure rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FundingScriptClass {
    /// `OP_HASH160 <20B> OP_EQUAL` — legacy P2SH (incl. P2SH-P2WSH funding addresses,
    /// whose address/script form is P2SH). Hash-locked at rest: allowed.
    P2sh,
    /// `OP_0 <32B>` native SegWit v0 P2WSH. Hash-locked at rest (SHA-256 program).
    P2wsh,
    /// `OP_1 <32B>` Taproot. Exposes a tweaked raw public key at rest: rejected for
    /// long-lived locks unless the loud override is passed.
    P2tr,
    /// `OP_0 <20B>` native SegWit v0 P2WPKH. Single-key, not a lock construction.
    P2wpkh,
    /// Legacy P2PKH. Single-key, not a lock construction.
    P2pkh,
    /// Anything else (bare multisig, OP_RETURN, unknown).
    Other,
}

/// Classify a raw `scriptPubKey` into a [`FundingScriptClass`].
pub fn classify_script_pubkey(script_pubkey: &[u8]) -> FundingScriptClass {
    match script_pubkey {
        [0xa9, 0x14, rest @ .., 0x87] if rest.len() == 20 => FundingScriptClass::P2sh,
        [0x00, 0x20, rest @ ..] if rest.len() == 32 => FundingScriptClass::P2wsh,
        [0x51, 0x20, rest @ ..] if rest.len() == 32 => FundingScriptClass::P2tr,
        [0x00, 0x14, rest @ ..] if rest.len() == 20 => FundingScriptClass::P2wpkh,
        [0x76, 0xa9, 0x14, rest @ .., 0x88, 0xac] if rest.len() == 20 => FundingScriptClass::P2pkh,
        _ => FundingScriptClass::Other,
    }
}

/// Classify an [`Address`] into a [`FundingScriptClass`].
pub fn classify_address(addr: &Address) -> FundingScriptClass {
    match addr.kind {
        AddressKind::P2sh(_) => FundingScriptClass::P2sh,
        AddressKind::P2wsh(_) => FundingScriptClass::P2wsh,
        AddressKind::P2tr(_) => FundingScriptClass::P2tr,
        AddressKind::P2wpkh(_) => FundingScriptClass::P2wpkh,
        AddressKind::P2pkh(_) => FundingScriptClass::P2pkh,
    }
}

/// Whether a script class is hash-locked at rest (no raw public key exposed).
pub fn is_hash_locked(class: FundingScriptClass) -> bool {
    matches!(class, FundingScriptClass::P2sh | FundingScriptClass::P2wsh)
}

/// Enforce the long-lived-lock funding policy on an address.
///
/// Allowed: hash-locked outputs (P2SH — including P2SH-P2WSH — and native P2WSH).
/// P2TR is hard-rejected unless `allow_taproot` is true, which a caller may only set
/// after the user passes [`ALLOW_TAPROOT_FUNDING_OVERRIDE_FLAG`] explicitly.
/// Single-key and unknown script types are rejected as lock funding outputs.
pub fn ensure_long_lived_funding_address_allowed(
    addr: &Address,
    allow_taproot: bool,
) -> Result<(), String> {
    ensure_long_lived_funding_class_allowed(classify_address(addr), allow_taproot)
}

/// Enforce the long-lived-lock funding policy on a raw `scriptPubKey`.
pub fn ensure_long_lived_funding_script_allowed(
    script_pubkey: &[u8],
    allow_taproot: bool,
) -> Result<(), String> {
    ensure_long_lived_funding_class_allowed(classify_script_pubkey(script_pubkey), allow_taproot)
}

fn ensure_long_lived_funding_class_allowed(
    class: FundingScriptClass,
    allow_taproot: bool,
) -> Result<(), String> {
    if is_hash_locked(class) {
        return Ok(());
    }
    if class == FundingScriptClass::P2tr {
        if allow_taproot {
            return Ok(());
        }
        return Err(format!(
            "P2TR funding output rejected for a long-lived lock: Taproot exposes a raw secp256k1 public key on-chain for the lock's whole lifetime (Tier-1 quantum exposure, HASH-ONLY-CRYPTO-RESILIENCE.md §2); fund long-lived locks in P2SH-P2WSH instead, or pass {} to override explicitly",
            ALLOW_TAPROOT_FUNDING_OVERRIDE_FLAG
        ));
    }
    Err(format!(
        "funding output class {:?} rejected for a long-lived lock: long-lived locks must be funded in hash-locked P2SH/P2SH-P2WSH (or P2WSH) outputs so no raw public key sits at rest",
        class
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_wire::address::Network;

    fn addr(kind: AddressKind) -> Address {
        Address {
            network: Network::Regtest,
            kind,
        }
    }

    #[test]
    fn p2sh_and_p2sh_p2wsh_funding_allowed() {
        // Legacy P2SH multisig escrow funding.
        assert!(ensure_long_lived_funding_address_allowed(&addr(AddressKind::P2sh([7u8; 20])), false).is_ok());
        // A P2SH-P2WSH funding output's scriptPubKey is the P2SH form.
        let mut spk = vec![0xa9, 0x14];
        spk.extend_from_slice(&[9u8; 20]);
        spk.push(0x87);
        assert_eq!(classify_script_pubkey(&spk), FundingScriptClass::P2sh);
        assert!(ensure_long_lived_funding_script_allowed(&spk, false).is_ok());
        // Native P2WSH is hash-locked too.
        let mut wspk = vec![0x00, 0x20];
        wspk.extend_from_slice(&[3u8; 32]);
        assert!(ensure_long_lived_funding_script_allowed(&wspk, false).is_ok());
    }

    #[test]
    fn p2tr_funding_rejected_without_override() {
        let err = ensure_long_lived_funding_address_allowed(&addr(AddressKind::P2tr([5u8; 32])), false)
            .expect_err("P2TR lock funding must be rejected");
        assert!(err.contains("Tier-1"), "error must name the exposure reason: {}", err);
        assert!(err.contains(ALLOW_TAPROOT_FUNDING_OVERRIDE_FLAG));
        let mut spk = vec![0x51, 0x20];
        spk.extend_from_slice(&[5u8; 32]);
        assert!(ensure_long_lived_funding_script_allowed(&spk, false).is_err());
    }

    #[test]
    fn p2tr_funding_allowed_only_with_loud_override() {
        assert!(ensure_long_lived_funding_address_allowed(&addr(AddressKind::P2tr([5u8; 32])), true).is_ok());
    }

    #[test]
    fn single_key_and_unknown_outputs_rejected_as_lock_funding() {
        assert!(ensure_long_lived_funding_address_allowed(&addr(AddressKind::P2pkh([1u8; 20])), false).is_err());
        assert!(ensure_long_lived_funding_address_allowed(&addr(AddressKind::P2wpkh([2u8; 20])), false).is_err());
        assert!(ensure_long_lived_funding_script_allowed(&[0x6a], false).is_err());
    }
}
