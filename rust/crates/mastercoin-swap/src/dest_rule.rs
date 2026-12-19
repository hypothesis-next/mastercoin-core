//! Mainnet Omni destination rule for token-carrying swap spends (Issues #353, #382).
//!
//! Mainnet `omnicored` ignores witness outputs (SegWit v0 and Taproot are not
//! Omni-recognised reference outputs there). A token-carrying spend whose
//! recipient script is `P2WPKH`, `P2WSH`, or `P2TR` therefore has no output
//! that Omni credits to the intended recipient: a claim credits the maker
//! (when there is `P2PKH`/`P2SH` change) or leaves the tokens at the lock
//! address, and a refund is treated as a send to self so the tokens stay at
//! the lock address even though the BTC reaches the maker.
//!
//! The rule, mirroring `OmniP2shSpend::resolve_dest_script` on the #353
//! branch: on mainnet, a destination that has to receive the Omni tokens
//! must be `P2PKH` or `P2SH`. On every other network the destination is
//! left unrestricted, preserving the previous behaviour. Outputs that carry
//! only BTC and no tokens (for example the maker's change output inside a
//! claim) are not subject to this rule.

use crate::swap_leg::SwapError;
use crate::taproot_leg::TaprootNetwork;

/// Classification of a destination `scriptPubKey` by standard output type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OmniDestKind {
    /// `OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG` (25 bytes).
    P2pkh,
    /// `OP_HASH160 <20> OP_EQUAL` (23 bytes).
    P2sh,
    /// `OP_0 <20>` (22 bytes).
    P2wpkh,
    /// `OP_0 <32>` (34 bytes).
    P2wsh,
    /// `OP_1 <32>` (34 bytes).
    P2tr,
    /// Anything else (empty, `OP_RETURN`, bare multisig, malformed, ...).
    Other,
}

impl OmniDestKind {
    /// True for the only kinds mainnet Omni credits as a token recipient.
    pub fn is_mainnet_omni_recognised(self) -> bool {
        matches!(self, Self::P2pkh | Self::P2sh)
    }

    /// True for native witness kinds (`P2WPKH` / `P2WSH` / `P2TR`).
    pub fn is_witness(self) -> bool {
        matches!(self, Self::P2wpkh | Self::P2wsh | Self::P2tr)
    }
}

/// Classify a `scriptPubKey` by its exact standard-output byte pattern.
///
/// The match is on the full length and opcode framing, so truncated or
/// extended look-alikes classify as [`OmniDestKind::Other`] and are refused
/// on mainnet rather than silently accepted.
pub fn classify_omni_dest_script(script: &[u8]) -> OmniDestKind {
    match script {
        [0x76, 0xa9, 0x14, .., 0x88, 0xac] if script.len() == 25 => OmniDestKind::P2pkh,
        [0xa9, 0x14, .., 0x87] if script.len() == 23 => OmniDestKind::P2sh,
        [0x00, 0x14, ..] if script.len() == 22 => OmniDestKind::P2wpkh,
        [0x00, 0x20, ..] if script.len() == 34 => OmniDestKind::P2wsh,
        [0x51, 0x20, ..] if script.len() == 34 => OmniDestKind::P2tr,
        _ => OmniDestKind::Other,
    }
}

/// Validate a token-carrying destination script for `network`.
///
/// On [`TaprootNetwork::Mainnet`] only `P2PKH` and `P2SH` are accepted;
/// witness (`P2WPKH` / `P2WSH` / `P2TR`) and unrecognised scripts are
/// refused with [`SwapError::InvalidProof`] before any signing happens.
/// On testnet, signet, and regtest every script is accepted, preserving
/// the pre-#382 behaviour on those networks.
///
/// `role` names the destination in the error (for example `"maker refund"`).
pub fn validate_omni_dest_script(
    network: TaprootNetwork,
    role: &str,
    script: &[u8],
) -> Result<(), SwapError> {
    if network != TaprootNetwork::Mainnet {
        return Ok(());
    }
    let kind = classify_omni_dest_script(script);
    if kind.is_mainnet_omni_recognised() {
        return Ok(());
    }
    let what = if kind.is_witness() {
        "a witness address, which mainnet Omni ignores"
    } else {
        "not a P2PKH or P2SH script, which mainnet Omni does not recognise"
    };
    Err(SwapError::InvalidProof(format!(
        "Omni {role} destination is {what}; use P2PKH or P2SH"
    )))
}

/// Validate the maker refund destination that receives the Omni tokens.
///
/// This is the HTLC refund path of Issue #382: it applies exactly the same
/// mainnet `P2PKH`/`P2SH` rule as the claim destination, so a mainnet
/// refund can no longer target a witness or Taproot script that would
/// strand the tokens at the lock address.
pub fn validate_omni_refund_dest(
    network: TaprootNetwork,
    script: &[u8],
) -> Result<(), SwapError> {
    validate_omni_dest_script(network, "maker refund", script)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_wire::script::{
        p2pkh_script_pubkey, p2sh_script_pubkey, p2tr_script_pubkey, p2wpkh_script_pubkey,
        p2wsh_script_pubkey,
    };

    fn p2pkh() -> Vec<u8> {
        p2pkh_script_pubkey(&[0x11; 20])
    }
    fn p2sh() -> Vec<u8> {
        p2sh_script_pubkey(&[0x22; 20])
    }
    fn p2wpkh() -> Vec<u8> {
        p2wpkh_script_pubkey(&[0x33; 20])
    }
    fn p2wsh() -> Vec<u8> {
        p2wsh_script_pubkey(&[0x44; 32])
    }
    fn p2tr() -> Vec<u8> {
        p2tr_script_pubkey(&[0x55; 32])
    }

    #[test]
    fn test_classify_standard_dest_scripts() {
        assert_eq!(classify_omni_dest_script(&p2pkh()), OmniDestKind::P2pkh);
        assert_eq!(classify_omni_dest_script(&p2sh()), OmniDestKind::P2sh);
        assert_eq!(classify_omni_dest_script(&p2wpkh()), OmniDestKind::P2wpkh);
        assert_eq!(classify_omni_dest_script(&p2wsh()), OmniDestKind::P2wsh);
        assert_eq!(classify_omni_dest_script(&p2tr()), OmniDestKind::P2tr);
        // Truncated, empty, and OP_RETURN scripts are not standard recipients.
        assert_eq!(classify_omni_dest_script(&[]), OmniDestKind::Other);
        assert_eq!(classify_omni_dest_script(&[0x6a, 0x02, 0x01, 0x02]), OmniDestKind::Other);
        assert_eq!(classify_omni_dest_script(&p2pkh()[..24]), OmniDestKind::Other);
        assert_eq!(classify_omni_dest_script(&p2tr()[..33]), OmniDestKind::Other);
    }

    #[test]
    fn test_mainnet_accepts_p2pkh_and_p2sh_refund() {
        for spk in [p2pkh(), p2sh()] {
            validate_omni_refund_dest(TaprootNetwork::Mainnet, &spk)
                .expect("mainnet P2PKH/P2SH refund must be accepted");
            validate_omni_dest_script(TaprootNetwork::Mainnet, "taker claim", &spk)
                .expect("mainnet P2PKH/P2SH claim must be accepted");
        }
    }

    #[test]
    fn test_mainnet_rejects_witness_and_taproot_refund() {
        for spk in [p2wpkh(), p2wsh(), p2tr()] {
            let err = validate_omni_refund_dest(TaprootNetwork::Mainnet, &spk)
                .expect_err("mainnet witness refund must be refused");
            assert!(
                matches!(err, SwapError::InvalidProof(ref m) if m.contains("P2PKH or P2SH")),
                "unexpected error: {err}"
            );
        }
        // Unrecognised scripts are refused on mainnet too (fail closed).
        for spk in [Vec::new(), vec![0x6a, 0x00], vec![0x51, 0x20, 0x01]] {
            assert!(validate_omni_refund_dest(TaprootNetwork::Mainnet, &spk).is_err());
        }
    }

    #[test]
    fn test_non_mainnet_preserves_witness_refund() {
        // Test networks activate Omni witness outputs, so no restriction applies.
        for network in [
            TaprootNetwork::Testnet,
            TaprootNetwork::Signet,
            TaprootNetwork::Regtest,
        ] {
            for spk in [p2pkh(), p2sh(), p2wpkh(), p2wsh(), p2tr()] {
                validate_omni_refund_dest(network, &spk)
                    .expect("non-mainnet destinations must stay unrestricted");
            }
        }
    }
}
