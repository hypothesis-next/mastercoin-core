//! Pair-agnostic [`SwapLeg`] adapter for **Omni / Mastercoin Properties** (`OmniPropertyLeg`).
//!
//! Per Issue #30 (pair-generality design note, 12 Dec 2026):
//! *"An Omni property can be a leg. A swap does not need raw BTC on our side: MSC, an issued
//! property, or eventually a pegged currency can be one leg, against BTC, XMR, or another
//! external asset."*
//!
//! How it works on standard L1 Omni (zero consensus changes):
//! 1. Maker locks the Omni property (`property_id`, `property_amount`) at a Taproot P2TR
//!    address `Q` (`TaprootLockDescriptor`) funded with enough BTC to cover Omni reference
//!    dust (`546` sats) + tx fee.
//! 2. The key-path claim transaction spends the P2TR lock UTXO (making `Q` the Omni sender)
//!    with:
//!    - Output 0: Class C `OP_RETURN` Omni SimpleSend (`mastercoin_wire::omni_class_c_script`)
//!    - Output 1 (optional): BTC change back to maker if `>= 546` sats, placed **before** the
//!      taker output so `omnicored`'s highest-vout `strReference` rule always selects the taker
//!      (consistent with `mastercoin-tx/src/builder.rs`).
//!    - Final output (highest non-`OP_RETURN` vout): Taker's destination `scriptPubKey` at
//!      `OMNI_REFERENCE_DUST_SATS` (`546` sats).
//! 3. Completing the BIP-340 adaptor pre-signature with secret `t` produces a standard
//!    64-byte Taproot key-path signature that atomically transfers the Omni property to
//!    the taker AND reveals `t` on-chain so the counterparty claims the other leg.
//! 4. If the swap aborts, the maker executes the BIP-68 CSV Tapscript refund path (sending
//!    the property back to `refund_dest_script_pubkey` via an Omni SimpleSend or reclaiming
//!    the UTXO).

use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::payload::OmniPayload;
use mastercoin_wire::script::omni_class_c_script;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE};

use crate::secp340::{
    bip340_adaptor_complete, bip340_adaptor_extract, bip340_adaptor_preverify, bip340_sign,
    bip340_verify, mul_g_ct, AffinePoint, Bip340AdaptorPreSig, Scalar,
};
use crate::dest_rule::{validate_omni_dest_script, validate_omni_refund_dest};
use crate::swap_leg::{ClaimArtifact, LockReceipt, RefundArtifact, SwapError, SwapLeg};
use crate::taproot_leg::{taproot_sighash_default, TaprootLockDescriptor};

/// Standard Omni Class C reference output dust value (546 satoshis).
pub const OMNI_REFERENCE_DUST_SATS: u64 = 546;

/// Pair-agnostic [`SwapLeg`] implementation for Omni / Mastercoin properties
/// (e.g. Property #1 MSC, Property #31 USDT, or any issued smart property).
#[derive(Clone, Debug)]
pub struct OmniPropertyLeg {
    pub property_id: u32,
    pub property_amount: u64,
    pub descriptor: TaprootLockDescriptor,
    pub funding_outpoint: OutPoint,
    pub funding_btc_sats: u64,
    pub funding_confirmations: u64,
    pub min_confs: u64,
    pub claim_dest_script_pubkey: Vec<u8>,
    pub refund_dest_script_pubkey: Vec<u8>,
    pub fee_sats: u64,
    pub adaptor_point: AffinePoint,
    pub adaptor_presig: Bip340AdaptorPreSig,
    pub maker_refund_sk: Option<Scalar>,
}

impl OmniPropertyLeg {
    /// Build the Class C `OP_RETURN` Omni SimpleSend script for `(property_id, property_amount)`.
    pub fn omni_send_script(&self) -> Vec<u8> {
        let payload = OmniPayload::SimpleSend {
            property_id: self.property_id,
            amount: self.property_amount,
        };
        omni_class_c_script(&payload.encode(), true)
            .expect("16-byte Omni SimpleSend payload always fits relay limit")
    }

    /// Unsigned Taproot key-path Omni SimpleSend claim transaction template.
    ///
    /// Output order matches `mastercoin-tx/src/builder.rs` and `omnicored`'s
    /// highest-vout `strReference` rule (`src/omnicore/omnicore.cpp`):
    /// - Output 0: Class C `OP_RETURN` Omni SimpleSend payload (`0` sats)
    /// - Output 1 (optional): Maker BTC change (`>= 546` sats)
    /// - Final output (highest non-`OP_RETURN` vout): Taker recipient (`546` sats)
    pub fn claim_tx_template(&self) -> Result<Transaction, SwapError> {
        // The taker output has to receive the Omni tokens, so the mainnet
        // P2PKH/P2SH rule applies to it (#353). The maker change output below
        // reuses `refund_dest_script_pubkey` but carries only BTC, so it is
        // deliberately not checked here: a witness change address must not
        // block the taker's claim.
        validate_omni_dest_script(
            self.descriptor.network,
            "taker claim",
            &self.claim_dest_script_pubkey,
        )?;
        let min_needed = OMNI_REFERENCE_DUST_SATS
            .checked_add(self.fee_sats)
            .ok_or_else(|| SwapError::InvalidProof("Omni fee_sats overflow".to_string()))?;
        if self.funding_btc_sats < min_needed {
            return Err(SwapError::InvalidProof(format!(
                "Omni lock funding {} sats < dust+fee {} sats",
                self.funding_btc_sats, min_needed
            )));
        }
        let mut outputs = vec![
            // Output 0: Omni Class C OP_RETURN SimpleSend payload
            TxOut {
                value: 0,
                script_pubkey: self.omni_send_script(),
            },
        ];
        let change = self.funding_btc_sats - min_needed;
        if change >= OMNI_REFERENCE_DUST_SATS {
            // Place Maker BTC change BEFORE the Taker output so that Taker is always
            // the highest non-OP_RETURN vout (`omnicored` selects the last non-sender
            // output as `strReference`; because Maker_change != P2TR lock `Q`, placing
            // change last would misroute Omni tokens back to Maker).
            outputs.push(TxOut {
                value: change,
                script_pubkey: self.refund_dest_script_pubkey.clone(),
            });
        }
        // Final output (highest non-OP_RETURN vout): Taker reference output
        outputs.push(TxOut {
            value: OMNI_REFERENCE_DUST_SATS,
            script_pubkey: self.claim_dest_script_pubkey.clone(),
        });
        Ok(Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: self.funding_outpoint.clone(),
                script_sig: Vec::new(),
                sequence: DEFAULT_SEQUENCE,
                witness: Vec::new(),
            }],
            outputs,
            lock_time: 0,
        })
    }

    /// BIP-341 key-path sighash for the Omni SimpleSend claim transaction.
    pub fn claim_sighash(&self) -> Result<[u8; 32], SwapError> {
        let tx = self.claim_tx_template()?;
        let prev = TxOut {
            value: self.funding_btc_sats,
            script_pubkey: self.descriptor.script_pubkey.to_vec(),
        };
        taproot_sighash_default(&tx, 0, &[prev], None)
    }

    /// Unsigned BIP-68 CSV script-path refund transaction template sending the Omni property
    /// back to `refund_dest_script_pubkey`.
    pub fn refund_tx_template(&self) -> Result<Transaction, SwapError> {
        // #382: the refund output has to receive the Omni tokens, so it is
        // held to the same mainnet P2PKH/P2SH rule as the claim destination.
        // Without this check a mainnet witness/Taproot refund script left the
        // tokens at the lock address while the BTC reached the maker.
        validate_omni_refund_dest(
            self.descriptor.network,
            &self.refund_dest_script_pubkey,
        )?;
        let min_needed = OMNI_REFERENCE_DUST_SATS
            .checked_add(self.fee_sats)
            .ok_or_else(|| SwapError::InvalidProof("Omni fee_sats overflow".to_string()))?;
        if self.funding_btc_sats < min_needed {
            return Err(SwapError::InvalidProof(format!(
                "Omni lock funding {} sats < dust+fee {} sats",
                self.funding_btc_sats, min_needed
            )));
        }
        let refund_val = self.funding_btc_sats - self.fee_sats;
        Ok(Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: self.funding_outpoint.clone(),
                script_sig: Vec::new(),
                sequence: self.descriptor.refund_blocks,
                witness: Vec::new(),
            }],
            outputs: vec![
                TxOut {
                    value: 0,
                    script_pubkey: self.omni_send_script(),
                },
                TxOut {
                    value: refund_val,
                    script_pubkey: self.refund_dest_script_pubkey.clone(),
                },
            ],
            lock_time: 0,
        })
    }

    /// BIP-341 script-path sighash for the CSV Omni refund transaction.
    pub fn refund_sighash(&self) -> Result<[u8; 32], SwapError> {
        let tx = self.refund_tx_template()?;
        let prev = TxOut {
            value: self.funding_btc_sats,
            script_pubkey: self.descriptor.script_pubkey.to_vec(),
        };
        taproot_sighash_default(&tx, 0, &[prev], Some(&self.descriptor.merkle_root))
    }
}

impl SwapLeg for OmniPropertyLeg {
    fn leg_id(&self) -> &'static str {
        "omni-taproot-adaptor"
    }

    fn asset_symbol(&self) -> &'static str {
        "OMNI"
    }

    fn min_confirmations(&self) -> u64 {
        self.min_confs
    }

    fn lock_address(&self) -> Result<String, SwapError> {
        Ok(self.descriptor.address.clone())
    }

    fn verify_lock(&self, expected_amount: u64) -> Result<LockReceipt, SwapError> {
        if self.property_amount < expected_amount {
            return Err(SwapError::InvalidProof(format!(
                "Omni property #{} underfunded: have {}, expected {}",
                self.property_id, self.property_amount, expected_amount
            )));
        }
        let sighash = self.claim_sighash()?;
        if !bip340_adaptor_preverify(
            &self.descriptor.output_xonly,
            self.adaptor_point,
            &sighash,
            &self.adaptor_presig,
        ) {
            return Err(SwapError::InvalidProof(
                "Omni Taproot adaptor pre-signature failed verification".to_string(),
            ));
        }
        Ok(LockReceipt {
            txid: self.funding_outpoint.display_txid(),
            amount_atomic: self.property_amount,
            confirmations: self.funding_confirmations,
            lock_address: self.descriptor.address.clone(),
        })
    }

    fn claim_with_secret(&self, secret: &[u8; 32]) -> Result<ClaimArtifact, SwapError> {
        let t = Scalar::from_be_bytes_exact(secret)
            .ok_or_else(|| SwapError::Crypto("adaptor secret out of secp256k1 range".to_string()))?;
        if mul_g_ct(t) != self.adaptor_point {
            return Err(SwapError::InvalidProof(
                "adaptor secret does not match adaptor_point T".to_string(),
            ));
        }
        let sighash = self.claim_sighash()?;
        let sig = bip340_adaptor_complete(&self.adaptor_presig, t, self.adaptor_point)
            .map_err(SwapError::Crypto)?;
        if !bip340_verify(&self.descriptor.output_xonly, &sighash, &sig) {
            return Err(SwapError::Crypto(
                "completed Omni Taproot BIP-340 signature failed verification".to_string(),
            ));
        }
        let mut tx = self.claim_tx_template()?;
        tx.inputs[0].witness = vec![sig.to_vec()];
        Ok(ClaimArtifact {
            txid_or_hex: hex::encode(&tx.serialize()),
            revealed_secret: None,
        })
    }

    fn extract_secret_from_claim(&self, claim: &ClaimArtifact) -> Result<[u8; 32], SwapError> {
        let raw = hex::decode(&claim.txid_or_hex)
            .map_err(|e| SwapError::InvalidProof(format!("invalid Omni claim tx hex: {e}")))?;
        let tx = Transaction::deserialize(&raw)
            .map_err(|e| SwapError::InvalidProof(format!("invalid Omni claim tx: {e}")))?;
        let sig_vec = tx
            .inputs
            .first()
            .and_then(|i| i.witness.first())
            .ok_or_else(|| SwapError::InvalidProof("missing Taproot witness".to_string()))?;
        if sig_vec.len() != 64 {
            return Err(SwapError::InvalidProof(format!(
                "expected 64-byte BIP-340 witness signature, got {}",
                sig_vec.len()
            )));
        }
        let mut sig64 = [0u8; 64];
        sig64.copy_from_slice(sig_vec);
        let t = bip340_adaptor_extract(&self.adaptor_presig, &sig64).map_err(SwapError::Crypto)?;
        if mul_g_ct(t) != self.adaptor_point {
            return Err(SwapError::InvalidProof(
                "extracted scalar does not match adaptor_point T".to_string(),
            ));
        }
        Ok(t.to_be_bytes())
    }

    fn build_refund(&self) -> Result<RefundArtifact, SwapError> {
        let sk = self.maker_refund_sk.ok_or_else(|| {
            SwapError::InvalidState("maker_refund_sk required to sign Omni CSV refund".to_string())
        })?;
        let sighash = self.refund_sighash()?;
        let aux = sha256(&sighash);
        let sig = bip340_sign(sk, &sighash, &aux).map_err(SwapError::Crypto)?;
        if !bip340_verify(&self.descriptor.maker_refund_xonly, &sighash, &sig) {
            return Err(SwapError::Crypto(
                "Omni CSV refund BIP-340 signature failed verification".to_string(),
            ));
        }
        let mut tx = self.refund_tx_template()?;
        tx.inputs[0].witness = vec![
            sig.to_vec(),
            self.descriptor.refund_script.clone(),
            self.descriptor.control_block.to_vec(),
        ];
        Ok(RefundArtifact {
            txid_or_hex: hex::encode(&tx.serialize()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secp340::{bip340_adaptor_presign, taproot_tweak_seckey};
    use crate::taproot_leg::TaprootNetwork;
    use mastercoin_wire::script::parse_omni_class_c_script;

    /// Mirror of `omnicored`'s Class C `strReference` selection (`src/omnicore/omnicore.cpp`):
    /// skips `OP_RETURN`, ignores the first output equal to `sender_spk` when multiple candidates
    /// exist, and selects the highest remaining vout.
    fn resolve_omni_class_c_reference<'a>(
        outputs: &'a [TxOut],
        sender_spk: &[u8],
    ) -> Option<&'a [u8]> {
        let candidates: Vec<&[u8]> = outputs
            .iter()
            .filter(|o| o.script_pubkey.first().copied() != Some(0x6a))
            .map(|o| o.script_pubkey.as_slice())
            .collect();
        if candidates.len() == 1 {
            return Some(candidates[0]);
        }
        let mut change_removed = false;
        let mut reference = None;
        for spk in candidates {
            if spk == sender_spk && !change_removed {
                change_removed = true;
            } else {
                reference = Some(spk);
            }
        }
        reference
    }

    fn build_omni_leg(funding_btc_sats: u64, fee_sats: u64) -> (OmniPropertyLeg, Scalar) {
        let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"omni-vout-test-internal"));
        let internal_x = mul_g_ct(internal_sk).x_only_bytes();
        let maker_sk = Scalar::from_be_bytes_mod_n(&sha256(b"omni-vout-test-maker"));
        let maker_x = mul_g_ct(maker_sk).x_only_bytes();
        let descriptor =
            TaprootLockDescriptor::derive(TaprootNetwork::Signet, internal_x, maker_x, 144)
                .unwrap();
        let (tweaked_sk, _) =
            taproot_tweak_seckey(internal_sk, Some(&descriptor.merkle_root)).unwrap();
        let secret = Scalar::from_be_bytes_mod_n(&sha256(b"omni-vout-test-secret"));
        let adaptor_point = mul_g_ct(secret);
        let dummy_presig = bip340_adaptor_presign(
            tweaked_sk,
            adaptor_point,
            &[0u8; 32],
            &sha256(b"omni-vout-dummy"),
        )
        .unwrap();

        let mut leg = OmniPropertyLeg {
            property_id: 1,
            property_amount: 100_000_000,
            descriptor,
            funding_outpoint: OutPoint::from_display_hex(
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                0,
            )
            .unwrap(),
            funding_btc_sats,
            funding_confirmations: 2,
            min_confs: 1,
            claim_dest_script_pubkey: [vec![0x51, 0x20], sha256(b"taker-recipient").to_vec()]
                .concat(),
            refund_dest_script_pubkey: [vec![0x51, 0x20], sha256(b"maker-btc-change").to_vec()]
                .concat(),
            fee_sats,
            adaptor_point,
            adaptor_presig: dummy_presig,
            maker_refund_sk: Some(maker_sk),
        };
        let sighash = leg.claim_sighash().unwrap();
        leg.adaptor_presig = bip340_adaptor_presign(
            tweaked_sk,
            adaptor_point,
            &sighash,
            &sha256(b"omni-vout-real-nonce"),
        )
        .unwrap();
        (leg, secret)
    }

    #[test]
    fn test_omni_claim_tx_taker_is_highest_non_op_return_vout_with_change() {
        let (leg, secret) = build_omni_leg(10_000, 500);
        let expected_change = 10_000 - 500 - OMNI_REFERENCE_DUST_SATS;
        assert!(expected_change >= OMNI_REFERENCE_DUST_SATS);

        let tx = leg.claim_tx_template().expect("claim_tx_template");
        assert_eq!(tx.outputs.len(), 3);

        // vout 0: Class C OP_RETURN SimpleSend
        assert_eq!(tx.outputs[0].value, 0);
        let payload = parse_omni_class_c_script(&tx.outputs[0].script_pubkey)
            .expect("valid Class C OP_RETURN");
        assert_eq!(
            OmniPayload::decode(&payload).unwrap(),
            OmniPayload::SimpleSend {
                property_id: 1,
                amount: 100_000_000
            }
        );

        // vout 1: Maker BTC change (must precede Taker so Taker is highest vout)
        assert_eq!(tx.outputs[1].value, expected_change);
        assert_eq!(tx.outputs[1].script_pubkey, leg.refund_dest_script_pubkey);

        // vout 2 (highest non-OP_RETURN vout): Taker recipient
        let highest_non_op_return = tx
            .outputs
            .iter()
            .rev()
            .find(|o| o.script_pubkey.first().copied() != Some(0x6a))
            .expect("non-OP_RETURN output");
        assert_eq!(highest_non_op_return.value, OMNI_REFERENCE_DUST_SATS);
        assert_eq!(
            highest_non_op_return.script_pubkey,
            leg.claim_dest_script_pubkey
        );
        assert_eq!(tx.outputs[2].script_pubkey, leg.claim_dest_script_pubkey);

        // Under omnicored's Class C strReference rule (where Maker_change != P2TR lock Q),
        // strReference must resolve to Taker, never Maker's change output.
        let resolved = resolve_omni_class_c_reference(&tx.outputs, &leg.descriptor.script_pubkey);
        assert_eq!(resolved, Some(leg.claim_dest_script_pubkey.as_slice()));

        // Verify completed signed claim tx preserves the exact output ordering and signature.
        let claim = leg.claim_with_secret(&secret.to_be_bytes()).unwrap();
        let signed_tx = Transaction::deserialize(&hex::decode(&claim.txid_or_hex).unwrap()).unwrap();
        assert_eq!(signed_tx.outputs, tx.outputs);
        assert_eq!(
            leg.extract_secret_from_claim(&claim).unwrap(),
            secret.to_be_bytes()
        );
    }

    fn spk_p2pkh() -> Vec<u8> {
        let mut v = vec![0x76, 0xa9, 0x14];
        v.extend_from_slice(&[0x11; 20]);
        v.extend_from_slice(&[0x88, 0xac]);
        v
    }
    fn spk_p2sh() -> Vec<u8> {
        let mut v = vec![0xa9, 0x14];
        v.extend_from_slice(&[0x22; 20]);
        v.push(0x87);
        v
    }
    fn spk_p2wpkh() -> Vec<u8> {
        let mut v = vec![0x00, 0x14];
        v.extend_from_slice(&[0x33; 20]);
        v
    }
    fn spk_p2wsh() -> Vec<u8> {
        let mut v = vec![0x00, 0x20];
        v.extend_from_slice(&[0x44; 32]);
        v
    }
    fn spk_p2tr() -> Vec<u8> {
        let mut v = vec![0x51, 0x20];
        v.extend_from_slice(&[0x55; 32]);
        v
    }

    /// Build a leg on `network` with explicit destinations. The adaptor
    /// pre-signature is a dummy (template tests never complete it), so
    /// constructing a leg with a mainnet witness claim destination does not
    /// fail before the template check under test can run.
    fn build_leg_on_network(
        network: TaprootNetwork,
        claim_spk: Vec<u8>,
        refund_spk: Vec<u8>,
    ) -> OmniPropertyLeg {
        let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"omni-dest-test-internal"));
        let internal_x = mul_g_ct(internal_sk).x_only_bytes();
        let maker_sk = Scalar::from_be_bytes_mod_n(&sha256(b"omni-dest-test-maker"));
        let maker_x = mul_g_ct(maker_sk).x_only_bytes();
        let descriptor = TaprootLockDescriptor::derive(network, internal_x, maker_x, 144).unwrap();
        let (tweaked_sk, _) =
            taproot_tweak_seckey(internal_sk, Some(&descriptor.merkle_root)).unwrap();
        let secret = Scalar::from_be_bytes_mod_n(&sha256(b"omni-dest-test-secret"));
        let adaptor_point = mul_g_ct(secret);
        let presig = bip340_adaptor_presign(
            tweaked_sk,
            adaptor_point,
            &[0u8; 32],
            &sha256(b"omni-dest-dummy"),
        )
        .unwrap();
        OmniPropertyLeg {
            property_id: 1,
            property_amount: 100_000_000,
            descriptor,
            funding_outpoint: OutPoint::from_display_hex(
                "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                0,
            )
            .unwrap(),
            funding_btc_sats: 10_000,
            funding_confirmations: 2,
            min_confs: 1,
            claim_dest_script_pubkey: claim_spk,
            refund_dest_script_pubkey: refund_spk,
            fee_sats: 500,
            adaptor_point,
            adaptor_presig: presig,
            maker_refund_sk: Some(maker_sk),
        }
    }

    #[test]
    fn test_mainnet_refund_destination_rule() {
        // Mainnet refunds carrying the tokens accept only P2PKH / P2SH (#382).
        for spk in [spk_p2pkh(), spk_p2sh()] {
            let leg = build_leg_on_network(TaprootNetwork::Mainnet, spk_p2pkh(), spk);
            let tx = leg.refund_tx_template().expect("mainnet P2PKH/P2SH refund");
            assert_eq!(tx.outputs[1].script_pubkey, leg.refund_dest_script_pubkey);
            leg.build_refund().expect("signed mainnet refund");
        }
        for spk in [spk_p2wpkh(), spk_p2wsh(), spk_p2tr()] {
            let leg = build_leg_on_network(TaprootNetwork::Mainnet, spk_p2pkh(), spk);
            assert!(
                leg.refund_tx_template().is_err(),
                "mainnet witness refund template must be refused"
            );
            assert!(
                leg.build_refund().is_err(),
                "mainnet witness refund must be refused before signing"
            );
        }
    }

    #[test]
    fn test_mainnet_claim_destination_rule_and_witness_change() {
        // The claim destination receives the tokens: same mainnet rule.
        for spk in [spk_p2wpkh(), spk_p2wsh(), spk_p2tr()] {
            let leg = build_leg_on_network(TaprootNetwork::Mainnet, spk, spk_p2pkh());
            assert!(leg.claim_tx_template().is_err());
        }
        // A witness maker change (BTC only) must not block the taker claim.
        let leg = build_leg_on_network(TaprootNetwork::Mainnet, spk_p2pkh(), spk_p2tr());
        let tx = leg
            .claim_tx_template()
            .expect("witness change must not block the claim");
        assert_eq!(tx.outputs.last().unwrap().script_pubkey, spk_p2pkh());
    }

    #[test]
    fn test_non_mainnet_refund_allows_witness_destinations() {
        for network in [
            TaprootNetwork::Testnet,
            TaprootNetwork::Signet,
            TaprootNetwork::Regtest,
        ] {
            for spk in [spk_p2pkh(), spk_p2sh(), spk_p2wpkh(), spk_p2wsh(), spk_p2tr()] {
                let leg = build_leg_on_network(network, spk_p2pkh(), spk);
                leg.refund_tx_template()
                    .expect("non-mainnet refund destinations stay unrestricted");
            }
        }
    }

    #[test]
    fn test_omni_claim_tx_without_change_omits_dust_and_targets_taker() {
        // change = 1591 - 500 - 546 = 545 < OMNI_REFERENCE_DUST_SATS -> omitted
        let (leg, _) = build_omni_leg(1_591, 500);
        let tx = leg.claim_tx_template().expect("claim_tx_template");
        assert_eq!(tx.outputs.len(), 2);
        assert_eq!(tx.outputs[0].value, 0);
        assert_eq!(tx.outputs[1].value, OMNI_REFERENCE_DUST_SATS);
        assert_eq!(tx.outputs[1].script_pubkey, leg.claim_dest_script_pubkey);
        assert_eq!(
            resolve_omni_class_c_reference(&tx.outputs, &leg.descriptor.script_pubkey),
            Some(leg.claim_dest_script_pubkey.as_slice())
        );
    }
}
