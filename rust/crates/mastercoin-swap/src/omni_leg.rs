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
//!    - Output 1: Taker's destination `scriptPubKey` at `OMNI_REFERENCE_DUST_SATS` (`546` sats)
//!    - Output 2 (optional): BTC change back to maker if above dust.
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
    pub fn claim_tx_template(&self) -> Result<Transaction, SwapError> {
        let min_needed = OMNI_REFERENCE_DUST_SATS + self.fee_sats;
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
            // Output 1: Taker reference output (receives the Omni property)
            TxOut {
                value: OMNI_REFERENCE_DUST_SATS,
                script_pubkey: self.claim_dest_script_pubkey.clone(),
            },
        ];
        let change = self.funding_btc_sats - min_needed;
        if change >= OMNI_REFERENCE_DUST_SATS {
            outputs.push(TxOut {
                value: change,
                script_pubkey: self.refund_dest_script_pubkey.clone(),
            });
        }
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
        let min_needed = OMNI_REFERENCE_DUST_SATS + self.fee_sats;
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
