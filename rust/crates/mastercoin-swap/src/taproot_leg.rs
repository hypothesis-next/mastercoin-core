//! Production BIP-340 / BIP-341 Taproot adaptor-signature lock adapter (`BitcoinTaprootLeg`).
//!
//! Per Issue #30 maintainer decision (12 Dec 2026):
//! - Production BTC lock form is a **Taproot (P2TR) adaptor-signature lock**:
//!   - **Key-path (cooperative / atomic claim)**: single 64-byte BIP-340 Schnorr signature
//!     completed from a pre-verified `Bip340AdaptorPreSig` using the 32-byte adaptor secret `t`.
//!     Indistinguishable on-chain from a standard P2TR single-sig spend, revealing no swap script
//!     and no hashlock preimage.
//!   - **Script-path (timelocked refund)**: single Tapscript leaf
//!     `<refund_blocks> OP_CHECKSEQUENCEVERIFY OP_DROP <maker_xonly_32B> OP_CHECKSIG`
//!     committed into the Taproot Merkle root, spent with `[sig, script, control_block]`.

use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::{write_compact_size, OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE};

use crate::secp340::{
    bip340_adaptor_complete, bip340_adaptor_extract, bip340_adaptor_preverify, bip340_sign,
    bip340_verify, encode_bech32m_p2tr, mul_g_ct, tagged_hash, tapleaf_hash, taproot_tweak_pubkey,
    AffinePoint, Bip340AdaptorPreSig, Scalar,
};
use crate::swap_leg::{ClaimArtifact, LockReceipt, RefundArtifact, SwapError, SwapLeg};

/// Bitcoin network selector for BIP-350 Bech32m P2TR human-readable part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaprootNetwork {
    Mainnet,
    Testnet,
    Signet,
    Regtest,
}

impl TaprootNetwork {
    pub fn bech32_hrp(&self) -> &'static str {
        match self {
            TaprootNetwork::Mainnet => "bc",
            TaprootNetwork::Testnet | TaprootNetwork::Signet => "tb",
            TaprootNetwork::Regtest => "bcrt",
        }
    }
}

/// Encode a non-negative integer as a minimal Bitcoin Script push (`CScriptNum`).
pub fn push_script_num(n: u32) -> Vec<u8> {
    if n == 0 {
        return vec![0x00]; // OP_0
    }
    if (1..=16).contains(&n) {
        return vec![0x50 + (n as u8)]; // OP_1 .. OP_16
    }
    let mut v = Vec::with_capacity(5);
    let mut x = n as u64;
    while x > 0 {
        v.push((x & 0xff) as u8);
        x >>= 8;
    }
    // If MSB has sign bit set, append 0x00 to keep positive in CScriptNum.
    if (v.last().copied().unwrap_or(0) & 0x80) != 0 {
        v.push(0x00);
    }
    let mut out = Vec::with_capacity(1 + v.len());
    out.push(v.len() as u8);
    out.extend_from_slice(&v);
    out
}

/// Build the BIP-342 Tapscript refund leaf:
/// `<refund_blocks> OP_CHECKSEQUENCEVERIFY OP_DROP <maker_xonly_32B> OP_CHECKSIG`
pub fn build_csv_refund_tapscript(refund_blocks: u32, maker_xonly: &[u8; 32]) -> Vec<u8> {
    let mut s = push_script_num(refund_blocks);
    s.push(0xb2); // OP_CHECKSEQUENCEVERIFY
    s.push(0x75); // OP_DROP
    s.push(0x20); // push 32 bytes
    s.extend_from_slice(maker_xonly);
    s.push(0xac); // OP_CHECKSIG
    s
}

/// Deterministic P2TR Taproot lock descriptor committing to key-path `internal_xonly`
/// and a single CSV refund Tapscript leaf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaprootLockDescriptor {
    pub network: TaprootNetwork,
    pub internal_xonly: [u8; 32],
    pub maker_refund_xonly: [u8; 32],
    pub refund_blocks: u32,
    pub refund_script: Vec<u8>,
    pub merkle_root: [u8; 32],
    pub output_xonly: [u8; 32],
    pub output_parity_odd: bool,
    pub script_pubkey: [u8; 34],
    pub address: String,
    pub control_block: [u8; 33],
}

impl TaprootLockDescriptor {
    /// Derive a P2TR Taproot lock descriptor from `(internal_xonly, maker_refund_xonly, refund_blocks)`.
    pub fn derive(
        network: TaprootNetwork,
        internal_xonly: [u8; 32],
        maker_refund_xonly: [u8; 32],
        refund_blocks: u32,
    ) -> Result<Self, SwapError> {
        if refund_blocks == 0 || refund_blocks > 0xffff {
            return Err(SwapError::InvalidProof(format!(
                "refund_blocks must be in 1..=65535 for BIP-68 block CSV, got {refund_blocks}"
            )));
        }
        let refund_script = build_csv_refund_tapscript(refund_blocks, &maker_refund_xonly);
        let merkle_root = tapleaf_hash(&refund_script);
        let (q_pt, _tweak, output_parity_odd) =
            taproot_tweak_pubkey(&internal_xonly, Some(&merkle_root))
                .map_err(SwapError::Crypto)?;
        let output_xonly = q_pt.x_only_bytes();

        let mut script_pubkey = [0u8; 34];
        script_pubkey[0] = 0x51; // OP_1 (SegWit v1)
        script_pubkey[1] = 0x20; // push 32 bytes
        script_pubkey[2..34].copy_from_slice(&output_xonly);

        let address = encode_bech32m_p2tr(network.bech32_hrp(), &output_xonly);

        // BIP-341 control block for single-leaf tree: (0xc0 | parity) || internal_xonly
        let mut control_block = [0u8; 33];
        control_block[0] = 0xc0 | if output_parity_odd { 1 } else { 0 };
        control_block[1..33].copy_from_slice(&internal_xonly);

        Ok(Self {
            network,
            internal_xonly,
            maker_refund_xonly,
            refund_blocks,
            refund_script,
            merkle_root,
            output_xonly,
            output_parity_odd,
            script_pubkey,
            address,
            control_block,
        })
    }
}

/// Compute BIP-341 Taproot sighash (`SIGHASH_DEFAULT = 0x00`) for `input_index`.
///
/// - Pass `leaf_hash: None` for key-path spends (`ext_flag = 0`).
/// - Pass `leaf_hash: Some(&tapleaf_hash)` for BIP-342 Tapscript spends (`ext_flag = 1`).
pub fn taproot_sighash_default(
    tx: &Transaction,
    input_index: usize,
    prevouts: &[TxOut],
    leaf_hash: Option<&[u8; 32]>,
) -> Result<[u8; 32], SwapError> {
    if tx.inputs.len() != prevouts.len() || input_index >= tx.inputs.len() {
        return Err(SwapError::InvalidProof(
            "prevouts length mismatch or input_index out of bounds".to_string(),
        ));
    }

    let mut prevouts_buf = Vec::with_capacity(tx.inputs.len() * 36);
    let mut amounts_buf = Vec::with_capacity(tx.inputs.len() * 8);
    let mut spks_buf = Vec::new();
    let mut seqs_buf = Vec::with_capacity(tx.inputs.len() * 4);

    for (inp, prev) in tx.inputs.iter().zip(prevouts.iter()) {
        prevouts_buf.extend_from_slice(&inp.previous_output.txid);
        prevouts_buf.extend_from_slice(&inp.previous_output.vout.to_le_bytes());
        amounts_buf.extend_from_slice(&prev.value.to_le_bytes());
        write_compact_size(&mut spks_buf, prev.script_pubkey.len());
        spks_buf.extend_from_slice(&prev.script_pubkey);
        seqs_buf.extend_from_slice(&inp.sequence.to_le_bytes());
    }

    let mut outputs_buf = Vec::new();
    for out in &tx.outputs {
        outputs_buf.extend_from_slice(&out.value.to_le_bytes());
        write_compact_size(&mut outputs_buf, out.script_pubkey.len());
        outputs_buf.extend_from_slice(&out.script_pubkey);
    }

    let sha_prevouts = sha256(&prevouts_buf);
    let sha_amounts = sha256(&amounts_buf);
    let sha_scriptpubkeys = sha256(&spks_buf);
    let sha_sequences = sha256(&seqs_buf);
    let sha_outputs = sha256(&outputs_buf);

    let ext_flag: u8 = if leaf_hash.is_some() { 1 } else { 0 };
    let spend_type: u8 = ext_flag << 1; // annex_present = 0

    let mut msg = Vec::with_capacity(175 + if leaf_hash.is_some() { 37 } else { 0 });
    msg.push(0x00); // epoch 0
    msg.push(0x00); // hash_type = SIGHASH_DEFAULT
    msg.extend_from_slice(&tx.version.to_le_bytes());
    msg.extend_from_slice(&tx.lock_time.to_le_bytes());
    msg.extend_from_slice(&sha_prevouts);
    msg.extend_from_slice(&sha_amounts);
    msg.extend_from_slice(&sha_scriptpubkeys);
    msg.extend_from_slice(&sha_sequences);
    msg.extend_from_slice(&sha_outputs);
    msg.push(spend_type);
    msg.extend_from_slice(&(input_index as u32).to_le_bytes());

    if let Some(lh) = leaf_hash {
        msg.extend_from_slice(lh);
        msg.push(0x00); // key_version = 0
        msg.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // codesep_pos = none
    }

    Ok(tagged_hash(b"TapSighash", &[&msg]))
}

/// Pair-agnostic [`SwapLeg`] implementation for Bitcoin BIP-340/341 Taproot adaptor locks.
#[derive(Clone, Debug)]
pub struct BitcoinTaprootLeg {
    pub descriptor: TaprootLockDescriptor,
    pub funding_outpoint: OutPoint,
    pub funding_amount_sats: u64,
    pub funding_confirmations: u64,
    pub min_confs: u64,
    pub claim_dest_script_pubkey: Vec<u8>,
    pub refund_dest_script_pubkey: Vec<u8>,
    pub fee_sats: u64,
    pub adaptor_point: AffinePoint,
    pub adaptor_presig: Bip340AdaptorPreSig,
    /// Optional maker secret key for signing the CSV Tapscript refund path.
    pub maker_refund_sk: Option<Scalar>,
}

impl BitcoinTaprootLeg {
    /// Unsigned key-path claim transaction template spending the P2TR funding outpoint.
    pub fn claim_tx_template(&self) -> Result<Transaction, SwapError> {
        if self.funding_amount_sats <= self.fee_sats {
            return Err(SwapError::InvalidProof(
                "funding_amount_sats must exceed fee_sats".to_string(),
            ));
        }
        Ok(Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: self.funding_outpoint.clone(),
                script_sig: Vec::new(),
                sequence: DEFAULT_SEQUENCE,
                witness: Vec::new(),
            }],
            outputs: vec![TxOut {
                value: self.funding_amount_sats - self.fee_sats,
                script_pubkey: self.claim_dest_script_pubkey.clone(),
            }],
            lock_time: 0,
        })
    }

    /// Compute the BIP-341 key-path sighash for the claim transaction.
    pub fn claim_sighash(&self) -> Result<[u8; 32], SwapError> {
        let tx = self.claim_tx_template()?;
        let prev = TxOut {
            value: self.funding_amount_sats,
            script_pubkey: self.descriptor.script_pubkey.to_vec(),
        };
        taproot_sighash_default(&tx, 0, &[prev], None)
    }

    /// Unsigned BIP-68 CSV script-path refund transaction template.
    pub fn refund_tx_template(&self) -> Result<Transaction, SwapError> {
        if self.funding_amount_sats <= self.fee_sats {
            return Err(SwapError::InvalidProof(
                "funding_amount_sats must exceed fee_sats".to_string(),
            ));
        }
        Ok(Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: self.funding_outpoint.clone(),
                script_sig: Vec::new(),
                // BIP-68 block-based relative locktime (bit 31 = 0, bit 22 = 0).
                sequence: self.descriptor.refund_blocks,
                witness: Vec::new(),
            }],
            outputs: vec![TxOut {
                value: self.funding_amount_sats - self.fee_sats,
                script_pubkey: self.refund_dest_script_pubkey.clone(),
            }],
            lock_time: 0,
        })
    }

    /// Compute the BIP-341 Tapscript refund sighash for the CSV leaf.
    pub fn refund_sighash(&self) -> Result<[u8; 32], SwapError> {
        let tx = self.refund_tx_template()?;
        let prev = TxOut {
            value: self.funding_amount_sats,
            script_pubkey: self.descriptor.script_pubkey.to_vec(),
        };
        taproot_sighash_default(&tx, 0, &[prev], Some(&self.descriptor.merkle_root))
    }
}

impl SwapLeg for BitcoinTaprootLeg {
    fn leg_id(&self) -> &'static str {
        "btc-taproot-adaptor"
    }

    fn asset_symbol(&self) -> &'static str {
        "BTC"
    }

    fn min_confirmations(&self) -> u64 {
        self.min_confs
    }

    fn lock_address(&self) -> Result<String, SwapError> {
        Ok(self.descriptor.address.clone())
    }

    fn verify_lock(&self, expected_amount: u64) -> Result<LockReceipt, SwapError> {
        if self.funding_amount_sats < expected_amount {
            return Err(SwapError::InvalidProof(format!(
                "Taproot lock underfunded: have {} sats, expected {} sats",
                self.funding_amount_sats, expected_amount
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
                "BIP-340 Taproot adaptor pre-signature failed verification".to_string(),
            ));
        }
        Ok(LockReceipt {
            txid: self.funding_outpoint.display_txid(),
            amount_atomic: self.funding_amount_sats,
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
                "completed BIP-340 signature failed verification".to_string(),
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
            .map_err(|e| SwapError::InvalidProof(format!("invalid claim tx hex: {e}")))?;
        let tx = Transaction::deserialize(&raw)
            .map_err(|e| SwapError::InvalidProof(format!("invalid claim tx: {e}")))?;
        let sig_vec = tx
            .inputs
            .first()
            .and_then(|i| i.witness.first())
            .ok_or_else(|| SwapError::InvalidProof("missing Taproot key-path witness".to_string()))?;
        if sig_vec.len() != 64 {
            return Err(SwapError::InvalidProof(format!(
                "expected 64-byte BIP-340 witness signature, got {} bytes",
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
            SwapError::InvalidState("maker_refund_sk required to sign Tapscript refund".to_string())
        })?;
        let sighash = self.refund_sighash()?;
        let aux = sha256(&sighash);
        let sig = bip340_sign(sk, &sighash, &aux).map_err(SwapError::Crypto)?;
        if !bip340_verify(&self.descriptor.maker_refund_xonly, &sighash, &sig) {
            return Err(SwapError::Crypto(
                "Tapscript refund BIP-340 signature failed verification".to_string(),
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
