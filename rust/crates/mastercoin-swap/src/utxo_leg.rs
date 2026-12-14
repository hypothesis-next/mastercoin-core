//! Chain-parameterized `secp256k1` BIP-340/341 Taproot [`SwapLeg`] adapter (`UtxoTaprootLeg`)
//! for Bitcoin-family Taproot UTXO chains (Litecoin `ltc1p...` / `tltc1p...` / `rltc1p...`,
//! Bitcoin `bc1p...` / `tb1p...` / `bcrt1p...`, or custom Bech32m witness-v1 networks).
//!
//! Because BIP-340 Schnorr adaptor signatures and BIP-68 CSV Tapscript refunds operate over the
//! same `secp256k1` scalar field, `UtxoTaprootLeg` works seamlessly as **either**:
//! - **Leg A** (maker locks on UTXO chain A; claim transaction reveals the 32-byte adaptor secret
//!   `t` in its 64-byte witness signature), OR
//! - **Leg B** (counterparty locks on UTXO chain B using the same adaptor point `T = t * G` as a
//!   2-party/pre-signed key-path adaptor lock; once Leg A reveals `t` — whether Leg A was
//!   [`crate::taproot_leg::BitcoinTaprootLeg`], [`crate::omni_leg::OmniPropertyLeg`], or
//!   [`crate::shielded_leg::ShieldedPoolLeg`] — `claim_with_secret(&t)` completes Leg B's
//!   64-byte BIP-340 witness signature atomically without cross-curve DLEQ proofs).

use mastercoin_wire::hex;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE};

use crate::secp340::{
    bip340_adaptor_complete, bip340_adaptor_extract, bip340_adaptor_preverify, bip340_sign,
    bip340_verify, encode_bech32m_p2tr, mul_g_ct, tapleaf_hash, taproot_tweak_pubkey, AffinePoint,
    Bip340AdaptorPreSig, Scalar,
};
use crate::swap_leg::{ClaimArtifact, LockReceipt, RefundArtifact, SwapError, SwapLeg};
use crate::taproot_leg::{build_csv_refund_tapscript, taproot_sighash_default};

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST: u32 = 0x2bc8_30a3;

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk: u32 = 1;
    for &v in values {
        let b = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ (v as u32);
        for (i, &g) in GEN.iter().enumerate() {
            if ((b >> i) & 1) != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn bech32_hrp_expand(hrp: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        out.push(b >> 5);
    }
    out.push(0);
    for b in hrp.bytes() {
        out.push(b & 31);
    }
    out
}

/// Strictly decode and verify a BIP-350 Bech32m witness-v1 (`P2TR`) address for `expected_hrp`,
/// returning the 32-byte x-only Taproot output key `Q`.
pub fn decode_bech32m_p2tr(expected_hrp: &str, address: &str) -> Result<[u8; 32], SwapError> {
    if address.is_empty() || address.len() > 90 {
        return Err(SwapError::InvalidProof(
            "Bech32m address length out of BIP-350 range".into(),
        ));
    }
    let has_lower = address.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = address.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err(SwapError::InvalidProof(
            "Bech32m address mixes uppercase and lowercase".into(),
        ));
    }
    let lower = address.to_ascii_lowercase();
    let Some(sep) = lower.rfind('1') else {
        return Err(SwapError::InvalidProof("Bech32m missing '1' separator".into()));
    };
    let (hrp, data_part) = (&lower[..sep], &lower[sep + 1..]);
    if hrp != expected_hrp.to_ascii_lowercase() {
        return Err(SwapError::InvalidProof(format!(
            "Bech32m HRP mismatch: got '{hrp}', expected '{expected_hrp}'"
        )));
    }
    if data_part.len() < 7 {
        return Err(SwapError::InvalidProof("Bech32m data part too short".into()));
    }
    let mut vals = Vec::with_capacity(data_part.len());
    for ch in data_part.bytes() {
        let Some(pos) = BECH32_CHARSET.iter().position(|&c| c == ch) else {
            return Err(SwapError::InvalidProof(
                "invalid character in Bech32m address".into(),
            ));
        };
        vals.push(pos as u8);
    }
    let mut chk_in = bech32_hrp_expand(hrp);
    chk_in.extend_from_slice(&vals);
    if bech32_polymod(&chk_in) != BECH32M_CONST {
        return Err(SwapError::InvalidProof(
            "Bech32m checksum verification failed".into(),
        ));
    }
    let payload = &vals[..vals.len() - 6];
    if payload[0] != 1 {
        return Err(SwapError::InvalidProof(format!(
            "expected Taproot witness version 1, got {}",
            payload[0]
        )));
    }
    // Convert 5-bit groups to 8-bit bytes with strict zero-padding verification
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut program = Vec::with_capacity(32);
    for &v in &payload[1..] {
        acc = (acc << 5) | (v as u32);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            program.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits >= 5 || ((acc << (8 - bits)) & 0xff) != 0 {
        return Err(SwapError::InvalidProof(
            "non-zero trailing bits in Bech32m witness program".into(),
        ));
    }
    if program.len() != 32 {
        return Err(SwapError::InvalidProof(format!(
            "P2TR witness program must be 32 bytes, got {}",
            program.len()
        )));
    }
    Ok(program.try_into().unwrap())
}

/// Network and chain parameters for a `secp256k1` BIP-340/341 Taproot UTXO chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UtxoChainParams {
    pub leg_id: &'static str,
    pub asset_symbol: &'static str,
    pub bech32m_hrp: &'static str,
    pub default_min_confirmations: u64,
}

impl UtxoChainParams {
    pub const LITECOIN_MAINNET: Self = Self {
        leg_id: "ltc-taproot-adaptor",
        asset_symbol: "LTC",
        bech32m_hrp: "ltc",
        default_min_confirmations: 6,
    };
    pub const LITECOIN_TESTNET: Self = Self {
        leg_id: "tltc-taproot-adaptor",
        asset_symbol: "tLTC",
        bech32m_hrp: "tltc",
        default_min_confirmations: 2,
    };
    pub const LITECOIN_REGTEST: Self = Self {
        leg_id: "rltc-taproot-adaptor",
        asset_symbol: "rLTC",
        bech32m_hrp: "rltc",
        default_min_confirmations: 1,
    };
    pub const BITCOIN_MAINNET: Self = Self {
        leg_id: "btc-utxo-taproot-adaptor",
        asset_symbol: "BTC",
        bech32m_hrp: "bc",
        default_min_confirmations: 3,
    };
    pub const BITCOIN_SIGNET: Self = Self {
        leg_id: "sbtc-utxo-taproot-adaptor",
        asset_symbol: "sBTC",
        bech32m_hrp: "tb",
        default_min_confirmations: 1,
    };
    pub const BITCOIN_REGTEST: Self = Self {
        leg_id: "rbtc-utxo-taproot-adaptor",
        asset_symbol: "rBTC",
        bech32m_hrp: "bcrt",
        default_min_confirmations: 1,
    };
}

/// Chain-parameterized Taproot P2TR lock descriptor (key-path adaptor claim + CSV Tapscript refund).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UtxoTaprootLockDescriptor {
    pub chain: UtxoChainParams,
    pub internal_xonly: [u8; 32],
    pub refund_xonly: [u8; 32],
    pub csv_refund_blocks: u32,
    pub refund_tapscript: Vec<u8>,
    pub merkle_root: [u8; 32],
    pub output_xonly: [u8; 32],
    pub output_parity_odd: bool,
    pub script_pubkey: Vec<u8>,
    pub address: String,
    pub control_block: [u8; 33],
}

impl UtxoTaprootLockDescriptor {
    pub fn derive(
        chain: UtxoChainParams,
        internal_xonly: [u8; 32],
        refund_xonly: [u8; 32],
        csv_refund_blocks: u32,
    ) -> Result<Self, SwapError> {
        if csv_refund_blocks == 0 || csv_refund_blocks > 0xffff {
            return Err(SwapError::InvalidProof(
                "csv_refund_blocks must be in 1..=65535".into(),
            ));
        }
        if AffinePoint::lift_x(&refund_xonly).is_none() {
            return Err(SwapError::Crypto("invalid refund x-only pubkey".into()));
        }
        let refund_tapscript = build_csv_refund_tapscript(csv_refund_blocks, &refund_xonly);
        let merkle_root = tapleaf_hash(&refund_tapscript);
        let (q_pt, _tweak, parity_odd) =
            taproot_tweak_pubkey(&internal_xonly, Some(&merkle_root))
                .map_err(SwapError::Crypto)?;
        let output_xonly = q_pt.x_only_bytes();

        let mut script_pubkey = Vec::with_capacity(34);
        script_pubkey.push(0x51); // OP_1
        script_pubkey.push(0x20); // PUSH32
        script_pubkey.extend_from_slice(&output_xonly);

        let address = encode_bech32m_p2tr(chain.bech32m_hrp, &output_xonly);
        // Self-verify round-trip Bech32m witness-v1 decoding
        let decoded_q = decode_bech32m_p2tr(chain.bech32m_hrp, &address)?;
        if decoded_q != output_xonly {
            return Err(SwapError::Crypto(
                "Bech32m P2TR round-trip mismatch".into(),
            ));
        }

        let mut control_block = [0u8; 33];
        control_block[0] = 0xc0 | (parity_odd as u8);
        control_block[1..33].copy_from_slice(&internal_xonly);

        Ok(Self {
            chain,
            internal_xonly,
            refund_xonly,
            csv_refund_blocks,
            refund_tapscript,
            merkle_root,
            output_xonly,
            output_parity_odd: parity_odd,
            script_pubkey,
            address,
            control_block,
        })
    }
}

/// Pair-agnostic [`SwapLeg`] implementation for any `secp256k1` Taproot UTXO chain
/// (Litecoin Mainnet/Testnet/Regtest, Bitcoin Mainnet/Signet/Regtest, etc.).
#[derive(Clone)]
pub struct UtxoTaprootLeg {
    pub descriptor: UtxoTaprootLockDescriptor,
    pub funding_outpoint: OutPoint,
    pub funding_amount_atomic: u64,
    pub funding_confirmations: u64,
    pub min_confs: u64,
    pub claim_dest_script_pubkey: Vec<u8>,
    pub refund_dest_script_pubkey: Vec<u8>,
    pub fee_atomic: u64,
    pub adaptor_point: AffinePoint,
    pub adaptor_presig: Bip340AdaptorPreSig,
    pub refund_sk: Option<Scalar>,
}

impl std::fmt::Debug for UtxoTaprootLeg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UtxoTaprootLeg")
            .field("descriptor", &self.descriptor)
            .field("funding_outpoint", &self.funding_outpoint)
            .field("funding_amount_atomic", &self.funding_amount_atomic)
            .field("funding_confirmations", &self.funding_confirmations)
            .field("min_confs", &self.min_confs)
            .field("fee_atomic", &self.fee_atomic)
            .field(
                "refund_sk",
                &self.refund_sk.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

impl Drop for UtxoTaprootLeg {
    fn drop(&mut self) {
        if let Some(sk) = self.refund_sk.as_mut() {
            sk.zeroize();
        }
    }
}

impl UtxoTaprootLeg {
    pub fn claim_tx_template(&self) -> Result<Transaction, SwapError> {
        if self.funding_amount_atomic <= self.fee_atomic {
            return Err(SwapError::InvalidProof(format!(
                "{} funding {} <= fee {}",
                self.descriptor.chain.asset_symbol, self.funding_amount_atomic, self.fee_atomic
            )));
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
                value: self.funding_amount_atomic - self.fee_atomic,
                script_pubkey: self.claim_dest_script_pubkey.clone(),
            }],
            lock_time: 0,
        })
    }

    pub fn refund_tx_template(&self) -> Result<Transaction, SwapError> {
        if self.funding_amount_atomic <= self.fee_atomic {
            return Err(SwapError::InvalidProof(format!(
                "{} funding {} <= fee {}",
                self.descriptor.chain.asset_symbol, self.funding_amount_atomic, self.fee_atomic
            )));
        }
        Ok(Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: self.funding_outpoint.clone(),
                script_sig: Vec::new(),
                sequence: self.descriptor.csv_refund_blocks,
                witness: Vec::new(),
            }],
            outputs: vec![TxOut {
                value: self.funding_amount_atomic - self.fee_atomic,
                script_pubkey: self.refund_dest_script_pubkey.clone(),
            }],
            lock_time: 0,
        })
    }

    pub fn claim_sighash(&self) -> Result<[u8; 32], SwapError> {
        let tx = self.claim_tx_template()?;
        let prevout = TxOut {
            value: self.funding_amount_atomic,
            script_pubkey: self.descriptor.script_pubkey.clone(),
        };
        taproot_sighash_default(&tx, 0, &[prevout], None)
    }

    pub fn refund_sighash(&self) -> Result<[u8; 32], SwapError> {
        let tx = self.refund_tx_template()?;
        let prevout = TxOut {
            value: self.funding_amount_atomic,
            script_pubkey: self.descriptor.script_pubkey.clone(),
        };
        taproot_sighash_default(&tx, 0, &[prevout], Some(&self.descriptor.merkle_root))
    }
}

impl SwapLeg for UtxoTaprootLeg {
    fn leg_id(&self) -> &'static str {
        self.descriptor.chain.leg_id
    }

    fn asset_symbol(&self) -> &'static str {
        self.descriptor.chain.asset_symbol
    }

    fn min_confirmations(&self) -> u64 {
        self.min_confs
    }

    fn lock_address(&self) -> Result<String, SwapError> {
        Ok(self.descriptor.address.clone())
    }

    fn verify_lock(&self, expected_amount: u64) -> Result<LockReceipt, SwapError> {
        if self.funding_amount_atomic < expected_amount {
            return Err(SwapError::InvalidProof(format!(
                "{} lock underfunded: have {}, need {expected_amount}",
                self.descriptor.chain.asset_symbol, self.funding_amount_atomic
            )));
        }
        if self.funding_confirmations < self.min_confs {
            return Err(SwapError::InsufficientConfirmations {
                have: self.funding_confirmations,
                need: self.min_confs,
            });
        }
        let sighash = self.claim_sighash()?;
        if !bip340_adaptor_preverify(
            &self.descriptor.output_xonly,
            self.adaptor_point,
            &sighash,
            &self.adaptor_presig,
        ) {
            return Err(SwapError::InvalidProof(format!(
                "{} BIP-340 adaptor pre-signature verification failed",
                self.descriptor.chain.asset_symbol
            )));
        }
        Ok(LockReceipt {
            txid: hex::encode(&self.funding_outpoint.txid),
            amount_atomic: self.funding_amount_atomic,
            confirmations: self.funding_confirmations,
            lock_address: self.descriptor.address.clone(),
        })
    }

    fn claim_with_secret(&self, secret: &[u8; 32]) -> Result<ClaimArtifact, SwapError> {
        let mut t = Scalar::from_be_bytes_exact(secret)
            .ok_or_else(|| SwapError::Crypto("adaptor secret scalar out of range".into()))?;
        if mul_g_ct(t) != self.adaptor_point {
            t.zeroize();
            return Err(SwapError::InvalidProof(
                "supplied secret does not match committed adaptor point T".into(),
            ));
        }
        let sighash = match self.claim_sighash() {
            Ok(sh) => sh,
            Err(e) => {
                t.zeroize();
                return Err(e);
            }
        };
        if !bip340_adaptor_preverify(
            &self.descriptor.output_xonly,
            self.adaptor_point,
            &sighash,
            &self.adaptor_presig,
        ) {
            t.zeroize();
            return Err(SwapError::InvalidProof(
                "BIP-340 adaptor pre-signature invalid before completion".into(),
            ));
        }
        let sig64_res = bip340_adaptor_complete(&self.adaptor_presig, t, self.adaptor_point)
            .map_err(SwapError::Crypto);
        t.zeroize();
        let sig64 = sig64_res?;
        if !bip340_verify(&self.descriptor.output_xonly, &sighash, &sig64) {
            return Err(SwapError::Crypto(
                "completed BIP-340 Taproot signature failed self-verification".into(),
            ));
        }
        let mut tx = self.claim_tx_template()?;
        tx.inputs[0].witness = vec![sig64.to_vec()];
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
            .ok_or_else(|| SwapError::InvalidProof("missing Taproot key-path witness".into()))?;
        if sig_vec.len() != 64 {
            return Err(SwapError::InvalidProof(format!(
                "expected 64-byte Taproot signature, got {} bytes",
                sig_vec.len()
            )));
        }
        let mut sig64 = [0u8; 64];
        sig64.copy_from_slice(sig_vec);
        let sighash = self.claim_sighash()?;
        if !bip340_verify(&self.descriptor.output_xonly, &sighash, &sig64) {
            return Err(SwapError::InvalidProof(
                "on-chain claim signature failed BIP-340 verification".into(),
            ));
        }
        let mut t =
            bip340_adaptor_extract(&self.adaptor_presig, &sig64).map_err(SwapError::Crypto)?;
        if mul_g_ct(t) != self.adaptor_point {
            t.zeroize();
            return Err(SwapError::Crypto(
                "extracted scalar does not match committed adaptor point".into(),
            ));
        }
        let out = t.to_be_bytes();
        t.zeroize();
        Ok(out)
    }

    fn build_refund(&self) -> Result<RefundArtifact, SwapError> {
        let mut sk = self.refund_sk.ok_or_else(|| {
            SwapError::InvalidState("refund_sk required to sign CSV refund".into())
        })?;
        if mul_g_ct(sk).x_only_bytes() != self.descriptor.refund_xonly {
            sk.zeroize();
            return Err(SwapError::Crypto(
                "refund_sk does not match descriptor refund_xonly".into(),
            ));
        }
        let sighash = match self.refund_sighash() {
            Ok(sh) => sh,
            Err(e) => {
                sk.zeroize();
                return Err(e);
            }
        };
        let aux = mastercoin_wire::hash::sha256(&sighash);
        let sig_res = bip340_sign(sk, &sighash, &aux).map_err(SwapError::Crypto);
        sk.zeroize();
        let sig64 = sig_res?;
        if !bip340_verify(&self.descriptor.refund_xonly, &sighash, &sig64) {
            return Err(SwapError::Crypto(
                "CSV refund Tapscript signature failed self-verification".into(),
            ));
        }
        let mut tx = self.refund_tx_template()?;
        tx.inputs[0].witness = vec![
            sig64.to_vec(),
            self.descriptor.refund_tapscript.clone(),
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
    use crate::omni_leg::{OmniPropertyLeg, OMNI_REFERENCE_DUST_SATS};
    use crate::secp340::{bip340_adaptor_presign, taproot_tweak_seckey};
    use crate::swap_leg::{SwapQuote, SwapSession, SwapState};
    use crate::taproot_leg::{TaprootLockDescriptor, TaprootNetwork};
    use mastercoin_wire::hash::sha256;

    #[test]
    fn test_ltc_bech32m_p2tr_encode_decode_and_negative_cases() {
        let internal_x = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"ltc-int"))).x_only_bytes();
        let refund_x = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"ltc-ref"))).x_only_bytes();

        for chain in [
            UtxoChainParams::LITECOIN_MAINNET,
            UtxoChainParams::LITECOIN_TESTNET,
            UtxoChainParams::LITECOIN_REGTEST,
        ] {
            let desc = UtxoTaprootLockDescriptor::derive(chain, internal_x, refund_x, 144).unwrap();
            assert!(desc.address.starts_with(&format!("{}1p", chain.bech32m_hrp)));
            let decoded = decode_bech32m_p2tr(chain.bech32m_hrp, &desc.address).unwrap();
            assert_eq!(decoded, desc.output_xonly);
            // Wrong HRP rejected
            assert!(decode_bech32m_p2tr("bc", &desc.address).is_err());
        }
    }

    #[test]
    fn test_omni_property_to_litecoin_taproot_swap_session_settle_and_refund() {
        let t = Scalar::from_be_bytes_mod_n(&sha256(b"omni-ltc-adaptor-t"));
        let t_pt = mul_g_ct(t);

        // Leg A: Maker locks 50 MSC (property_id = 1) on Bitcoin Signet Taproot
        let omni_int_sk = Scalar::from_be_bytes_mod_n(&sha256(b"omni-maker-int"));
        let omni_ref_sk = Scalar::from_be_bytes_mod_n(&sha256(b"omni-maker-ref"));
        let omni_desc = TaprootLockDescriptor::derive(
            TaprootNetwork::Signet,
            mul_g_ct(omni_int_sk).x_only_bytes(),
            mul_g_ct(omni_ref_sk).x_only_bytes(),
            144,
        )
        .unwrap();
        let (omni_tweaked_sk, _) =
            taproot_tweak_seckey(omni_int_sk, Some(&omni_desc.merkle_root)).unwrap();

        let mut leg_a = OmniPropertyLeg {
            property_id: 1, // MSC
            property_amount: 5_000_000_000,
            descriptor: omni_desc.clone(),
            funding_outpoint: OutPoint {
                txid: [0x11u8; 32],
                vout: 0,
            },
            funding_btc_sats: OMNI_REFERENCE_DUST_SATS + 1_500,
            funding_confirmations: 2,
            min_confs: 1,
            claim_dest_script_pubkey: vec![0x51, 0x20, 0xaa, 0xbb],
            refund_dest_script_pubkey: vec![0x51, 0x20, 0xcc, 0xdd],
            fee_sats: 500,
            adaptor_point: t_pt,
            adaptor_presig: Bip340AdaptorPreSig {
                r_compressed: [0x02; 33],
                s_hat: [0u8; 32],
                negated_t: false,
            },
            maker_refund_sk: Some(omni_ref_sk),
        };
        let sighash_a = leg_a.claim_sighash().unwrap();
        leg_a.adaptor_presig =
            bip340_adaptor_presign(omni_tweaked_sk, t_pt, &sighash_a, &sha256(b"nonce-a")).unwrap();

        // Leg B: Counterparty locks 2.5 LTC on Litecoin Mainnet Taproot (`ltc1p...`)
        let ltc_int_sk = Scalar::from_be_bytes_mod_n(&sha256(b"ltc-taker-int"));
        let ltc_ref_sk = Scalar::from_be_bytes_mod_n(&sha256(b"ltc-taker-ref"));
        let ltc_desc = UtxoTaprootLockDescriptor::derive(
            UtxoChainParams::LITECOIN_MAINNET,
            mul_g_ct(ltc_int_sk).x_only_bytes(),
            mul_g_ct(ltc_ref_sk).x_only_bytes(),
            72,
        )
        .unwrap();
        assert!(ltc_desc.address.starts_with("ltc1p"));
        let (ltc_tweaked_sk, _) =
            taproot_tweak_seckey(ltc_int_sk, Some(&ltc_desc.merkle_root)).unwrap();

        let mut leg_b = UtxoTaprootLeg {
            descriptor: ltc_desc,
            funding_outpoint: OutPoint {
                txid: [0x22u8; 32],
                vout: 1,
            },
            funding_amount_atomic: 250_000_000,
            funding_confirmations: 6,
            min_confs: 6,
            claim_dest_script_pubkey: vec![0x51, 0x20, 0xee, 0xff],
            refund_dest_script_pubkey: vec![0x51, 0x20, 0x12, 0x34],
            fee_atomic: 1_000,
            adaptor_point: t_pt,
            adaptor_presig: Bip340AdaptorPreSig {
                r_compressed: [0x02; 33],
                s_hat: [0u8; 32],
                negated_t: false,
            },
            refund_sk: Some(ltc_ref_sk),
        };
        let sighash_b = leg_b.claim_sighash().unwrap();
        leg_b.adaptor_presig =
            bip340_adaptor_presign(ltc_tweaked_sk, t_pt, &sighash_b, &sha256(b"nonce-b")).unwrap();

        let quote = SwapQuote {
            swap_id: sha256(b"msc-ltc-quote"),
            leg_a_asset: "OMNI".to_string(),
            leg_a_amount: 5_000_000_000,
            leg_b_asset: "LTC".to_string(),
            leg_b_amount: 250_000_000,
            leg_a_refund_blocks: 144,
            leg_b_refund_blocks: 72,
        };

        // 1. Atomic settlement: Omni claim reveals `t` on-chain -> extracted `t` claims LTC!
        let mut session = SwapSession::new(quote.clone(), leg_a.clone(), leg_b.clone());
        session.confirm_leg_a_lock().unwrap();
        session.confirm_leg_b_lock().unwrap();
        let (claim_omni, claim_ltc) = session.settle_atomic(&t.to_be_bytes()).unwrap();
        assert_eq!(session.state, SwapState::Claimed);
        assert_eq!(
            leg_b.extract_secret_from_claim(&claim_ltc).unwrap(),
            t.to_be_bytes()
        );
        assert!(!claim_omni.txid_or_hex.is_empty());

        // 2. Timeout refund path when Leg B never locks
        let mut abort_session = SwapSession::new(quote, leg_a, leg_b);
        abort_session.confirm_leg_a_lock().unwrap();
        let refund_omni = abort_session.refund_leg_a().unwrap();
        assert_eq!(abort_session.state, SwapState::Refunded);
        assert!(!refund_omni.txid_or_hex.is_empty());
    }
}
