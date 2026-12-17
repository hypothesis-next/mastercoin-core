//! P2SH HTLC Omni swap-leg claim and absolute-timelock refund spends (part (b)).
//!
//! The taker claims a P2SH hash-locked Omni funding output by revealing the 32-byte
//! SHA-256 preimage; the maker refunds the same output after the absolute block-height
//! deadline `refund_locktime` via `OP_CHECKLOCKTIMEVERIFY`. Both spends carry the Omni
//! SimpleSend as a Class C `OP_RETURN` output 0, with the reference dust output placed
//! at the highest non-`OP_RETURN` vout exactly as in
//! [`crate::omni_leg::OmniPropertyLeg`] (matching `omnicored`'s `strReference` rule).
//!
//! Why an absolute `OP_CHECKLOCKTIMEVERIFY` deadline instead of a relative `OP_CSV`
//! delay: `OP_CSV` counts the age of *each coin*, but the Omni balance belongs to the
//! *address*. With a relative delay, the maker could fund the lock address with a
//! small early coin, let it age past the delay, then send the real token funding: a
//! refund spending the *old* coin would be valid immediately and move *all* the tokens
//! (the whole address balance) back to the maker, while the taker's claim — spending
//! a different, younger coin — still confirms, reveals the preimage, and then fails
//! its Omni send for insufficient balance. An absolute CLTV deadline is the same for
//! every coin at the address: no older coin can make the refund valid before the
//! deadline, because CLTV checks the transaction's `nLockTime` against the chain
//! height, never the age of the coin being spent.
//!
//! DEDUP NOTE (for review): part (a) (`feat/swap-omni-p2sh-leg-a`) was not present on
//! this branch, so [`OmniP2shSpendLockDescriptor`] below is a minimal local copy of the part
//! (a) HTLC redeem script, updated to the agreed post-review layout
//! (`OP_IF OP_SIZE <0x20> OP_EQUALVERIFY OP_SHA256 <H> OP_EQUALVERIFY <taker_pk>
//! OP_CHECKSIG OP_ELSE <refund_locktime> OP_CHECKLOCKTIMEVERIFY OP_DROP <maker_pk>
//! OP_CHECKSIG OP_ENDIF`). Once part (a) lands with the same layout, delete the local
//! copy and use the part (a) descriptor instead; the spend logic only needs the redeem
//! script bytes, the two pubkeys, and `refund_locktime`.

use mastercoin_tx::crypto::{validate_compressed_pubkey, verify_ecdsa_der, SecretKey};
use mastercoin_tx::sighash::SIGHASH_ALL;
use mastercoin_wire::address::{Address, AddressKind, Network};
use mastercoin_wire::hash::{hash160, sha256, sha256d};
use mastercoin_wire::payload::OmniPayload;
use mastercoin_wire::script::{
    omni_class_c_script, p2sh_script_pubkey, push_data, OP_CHECKSIG, OP_EQUALVERIFY,
};
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE};

use crate::omni_leg::OMNI_REFERENCE_DUST_SATS;
use crate::swap_leg::SwapError;
use crate::taproot_leg::push_script_num;

const OP_IF: u8 = 0x63;
const OP_ELSE: u8 = 0x67;
const OP_ENDIF: u8 = 0x68;
const OP_TRUE: u8 = 0x51;
const OP_FALSE: u8 = 0x00;
const OP_SIZE: u8 = 0x82;
const OP_SHA256: u8 = 0xa8;
const OP_DROP: u8 = 0x75;
const OP_CHECKLOCKTIMEVERIFY: u8 = 0xb1;

/// Final nSequence for the taker claim input (disables relative locktime / RBF signalling).
pub const CLAIM_SEQUENCE_FINAL: u32 = 0xffff_ffff;

/// nSequence for the maker refund input: [`DEFAULT_SEQUENCE`] (`0xffff_fffe`) — anything
/// but `0xffff_ffff` so the transaction `nLockTime` is enforced, with the BIP-68
/// disable flag (bit 31) set so no relative delay applies on top of the absolute
/// CLTV deadline.
pub const REFUND_SEQUENCE: u32 = DEFAULT_SEQUENCE;

/// Largest valid `refund_locktime`: block-height locktimes must stay below 500000000
/// (values at or above switch to UNIX-timestamp semantics, which this height-based
/// HTLC never uses). `499_999_999` also fits the CLTV script-number rules (minimal
/// 4-byte push, well under the 5-byte `CScriptNum` limit).
pub const MAX_REFUND_LOCKTIME: u32 = 499_999_999;

/// Smallest valid `refund_locktime`: 0 would disable the timelock entirely.
pub const MIN_REFUND_LOCKTIME: u32 = 1;

/// Mainnet Exodus address: a swap destination here would let `omnicored` credit the
/// tokens to the Exodus marker address instead of the intended recipient.
pub const EXODUS_ADDRESS: &str = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";

/// Testnet/regtest Exodus address: the off-mainnet counterpart of
/// [`EXODUS_ADDRESS`]. Testnet and regtest share Base58 version bytes, so this
/// address is valid on both test networks and must be rejected there (and, like
/// the mainnet Exodus, on every network).
pub const EXODUS_TESTNET_ADDRESS: &str = "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv";

fn wire_err(e: mastercoin_wire::error::WireError) -> SwapError {
    SwapError::InvalidProof(format!("omni P2SH spend script error: {e}"))
}

/// Minimal local copy of the part (a) P2SH HTLC lock descriptor (post-review layout).
///
/// Redeem script:
/// `OP_IF OP_SIZE <0x20> OP_EQUALVERIFY OP_SHA256 <H> OP_EQUALVERIFY <taker_pk>
/// OP_CHECKSIG OP_ELSE <refund_locktime> OP_CHECKLOCKTIMEVERIFY OP_DROP <maker_pk>
/// OP_CHECKSIG OP_ENDIF`
/// where `H = sha256(preimage)` and `<refund_locktime>` is the minimal script-number
/// encoding of the absolute block-height refund deadline. See the module-level DEDUP
/// NOTE.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmniP2shSpendLockDescriptor {
    pub taker_pubkey: [u8; 33],
    pub maker_pubkey: [u8; 33],
    pub preimage_hash: [u8; 32],
    pub refund_locktime: u32,
    pub redeem_script: Vec<u8>,
    pub script_hash: [u8; 20],
    pub script_pubkey: Vec<u8>,
}

impl OmniP2shSpendLockDescriptor {
    pub fn new(
        taker_pubkey: [u8; 33],
        maker_pubkey: [u8; 33],
        preimage_hash: [u8; 32],
        refund_locktime: u32,
    ) -> Result<Self, SwapError> {
        let redeem_script = build_htlc_redeem_script(
            &taker_pubkey,
            &maker_pubkey,
            &preimage_hash,
            refund_locktime,
        )?;
        let script_hash = hash160(&redeem_script);
        let script_pubkey = p2sh_script_pubkey(&script_hash);
        Ok(Self {
            taker_pubkey,
            maker_pubkey,
            preimage_hash,
            refund_locktime,
            redeem_script,
            script_hash,
            script_pubkey,
        })
    }
}

/// Build the HTLC redeem script shared by the claim and refund spends.
pub fn build_htlc_redeem_script(
    taker_pubkey: &[u8; 33],
    maker_pubkey: &[u8; 33],
    preimage_hash: &[u8; 32],
    refund_locktime: u32,
) -> Result<Vec<u8>, SwapError> {
    validate_compressed_pubkey(taker_pubkey).map_err(SwapError::Crypto)?;
    validate_compressed_pubkey(maker_pubkey).map_err(SwapError::Crypto)?;
    if refund_locktime < MIN_REFUND_LOCKTIME || refund_locktime > MAX_REFUND_LOCKTIME {
        return Err(SwapError::InvalidProof(format!(
            "refund_locktime {refund_locktime} out of range \
             {MIN_REFUND_LOCKTIME}..={MAX_REFUND_LOCKTIME} (block-height CLTV)"
        )));
    }
    let mut s = Vec::with_capacity(170);
    s.push(OP_IF);
    // Pin the preimage to exactly 32 bytes so the claim secret matches the other leg.
    s.push(OP_SIZE);
    s.push(0x01); // Push one byte...
    s.push(0x20); // ...the value 32.
    s.push(OP_EQUALVERIFY);
    s.push(OP_SHA256);
    push_data(&mut s, preimage_hash).map_err(wire_err)?;
    s.push(OP_EQUALVERIFY);
    push_data(&mut s, taker_pubkey).map_err(wire_err)?;
    s.push(OP_CHECKSIG);
    s.push(OP_ELSE);
    s.extend_from_slice(&push_script_num(refund_locktime));
    s.push(OP_CHECKLOCKTIMEVERIFY);
    s.push(OP_DROP);
    push_data(&mut s, maker_pubkey).map_err(wire_err)?;
    s.push(OP_CHECKSIG);
    s.push(OP_ENDIF);
    Ok(s)
}

/// Compute the legacy P2SH `SIGHASH_ALL` digest for `input_index` using `redeem_script`
/// as `scriptCode` (same construction as
/// `mastercoin_escrow::multisig::legacy_p2sh_sighash`, local so `mastercoin-swap` does
/// not need the escrow crate for one function).
pub fn legacy_p2sh_sighash(
    tx: &Transaction,
    input_index: usize,
    redeem_script: &[u8],
) -> Result<[u8; 32], SwapError> {
    if input_index >= tx.inputs.len() {
        return Err(SwapError::InvalidProof(format!(
            "input_index {input_index} out of bounds (tx has {} inputs)",
            tx.inputs.len()
        )));
    }
    let mut tx_copy = tx.clone();
    for (idx, inp) in tx_copy.inputs.iter_mut().enumerate() {
        inp.witness.clear();
        if idx == input_index {
            inp.script_sig = redeem_script.to_vec();
        } else {
            inp.script_sig.clear();
        }
    }
    let mut preimage = tx_copy.serialize_legacy();
    preimage.extend_from_slice(&SIGHASH_ALL.to_le_bytes());
    Ok(sha256d(&preimage))
}

fn exodus_script_pubkey() -> Vec<u8> {
    Address::parse(EXODUS_ADDRESS)
        .expect("Exodus address literal is a valid mainnet P2PKH address")
        .script_pubkey()
}

fn exodus_testnet_script_pubkey() -> Vec<u8> {
    Address::parse(EXODUS_TESTNET_ADDRESS)
        .expect("testnet Exodus address literal is a valid testnet P2PKH address")
        .script_pubkey()
}

/// True when `script` pays either network's Exodus address (mainnet or
/// testnet/regtest). Both are rejected on every network: the P2PKH script does
/// not carry the Base58 version byte, so the check is network-independent.
fn is_exodus_script(script: &[u8]) -> bool {
    script == exodus_script_pubkey().as_slice()
        || script == exodus_testnet_script_pubkey().as_slice()
}

/// Testnet and regtest share Base58Check version bytes (`0x6f` P2PKH / `0xc4` P2SH),
/// so [`Address::parse`] reports either as [`Network::Testnet`]; only Bech32(m)
/// (`tb1...` vs `bcrt1...`) distinguishes them. Accept a Base58 address on either test
/// network, but require an exact network match otherwise.
fn networks_compatible(declared: Network, decoded: Network, kind: &AddressKind) -> bool {
    if declared == decoded {
        return true;
    }
    matches!(
        (declared, decoded),
        (Network::Testnet, Network::Regtest) | (Network::Regtest, Network::Testnet)
    ) && matches!(kind, AddressKind::P2pkh(_) | AddressKind::P2sh(_))
}

/// Claim/refund spend context for one P2SH HTLC Omni funding output.
///
/// Destinations are human-readable addresses plus the swap [`Network`]; the output
/// scripts are derived from the decoded address at template time and rejected before
/// signing when they would misroute the Omni tokens (see
/// [`OmniP2shSpend::claim_dest_script`]).
#[derive(Clone, Debug)]
pub struct OmniP2shSpend {
    pub lock: OmniP2shSpendLockDescriptor,
    pub funding_outpoint: OutPoint,
    pub funding_btc_sats: u64,
    pub property_id: u32,
    pub property_amount: u64,
    pub fee_sats: u64,
    pub network: Network,
    pub claim_dest_address: String,
    pub refund_dest_address: String,
}

impl OmniP2shSpend {
    /// Build the Class C `OP_RETURN` Omni SimpleSend script for `(property_id, amount)`.
    pub fn omni_send_script(&self) -> Vec<u8> {
        let payload = OmniPayload::SimpleSend {
            property_id: self.property_id,
            amount: self.property_amount,
        };
        omni_class_c_script(&payload.encode(), true)
            .expect("16-byte Omni SimpleSend payload always fits relay limit")
    }

    /// Decode and validate one destination address, deriving its output script.
    ///
    /// Rejects (before signing):
    /// - empty addresses;
    /// - addresses that fail to decode;
    /// - either network's Exodus address (mainnet or testnet/regtest) and the
    ///   lock address itself, on every network;
    /// - addresses decoded for a different network than the swap (a Base58 address
    ///   is accepted on either test network since they share version bytes);
    /// - on mainnet, witness (SegWit/Taproot) addresses that have to receive the
    ///   tokens: mainnet `omnicored` ignores witness outputs, so a claim would credit
    ///   the maker (when there is P2PKH/P2SH change) or the lock address, and a refund
    ///   would leave the tokens at the lock address. `allow_witness_on_mainnet` is only
    ///   for an output that carries BTC and no tokens.
    fn resolve_dest_script(
        &self,
        role: &str,
        address: &str,
        allow_witness_on_mainnet: bool,
    ) -> Result<Vec<u8>, SwapError> {
        let trimmed = address.trim();
        if trimmed.is_empty() {
            return Err(SwapError::InvalidProof(format!(
                "Omni P2SH {role} destination address is empty"
            )));
        }
        let decoded = Address::parse(trimmed).map_err(|e| {
            SwapError::InvalidProof(format!(
                "Omni P2SH {role} destination address invalid: {e}"
            ))
        })?;
        let script = decoded.script_pubkey();
        if script.is_empty() {
            return Err(SwapError::InvalidProof(format!(
                "Omni P2SH {role} destination {trimmed} derives an empty script"
            )));
        }
        if is_exodus_script(&script) {
            return Err(SwapError::InvalidProof(format!(
                "Omni P2SH {role} destination must not be the Exodus address"
            )));
        }
        if script == self.lock.script_pubkey {
            return Err(SwapError::InvalidProof(format!(
                "Omni P2SH {role} destination must not be the lock address itself"
            )));
        }
        if !networks_compatible(self.network, decoded.network, &decoded.kind) {
            return Err(SwapError::InvalidProof(format!(
                "Omni P2SH {role} destination {trimmed} is for {:?}, swap network is {:?}",
                decoded.network, self.network
            )));
        }
        if self.network == Network::Mainnet
            && !allow_witness_on_mainnet
            && !matches!(
                decoded.kind,
                AddressKind::P2pkh(_) | AddressKind::P2sh(_)
            )
        {
            return Err(SwapError::InvalidProof(format!(
                "Omni P2SH {role} destination {trimmed} is a witness address, which \
                 mainnet Omni ignores; use P2PKH or P2SH"
            )));
        }
        Ok(script)
    }

    /// Taker claim destination script, validated for the swap network: on mainnet only
    /// P2PKH or P2SH (mainnet Omni ignores witness outputs, which would misroute the
    /// tokens to the maker or back to the lock); the Exodus, lock-address and empty
    /// rejections apply on every network.
    pub fn claim_dest_script(&self) -> Result<Vec<u8>, SwapError> {
        self.resolve_dest_script("taker claim", &self.claim_dest_address, false)
    }

    /// Maker refund destination script, under the same rules as
    /// [`Self::claim_dest_script`]: on mainnet only P2PKH or P2SH. A refund has no other
    /// output that could be credited, so with a witness address `omnicored` would treat
    /// it as a send to self and the tokens would stay at the lock address.
    pub fn refund_dest_script(&self) -> Result<Vec<u8>, SwapError> {
        self.resolve_dest_script("maker refund", &self.refund_dest_address, false)
    }

    /// Script for the maker's BTC change in the taker claim. It carries no tokens, so a
    /// mainnet witness address is fine here; refusing one would let the maker's choice
    /// of address block the taker's claim.
    fn maker_change_script(&self) -> Result<Vec<u8>, SwapError> {
        self.resolve_dest_script("maker refund", &self.refund_dest_address, true)
    }

    /// Reject Omni sends that `omnicored` would refuse after the preimage is public.
    fn check_property(&self) -> Result<(), SwapError> {
        if self.property_id == 0 {
            return Err(SwapError::InvalidProof(
                "Omni P2SH property_id must be non-zero (Omni has no property 0)".to_string(),
            ));
        }
        if self.property_amount == 0 {
            return Err(SwapError::InvalidProof(
                "Omni P2SH property_amount must be non-zero".to_string(),
            ));
        }
        if self.property_amount > i64::MAX as u64 {
            return Err(SwapError::InvalidProof(format!(
                "Omni P2SH property_amount {} exceeds i64::MAX; Omni amounts are int64",
                self.property_amount
            )));
        }
        Ok(())
    }

    fn min_needed_sats(&self) -> Result<u64, SwapError> {
        OMNI_REFERENCE_DUST_SATS
            .checked_add(self.fee_sats)
            .ok_or_else(|| SwapError::InvalidProof("Omni fee_sats overflow".to_string()))
    }

    fn check_funding(&self) -> Result<u64, SwapError> {
        let min_needed = self.min_needed_sats()?;
        if self.funding_btc_sats < min_needed {
            return Err(SwapError::InvalidProof(format!(
                "Omni P2SH lock funding {} sats < dust+fee {} sats",
                self.funding_btc_sats, min_needed
            )));
        }
        Ok(min_needed)
    }

    /// Unsigned taker claim transaction template.
    ///
    /// Output order matches [`crate::omni_leg::OmniPropertyLeg::claim_tx_template`]:
    /// output 0 is the Class C `OP_RETURN` Omni SimpleSend, optional maker change
    /// (`>= 546` sats) sits before the taker output, and the final (highest
    /// non-`OP_RETURN` vout) output is the taker reference dust. The input spends the
    /// P2SH lock with final nSequence.
    pub fn claim_tx_template(&self) -> Result<Transaction, SwapError> {
        self.check_property()?;
        let claim_script = self.claim_dest_script()?;
        let change_script = self.maker_change_script()?;
        let min_needed = self.check_funding()?;
        let mut outputs = vec![TxOut {
            value: 0,
            script_pubkey: self.omni_send_script(),
        }];
        let change = self.funding_btc_sats - min_needed;
        if change >= OMNI_REFERENCE_DUST_SATS {
            outputs.push(TxOut {
                value: change,
                script_pubkey: change_script,
            });
        }
        outputs.push(TxOut {
            value: OMNI_REFERENCE_DUST_SATS,
            script_pubkey: claim_script,
        });
        Ok(Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: self.funding_outpoint.clone(),
                script_sig: Vec::new(),
                sequence: CLAIM_SEQUENCE_FINAL,
                witness: Vec::new(),
            }],
            outputs,
            lock_time: 0,
        })
    }

    /// Legacy P2SH `SIGHASH_ALL` digest for the claim template over the redeem script.
    pub fn claim_sighash(&self) -> Result<[u8; 32], SwapError> {
        let tx = self.claim_tx_template()?;
        legacy_p2sh_sighash(&tx, 0, &self.lock.redeem_script)
    }

    /// Sign the claim with the taker key and preimage.
    ///
    /// scriptSig: `<sig_taker+01> <preimage> OP_TRUE <redeem_script>`.
    pub fn sign_claim(
        &self,
        taker_sk: &SecretKey,
        preimage: &[u8; 32],
    ) -> Result<Transaction, SwapError> {
        // Template first: property, destinations and funding are validated before any
        // signing happens.
        let mut tx = self.claim_tx_template()?;
        if !taker_sk.compressed {
            return Err(SwapError::Crypto(
                "taker key must be compressed to match the HTLC redeem script".to_string(),
            ));
        }
        let taker_pk = taker_sk.compressed_pubkey();
        if taker_pk != self.lock.taker_pubkey {
            return Err(SwapError::InvalidProof(
                "taker signing key does not match the HTLC lock".to_string(),
            ));
        }
        if sha256(preimage) != self.lock.preimage_hash {
            return Err(SwapError::InvalidProof(
                "preimage does not match the HTLC hash lock".to_string(),
            ));
        }
        let sighash = legacy_p2sh_sighash(&tx, 0, &self.lock.redeem_script)?;
        let der = taker_sk.sign_ecdsa_der(&sighash);
        if !verify_ecdsa_der(&taker_pk, &sighash, &der).map_err(SwapError::Crypto)? {
            return Err(SwapError::Crypto(
                "internal self-verify failed for P2SH HTLC claim signature".to_string(),
            ));
        }
        let mut sig_with_hashtype = der;
        sig_with_hashtype.push(SIGHASH_ALL as u8);

        let mut script_sig = Vec::new();
        push_data(&mut script_sig, &sig_with_hashtype).map_err(wire_err)?;
        push_data(&mut script_sig, preimage).map_err(wire_err)?;
        script_sig.push(OP_TRUE);
        push_data(&mut script_sig, &self.lock.redeem_script).map_err(wire_err)?;

        tx.inputs[0].script_sig = script_sig;
        Ok(tx)
    }

    /// Unsigned maker CLTV refund transaction template paying the Omni SimpleSend back
    /// to the refund destination (mirrors
    /// [`crate::omni_leg::OmniPropertyLeg::refund_tx_template`], with the relative CSV
    /// delay replaced by the absolute `refund_locktime` deadline: `nLockTime` is the
    /// deadline and the input nSequence is [`REFUND_SEQUENCE`], so the refund is valid
    /// on-chain only once the chain reaches the deadline, for every coin alike).
    pub fn refund_tx_template(&self) -> Result<Transaction, SwapError> {
        self.check_property()?;
        let refund_script = self.refund_dest_script()?;
        self.check_funding()?;
        let refund_val = self.funding_btc_sats - self.fee_sats;
        Ok(Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: self.funding_outpoint.clone(),
                script_sig: Vec::new(),
                sequence: REFUND_SEQUENCE,
                witness: Vec::new(),
            }],
            outputs: vec![
                TxOut {
                    value: 0,
                    script_pubkey: self.omni_send_script(),
                },
                TxOut {
                    value: refund_val,
                    script_pubkey: refund_script,
                },
            ],
            lock_time: self.lock.refund_locktime,
        })
    }

    /// Legacy P2SH `SIGHASH_ALL` digest for the refund template over the redeem script.
    pub fn refund_sighash(&self) -> Result<[u8; 32], SwapError> {
        let tx = self.refund_tx_template()?;
        legacy_p2sh_sighash(&tx, 0, &self.lock.redeem_script)
    }

    /// Sign the refund with the maker key (valid on-chain once the chain reaches
    /// `refund_locktime`).
    ///
    /// scriptSig: `<sig_maker+01> OP_FALSE <redeem_script>`.
    pub fn sign_refund(&self, maker_sk: &SecretKey) -> Result<Transaction, SwapError> {
        // Template first: property, destination and funding are validated before any
        // signing happens.
        let mut tx = self.refund_tx_template()?;
        if !maker_sk.compressed {
            return Err(SwapError::Crypto(
                "maker key must be compressed to match the HTLC redeem script".to_string(),
            ));
        }
        let maker_pk = maker_sk.compressed_pubkey();
        if maker_pk != self.lock.maker_pubkey {
            return Err(SwapError::InvalidProof(
                "maker signing key does not match the HTLC lock".to_string(),
            ));
        }
        let sighash = legacy_p2sh_sighash(&tx, 0, &self.lock.redeem_script)?;
        let der = maker_sk.sign_ecdsa_der(&sighash);
        if !verify_ecdsa_der(&maker_pk, &sighash, &der).map_err(SwapError::Crypto)? {
            return Err(SwapError::Crypto(
                "internal self-verify failed for P2SH HTLC refund signature".to_string(),
            ));
        }
        let mut sig_with_hashtype = der;
        sig_with_hashtype.push(SIGHASH_ALL as u8);

        let mut script_sig = Vec::new();
        push_data(&mut script_sig, &sig_with_hashtype).map_err(wire_err)?;
        script_sig.push(OP_FALSE);
        push_data(&mut script_sig, &self.lock.redeem_script).map_err(wire_err)?;

        tx.inputs[0].script_sig = script_sig;
        Ok(tx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_wire::script::parse_omni_class_c_script;

    /// Fixed absolute refund deadline (block height) used by the test fixtures.
    const TEST_REFUND_LOCKTIME: u32 = 900_000;

    fn test_key(seed: &[u8]) -> SecretKey {
        let mut material = sha256(seed);
        for _ in 0..8 {
            if let Ok(sk) = SecretKey::from_bytes(material, Network::Regtest) {
                return sk;
            }
            material = sha256(&material);
        }
        panic!("no valid test key for seed");
    }

    fn test_keys() -> (SecretKey, SecretKey) {
        (
            test_key(b"p2sh-swap-test-taker"),
            test_key(b"p2sh-swap-test-maker"),
        )
    }

    fn test_spend(funding_btc_sats: u64, fee_sats: u64) -> (OmniP2shSpend, [u8; 32]) {
        test_spend_on_network(funding_btc_sats, fee_sats, Network::Regtest)
    }

    fn test_spend_on_network(
        funding_btc_sats: u64,
        fee_sats: u64,
        network: Network,
    ) -> (OmniP2shSpend, [u8; 32]) {
        let (taker_sk, maker_sk) = test_keys();
        let taker_pk = taker_sk.compressed_pubkey();
        let maker_pk = maker_sk.compressed_pubkey();
        let preimage = sha256(b"p2sh-swap-test-preimage");
        let lock = OmniP2shSpendLockDescriptor::new(
            taker_pk,
            maker_pk,
            sha256(&preimage),
            TEST_REFUND_LOCKTIME,
        )
        .expect("valid lock");
        let spend = OmniP2shSpend {
            lock,
            funding_outpoint: OutPoint::from_display_hex(
                "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                1,
            )
            .unwrap(),
            funding_btc_sats,
            property_id: 1,
            property_amount: 50_000_000,
            fee_sats,
            network,
            claim_dest_address: Address::p2pkh_from_pubkey(&taker_pk, network).encode(),
            refund_dest_address: Address::p2pkh_from_pubkey(&maker_pk, network).encode(),
        };
        (spend, preimage)
    }

    /// Assert `result` is an `InvalidProof` whose message contains `needle`.
    #[track_caller]
    fn assert_invalid_proof<T: std::fmt::Debug>(
        result: Result<T, SwapError>,
        needle: &str,
    ) {
        match result {
            Ok(v) => panic!("expected InvalidProof containing {needle:?}, got Ok({v:?})"),
            Err(SwapError::InvalidProof(msg)) => {
                assert!(
                    msg.contains(needle),
                    "error {msg:?} must mention {needle:?}"
                )
            }
            Err(other) => panic!("expected InvalidProof containing {needle:?}, got {other:?}"),
        }
    }

    /// Split a scriptSig into raw items: single opcode bytes stay bare, pushes expand.
    /// Returns the sequence of (is_push, bytes) tokens.
    fn tokenize_script_sig(script_sig: &[u8]) -> Vec<(bool, Vec<u8>)> {
        let mut tokens = Vec::new();
        let mut pos = 0usize;
        while pos < script_sig.len() {
            let op = script_sig[pos];
            pos += 1;
            if op <= 75 {
                let len = op as usize;
                tokens.push((true, script_sig[pos..pos + len].to_vec()));
                pos += len;
            } else if op == 0x4c {
                let len = script_sig[pos] as usize;
                pos += 1;
                tokens.push((true, script_sig[pos..pos + len].to_vec()));
                pos += len;
            } else {
                tokens.push((false, vec![op]));
            }
        }
        tokens
    }

    /// Strict BIP-66 DER INTEGER parse into a 32-byte big-endian value: a `0x00`
    /// lead byte is accepted only as the mandatory pad for a top-bit-set value.
    fn parse_der_integer(bytes: &[u8]) -> [u8; 32] {
        assert!((1..=33).contains(&bytes.len()), "DER integer length 1..=33");
        let value = if bytes.len() == 33 {
            assert_eq!(bytes[0], 0x00, "33-byte DER integer needs 0x00 pad");
            assert!(bytes[1] >= 0x80, "0x00 pad only valid for top-bit-set value");
            &bytes[1..]
        } else {
            assert_ne!(bytes[0], 0x00, "DER integer must be minimal");
            assert!(bytes[0] < 0x80, "DER integer must be positive");
            bytes
        };
        let mut out = [0u8; 32];
        out[32 - value.len()..].copy_from_slice(value);
        out
    }

    /// Strict minimal DER parse returning (r, s) as 32-byte big-endian values.
    fn parse_der_minimal(der: &[u8]) -> ([u8; 32], [u8; 32]) {
        assert!((8..=72).contains(&der.len()), "DER length 8..=72");
        assert_eq!(der[0], 0x30, "DER must start with 0x30 SEQUENCE");
        assert_eq!(der[1] as usize, der.len() - 2, "DER length must match");
        assert_eq!(der[2], 0x02, "DER r must be INTEGER");
        let r_len = der[3] as usize;
        assert!((1..=33).contains(&r_len), "DER r length 1..=33");
        assert!(4 + r_len + 2 <= der.len(), "DER truncated before s");
        let r = parse_der_integer(&der[4..4 + r_len]);
        let s_off = 4 + r_len;
        assert_eq!(der[s_off], 0x02, "DER s must be INTEGER");
        let s_len = der[s_off + 1] as usize;
        assert!((1..=33).contains(&s_len), "DER s length 1..=33");
        assert_eq!(s_off + 2 + s_len, der.len(), "DER must end after s");
        let s = parse_der_integer(&der[s_off + 2..s_off + 2 + s_len]);
        (r, s)
    }

    #[test]
    fn test_redeem_script_exact_cltv_layout() {
        let (spend, _) = test_spend(10_000, 500);
        let lock = &spend.lock;
        assert_eq!(lock.refund_locktime, TEST_REFUND_LOCKTIME);
        // Fully literal expected bytes for the fixed test params: every opcode and
        // every push length is written out; only the key/hash material comes from
        // the fixtures.
        let mut expected = Vec::new();
        expected.push(OP_IF); // 0x63
        expected.push(OP_SIZE); // 0x82: preimage length ...
        expected.push(0x01); // ... pushed as one byte ...
        expected.push(0x20); // ... the value 32.
        expected.push(OP_EQUALVERIFY); // 0x88
        expected.push(OP_SHA256); // 0xa8
        expected.push(0x20); // push 32-byte preimage hash
        expected.extend_from_slice(&lock.preimage_hash);
        expected.push(OP_EQUALVERIFY);
        expected.push(0x21); // push 33-byte taker pubkey
        expected.extend_from_slice(&lock.taker_pubkey);
        expected.push(OP_CHECKSIG);
        expected.push(OP_ELSE);
        // 900_000 = 0x0DBBA0, minimal script number: 0x03 0xA0 0xBB 0x0D.
        expected.extend_from_slice(&[0x03, 0xA0, 0xBB, 0x0D]);
        expected.push(OP_CHECKLOCKTIMEVERIFY); // 0xb1 (absolute deadline, not CSV)
        expected.push(OP_DROP);
        expected.push(0x21); // push 33-byte maker pubkey
        expected.extend_from_slice(&lock.maker_pubkey);
        expected.push(OP_CHECKSIG);
        expected.push(OP_ENDIF);
        assert_eq!(lock.redeem_script, expected);
        assert_eq!(lock.script_hash, hash160(&lock.redeem_script));
        assert_eq!(lock.script_pubkey, p2sh_script_pubkey(&lock.script_hash));
        assert_eq!(lock.script_pubkey.len(), 23);
    }

    #[test]
    fn test_claim_branch_pins_32_byte_preimage() {
        let (spend, _) = test_spend(10_000, 500);
        let s = &spend.lock.redeem_script;
        // Literal opening bytes: OP_IF OP_SIZE <1-byte push of 32> OP_EQUALVERIFY
        // OP_SHA256 <32-byte hash push>, in that order.
        assert_eq!(&s[..7], &[0x63, 0x82, 0x01, 0x20, 0x88, 0xa8, 0x20]);
        assert_eq!(&s[7..39], &spend.lock.preimage_hash);
        assert_eq!(s[39], OP_EQUALVERIFY);
    }

    #[test]
    fn test_refund_branch_is_cltv_not_csv() {
        let (spend, _) = test_spend(10_000, 500);
        let s = &spend.lock.redeem_script;
        // Literal ELSE-branch tail: OP_ELSE <900_000 push> OP_CHECKLOCKTIMEVERIFY
        // OP_DROP <maker pubkey push> OP_CHECKSIG OP_ENDIF.
        let mut tail = vec![OP_ELSE, 0x03, 0xA0, 0xBB, 0x0D, OP_CHECKLOCKTIMEVERIFY, OP_DROP, 0x21];
        tail.extend_from_slice(&spend.lock.maker_pubkey);
        tail.push(OP_CHECKSIG);
        tail.push(OP_ENDIF);
        assert!(
            s.ends_with(&tail),
            "refund branch must end with the CLTV tail"
        );
        assert_eq!(OP_CHECKLOCKTIMEVERIFY, 0xb1);
    }

    #[test]
    fn test_claim_scriptsig_exact_push_layout() {
        let (spend, preimage) = test_spend(10_000, 500);
        let (taker_sk, _) = test_keys();
        let tx = spend.sign_claim(&taker_sk, &preimage).expect("sign_claim");
        let tokens = tokenize_script_sig(&tx.inputs[0].script_sig);
        assert_eq!(tokens.len(), 4, "claim scriptSig must have 4 tokens");
        // Token 0: <sig_taker + SIGHASH_ALL>
        assert!(tokens[0].0, "token 0 must be a push");
        let sig = &tokens[0].1;
        // Canonical DER (8..=72 bytes) plus the 1-byte hashtype.
        assert!((9..=73).contains(&sig.len()), "DER+hashtype len, got {}", sig.len());
        assert_eq!(*sig.last().unwrap(), SIGHASH_ALL as u8);
        // Token 1: <preimage>
        assert!(tokens[1].0, "token 1 must be a push");
        assert_eq!(tokens[1].1, preimage.to_vec());
        // Token 2: OP_TRUE (bare opcode, not a push)
        assert_eq!(tokens[2], (false, vec![OP_TRUE]));
        // Token 3: <redeem_script> last
        assert!(tokens[3].0, "token 3 must be a push");
        assert_eq!(tokens[3].1, spend.lock.redeem_script);
    }

    #[test]
    fn test_refund_scriptsig_exact_push_layout() {
        let (spend, _) = test_spend(10_000, 500);
        let (_, maker_sk) = test_keys();
        let tx = spend.sign_refund(&maker_sk).expect("sign_refund");
        let tokens = tokenize_script_sig(&tx.inputs[0].script_sig);
        assert_eq!(tokens.len(), 3, "refund scriptSig must have 3 tokens");
        assert!(tokens[0].0, "token 0 must be a push");
        let sig = &tokens[0].1;
        // Canonical DER (8..=72 bytes) plus the 1-byte hashtype.
        assert!((9..=73).contains(&sig.len()), "DER+hashtype len, got {}", sig.len());
        assert_eq!(*sig.last().unwrap(), SIGHASH_ALL as u8);
        // OP_FALSE is OP_0 (0x00): the empty push, encoded as a single 0x00
        // length byte with zero data bytes. That is the minimal encoding per
        // SCRIPT_VERIFY_MINIMALDATA (byte-identical to push_data(&[])), so the
        // tokenizer reports it as (true, []) - a push - unlike OP_TRUE (0x51),
        // which is a bare numeric opcode. The empty vector selects ELSE.
        assert_eq!(tokens[1], (true, vec![]));
        // Pin the minimal single-byte encoding so a non-minimal 0x4c 0x00 or
        // 0x01 0x00 false cannot pass: token 0 is a short push (sig <= 73
        // bytes), so the false byte sits exactly at 1 + sig.len().
        assert_eq!(tx.inputs[0].script_sig[0] as usize, sig.len());
        assert_eq!(
            tx.inputs[0].script_sig[1 + sig.len()],
            OP_FALSE,
            "refund false token must be a single OP_FALSE (0x00) byte"
        );
        assert!(tokens[2].0, "token 2 must be a push");
        assert_eq!(tokens[2].1, spend.lock.redeem_script);
    }

    /// Highest non-OP_RETURN output, mirroring `omnicored`'s `strReference` selection.
    fn highest_non_op_return(outputs: &[TxOut]) -> &TxOut {
        outputs
            .iter()
            .rev()
            .find(|o| o.script_pubkey.first().copied() != Some(0x6a))
            .expect("non-OP_RETURN output")
    }

    #[test]
    fn test_claim_output_ordering_with_change() {
        let (spend, preimage) = test_spend(10_000, 500);
        let (taker_sk, _) = test_keys();
        let claim_spk = spend.claim_dest_script().unwrap();
        let refund_spk = spend.refund_dest_script().unwrap();
        let expected_change = 10_000 - 500 - OMNI_REFERENCE_DUST_SATS;
        assert!(expected_change >= OMNI_REFERENCE_DUST_SATS);

        let tx = spend.sign_claim(&taker_sk, &preimage).expect("sign_claim");
        assert_eq!(tx.outputs.len(), 3);
        // Output 0: Class C OP_RETURN Omni SimpleSend.
        assert_eq!(tx.outputs[0].value, 0);
        let payload = parse_omni_class_c_script(&tx.outputs[0].script_pubkey)
            .expect("valid Class C OP_RETURN");
        assert_eq!(
            OmniPayload::decode(&payload).unwrap(),
            OmniPayload::SimpleSend {
                property_id: 1,
                amount: 50_000_000
            }
        );
        // Change before the taker output.
        assert_eq!(tx.outputs[1].value, expected_change);
        assert_eq!(tx.outputs[1].script_pubkey, refund_spk);
        // Highest non-OP_RETURN vout: taker reference dust.
        assert_eq!(tx.outputs[2].value, OMNI_REFERENCE_DUST_SATS);
        assert_eq!(tx.outputs[2].script_pubkey, claim_spk);
        let highest = highest_non_op_return(&tx.outputs);
        assert_eq!(highest.script_pubkey, claim_spk);
    }

    #[test]
    fn test_claim_output_ordering_without_change() {
        // change = 1591 - 500 - 546 = 545 < dust -> omitted.
        let (spend, preimage) = test_spend(1_591, 500);
        let (taker_sk, _) = test_keys();
        let claim_spk = spend.claim_dest_script().unwrap();
        let tx = spend.sign_claim(&taker_sk, &preimage).expect("sign_claim");
        assert_eq!(tx.outputs.len(), 2);
        assert_eq!(tx.outputs[0].value, 0);
        assert!(parse_omni_class_c_script(&tx.outputs[0].script_pubkey).is_some());
        assert_eq!(tx.outputs[1].value, OMNI_REFERENCE_DUST_SATS);
        assert_eq!(tx.outputs[1].script_pubkey, claim_spk);
    }

    #[test]
    fn test_refund_output_ordering_and_sequences() {
        let (spend, _) = test_spend(10_000, 500);
        let (_, maker_sk) = test_keys();
        let tx = spend.sign_refund(&maker_sk).expect("sign_refund");
        assert_eq!(tx.version, 2);
        assert_eq!(tx.outputs.len(), 2);
        assert_eq!(tx.outputs[0].value, 0);
        let payload = parse_omni_class_c_script(&tx.outputs[0].script_pubkey)
            .expect("valid Class C OP_RETURN");
        assert_eq!(
            OmniPayload::decode(&payload).unwrap(),
            OmniPayload::SimpleSend {
                property_id: 1,
                amount: 50_000_000
            }
        );
        assert_eq!(tx.outputs[1].value, 10_000 - 500);
        assert_eq!(
            tx.outputs[1].script_pubkey,
            spend.refund_dest_script().unwrap()
        );
        // Absolute CLTV refund: nLockTime is the deadline, and the input nSequence
        // must not be 0xffffffff (which would disable nLockTime enforcement).
        assert_eq!(tx.lock_time, TEST_REFUND_LOCKTIME);
        assert_eq!(tx.inputs[0].sequence, REFUND_SEQUENCE);
        assert_eq!(REFUND_SEQUENCE, 0xffff_fffe);
        assert_ne!(tx.inputs[0].sequence, 0xffff_ffff);

        // Claim input is final with no locktime.
        let (taker_sk, _) = test_keys();
        let (spend, preimage) = test_spend(10_000, 500);
        let claim = spend.sign_claim(&taker_sk, &preimage).expect("sign_claim");
        assert_eq!(claim.version, 2);
        assert_eq!(claim.inputs[0].sequence, CLAIM_SEQUENCE_FINAL);
        assert_eq!(CLAIM_SEQUENCE_FINAL, 0xffff_ffff);
        assert_eq!(claim.lock_time, 0);
    }

    #[test]
    fn test_refund_deadline_same_for_every_coin() {
        // Crate-level model of the review's older-coin attack: two spends over the
        // same lock but different funding coins (an aged early coin vs the real
        // funding coin) build identical refund timelocks, because CLTV checks the
        // transaction nLockTime against the chain height, never the age of the coin
        // being spent. No older coin at the lock address can make the refund valid
        // before the absolute deadline.
        let (mut old_coin, _) = test_spend(10_000, 500);
        old_coin.funding_outpoint = OutPoint::from_display_hex(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            0,
        )
        .unwrap();
        let (new_coin, _) = test_spend(10_000, 500);
        let old_tx = old_coin.refund_tx_template().unwrap();
        let new_tx = new_coin.refund_tx_template().unwrap();
        assert_eq!(old_tx.lock_time, TEST_REFUND_LOCKTIME);
        assert_eq!(new_tx.lock_time, TEST_REFUND_LOCKTIME);
        assert_eq!(old_tx.inputs[0].sequence, REFUND_SEQUENCE);
        assert_eq!(new_tx.inputs[0].sequence, REFUND_SEQUENCE);
        // The timelock commits nothing coin-specific.
        assert_eq!(old_tx.lock_time, new_tx.lock_time);
        assert_eq!(old_tx.inputs[0].sequence, new_tx.inputs[0].sequence);
    }

    #[test]
    fn test_sighash_changes_if_any_output_changes() {
        let (spend, _) = test_spend(10_000, 500);
        for (label, template, sighash_fn) in [
            (
                "claim",
                spend.claim_tx_template().unwrap(),
                spend.claim_sighash().unwrap(),
            ),
            (
                "refund",
                spend.refund_tx_template().unwrap(),
                spend.refund_sighash().unwrap(),
            ),
        ] {
            for i in 0..template.outputs.len() {
                let mut mutated = template.clone();
                mutated.outputs[i].value = mutated.outputs[i].value.wrapping_add(1);
                let h = legacy_p2sh_sighash(&mutated, 0, &spend.lock.redeem_script).unwrap();
                assert_ne!(h, sighash_fn, "{label} output {i} value must affect sighash");

                let mut mutated = template.clone();
                let last = mutated.outputs[i].script_pubkey.len() - 1;
                mutated.outputs[i].script_pubkey[last] ^= 0x01;
                let h = legacy_p2sh_sighash(&mutated, 0, &spend.lock.redeem_script).unwrap();
                assert_ne!(h, sighash_fn, "{label} output {i} script must affect sighash");
            }
        }
        // The refund signature commits to the absolute deadline: changing nLockTime
        // or nSequence changes the sighash.
        let refund = spend.refund_tx_template().unwrap();
        let refund_hash = spend.refund_sighash().unwrap();
        let mut mutated = refund.clone();
        mutated.lock_time = mutated.lock_time.wrapping_add(1);
        let h = legacy_p2sh_sighash(&mutated, 0, &spend.lock.redeem_script).unwrap();
        assert_ne!(h, refund_hash, "refund nLockTime must affect sighash");
        let mut mutated = refund.clone();
        mutated.inputs[0].sequence = mutated.inputs[0].sequence.wrapping_add(1);
        let h = legacy_p2sh_sighash(&mutated, 0, &spend.lock.redeem_script).unwrap();
        assert_ne!(h, refund_hash, "refund nSequence must affect sighash");
        // Claim and refund commit to different templates.
        assert_ne!(spend.claim_sighash().unwrap(), spend.refund_sighash().unwrap());
    }

    /// secp256k1 curve order / 2 (BIP-62 low-S bound), big-endian.
    const HALF_N: [u8; 32] = [
        0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46,
        0x68, 0x1b, 0x20, 0xa0,
    ];

    #[test]
    fn test_signatures_verify_and_are_low_s() {
        let (spend, preimage) = test_spend(10_000, 500);
        let (taker_sk, maker_sk) = test_keys();

        let claim = spend.sign_claim(&taker_sk, &preimage).expect("sign_claim");
        let claim_tokens = tokenize_script_sig(&claim.inputs[0].script_sig);
        let claim_sig = &claim_tokens[0].1;
        let claim_der = &claim_sig[..claim_sig.len() - 1];
        let claim_sighash = spend.claim_sighash().unwrap();
        assert!(verify_ecdsa_der(&spend.lock.taker_pubkey, &claim_sighash, claim_der).unwrap());
        // Wrong pubkey must not verify.
        assert!(!verify_ecdsa_der(&spend.lock.maker_pubkey, &claim_sighash, claim_der).unwrap());
        let (_, claim_s) = parse_der_minimal(claim_der);
        assert!(claim_s <= HALF_N, "claim signature must be low-S");

        let refund = spend.sign_refund(&maker_sk).expect("sign_refund");
        let refund_tokens = tokenize_script_sig(&refund.inputs[0].script_sig);
        let refund_sig = &refund_tokens[0].1;
        let refund_der = &refund_sig[..refund_sig.len() - 1];
        let refund_sighash = spend.refund_sighash().unwrap();
        assert!(verify_ecdsa_der(&spend.lock.maker_pubkey, &refund_sighash, refund_der).unwrap());
        assert!(!verify_ecdsa_der(&spend.lock.taker_pubkey, &refund_sighash, refund_der).unwrap());
        let (_, refund_s) = parse_der_minimal(refund_der);
        assert!(refund_s <= HALF_N, "refund signature must be low-S");
    }

    #[test]
    fn test_wrong_key_preimage_and_funding_rejected() {
        let (spend, preimage) = test_spend(10_000, 500);
        let (taker_sk, maker_sk) = test_keys();
        // Swapped signing keys rejected.
        assert!(spend.sign_claim(&maker_sk, &preimage).is_err());
        assert!(spend.sign_refund(&taker_sk).is_err());
        // Wrong preimage rejected.
        let mut bad_preimage = preimage;
        bad_preimage[0] ^= 0x01;
        assert!(spend.sign_claim(&taker_sk, &bad_preimage).is_err());
        // Underfunded lock rejected.
        let (poor, poor_preimage) = test_spend(1_000, 500);
        assert!(poor.claim_tx_template().is_err());
        assert!(poor.refund_tx_template().is_err());
        assert!(poor.sign_claim(&taker_sk, &poor_preimage).is_err());
        assert!(poor.sign_refund(&maker_sk).is_err());
    }

    fn mainnet_spend_with_dests(claim_addr: &str, refund_addr: &str) -> OmniP2shSpend {
        let (mut spend, _) = test_spend_on_network(10_000, 500, Network::Mainnet);
        spend.claim_dest_address = claim_addr.to_string();
        spend.refund_dest_address = refund_addr.to_string();
        spend
    }

    #[test]
    fn test_mainnet_taker_destination_kinds() {
        let (taker_sk, maker_sk) = test_keys();
        let taker_pk = taker_sk.compressed_pubkey();
        let p2pkh = Address::p2pkh_from_pubkey(&taker_pk, Network::Mainnet).encode();
        let p2sh = Address {
            network: Network::Mainnet,
            kind: AddressKind::P2sh(hash160(b"mainnet-p2sh-dest")),
        }
        .encode();
        let p2wpkh = Address::p2wpkh_from_pubkey(&taker_pk, Network::Mainnet).encode();
        let p2wsh = Address {
            network: Network::Mainnet,
            kind: AddressKind::P2wsh(sha256(b"mainnet-p2wsh-dest")),
        }
        .encode();
        let mut xonly = [0u8; 32];
        xonly.copy_from_slice(&taker_pk[1..]);
        let p2tr = Address::p2tr_from_xonly(&xonly, Network::Mainnet).encode();
        assert!(p2pkh.starts_with('1'));
        assert!(p2sh.starts_with('3'));
        assert!(p2wpkh.starts_with("bc1q"));
        assert!(p2tr.starts_with("bc1p"));
        let maker_p2pkh = Address::p2pkh_from_pubkey(&maker_sk.compressed_pubkey(), Network::Mainnet).encode();
        let preimage = sha256(b"p2sh-swap-test-preimage");

        // Mainnet Omni ignores witness outputs, so only P2PKH and P2SH taker
        // destinations keep the tokens with the taker.
        for good in [&p2pkh, &p2sh] {
            let spend = mainnet_spend_with_dests(good, &maker_p2pkh);
            assert!(
                spend.claim_tx_template().is_ok(),
                "mainnet taker {good} must be accepted"
            );
            assert!(
                spend.sign_claim(&taker_sk, &preimage).is_ok(),
                "mainnet taker {good} must sign"
            );
        }
        for bad in [&p2wpkh, &p2wsh, &p2tr] {
            let spend = mainnet_spend_with_dests(bad, &maker_p2pkh);
            assert_invalid_proof(spend.claim_tx_template(), "witness");
            assert_invalid_proof(spend.sign_claim(&taker_sk, &preimage), "witness");
        }
    }

    #[test]
    fn test_test_networks_allow_witness_taker_destinations() {
        // Test networks activate Omni witness outputs, so SegWit/Taproot taker
        // destinations are usable there (unlike mainnet).
        for network in [Network::Testnet, Network::Regtest] {
            let (mut spend, preimage) = test_spend_on_network(10_000, 500, network);
            let (taker_sk, _) = test_keys();
            let taker_pk = taker_sk.compressed_pubkey();
            let p2wpkh = Address::p2wpkh_from_pubkey(&taker_pk, network).encode();
            let mut xonly = [0u8; 32];
            xonly.copy_from_slice(&taker_pk[1..]);
            let p2tr = Address::p2tr_from_xonly(&xonly, network).encode();
            for addr in [&p2wpkh, &p2tr] {
                spend.claim_dest_address = addr.clone();
                assert!(
                    spend.claim_tx_template().is_ok(),
                    "{network:?} taker {addr} must be accepted"
                );
                assert!(
                    spend.sign_claim(&taker_sk, &preimage).is_ok(),
                    "{network:?} taker {addr} must sign"
                );
            }
        }
    }

    #[test]
    fn test_always_rejected_destinations() {
        for network in [Network::Mainnet, Network::Regtest] {
            let (spend, preimage) = test_spend_on_network(10_000, 500, network);
            let (taker_sk, maker_sk) = test_keys();
            let lock_addr = Address {
                network,
                kind: AddressKind::P2sh(spend.lock.script_hash),
            }
            .encode();
            // Sanity: the lock P2SH address really is this lock's script.
            assert_eq!(
                Address::parse(&lock_addr).unwrap().script_pubkey(),
                spend.lock.script_pubkey
            );
            for (bad, needle) in [
                (EXODUS_ADDRESS.to_string(), "Exodus"),
                (lock_addr, "lock address"),
                (String::new(), "empty"),
            ] {
                // As taker claim destination: template and signer refuse.
                let mut s = spend.clone();
                s.claim_dest_address = bad.clone();
                assert_invalid_proof(s.claim_tx_template(), needle);
                assert_invalid_proof(s.sign_claim(&taker_sk, &preimage), needle);
                // As maker refund destination: template and signer refuse.
                let mut s = spend.clone();
                s.refund_dest_address = bad.clone();
                assert_invalid_proof(s.refund_tx_template(), needle);
                assert_invalid_proof(s.sign_refund(&maker_sk), needle);
            }
            // Control: the valid fixtures still pass on both networks.
            assert!(spend.claim_tx_template().is_ok());
            assert!(spend.refund_tx_template().is_ok());
        }
    }

    #[test]
    fn test_both_exodus_addresses_rejected_on_every_network() {
        // F2 attack regression: the testnet/regtest Exodus shares Base58 version
        // bytes with regtest, so a mainnet-only Exodus check accepted it as a
        // taker claim or maker refund destination on testnet/regtest swaps and
        // `omnicored` would have misrouted the tokens. Either network's Exodus
        // must be refused, for both roles, on every swap network.
        // Use literal addresses (not the production constants) pinned to the
        // known Exodus HASH160s, so a typo in a production constant cannot make
        // this test pass vacuously.
        let mainnet_exodus = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
        let testnet_exodus = "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv";
        let parsed_mainnet = Address::parse(mainnet_exodus).unwrap();
        assert_eq!(
            parsed_mainnet.kind,
            AddressKind::P2pkh([
                0x94, 0x6c, 0xb2, 0xe0, 0x80, 0x75, 0xbc, 0xba, 0xf1, 0x57, 0xe4, 0x7b, 0xcb,
                0x67, 0xeb, 0x2b, 0x23, 0x39, 0xd2, 0x42,
            ])
        );
        let parsed_testnet = Address::parse(testnet_exodus).unwrap();
        assert_eq!(
            parsed_testnet.kind,
            AddressKind::P2pkh([
                0x64, 0x3c, 0xe1, 0x2b, 0x15, 0x90, 0x63, 0x30, 0x77, 0xb8, 0x62, 0x03, 0x16,
                0xf4, 0x3a, 0x93, 0x62, 0xef, 0x18, 0xe5,
            ])
        );

        for network in [Network::Mainnet, Network::Testnet, Network::Regtest] {
            let (spend, preimage) = test_spend_on_network(10_000, 500, network);
            let (taker_sk, maker_sk) = test_keys();
            // Control: the valid fixtures still pass on this network.
            assert!(spend.claim_dest_script().is_ok());
            assert!(spend.refund_dest_script().is_ok());
            for exodus in [mainnet_exodus, testnet_exodus] {
                // As taker claim destination: script resolution, template and
                // signer all refuse with the Exodus error.
                let mut s = spend.clone();
                s.claim_dest_address = exodus.to_string();
                assert_invalid_proof(s.claim_dest_script(), "Exodus");
                assert_invalid_proof(s.claim_tx_template(), "Exodus");
                assert_invalid_proof(s.sign_claim(&taker_sk, &preimage), "Exodus");
                // As maker refund destination: script resolution, template and
                // signer all refuse with the Exodus error.
                let mut s = spend.clone();
                s.refund_dest_address = exodus.to_string();
                assert_invalid_proof(s.refund_dest_script(), "Exodus");
                assert_invalid_proof(s.refund_tx_template(), "Exodus");
                assert_invalid_proof(s.sign_refund(&maker_sk), "Exodus");
            }
        }
    }

    #[test]
    fn test_destination_network_must_match_swap() {
        let (taker_sk, _) = test_keys();
        let taker_pk = taker_sk.compressed_pubkey();
        // A testnet address in a mainnet swap is rejected before signing.
        let testnet_p2pkh = Address::p2pkh_from_pubkey(&taker_pk, Network::Testnet).encode();
        let (mut spend, preimage) = test_spend_on_network(10_000, 500, Network::Mainnet);
        spend.claim_dest_address = testnet_p2pkh;
        assert_invalid_proof(spend.claim_tx_template(), "swap network is");
        assert_invalid_proof(spend.sign_claim(&taker_sk, &preimage), "swap network is");
        // But a Base58 address parses the same on testnet and regtest (shared
        // version bytes), so the regtest fixtures validate.
        let (regtest, regtest_preimage) = test_spend_on_network(10_000, 500, Network::Regtest);
        assert!(regtest.claim_tx_template().is_ok());
        assert!(regtest.sign_claim(&taker_sk, &regtest_preimage).is_ok());
    }

    #[test]
    fn test_mainnet_maker_witness_destination_refused() {
        // Mainnet Omni ignores witness outputs, so a refund to one would leave the
        // tokens at the lock address: only P2PKH and P2SH may be signed.
        let (taker_sk, maker_sk) = test_keys();
        let preimage = sha256(b"p2sh-swap-test-preimage");
        let maker_pk = maker_sk.compressed_pubkey();
        let mainnet = |kind| Address { network: Network::Mainnet, kind }.encode();
        let taker_p2pkh =
            Address::p2pkh_from_pubkey(&taker_sk.compressed_pubkey(), Network::Mainnet).encode();

        for good in [
            mainnet(AddressKind::P2pkh(hash160(&maker_pk))),
            mainnet(AddressKind::P2sh(hash160(b"maker-p2sh"))),
        ] {
            let spend = mainnet_spend_with_dests(&taker_p2pkh, &good);
            assert!(spend.refund_tx_template().is_ok(), "maker {good}");
            assert!(spend.sign_refund(&maker_sk).is_ok(), "maker {good}");
        }
        for bad in [
            mainnet(AddressKind::P2wpkh(hash160(&maker_pk))),
            mainnet(AddressKind::P2wsh(sha256(b"maker-p2wsh"))),
            mainnet(AddressKind::P2tr(sha256(b"maker-p2tr"))),
        ] {
            let spend = mainnet_spend_with_dests(&taker_p2pkh, &bad);
            assert_invalid_proof(spend.refund_dest_script(), "witness");
            assert_invalid_proof(spend.refund_tx_template(), "witness");
            assert_invalid_proof(spend.refund_sighash(), "witness");
            assert_invalid_proof(spend.sign_refund(&maker_sk), "witness");

            // The claim pays this address BTC change only, so it must still work.
            let claim = spend.sign_claim(&taker_sk, &preimage).unwrap();
            assert_eq!(claim.outputs.len(), 3);
            assert_eq!(
                claim.outputs[1].script_pubkey,
                Address::parse(&bad).unwrap().script_pubkey()
            );
        }
    }

    #[test]
    fn test_refund_locktime_literal_bounds() {
        // Pin the constants themselves with literals so the bound cannot drift
        // silently; the accept/reject lists below never compare against them.
        assert_eq!(MAX_REFUND_LOCKTIME, 499_999_999);
        assert_eq!(MIN_REFUND_LOCKTIME, 1);
        let (taker_sk, maker_sk) = test_keys();
        let taker_pk = taker_sk.compressed_pubkey();
        let maker_pk = maker_sk.compressed_pubkey();
        let h = sha256(b"descriptor-validation-preimage");
        // Literal boundary values: smallest/largest accepted heights, plus the old
        // CSV foot-gun values 65536/65680, which are ordinary valid heights here.
        for locktime in [1u32, 144, 65_536, 65_680, 499_999_999] {
            assert!(
                OmniP2shSpendLockDescriptor::new(taker_pk, maker_pk, h, locktime).is_ok(),
                "locktime {locktime} must be accepted"
            );
        }
        // 0 disables the lock; >= 500000000 switches CLTV to timestamp semantics,
        // which this height-based HTLC never uses.
        for locktime in [0u32, 500_000_000, 600_000_000, u32::MAX] {
            assert_invalid_proof(
                OmniP2shSpendLockDescriptor::new(taker_pk, maker_pk, h, locktime),
                "refund_locktime",
            );
        }
        // The old CSV bug class (only the low 16 bits effective) cannot recur: 65680
        // must encode as the full 3-byte script number 0x010090, not truncated to 144.
        let desc = OmniP2shSpendLockDescriptor::new(taker_pk, maker_pk, h, 65_680).unwrap();
        let needle = [0x67u8, 0x03, 0x90, 0x00, 0x01, 0xb1]; // OP_ELSE <push> OP_CLTV
        assert!(
            desc.redeem_script
                .windows(needle.len())
                .any(|w| w == &needle),
            "65680 must encode as the full push 0x03 0x90 0x00 0x01 before OP_CLTV"
        );
        // Bad pubkeys and out-of-bounds sighash index stay rejected.
        assert!(OmniP2shSpendLockDescriptor::new([0u8; 33], maker_pk, h, 900_000).is_err());
        assert!(OmniP2shSpendLockDescriptor::new(taker_pk, [0u8; 33], h, 900_000).is_err());
        assert!(legacy_p2sh_sighash(&test_spend(10_000, 500).0.claim_tx_template().unwrap(), 7, &[])
            .is_err());
    }

    #[test]
    fn test_property_id_and_amount_validated_before_signing() {
        let (spend, preimage) = test_spend(10_000, 500);
        let (taker_sk, maker_sk) = test_keys();
        // i64::MAX and ordinary amounts still sign through both paths.
        for amount in [1u64, 50_000_000, i64::MAX as u64] {
            let mut s = spend.clone();
            s.property_amount = amount;
            assert!(s.claim_tx_template().is_ok(), "amount {amount} must template");
            assert!(s.refund_tx_template().is_ok(), "amount {amount} must template");
            assert!(s.sign_claim(&taker_sk, &preimage).is_ok(), "amount {amount} must sign");
            assert!(s.sign_refund(&maker_sk).is_ok(), "amount {amount} must sign");
        }
        // Property 0 refused by both templates and both signers.
        let mut bad_id = spend.clone();
        bad_id.property_id = 0;
        assert_invalid_proof(bad_id.claim_tx_template(), "property_id");
        assert_invalid_proof(bad_id.refund_tx_template(), "property_id");
        assert_invalid_proof(bad_id.sign_claim(&taker_sk, &preimage), "property_id");
        assert_invalid_proof(bad_id.sign_refund(&maker_sk), "property_id");
        // Amount 0 refused everywhere.
        let mut bad_zero = spend.clone();
        bad_zero.property_amount = 0;
        assert_invalid_proof(bad_zero.claim_tx_template(), "property_amount");
        assert_invalid_proof(bad_zero.refund_tx_template(), "property_amount");
        assert_invalid_proof(bad_zero.sign_claim(&taker_sk, &preimage), "property_amount");
        assert_invalid_proof(bad_zero.sign_refund(&maker_sk), "property_amount");
        // Amounts above i64::MAX refused everywhere (Omni amounts are int64).
        let mut bad_huge = spend.clone();
        bad_huge.property_amount = i64::MAX as u64 + 1;
        assert_invalid_proof(bad_huge.claim_tx_template(), "i64::MAX");
        assert_invalid_proof(bad_huge.refund_tx_template(), "i64::MAX");
        assert_invalid_proof(bad_huge.sign_claim(&taker_sk, &preimage), "i64::MAX");
        assert_invalid_proof(bad_huge.sign_refund(&maker_sk), "i64::MAX");
    }
}
