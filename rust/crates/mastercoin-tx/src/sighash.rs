//! BIP 143 (P2WPKH / P2SH-P2WPKH), BIP 341 (Taproot key-path P2TR), and legacy (P2PKH)
//! sighash computation and input signing.

use mastercoin_wire::hash::{hash160, sha256, sha256d};
use mastercoin_wire::script::{p2pkh_script_pubkey, p2sh_p2wpkh_script_sig};
use mastercoin_wire::tx::{write_compact_size, Transaction};

use crate::crypto::{tagged_hash, verify_bip340_schnorr, verify_ecdsa_der, verify_ecdsa_der_sec1, SecretKey};

pub const SIGHASH_ALL: u32 = 0x01;
pub const SIGHASH_DEFAULT: u8 = 0x00;

/// Previous output commitment required by BIP-341 Taproot sighash (commits to all inputs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrevOut {
    pub value_sats: u64,
    pub script_pubkey: Vec<u8>,
}

/// Compute BIP 143 `SIGHASH_ALL` digest for a P2WSH / P2SH-P2WSH input (`input_index`)
/// using `witness_script` verbatim as `scriptCode`.
///
/// Note: callers executing scripts containing `OP_CODESEPARATOR` must pass the post-separator
/// subscript as `witness_script` per BIP-143. Standard BIP-67 `OP_CHECKMULTISIG` scripts contain
/// no `OP_CODESEPARATOR` and pass the full `witness_script` verbatim.
pub fn bip143_p2wsh_sighash(
    tx: &Transaction,
    input_index: usize,
    witness_script: &[u8],
    amount_sats: u64,
) -> Result<[u8; 32], String> {
    if input_index >= tx.inputs.len() {
        return Err(format!(
            "input_index {} out of bounds (len {})",
            input_index,
            tx.inputs.len()
        ));
    }
    if witness_script.is_empty() {
        return Err("witness_script must not be empty".to_string());
    }
    let mut prevouts = Vec::with_capacity(tx.inputs.len() * 36);
    let mut sequences = Vec::with_capacity(tx.inputs.len() * 4);
    for inp in &tx.inputs {
        prevouts.extend_from_slice(&inp.previous_output.txid);
        prevouts.extend_from_slice(&inp.previous_output.vout.to_le_bytes());
        sequences.extend_from_slice(&inp.sequence.to_le_bytes());
    }
    let hash_prevouts = sha256d(&prevouts);
    let hash_sequence = sha256d(&sequences);

    let mut outputs = Vec::new();
    for txo in &tx.outputs {
        outputs.extend_from_slice(&txo.value.to_le_bytes());
        write_compact_size(&mut outputs, txo.script_pubkey.len());
        outputs.extend_from_slice(&txo.script_pubkey);
    }
    let hash_outputs = sha256d(&outputs);

    let inp = &tx.inputs[input_index];
    let mut preimage = Vec::with_capacity(160 + witness_script.len());
    preimage.extend_from_slice(&tx.version.to_le_bytes());
    preimage.extend_from_slice(&hash_prevouts);
    preimage.extend_from_slice(&hash_sequence);
    preimage.extend_from_slice(&inp.previous_output.txid);
    preimage.extend_from_slice(&inp.previous_output.vout.to_le_bytes());
    write_compact_size(&mut preimage, witness_script.len());
    preimage.extend_from_slice(witness_script);
    preimage.extend_from_slice(&amount_sats.to_le_bytes());
    preimage.extend_from_slice(&inp.sequence.to_le_bytes());
    preimage.extend_from_slice(&hash_outputs);
    preimage.extend_from_slice(&tx.lock_time.to_le_bytes());
    preimage.extend_from_slice(&SIGHASH_ALL.to_le_bytes());

    Ok(sha256d(&preimage))
}

/// Compute BIP 143 `SIGHASH_ALL` digest for a P2SH-P2WPKH input (`input_index`).
pub fn bip143_p2wpkh_sighash(
    tx: &Transaction,
    input_index: usize,
    pubkey_hash: &[u8; 20],
    amount_sats: u64,
) -> [u8; 32] {
    assert!(
        input_index < tx.inputs.len(),
        "input_index {} out of bounds (len {})",
        input_index,
        tx.inputs.len()
    );
    let mut prevouts = Vec::with_capacity(tx.inputs.len() * 36);
    let mut sequences = Vec::with_capacity(tx.inputs.len() * 4);
    for inp in &tx.inputs {
        prevouts.extend_from_slice(&inp.previous_output.txid);
        prevouts.extend_from_slice(&inp.previous_output.vout.to_le_bytes());
        sequences.extend_from_slice(&inp.sequence.to_le_bytes());
    }
    let hash_prevouts = sha256d(&prevouts);
    let hash_sequence = sha256d(&sequences);

    let mut outputs = Vec::new();
    for txo in &tx.outputs {
        outputs.extend_from_slice(&txo.value.to_le_bytes());
        write_compact_size(&mut outputs, txo.script_pubkey.len());
        outputs.extend_from_slice(&txo.script_pubkey);
    }
    let hash_outputs = sha256d(&outputs);

    let script_code = p2pkh_script_pubkey(pubkey_hash);
    let inp = &tx.inputs[input_index];

    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(&tx.version.to_le_bytes());
    preimage.extend_from_slice(&hash_prevouts);
    preimage.extend_from_slice(&hash_sequence);
    preimage.extend_from_slice(&inp.previous_output.txid);
    preimage.extend_from_slice(&inp.previous_output.vout.to_le_bytes());
    write_compact_size(&mut preimage, script_code.len());
    preimage.extend_from_slice(&script_code);
    preimage.extend_from_slice(&amount_sats.to_le_bytes());
    preimage.extend_from_slice(&inp.sequence.to_le_bytes());
    preimage.extend_from_slice(&hash_outputs);
    preimage.extend_from_slice(&tx.lock_time.to_le_bytes());
    preimage.extend_from_slice(&SIGHASH_ALL.to_le_bytes());

    sha256d(&preimage)
}

/// Compute legacy `SIGHASH_ALL` digest for a P2PKH input (`input_index`).
pub fn legacy_p2pkh_sighash(
    tx: &Transaction,
    input_index: usize,
    pubkey_hash: &[u8; 20],
) -> [u8; 32] {
    assert!(
        input_index < tx.inputs.len(),
        "input_index {} out of bounds (len {})",
        input_index,
        tx.inputs.len()
    );
    let mut tx_copy = tx.clone();
    let script_code = p2pkh_script_pubkey(pubkey_hash);
    for (idx, inp) in tx_copy.inputs.iter_mut().enumerate() {
        inp.witness.clear();
        if idx == input_index {
            inp.script_sig = script_code.clone();
        } else {
            inp.script_sig.clear();
        }
    }
    let mut preimage = tx_copy.serialize_legacy();
    preimage.extend_from_slice(&SIGHASH_ALL.to_le_bytes());
    sha256d(&preimage)
}

/// Sign a P2SH-P2WPKH input in-place and self-verify the produced signature.
pub fn sign_p2sh_p2wpkh_input(
    tx: &mut Transaction,
    input_index: usize,
    amount_sats: u64,
    sk: &SecretKey,
) -> Result<(), String> {
    if input_index >= tx.inputs.len() {
        return Err(format!(
            "input index {} out of bounds (tx has {} inputs)",
            input_index,
            tx.inputs.len()
        ));
    }
    if !sk.compressed {
        return Err(
            "BIP-141 witness v0 (P2SH-P2WPKH) requires a compressed public key".to_string(),
        );
    }
    let pubkey = sk.compressed_pubkey();
    let pkh = hash160(&pubkey);
    let sighash = bip143_p2wpkh_sighash(tx, input_index, &pkh, amount_sats);
    let der = sk.sign_ecdsa_der(&sighash);
    if !verify_ecdsa_der(&pubkey, &sighash, &der)? {
        return Err("internal self-verify failed for P2SH-P2WPKH signature".to_string());
    }
    let mut sig_with_hashtype = der;
    sig_with_hashtype.push(SIGHASH_ALL as u8);

    tx.inputs[input_index].script_sig = p2sh_p2wpkh_script_sig(&pkh);
    tx.inputs[input_index].witness = vec![sig_with_hashtype, pubkey.to_vec()];
    Ok(())
}

/// Sign a native SegWit v0 P2WPKH (`bc1q` / `tb1q` / `bcrt1q`) input in-place and self-verify.
pub fn sign_p2wpkh_input(
    tx: &mut Transaction,
    input_index: usize,
    amount_sats: u64,
    sk: &SecretKey,
) -> Result<(), String> {
    if input_index >= tx.inputs.len() {
        return Err(format!(
            "input index {} out of bounds (tx has {} inputs)",
            input_index,
            tx.inputs.len()
        ));
    }
    if !sk.compressed {
        return Err(
            "BIP-141 witness v0 (P2WPKH) requires a compressed public key".to_string(),
        );
    }
    let pubkey = sk.compressed_pubkey();
    let pkh = hash160(&pubkey);
    let sighash = bip143_p2wpkh_sighash(tx, input_index, &pkh, amount_sats);
    let der = sk.sign_ecdsa_der(&sighash);
    if !verify_ecdsa_der(&pubkey, &sighash, &der)? {
        return Err("internal self-verify failed for P2WPKH signature".to_string());
    }
    let mut sig_with_hashtype = der;
    sig_with_hashtype.push(SIGHASH_ALL as u8);

    tx.inputs[input_index].script_sig.clear();
    tx.inputs[input_index].witness = vec![sig_with_hashtype, pubkey.to_vec()];
    Ok(())
}

/// Sign a legacy P2PKH input in-place (supporting both compressed 33-byte and uncompressed 65-byte WIF keys)
/// and self-verify the produced signature.
pub fn sign_p2pkh_input(
    tx: &mut Transaction,
    input_index: usize,
    sk: &SecretKey,
) -> Result<(), String> {
    if input_index >= tx.inputs.len() {
        return Err(format!(
            "input index {} out of bounds (tx has {} inputs)",
            input_index,
            tx.inputs.len()
        ));
    }
    let pubkey = sk.sec1_pubkey_bytes();
    let pkh = hash160(&pubkey);
    let sighash = legacy_p2pkh_sighash(tx, input_index, &pkh);
    let der = sk.sign_ecdsa_der(&sighash);
    if !verify_ecdsa_der_sec1(&pubkey, &sighash, &der)? {
        return Err("internal self-verify failed for P2PKH signature".to_string());
    }
    let mut sig_with_hashtype = der;
    sig_with_hashtype.push(SIGHASH_ALL as u8);

    let mut script_sig = Vec::with_capacity(1 + sig_with_hashtype.len() + 1 + pubkey.len());
    script_sig.push(sig_with_hashtype.len() as u8);
    script_sig.extend_from_slice(&sig_with_hashtype);
    script_sig.push(pubkey.len() as u8);
    script_sig.extend_from_slice(&pubkey);

    tx.inputs[input_index].script_sig = script_sig;
    tx.inputs[input_index].witness.clear();
    Ok(())
}

/// Compute BIP-341 Taproot key-path `SIGHASH_DEFAULT` (0x00) digest for `input_index`.
///
/// `prevouts` must have length `tx.inputs.len()` and supply `(value_sats, script_pubkey)`
/// for every input in the transaction (BIP-341 commits to all input amounts and scriptPubKeys).
pub fn bip341_keypath_sighash(
    tx: &Transaction,
    input_index: usize,
    prevouts: &[PrevOut],
) -> Result<[u8; 32], String> {
    if input_index >= tx.inputs.len() {
        return Err(format!(
            "input_index {} out of bounds (len {})",
            input_index,
            tx.inputs.len()
        ));
    }
    if prevouts.len() != tx.inputs.len() {
        return Err(format!(
            "BIP-341 sighash requires prevouts for all {} inputs (got {})",
            tx.inputs.len(),
            prevouts.len()
        ));
    }

    let mut ser_prevouts = Vec::with_capacity(tx.inputs.len() * 36);
    let mut ser_amounts = Vec::with_capacity(tx.inputs.len() * 8);
    let mut ser_spks = Vec::with_capacity(tx.inputs.len() * 35);
    let mut ser_seqs = Vec::with_capacity(tx.inputs.len() * 4);
    for (inp, prev) in tx.inputs.iter().zip(prevouts.iter()) {
        ser_prevouts.extend_from_slice(&inp.previous_output.txid);
        ser_prevouts.extend_from_slice(&inp.previous_output.vout.to_le_bytes());
        ser_amounts.extend_from_slice(&prev.value_sats.to_le_bytes());
        write_compact_size(&mut ser_spks, prev.script_pubkey.len());
        ser_spks.extend_from_slice(&prev.script_pubkey);
        ser_seqs.extend_from_slice(&inp.sequence.to_le_bytes());
    }
    let sha_prevouts = sha256(&ser_prevouts);
    let sha_amounts = sha256(&ser_amounts);
    let sha_scriptpubkeys = sha256(&ser_spks);
    let sha_sequences = sha256(&ser_seqs);

    let mut ser_outputs = Vec::new();
    for txo in &tx.outputs {
        ser_outputs.extend_from_slice(&txo.value.to_le_bytes());
        write_compact_size(&mut ser_outputs, txo.script_pubkey.len());
        ser_outputs.extend_from_slice(&txo.script_pubkey);
    }
    let sha_outputs = sha256(&ser_outputs);

    let mut sig_msg = Vec::with_capacity(1 + 1 + 4 + 4 + 32 * 5 + 1 + 4);
    sig_msg.push(0x00); // epoch = 0
    sig_msg.push(SIGHASH_DEFAULT); // hash_type = 0x00 (SIGHASH_DEFAULT)
    sig_msg.extend_from_slice(&tx.version.to_le_bytes());
    sig_msg.extend_from_slice(&tx.lock_time.to_le_bytes());
    sig_msg.extend_from_slice(&sha_prevouts);
    sig_msg.extend_from_slice(&sha_amounts);
    sig_msg.extend_from_slice(&sha_scriptpubkeys);
    sig_msg.extend_from_slice(&sha_sequences);
    sig_msg.extend_from_slice(&sha_outputs);
    sig_msg.push(0x00); // spend_type = 0 (key-path, no annex)
    sig_msg.extend_from_slice(&(input_index as u32).to_le_bytes());

    Ok(tagged_hash("TapSighash", &sig_msg))
}

/// Sign a Taproot (BIP-341 key-path P2TR, `bc1p` / `tb1p` / `bcrt1p`) input in-place
/// with `SIGHASH_DEFAULT` (64-byte Schnorr signature witness) and self-verify.
pub fn sign_p2tr_keypath_input(
    tx: &mut Transaction,
    input_index: usize,
    prevouts: &[PrevOut],
    sk: &SecretKey,
) -> Result<(), String> {
    if !sk.compressed {
        return Err("BIP-341 Taproot (P2TR) requires a compressed secret key".to_string());
    }
    let sighash = bip341_keypath_sighash(tx, input_index, prevouts)?;
    let sig = sk.sign_bip340_taproot_keypath(&sighash)?;
    let xonly = sk.taproot_output_xonly();
    if !verify_bip340_schnorr(&xonly, &sighash, &sig)? {
        return Err("internal self-verify failed for P2TR key-path Schnorr signature".to_string());
    }
    tx.inputs[input_index].script_sig.clear();
    tx.inputs[input_index].witness = vec![sig.to_vec()];
    Ok(())
}
