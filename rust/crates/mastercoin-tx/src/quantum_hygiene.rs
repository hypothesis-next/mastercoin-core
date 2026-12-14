//! Quantum & post-algebraic key-exposure classification, strict at-rest builder guardrails,
//! and raw-transaction quantum-hygiene auditing (`HASH-ONLY-CRYPTO-RESILIENCE.md` §3.1, §3.3).

use std::collections::BTreeSet;

use mastercoin_wire::hash::hash160;
use mastercoin_wire::pq_hash::{McqrBinding, McqrScheme};
use mastercoin_wire::qsb::recognize_qsb_bare;
use mastercoin_wire::script::{
    extract_tx_omni_class_c_payload, p2pkh_script_pubkey, p2sh_p2wpkh_redeem_script,
    p2sh_script_pubkey, p2tr_script_pubkey, p2wpkh_script_pubkey,
};
use mastercoin_wire::{hex, Address, AddressKind, OmniPayload, Transaction};

use crate::builder::{SpendingKind, UtxoInput};
use crate::crypto::expand_sec1_pubkey_derivations;

/// At-rest cryptographic exposure posture of a Bitcoin / Mastercoin output script.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScriptQuantumPosture {
    /// Raw elliptic-curve public key sits directly in `scriptPubKey` at rest (`P2TR` `bc1p...`,
    /// bare `P2PK`, or bare `OP_CHECKMULTISIG`), vulnerable to offline Tier-1 slow ECC breaks.
    ExposedKeyAtRest,
    /// Public key or redeemScript is hidden behind 160-bit `HASH160` (`P2PKH`, `P2SH`, `P2WPKH`).
    /// Safe against Tier-1 offline ECC breaks *only* while unspent and un-reused.
    HashedAtRest160,
    /// Witness script is hidden behind 256-bit `SHA-256` (`P2WSH`, 128-bit Grover preimage bound).
    ScriptHashedAtRest256,
    /// Pure-hash `TX_QSB_BARE` (`HORS` + `RIPEMD-160`/`SHA-256`) — zero ECC/RSA/lattice reliance.
    HashOnlyPostQuantum,
    /// Provably unspendable `OP_RETURN` data carrier (`0x6a...`).
    NonSpendableData,
    /// Non-standard or unrecognized script template.
    UnknownScript,
}

impl ScriptQuantumPosture {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ExposedKeyAtRest => "exposed_key_at_rest",
            Self::HashedAtRest160 => "hashed_at_rest_160",
            Self::ScriptHashedAtRest256 => "script_hashed_at_rest_256",
            Self::HashOnlyPostQuantum => "hash_only_post_quantum",
            Self::NonSpendableData => "non_spendable_data",
            Self::UnknownScript => "unknown_script",
        }
    }
}

/// Builder policy governing Tier-1 at-rest elliptic-curve exposure.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum QuantumHygienePolicy {
    /// Default backward-compatible mode (allows `P2TR` and caller-chosen change addresses).
    #[default]
    Permissive,
    /// Strict Tier-1 at-rest protection (`--quantum-safe-hygiene`):
    /// 1. Rejects `P2TR` (`ExposedKeyAtRest`) inputs, recipients, and change addresses.
    /// 2. Rejects unsigned inputs (`secret_key.is_none()`) whose underlying public key cannot be
    ///    checked for reuse.
    /// 3. Rejects sending change or reference outputs back to any input's `scriptPubKey` or
    ///    underlying ECC key across all single-key encodings (`P2PKH` compressed/uncompressed,
    ///    `P2WPKH`, `P2SH-P2WPKH`, `P2TR`, bare `P2PK`).
    StrictAtRest,
}

/// Classify an [`Address`] by its at-rest quantum exposure posture.
pub fn classify_address_quantum_posture(addr: &Address) -> ScriptQuantumPosture {
    match addr.kind {
        AddressKind::P2tr(_) => ScriptQuantumPosture::ExposedKeyAtRest,
        AddressKind::P2pkh(_) | AddressKind::P2sh(_) | AddressKind::P2wpkh(_) => {
            ScriptQuantumPosture::HashedAtRest160
        }
        AddressKind::P2wsh(_) => ScriptQuantumPosture::ScriptHashedAtRest256,
    }
}

/// Return `true` if `spk` is a bare multisig script (`... OP_CHECKMULTISIG(0xae)` or
/// `... OP_CHECKMULTISIGVERIFY(0xaf)`) embedding at least one valid 33-byte or 65-byte SEC1
/// `secp256k1` public key push in `scriptPubKey` at rest.
fn is_bare_multisig_exposing_sec1_pubkey(spk: &[u8]) -> bool {
    let last = match spk.last().copied() {
        Some(0xae | 0xaf) => spk.len() - 1,
        _ => return false,
    };
    let mut pc = 0usize;
    let mut found_valid_pubkey = false;
    while pc < last {
        let op = spk[pc];
        pc += 1;
        let push_len = match op {
            0x01..=0x4b => op as usize,
            0x4c => {
                if pc >= last {
                    return false;
                }
                let l = spk[pc] as usize;
                pc += 1;
                l
            }
            0x4d => {
                if pc + 2 > last {
                    return false;
                }
                let l = u16::from_le_bytes([spk[pc], spk[pc + 1]]) as usize;
                pc += 2;
                l
            }
            // Small-integer opcodes OP_0 (0x00) and OP_1..OP_16 (0x51..=0x60) used for m and n
            0x00 | 0x51..=0x60 => continue,
            _ => continue,
        };
        if pc + push_len > last {
            return false;
        }
        let data = &spk[pc..pc + push_len];
        pc += push_len;
        if (data.len() == 33 || data.len() == 65) && expand_sec1_pubkey_derivations(data).is_ok() {
            found_valid_pubkey = true;
        }
    }
    found_valid_pubkey
}

/// Classify a raw `scriptPubKey` by its at-rest quantum exposure posture.
pub fn classify_script_quantum_posture(spk: &[u8]) -> ScriptQuantumPosture {
    if spk.first() == Some(&0x6a) {
        return ScriptQuantumPosture::NonSpendableData;
    }
    if recognize_qsb_bare(spk).is_some() {
        return ScriptQuantumPosture::HashOnlyPostQuantum;
    }
    // P2TR: OP_1 (0x51) OP_PUSHBYTES_32 (0x20) <32-byte x-only key>
    if spk.len() == 34 && spk[0] == 0x51 && spk[1] == 0x20 {
        return ScriptQuantumPosture::ExposedKeyAtRest;
    }
    // Bare P2PK: <33B compressed> OP_CHECKSIG(0xac) or <65B uncompressed> OP_CHECKSIG(0xac)
    if (spk.len() == 35 && spk[0] == 33 && spk[34] == 0xac)
        || (spk.len() == 67 && spk[0] == 65 && spk[66] == 0xac)
    {
        return ScriptQuantumPosture::ExposedKeyAtRest;
    }
    // Bare multisig (e.g. Class B Omni or raw m-of-n OP_CHECKMULTISIG / OP_CHECKMULTISIGVERIFY)
    if is_bare_multisig_exposing_sec1_pubkey(spk) {
        return ScriptQuantumPosture::ExposedKeyAtRest;
    }
    // P2PKH: OP_DUP(0x76) OP_HASH160(0xa9) 0x14 <20B> OP_EQUALVERIFY(0x88) OP_CHECKSIG(0xac)
    if spk.len() == 25
        && spk[0] == 0x76
        && spk[1] == 0xa9
        && spk[2] == 0x14
        && spk[23] == 0x88
        && spk[24] == 0xac
    {
        return ScriptQuantumPosture::HashedAtRest160;
    }
    // P2SH: OP_HASH160(0xa9) 0x14 <20B> OP_EQUAL(0x87)
    if spk.len() == 23 && spk[0] == 0xa9 && spk[1] == 0x14 && spk[22] == 0x87 {
        return ScriptQuantumPosture::HashedAtRest160;
    }
    // P2WPKH: OP_0(0x00) 0x14 <20B>
    if spk.len() == 22 && spk[0] == 0x00 && spk[1] == 0x14 {
        return ScriptQuantumPosture::HashedAtRest160;
    }
    // P2WSH: OP_0(0x00) 0x20 <32B>
    if spk.len() == 34 && spk[0] == 0x00 && spk[1] == 0x20 {
        return ScriptQuantumPosture::ScriptHashedAtRest256;
    }
    ScriptQuantumPosture::UnknownScript
}

/// Collect all single-key `scriptPubKey` encodings (`P2PKH` compressed & uncompressed, `P2WPKH`,
/// `P2SH-P2WPKH`, BIP-86 `P2TR`, and bare `P2PK` compressed & uncompressed) corresponding to a
/// revealed 33-byte or 65-byte SEC1 `secp256k1` public key so cross-format key reuse is caught.
fn all_spks_for_sec1_pubkey(sec1: &[u8]) -> Option<Vec<Vec<u8>>> {
    let (pk33, pk65, taproot_xonly) = expand_sec1_pubkey_derivations(sec1).ok()?;
    let pkh_comp = hash160(&pk33);
    let pkh_uncomp = hash160(&pk65);
    let redeem = p2sh_p2wpkh_redeem_script(&pkh_comp);

    let mut bare_p2pk_comp = Vec::with_capacity(35);
    bare_p2pk_comp.push(33);
    bare_p2pk_comp.extend_from_slice(&pk33);
    bare_p2pk_comp.push(0xac);

    let mut bare_p2pk_uncomp = Vec::with_capacity(67);
    bare_p2pk_uncomp.push(65);
    bare_p2pk_uncomp.extend_from_slice(&pk65);
    bare_p2pk_uncomp.push(0xac);

    let mut out = vec![
        p2pkh_script_pubkey(&pkh_comp),
        p2pkh_script_pubkey(&pkh_uncomp),
        p2wpkh_script_pubkey(&pkh_comp),
        p2sh_script_pubkey(&hash160(&redeem)),
        bare_p2pk_comp,
        bare_p2pk_uncomp,
    ];
    if let Some(xonly) = taproot_xonly {
        out.push(p2tr_script_pubkey(&xonly));
    }
    Some(out)
}

/// Validate a transaction-build request against [`QuantumHygienePolicy`].
pub fn enforce_builder_quantum_hygiene(
    policy: QuantumHygienePolicy,
    sender_inputs: &[UtxoInput],
    fee_inputs: &[UtxoInput],
    recipients: &[&Address],
    change_address: &Address,
) -> Result<(), String> {
    if policy == QuantumHygienePolicy::Permissive {
        return Ok(());
    }

    let mut exposed_input_spks: BTreeSet<Vec<u8>> = BTreeSet::new();

    for (label, inputs) in [("sender", sender_inputs), ("fee", fee_inputs)] {
        for (idx, inp) in inputs.iter().enumerate() {
            if inp.kind == SpendingKind::P2tr {
                return Err(format!(
                    "quantum-safe-hygiene: {} input[{}] uses P2TR (Taproot exposes raw secp256k1 key on-chain at rest)",
                    label, idx
                ));
            }
            let sk = inp.secret_key.as_ref().ok_or_else(|| {
                format!(
                    "quantum-safe-hygiene: {} input[{}] omits signing key; StrictAtRest requires known input keys to verify zero sender-to-output key reuse",
                    label, idx
                )
            })?;
            if let Some(spks) = all_spks_for_sec1_pubkey(&sk.sec1_pubkey_bytes()) {
                for spk in spks {
                    exposed_input_spks.insert(spk);
                }
            }
        }
    }

    if classify_address_quantum_posture(change_address) == ScriptQuantumPosture::ExposedKeyAtRest {
        return Err(
            "quantum-safe-hygiene: change_address uses P2TR (exposes raw secp256k1 key on-chain at rest; use a fresh P2PKH, P2SH-P2WPKH, P2WPKH, or P2WSH address)"
                .to_string(),
        );
    }
    if exposed_input_spks.contains(&change_address.script_pubkey()) {
        return Err(
            "quantum-safe-hygiene: change_address reuses an input's public key (spending reveals the raw ECC public key on-chain; rotate change to a fresh unspent address)"
                .to_string(),
        );
    }

    for (idx, rcpt) in recipients.iter().enumerate() {
        if classify_address_quantum_posture(rcpt) == ScriptQuantumPosture::ExposedKeyAtRest {
            return Err(format!(
                "quantum-safe-hygiene: recipient[{}] uses P2TR (exposes raw secp256k1 key on-chain at rest)",
                idx
            ));
        }
        if exposed_input_spks.contains(&rcpt.script_pubkey()) {
            return Err(format!(
                "quantum-safe-hygiene: recipient[{}] reuses a spent input's public key",
                idx
            ));
        }
    }

    Ok(())
}

/// Structured result of auditing a serialized Bitcoin / Mastercoin transaction for quantum and
/// post-algebraic exposure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxQuantumAuditReport {
    pub txid: String,
    /// `vout` indices whose `scriptPubKey` exposes a raw ECC public key at rest (`P2TR` / `P2PK` / bare multisig).
    pub exposed_key_at_rest_vouts: Vec<usize>,
    /// `vout` indices that pay back to an ECC public key revealed in `tx.inputs` (`scriptSig` / witness).
    pub reused_input_key_vouts: Vec<usize>,
    /// `vin` indices that appear to be Taproot key-path spends.
    pub taproot_keypath_vins: Vec<usize>,
    /// `vout` indices carrying pure-hash `TX_QSB_BARE` scripts.
    pub qsb_hash_only_vouts: Vec<usize>,
    /// Per-output posture classifications (`vout 0..N`).
    pub output_postures: Vec<ScriptQuantumPosture>,
    /// Decoded `MCQR` v1 hash-only recovery binding if present in `OP_RETURN` Class C `AnyData`.
    pub mcqr_binding: Option<(McqrScheme, String)>,
    /// `true` iff `exposed_key_at_rest_vouts`, `reused_input_key_vouts`, and `taproot_keypath_vins`
    /// are all empty AND no output has `ScriptQuantumPosture::UnknownScript`.
    pub tier1_at_rest_clean: bool,
}

/// Extract any raw `secp256k1` public keys revealed in `tx.inputs` (`scriptSig` or `witness`)
/// and audit all outputs for raw-key-at-rest (`P2TR`, bare `P2PK`, bare multisig) exposure,
/// input-to-output key reuse, unrecognized scripts, `QSB` outputs, and `MCQR` v1 recovery bindings.
pub fn audit_tx_quantum_exposure(tx: &Transaction) -> TxQuantumAuditReport {
    let mut revealed_spks: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut taproot_keypath_vins = Vec::new();

    for (vin_idx, inp) in tx.inputs.iter().enumerate() {
        // Detect Taproot key-path witness (empty scriptSig, 1 witness item of 64 or 65 bytes)
        if inp.script_sig.is_empty()
            && inp.witness.len() == 1
            && (inp.witness[0].len() == 64 || inp.witness[0].len() == 65)
        {
            taproot_keypath_vins.push(vin_idx);
        }

        // Check witness items for revealed 33-byte or 65-byte SEC1 pubkeys
        for item in &inp.witness {
            if item.len() == 33 || item.len() == 65 {
                if let Some(spks) = all_spks_for_sec1_pubkey(item) {
                    for spk in spks {
                        revealed_spks.insert(spk);
                    }
                }
            }
            // Also scan P2WSH witnessScript (last witness item if multi-item) for embedded pubkeys
            extract_revealed_pubkeys_from_script(item, &mut revealed_spks);
        }

        // Check legacy scriptSig pushes (including P2SH redeemScript pushes) for 33B/65B SEC1 pubkeys
        extract_revealed_pubkeys_from_script(&inp.script_sig, &mut revealed_spks);
    }

    let mut exposed_key_at_rest_vouts = Vec::new();
    let mut reused_input_key_vouts = Vec::new();
    let mut qsb_hash_only_vouts = Vec::new();
    let mut output_postures = Vec::with_capacity(tx.outputs.len());

    for (vout_idx, out) in tx.outputs.iter().enumerate() {
        let posture = classify_script_quantum_posture(&out.script_pubkey);
        output_postures.push(posture);
        if posture == ScriptQuantumPosture::ExposedKeyAtRest {
            exposed_key_at_rest_vouts.push(vout_idx);
        }
        if posture == ScriptQuantumPosture::HashOnlyPostQuantum {
            qsb_hash_only_vouts.push(vout_idx);
        }
        if revealed_spks.contains(&out.script_pubkey) {
            reused_input_key_vouts.push(vout_idx);
        }
    }

    let mcqr_binding = extract_tx_omni_class_c_payload(tx)
        .and_then(|(_, raw)| OmniPayload::decode(&raw).ok())
        .and_then(|payload| match payload {
            OmniPayload::AnyData { data } => McqrBinding::try_decode_anydata(&data).ok().flatten(),
            _ => None,
        })
        .map(|b| (b.scheme, hex::encode(&b.pq_root)));

    let has_unknown_output = output_postures.contains(&ScriptQuantumPosture::UnknownScript);
    let tier1_at_rest_clean = exposed_key_at_rest_vouts.is_empty()
        && reused_input_key_vouts.is_empty()
        && taproot_keypath_vins.is_empty()
        && !has_unknown_output;

    TxQuantumAuditReport {
        txid: tx.txid_hex(),
        exposed_key_at_rest_vouts,
        reused_input_key_vouts,
        taproot_keypath_vins,
        qsb_hash_only_vouts,
        output_postures,
        mcqr_binding,
        tier1_at_rest_clean,
    }
}

fn extract_revealed_pubkeys_from_script(script: &[u8], out_spks: &mut BTreeSet<Vec<u8>>) {
    let mut pc = 0usize;
    while pc < script.len() {
        let op = script[pc];
        pc += 1;
        let push_len = match op {
            0x01..=0x4b => op as usize,
            0x4c => {
                if pc >= script.len() {
                    break;
                }
                let l = script[pc] as usize;
                pc += 1;
                l
            }
            0x4d => {
                if pc + 2 > script.len() {
                    break;
                }
                let l = u16::from_le_bytes([script[pc], script[pc + 1]]) as usize;
                pc += 2;
                l
            }
            _ => continue,
        };
        if pc + push_len > script.len() {
            break;
        }
        let data = &script[pc..pc + push_len];
        pc += push_len;
        if (data.len() == 33 && (data[0] == 0x02 || data[0] == 0x03))
            || (data.len() == 65 && data[0] == 0x04)
        {
            if let Some(spks) = all_spks_for_sec1_pubkey(data) {
                for spk in spks {
                    out_spks.insert(spk);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SecretKey;
    use mastercoin_wire::{Network, OutPoint, TxIn, TxOut};

    #[test]
    fn test_strict_at_rest_rejects_unsigned_inputs_and_catches_uncompressed_bare_multisig_and_unknown() {
        let sk1 = SecretKey::from_bytes([0x31; 32], Network::Regtest).unwrap();
        let sk2 = SecretKey::from_bytes([0x32; 32], Network::Regtest).unwrap();
        let fresh_change =
            Address::p2wpkh_from_pubkey(&sk2.compressed_pubkey(), Network::Regtest);

        // 1. Unsigned input (secret_key: None) MUST fail closed under StrictAtRest (QA Finding 2)
        let unsigned_inp = UtxoInput {
            outpoint: OutPoint::from_display_hex(&"44".repeat(32), 0).unwrap(),
            value_sats: 50_000,
            kind: SpendingKind::P2wpkh,
            secret_key: None,
        };
        let err = enforce_builder_quantum_hygiene(
            QuantumHygienePolicy::StrictAtRest,
            &[unsigned_inp.clone()],
            &[],
            &[],
            &fresh_change,
        )
        .unwrap_err();
        assert!(err.contains("omits signing key"), "got: {err}");

        // Unsigned fee input also fails closed under StrictAtRest
        let signed_inp = UtxoInput {
            secret_key: Some(sk1.clone()),
            ..unsigned_inp.clone()
        };
        assert!(enforce_builder_quantum_hygiene(
            QuantumHygienePolicy::StrictAtRest,
            &[signed_inp],
            &[unsigned_inp],
            &[],
            &fresh_change,
        )
        .is_err());

        // 2. Bare 1-of-2 multisig (OP_1 <33B pk1> <33B pk2> OP_2 OP_CHECKMULTISIG) is ExposedKeyAtRest
        let mut bare_ms = Vec::new();
        bare_ms.push(0x51); // OP_1
        bare_ms.push(33);
        bare_ms.extend_from_slice(&sk1.compressed_pubkey());
        bare_ms.push(33);
        bare_ms.extend_from_slice(&sk2.compressed_pubkey());
        bare_ms.push(0x52); // OP_2
        bare_ms.push(0xae); // OP_CHECKMULTISIG
        assert_eq!(
            classify_script_quantum_posture(&bare_ms),
            ScriptQuantumPosture::ExposedKeyAtRest
        );

        // 3. Compressed witness input -> uncompressed P2PKH output key reuse is caught!
        let uncomp_pkh = hash160(&sk1.uncompressed_pubkey());
        let uncomp_p2pkh_spk = p2pkh_script_pubkey(&uncomp_pkh);
        let tx_uncomp_reuse = Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint::from_display_hex(&"55".repeat(32), 0).unwrap(),
                script_sig: vec![],
                sequence: 0xffff_ffff,
                witness: vec![vec![0x30; 71], sk1.compressed_pubkey().to_vec()],
            }],
            outputs: vec![TxOut {
                value: 10_000,
                script_pubkey: uncomp_p2pkh_spk,
            }],
            lock_time: 0,
        };
        let rep_reuse = audit_tx_quantum_exposure(&tx_uncomp_reuse);
        assert!(!rep_reuse.tier1_at_rest_clean);
        assert_eq!(rep_reuse.reused_input_key_vouts, vec![0]);

        // 4. Non-standard UnknownScript output sets tier1_at_rest_clean = false!
        let tx_unknown = Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint::from_display_hex(&"66".repeat(32), 0).unwrap(),
                script_sig: vec![],
                sequence: 0xffff_ffff,
                witness: vec![],
            }],
            outputs: vec![TxOut {
                value: 1_000,
                script_pubkey: vec![0x51], // bare OP_TRUE
            }],
            lock_time: 0,
        };
        let rep_unknown = audit_tx_quantum_exposure(&tx_unknown);
        assert_eq!(
            rep_unknown.output_postures,
            vec![ScriptQuantumPosture::UnknownScript]
        );
        assert!(!rep_unknown.tier1_at_rest_clean);
    }
}
