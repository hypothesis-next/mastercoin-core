//! Canonical BIP-67 M-of-N P2SH multisig scripts, addresses, legacy P2SH sighash,
//! partial signing, quorum assembly, and independent cryptographic verification.
//!
//! Implements the Bitcoin multisig foundation for `COMMERCE-PRIMITIVES.md` §1.1–§1.4:
//! - Standard 2-of-3 (buyer, seller, agent): 105-byte redeemScript
//! - Panel 3-of-5 (buyer, seller, 3 agents): 173-byte redeemScript

use mastercoin_tx::crypto::{validate_compressed_pubkey, verify_ecdsa_der, SecretKey};
use mastercoin_tx::sighash::SIGHASH_ALL;
use mastercoin_wire::address::{Address, AddressKind, Network};
use mastercoin_wire::hash::{hash160, sha256d};
use mastercoin_wire::tx::Transaction;

const OP_0: u8 = 0x00;
const OP_PUSHDATA1: u8 = 0x4c;
const OP_PUSHDATA2: u8 = 0x4d;
const OP_1: u8 = 0x51;
const OP_HASH160: u8 = 0xa9;
const OP_EQUAL: u8 = 0x87;
const OP_CHECKMULTISIG: u8 = 0xae;

/// Escrow participant topology (`COMMERCE-PRIMITIVES.md` §1.1 & §1.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EscrowTopology {
    /// 2-of-3: buyer, seller, single escrow agent.
    /// Happy path: buyer + seller settle without involving the agent.
    Standard2Of3 {
        buyer: [u8; 33],
        seller: [u8; 33],
        agent: [u8; 33],
    },
    /// 3-of-5: buyer, seller, 3-agent panel for high-value trades.
    /// Dispute requires 1 counterparty + 2 agents.
    Panel3Of5 {
        buyer: [u8; 33],
        seller: [u8; 33],
        agents: [[u8; 33]; 3],
    },
}

impl EscrowTopology {
    /// Required signature threshold `M`.
    pub fn threshold(&self) -> u8 {
        match self {
            EscrowTopology::Standard2Of3 { .. } => 2,
            EscrowTopology::Panel3Of5 { .. } => 3,
        }
    }

    /// Total key count `N`.
    pub fn total_keys(&self) -> u8 {
        match self {
            EscrowTopology::Standard2Of3 { .. } => 3,
            EscrowTopology::Panel3Of5 { .. } => 5,
        }
    }

    /// Buyer's compressed public key.
    pub fn buyer(&self) -> [u8; 33] {
        match self {
            EscrowTopology::Standard2Of3 { buyer, .. }
            | EscrowTopology::Panel3Of5 { buyer, .. } => *buyer,
        }
    }

    /// Seller's compressed public key.
    pub fn seller(&self) -> [u8; 33] {
        match self {
            EscrowTopology::Standard2Of3 { seller, .. }
            | EscrowTopology::Panel3Of5 { seller, .. } => *seller,
        }
    }

    /// Agent compressed public key(s).
    pub fn agents(&self) -> Vec<[u8; 33]> {
        match self {
            EscrowTopology::Standard2Of3 { agent, .. } => vec![*agent],
            EscrowTopology::Panel3Of5 { agents, .. } => agents.to_vec(),
        }
    }

    /// Validate all keys (compressed 33-byte secp256k1 pubkeys, all distinct) and
    /// return them in canonical BIP-67 lexicographical order.
    pub fn sorted_pubkeys(&self) -> Result<Vec<[u8; 33]>, String> {
        let mut keys = match self {
            EscrowTopology::Standard2Of3 {
                buyer,
                seller,
                agent,
            } => vec![*buyer, *seller, *agent],
            EscrowTopology::Panel3Of5 {
                buyer,
                seller,
                agents,
            } => vec![*buyer, *seller, agents[0], agents[1], agents[2]],
        };

        for (i, pk) in keys.iter().enumerate() {
            validate_compressed_pubkey(pk)
                .map_err(|e| format!("invalid pubkey at index {}: {}", i, e))?;
        }

        keys.sort();
        for w in keys.windows(2) {
            if w[0] == w[1] {
                return Err("escrow topology contains duplicate public keys".to_string());
            }
        }
        Ok(keys)
    }

    /// Derive the full `EscrowScript` (redeemScript, scriptHash, scriptPubKey, P2SH address).
    pub fn to_escrow_script(&self, network: Network) -> Result<EscrowScript, String> {
        let sorted = self.sorted_pubkeys()?;
        let m = self.threshold();
        let n = self.total_keys();
        let redeem_script = build_multisig_redeem_script(m, &sorted)?;
        let script_hash = hash160(&redeem_script);
        let address = Address {
            network,
            kind: AddressKind::P2sh(script_hash),
        };
        let script_pubkey = address.script_pubkey();
        Ok(EscrowScript {
            m,
            n,
            sorted_pubkeys: sorted,
            redeem_script,
            script_hash,
            script_pubkey,
            address,
        })
    }
}

/// Derived P2SH multisig escrow address and scripts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscrowScript {
    pub m: u8,
    pub n: u8,
    pub sorted_pubkeys: Vec<[u8; 33]>,
    pub redeem_script: Vec<u8>,
    pub script_hash: [u8; 20],
    pub script_pubkey: Vec<u8>,
    pub address: Address,
}

/// A single participant's DER signature (with trailing `SIGHASH_ALL` byte) over a specific input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialSig {
    pub pubkey: [u8; 33],
    pub sig_with_hashtype: Vec<u8>,
}

/// Build a standard `OP_M <pk_1> ... <pk_N> OP_N OP_CHECKMULTISIG` redeemScript.
pub fn build_multisig_redeem_script(m: u8, sorted_pubkeys: &[[u8; 33]]) -> Result<Vec<u8>, String> {
    let n = sorted_pubkeys.len();
    if m == 0 || n == 0 || (m as usize) > n || n > 15 {
        return Err(format!("invalid multisig parameters {}-of-{}", m, n));
    }
    for (i, pk) in sorted_pubkeys.iter().enumerate() {
        validate_compressed_pubkey(pk)
            .map_err(|e| format!("invalid multisig pubkey at index {}: {}", i, e))?;
        for prev in &sorted_pubkeys[..i] {
            if prev == pk {
                return Err("duplicate public key in multisig redeemScript".to_string());
            }
        }
    }
    let mut script = Vec::with_capacity(3 + n * 34);
    script.push(OP_1 + (m - 1));
    for pk in sorted_pubkeys {
        script.push(33);
        script.extend_from_slice(pk);
    }
    script.push(OP_1 + (n as u8 - 1));
    script.push(OP_CHECKMULTISIG);
    if script.len() > 520 {
        return Err(format!(
            "redeemScript length {} exceeds 520-byte P2SH consensus limit",
            script.len()
        ));
    }
    Ok(script)
}

/// Encode a canonical Bitcoin script push for `data`.
pub fn push_script_data(out: &mut Vec<u8>, data: &[u8]) -> Result<(), String> {
    let len = data.len();
    if len <= 75 {
        out.push(len as u8);
    } else if len <= 255 {
        out.push(OP_PUSHDATA1);
        out.push(len as u8);
    } else if len <= 65535 {
        out.push(OP_PUSHDATA2);
        out.extend_from_slice(&(len as u16).to_le_bytes());
    } else {
        return Err(format!("script push too large: {} bytes", len));
    }
    out.extend_from_slice(data);
    Ok(())
}

/// Compute legacy P2SH `SIGHASH_ALL` digest for `input_index` using `redeem_script` as `scriptCode`.
pub fn legacy_p2sh_sighash(
    tx: &Transaction,
    input_index: usize,
    redeem_script: &[u8],
) -> Result<[u8; 32], String> {
    if input_index >= tx.inputs.len() {
        return Err(format!(
            "input_index {} out of bounds (tx has {} inputs)",
            input_index,
            tx.inputs.len()
        ));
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

/// Produce a self-verified `PartialSig` for a P2SH multisig input.
pub fn sign_p2sh_multisig_input(
    tx: &Transaction,
    input_index: usize,
    escrow: &EscrowScript,
    sk: &SecretKey,
) -> Result<PartialSig, String> {
    let pubkey = sk.compressed_pubkey();
    if !escrow.sorted_pubkeys.contains(&pubkey) {
        return Err("signing key is not a member of this escrow redeemScript".to_string());
    }
    let sighash = legacy_p2sh_sighash(tx, input_index, &escrow.redeem_script)?;
    let der = sk.sign_ecdsa_der(&sighash);
    if !verify_ecdsa_der(&pubkey, &sighash, &der)? {
        return Err("internal self-verify failed for P2SH multisig signature".to_string());
    }
    let mut sig_with_hashtype = der;
    sig_with_hashtype.push(SIGHASH_ALL as u8);
    Ok(PartialSig {
        pubkey,
        sig_with_hashtype,
    })
}

/// Verify and assemble `M` partial signatures into a canonical P2SH multisig `scriptSig`:
/// `OP_0 <sig_1> ... <sig_M> <redeemScript>` with signatures ordered to match `sorted_pubkeys`.
pub fn assemble_p2sh_multisig_script_sig(
    tx: &Transaction,
    input_index: usize,
    escrow: &EscrowScript,
    partial_sigs: &[PartialSig],
) -> Result<Vec<u8>, String> {
    let sighash = legacy_p2sh_sighash(tx, input_index, &escrow.redeem_script)?;

    // Map each valid signature to its position in sorted_pubkeys (reject duplicates & invalid sigs)
    let mut ordered: Vec<(usize, &[u8])> = Vec::with_capacity(partial_sigs.len());
    for ps in partial_sigs {
        let pos = escrow
            .sorted_pubkeys
            .iter()
            .position(|pk| pk == &ps.pubkey)
            .ok_or_else(|| "partial signature pubkey is not in escrow redeemScript".to_string())?;
        if ordered.iter().any(|(idx, _)| *idx == pos) {
            return Err("duplicate partial signature from the same pubkey".to_string());
        }
        if ps.sig_with_hashtype.is_empty()
            || *ps.sig_with_hashtype.last().unwrap() != SIGHASH_ALL as u8
        {
            return Err("partial signature must end with SIGHASH_ALL (0x01)".to_string());
        }
        let der = &ps.sig_with_hashtype[..ps.sig_with_hashtype.len() - 1];
        if !verify_ecdsa_der(&ps.pubkey, &sighash, der)? {
            return Err("partial signature failed ECDSA verification against sighash".to_string());
        }
        ordered.push((pos, &ps.sig_with_hashtype));
    }

    if ordered.len() < escrow.m as usize {
        return Err(format!(
            "insufficient signatures: got {}, need at least {}",
            ordered.len(),
            escrow.m
        ));
    }

    // Sort by pubkey position in redeemScript (required by OP_CHECKMULTISIG) and take exact M
    ordered.sort_by_key(|(pos, _)| *pos);
    ordered.truncate(escrow.m as usize);

    let mut script_sig = Vec::with_capacity(1 + ordered.len() * 74 + 2 + escrow.redeem_script.len());
    script_sig.push(OP_0); // CHECKMULTISIG off-by-one dummy element (BIP 147 NULLDUMMY)
    for (_, sig) in ordered {
        push_script_data(&mut script_sig, sig)?;
    }
    push_script_data(&mut script_sig, &escrow.redeem_script)?;
    Ok(script_sig)
}

/// Read the next pushdata element from `script` at `cursor`.
fn read_push_element<'a>(script: &'a [u8], cursor: &mut usize) -> Result<&'a [u8], String> {
    if *cursor >= script.len() {
        return Err("unexpected end of script".to_string());
    }
    let op = script[*cursor];
    *cursor += 1;
    let len = if op <= 75 {
        op as usize
    } else if op == OP_PUSHDATA1 {
        if *cursor >= script.len() {
            return Err("truncated OP_PUSHDATA1".to_string());
        }
        let n = script[*cursor] as usize;
        *cursor += 1;
        n
    } else if op == OP_PUSHDATA2 {
        if *cursor + 2 > script.len() {
            return Err("truncated OP_PUSHDATA2".to_string());
        }
        let n = u16::from_le_bytes([script[*cursor], script[*cursor + 1]]) as usize;
        *cursor += 2;
        n
    } else {
        return Err(format!("unexpected opcode 0x{:02x} in scriptSig", op));
    };
    if *cursor + len > script.len() {
        return Err("truncated pushdata payload".to_string());
    }
    let slice = &script[*cursor..*cursor + len];
    *cursor += len;
    Ok(slice)
}

/// Independently parse and cryptographically verify a finalized P2SH multisig `scriptSig`
/// against `expected_p2sh_spk`. Returns the list of pubkeys whose signatures satisfied `OP_CHECKMULTISIG`.
pub fn verify_p2sh_multisig_script_sig(
    tx: &Transaction,
    input_index: usize,
    expected_p2sh_spk: &[u8],
) -> Result<Vec<[u8; 33]>, String> {
    if expected_p2sh_spk.len() != 23
        || expected_p2sh_spk[0] != OP_HASH160
        || expected_p2sh_spk[1] != 20
        || expected_p2sh_spk[22] != OP_EQUAL
    {
        return Err("expected_p2sh_spk is not a valid P2SH scriptPubKey".to_string());
    }
    if input_index >= tx.inputs.len() {
        return Err("input_index out of bounds".to_string());
    }

    let script_sig = &tx.inputs[input_index].script_sig;
    if script_sig.is_empty() || script_sig[0] != OP_0 {
        return Err("P2SH multisig scriptSig must start with OP_0 (NULLDUMMY)".to_string());
    }

    let mut cursor = 1usize;
    let mut elements: Vec<&[u8]> = Vec::new();
    while cursor < script_sig.len() {
        elements.push(read_push_element(script_sig, &mut cursor)?);
    }
    if elements.len() < 2 {
        return Err("scriptSig must contain at least one signature and a redeemScript".to_string());
    }

    let redeem_script = elements.pop().unwrap();
    let sigs = elements;

    // Verify P2SH hash160 commitment
    let h160 = hash160(redeem_script);
    if h160 != expected_p2sh_spk[2..22] {
        return Err("redeemScript HASH160 does not match P2SH scriptPubKey".to_string());
    }

    // Parse redeemScript: OP_M <pk_1> ... <pk_N> OP_N OP_CHECKMULTISIG
    if redeem_script.len() < 3 || *redeem_script.last().unwrap() != OP_CHECKMULTISIG {
        return Err("redeemScript does not end with OP_CHECKMULTISIG".to_string());
    }
    let m_op = redeem_script[0];
    let n_op = redeem_script[redeem_script.len() - 2];
    if !(OP_1..=OP_1 + 14).contains(&m_op) || !(OP_1..=OP_1 + 14).contains(&n_op) {
        return Err("invalid M or N opcode in redeemScript".to_string());
    }
    let m = (m_op - OP_1 + 1) as usize;
    let n = (n_op - OP_1 + 1) as usize;
    if m > n || sigs.len() != m {
        return Err(format!(
            "signature count {} does not match threshold {}",
            sigs.len(),
            m
        ));
    }

    let mut pk_cursor = 1usize;
    let pk_end = redeem_script.len() - 2;
    let mut pubkeys: Vec<[u8; 33]> = Vec::with_capacity(n);
    while pk_cursor < pk_end {
        let pk_bytes = read_push_element(&redeem_script[..pk_end], &mut pk_cursor)?;
        if pk_bytes.len() != 33 {
            return Err("expected 33-byte compressed pubkey in redeemScript".to_string());
        }
        let mut pk = [0u8; 33];
        pk.copy_from_slice(pk_bytes);
        validate_compressed_pubkey(&pk)?;
        pubkeys.push(pk);
    }
    if pubkeys.len() != n {
        return Err(format!(
            "redeemScript pubkey count {} does not match OP_N {}",
            pubkeys.len(),
            n
        ));
    }

    // Evaluate OP_CHECKMULTISIG in-order matching
    let sighash = legacy_p2sh_sighash(tx, input_index, redeem_script)?;
    let mut signers = Vec::with_capacity(m);
    let mut pk_idx = 0usize;
    for sig_with_ht in sigs {
        if sig_with_ht.is_empty() || *sig_with_ht.last().unwrap() != SIGHASH_ALL as u8 {
            return Err("signature missing SIGHASH_ALL byte".to_string());
        }
        let der = &sig_with_ht[..sig_with_ht.len() - 1];
        let mut matched = false;
        while pk_idx < pubkeys.len() {
            let candidate = pubkeys[pk_idx];
            pk_idx += 1;
            if verify_ecdsa_der(&candidate, &sighash, der)? {
                signers.push(candidate);
                matched = true;
                break;
            }
        }
        if !matched {
            return Err("OP_CHECKMULTISIG verification failed".to_string());
        }
    }

    Ok(signers)
}

/// Estimate the serialized `scriptSig` byte length for an M-of-N P2SH multisig input
/// (conservative 73-byte max DER+hashtype per signature, matching `contrib/mastercoin/size.py`).
pub fn estimate_p2sh_multisig_input_bytes(m: u8, n: u8) -> usize {
    let redeem_len = 3 + (n as usize) * 34;
    let redeem_push = if redeem_len <= 75 {
        1 + redeem_len
    } else {
        2 + redeem_len
    };
    // OP_0 (1) + M * (1 + 73) + redeem_push
    let script_sig_len = 1 + (m as usize) * 74 + redeem_push;
    let compact_len = if script_sig_len < 253 { 1 } else { 3 };
    // prevout (36) + compact_size + scriptSig + sequence (4)
    36 + compact_len + script_sig_len + 4
}
