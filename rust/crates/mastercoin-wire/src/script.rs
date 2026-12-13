//! Bitcoin script builders and Omni Class C OP_RETURN framing.

use crate::error::WireError;
use crate::tx::Transaction;

/// Bitcoin Core `MAX_OP_RETURN_RELAY` (`src/script/standard.h:39`).
pub const MAX_OP_RETURN_RELAY: usize = 83;

/// Maximum reassembled Omni Class C packet size (`MAX_PACKETS * PACKET_SIZE = 255 * 31`, `src/omnicore/parsing.h`).
pub const MAX_OMNI_CLASS_C_PAYLOAD: usize = 255 * 31;

/// 4-byte Omni Class C marker (`"omni"` = `6f6d6e69`).
pub const OMNI_MARKER: [u8; 4] = *b"omni";

/// 4-byte Mastercoin L2 checkpoint marker (`"MSC1"`).
pub const MSC1_CHECKPOINT_MARKER: [u8; 4] = *b"MSC1";

pub const OP_0: u8 = 0x00;
pub const OP_PUSHDATA1: u8 = 0x4c;
pub const OP_PUSHDATA2: u8 = 0x4d;
pub const OP_PUSHDATA4: u8 = 0x4e;
pub const OP_1: u8 = 0x51;
pub const OP_16: u8 = 0x60;
pub const OP_RETURN: u8 = 0x6a;
pub const OP_DUP: u8 = 0x76;
pub const OP_HASH160: u8 = 0xa9;
pub const OP_EQUAL: u8 = 0x87;
pub const OP_EQUALVERIFY: u8 = 0x88;
pub const OP_CHECKSIG: u8 = 0xac;

/// Standard P2PKH scriptPubKey: `OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG` (25 bytes).
pub fn p2pkh_script_pubkey(pubkey_hash: &[u8; 20]) -> Vec<u8> {
    let mut s = Vec::with_capacity(25);
    s.push(OP_DUP);
    s.push(OP_HASH160);
    s.push(20);
    s.extend_from_slice(pubkey_hash);
    s.push(OP_EQUALVERIFY);
    s.push(OP_CHECKSIG);
    s
}

/// Standard P2SH scriptPubKey: `OP_HASH160 <20> OP_EQUAL` (23 bytes).
pub fn p2sh_script_pubkey(script_hash: &[u8; 20]) -> Vec<u8> {
    let mut s = Vec::with_capacity(23);
    s.push(OP_HASH160);
    s.push(20);
    s.extend_from_slice(script_hash);
    s.push(OP_EQUAL);
    s
}

/// Standard P2WPKH scriptPubKey / P2SH-P2WPKH redeemScript: `OP_0 <20>` (22 bytes).
pub fn p2sh_p2wpkh_redeem_script(pubkey_hash: &[u8; 20]) -> Vec<u8> {
    let mut s = Vec::with_capacity(22);
    s.push(OP_0);
    s.push(20);
    s.extend_from_slice(pubkey_hash);
    s
}

/// Standard native SegWit v0 P2WPKH scriptPubKey: `OP_0 <20>` (22 bytes).
pub fn p2wpkh_script_pubkey(pubkey_hash: &[u8; 20]) -> Vec<u8> {
    p2sh_p2wpkh_redeem_script(pubkey_hash)
}

/// Standard native SegWit v0 P2WSH scriptPubKey: `OP_0 <32>` (34 bytes).
pub fn p2wsh_script_pubkey(script_hash: &[u8; 32]) -> Vec<u8> {
    let mut s = Vec::with_capacity(34);
    s.push(OP_0);
    s.push(32);
    s.extend_from_slice(script_hash);
    s
}

/// Standard Taproot (SegWit v1, BIP-341) P2TR scriptPubKey: `OP_1 <32>` (34 bytes).
pub fn p2tr_script_pubkey(output_key: &[u8; 32]) -> Vec<u8> {
    let mut s = Vec::with_capacity(34);
    s.push(OP_1);
    s.push(32);
    s.extend_from_slice(output_key);
    s
}

/// scriptSig for spending a P2SH-P2WPKH input: `<22-byte redeemScript>` (23 bytes).
pub fn p2sh_p2wpkh_script_sig(pubkey_hash: &[u8; 20]) -> Vec<u8> {
    let mut s = Vec::with_capacity(23);
    s.push(22);
    s.push(OP_0);
    s.push(20);
    s.extend_from_slice(pubkey_hash);
    s
}

/// Append a canonical Bitcoin script push for `data`.
pub fn push_data(out: &mut Vec<u8>, data: &[u8]) -> Result<(), WireError> {
    let len = data.len();
    if len <= 75 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(OP_PUSHDATA1);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(OP_PUSHDATA2);
        out.extend_from_slice(&(len as u16).to_le_bytes());
    } else {
        return Err(WireError::InvalidScript(format!(
            "push data too large: {} bytes",
            len
        )));
    }
    out.extend_from_slice(data);
    Ok(())
}

/// Build an `OP_RETURN <data>` scriptPubKey, enforcing `MAX_OP_RETURN_RELAY` (83 bytes)
/// when `enforce_relay_limit` is true.
pub fn op_return_script(data: &[u8], enforce_relay_limit: bool) -> Result<Vec<u8>, WireError> {
    let mut s = Vec::with_capacity(data.len() + 3);
    s.push(OP_RETURN);
    push_data(&mut s, data)?;
    if enforce_relay_limit && s.len() > MAX_OP_RETURN_RELAY {
        return Err(WireError::PayloadTooLarge {
            size: s.len(),
            max: MAX_OP_RETURN_RELAY,
        });
    }
    Ok(s)
}

/// Build an Omni Class C `OP_RETURN` scriptPubKey: `OP_RETURN <"omni" || payload>`.
pub fn omni_class_c_script(payload: &[u8], enforce_relay_limit: bool) -> Result<Vec<u8>, WireError> {
    let mut data = Vec::with_capacity(4 + payload.len());
    data.extend_from_slice(&OMNI_MARKER);
    data.extend_from_slice(payload);
    op_return_script(&data, enforce_relay_limit)
}

/// Extract all `0x00..=OP_PUSHDATA4` byte pushes from a push-only `OP_RETURN` (`TxoutType::NULL_DATA`)
/// script, matching `SafeSolver` + `GetScriptPushes` in `src/omnicore/script.cpp`.
pub fn parse_op_return_pushes(script: &[u8]) -> Option<Vec<&[u8]>> {
    // Matches `SafeSolver`: `scriptPubKey.size() >= 2 && scriptPubKey[0] == OP_RETURN`
    // and `!IsUnspendable` script size cap (`<= 10_000` for standard scripts, though SafeSolver
    // accepts any push-only script after OP_RETURN).
    if script.len() < 2 || script[0] != OP_RETURN {
        return None;
    }
    let mut pos = 1usize;
    let mut pushes = Vec::new();
    while pos < script.len() {
        let op = script[pos];
        pos += 1;
        if op <= 75 {
            let len = op as usize;
            let end = pos.checked_add(len)?;
            if end > script.len() {
                return None;
            }
            pushes.push(&script[pos..end]);
            pos = end;
        } else if op == OP_PUSHDATA1 {
            if pos + 1 > script.len() {
                return None;
            }
            let len = script[pos] as usize;
            pos += 1;
            let end = pos.checked_add(len)?;
            if end > script.len() {
                return None;
            }
            pushes.push(&script[pos..end]);
            pos = end;
        } else if op == OP_PUSHDATA2 {
            if pos + 2 > script.len() {
                return None;
            }
            let len = u16::from_le_bytes([script[pos], script[pos + 1]]) as usize;
            pos += 2;
            let end = pos.checked_add(len)?;
            if end > script.len() {
                return None;
            }
            pushes.push(&script[pos..end]);
            pos = end;
        } else if op == OP_PUSHDATA4 {
            if pos + 4 > script.len() {
                return None;
            }
            let len = u32::from_le_bytes([
                script[pos],
                script[pos + 1],
                script[pos + 2],
                script[pos + 3],
            ]) as usize;
            pos += 4;
            let end = pos.checked_add(len)?;
            if end > script.len() {
                return None;
            }
            pushes.push(&script[pos..end]);
            pos = end;
        } else if op <= OP_16 {
            // `IsPushOnly()` permits `OP_1NEGATE`, `OP_RESERVED`, and `OP_1..=OP_16`,
            // while `GetScriptPushes` skips opcodes > `OP_PUSHDATA4`.
        } else {
            return None;
        }
    }
    Some(pushes)
}

/// Extract the raw data pushed in a single-push `OP_RETURN` scriptPubKey.
pub fn parse_op_return_data(script: &[u8]) -> Option<&[u8]> {
    let pushes = parse_op_return_pushes(script)?;
    if pushes.len() == 1 {
        Some(pushes[0])
    } else {
        None
    }
}

/// Extract the Omni payload (without the 4-byte `"omni"` marker) from a single-push Class C `OP_RETURN` script.
pub fn parse_omni_class_c_script(script: &[u8]) -> Option<&[u8]> {
    let data = parse_op_return_data(script)?;
    if data.len() >= 4 && data[..4] == OMNI_MARKER {
        Some(&data[4..])
    } else {
        None
    }
}

/// Reassemble the Omni Class C payload across all `"omni"`-tagged `OP_RETURN` outputs in `tx`
/// (supporting multi-push `OP_RETURN` scripts and multi-output Class C concatenation capped at
/// `MAX_PACKETS * PACKET_SIZE = 7,905` bytes, matching `src/omnicore/omnicore.cpp:1206-1264`).
/// Returns `(first_omni_vout, payload_bytes)`.
pub fn extract_tx_omni_class_c_payload(tx: &Transaction) -> Option<(usize, Vec<u8>)> {
    let mut first_vout: Option<usize> = None;
    let mut out = Vec::new();

    for (idx, txo) in tx.outputs.iter().enumerate() {
        let Some(pushes) = parse_op_return_pushes(&txo.script_pubkey) else {
            continue;
        };
        let Some(&first_push) = pushes.first() else {
            continue;
        };
        if first_push.len() < OMNI_MARKER.len() || first_push[..4] != OMNI_MARKER {
            continue;
        }
        if first_vout.is_none() {
            first_vout = Some(idx);
        }
        for (p_idx, chunk) in pushes.iter().enumerate() {
            let slice = if p_idx == 0 { &chunk[4..] } else { *chunk };
            if slice.is_empty() {
                continue;
            }
            let remaining = MAX_OMNI_CLASS_C_PAYLOAD.saturating_sub(out.len());
            let take = slice.len().min(remaining);
            if take > 0 {
                out.extend_from_slice(&slice[..take]);
            }
            if out.len() == MAX_OMNI_CLASS_C_PAYLOAD {
                return first_vout.map(|v| (v, out));
            }
        }
    }

    first_vout.map(|v| (v, out))
}

/// Build the 40-byte Mastercoin Privacy Foundation L1 `OP_RETURN` checkpoint script:
/// `"MSC1" (4 B) || epoch (u32 BE, 4 B) || state_root (32 B)`.
pub fn msc1_checkpoint_script(epoch: u32, state_root: &[u8; 32]) -> Result<Vec<u8>, WireError> {
    let mut data = [0u8; 40];
    data[0..4].copy_from_slice(&MSC1_CHECKPOINT_MARKER);
    data[4..8].copy_from_slice(&epoch.to_be_bytes());
    data[8..40].copy_from_slice(state_root);
    op_return_script(&data, true)
}

/// Parse an `MSC1` L1 checkpoint `OP_RETURN` script.
pub fn parse_msc1_checkpoint_script(script: &[u8]) -> Option<(u32, [u8; 32])> {
    let data = parse_op_return_data(script)?;
    if data.len() != 40 || data[..4] != MSC1_CHECKPOINT_MARKER {
        return None;
    }
    let epoch = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    let mut root = [0u8; 32];
    root.copy_from_slice(&data[8..40]);
    Some((epoch, root))
}

/// Matches Bitcoin Core `CScript::IsUnspendable()`.
pub fn is_unspendable(script: &[u8]) -> bool {
    (!script.is_empty() && script[0] == OP_RETURN) || script.len() > 10_000
}

/// Matches Bitcoin Core `CScript::IsWitnessProgram()`.
pub fn is_witness_program(script: &[u8]) -> bool {
    if script.len() < 4 || script.len() > 42 {
        return false;
    }
    let version = script[0];
    if version != OP_0 && !(0x51..=0x60).contains(&version) {
        return false;
    }
    (script[1] as usize) + 2 == script.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx::{Transaction, TxOut};

    #[test]
    fn test_multi_push_and_multi_output_class_c_extraction() {
        // Multi-push vout[0]: OP_RETURN <"omni" || 00000000> <00000002>
        // Multi-output vout[2]: OP_RETURN <"omni" || 0000000000989680>
        let mut spk0 = vec![OP_RETURN];
        push_data(&mut spk0, b"omni\x00\x00\x00\x00").unwrap();
        push_data(&mut spk0, b"\x00\x00\x00\x02").unwrap();

        let mut spk2 = vec![OP_RETURN];
        push_data(&mut spk2, b"omni\x00\x00\x00\x00\x00\x98\x96\x80").unwrap();

        let tx = Transaction {
            version: 2,
            inputs: vec![],
            outputs: vec![
                TxOut {
                    value: 0,
                    script_pubkey: spk0,
                },
                TxOut {
                    value: 546,
                    script_pubkey: p2pkh_script_pubkey(&[0x11; 20]),
                },
                TxOut {
                    value: 0,
                    script_pubkey: spk2,
                },
            ],
            lock_time: 0,
        };

        let (vout, payload) = extract_tx_omni_class_c_payload(&tx).unwrap();
        assert_eq!(vout, 0);
        assert_eq!(
            crate::hex::encode(&payload),
            "00000000000000020000000000989680"
        );
    }
}
