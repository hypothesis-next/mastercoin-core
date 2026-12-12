//! Pure-Rust BIP 173 Bech32 encoding/decoding and QSB (`TX_QSB_BARE`, PR #52)
//! script recognition + `qs1` / `qst1` / `qsrt1` address codec.
//!
//! Matches `SolverQSB` and `SerializeHORSCommitments` in `src/omnicore/script.cpp:286-368`.

use crate::address::Network;
use crate::error::WireError;
use crate::hash::hash160;

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_CONST: u32 = 1;

pub const QSB_MIN_SCRIPT_LEN: usize = 5_000;
pub const QSB_MAX_SCRIPT_LEN: usize = 10_000;
pub const QSB_PIN_SEARCH_LIMIT: usize = 200;
pub const QSB_MIN_COMMITMENTS: usize = 20;
pub const QSB_MAX_COMMITMENTS: usize = 400;

/// Pinning section patterns (`src/omnicore/script.cpp:297-310`):
/// `OP_OVER(0x78) OP_CHECKSIGVERIFY(0xad) <OP_RIPEMD160(0xa6) | OP_SHA256(0xa8)> OP_SWAP(0x7c) OP_CHECKSIGVERIFY(0xad)`
const PIN_PATTERN_RIPEMD: [u8; 5] = [0x78, 0xad, 0xa6, 0x7c, 0xad];
const PIN_PATTERN_SHA256: [u8; 5] = [0x78, 0xad, 0xa8, 0x7c, 0xad];

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ (v as u32);
        for (i, &g) in GEN.iter().enumerate() {
            if ((top >> i) & 1) != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn bech32_hrp_expand(hrp: &str) -> Vec<u8> {
    let mut ret = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        ret.push(b >> 5);
    }
    ret.push(0);
    for b in hrp.bytes() {
        ret.push(b & 31);
    }
    ret
}

fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Result<Vec<u8>, WireError> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut ret = Vec::new();
    let maxv: u32 = (1 << to) - 1;
    for &val in data {
        if (val as u32) >> from != 0 {
            return Err(WireError::InvalidAddress("bech32 value out of range".into()));
        }
        acc = (acc << from) | (val as u32);
        bits += from;
        while bits >= to {
            bits -= to;
            ret.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            ret.push(((acc << (to - bits)) & maxv) as u8);
        }
    } else if bits >= from || ((acc << (to - bits)) & maxv) != 0 {
        return Err(WireError::InvalidAddress("invalid bech32 padding".into()));
    }
    Ok(ret)
}

/// Encode a BIP 173 Bech32 string with witness/payload version 0.
pub fn bech32_encode_v0(hrp: &str, program: &[u8]) -> Result<String, WireError> {
    let mut data = vec![0u8]; // version 0
    data.extend(convert_bits(program, 8, 5, true)?);
    let mut values = bech32_hrp_expand(hrp);
    values.extend_from_slice(&data);
    values.extend_from_slice(&[0u8; 6]);
    let polymod = bech32_polymod(&values) ^ BECH32_CONST;

    let mut out = String::with_capacity(hrp.len() + 1 + data.len() + 6);
    out.push_str(hrp);
    out.push('1');
    for &d in &data {
        out.push(BECH32_CHARSET[d as usize] as char);
    }
    for i in 0..6 {
        let idx = ((polymod >> (5 * (5 - i))) & 31) as usize;
        out.push(BECH32_CHARSET[idx] as char);
    }
    Ok(out)
}

/// Decode a BIP 173 Bech32 string into `(hrp, version, program_bytes)`.
pub fn bech32_decode_v0(addr: &str) -> Result<(String, u8, Vec<u8>), WireError> {
    let has_lower = addr.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = addr.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err(WireError::InvalidAddress("mixed-case bech32".into()));
    }
    let lower = addr.to_ascii_lowercase();
    let sep = lower
        .rfind('1')
        .ok_or_else(|| WireError::InvalidAddress("missing bech32 separator".into()))?;
    if sep == 0 || sep + 7 > lower.len() {
        return Err(WireError::InvalidAddress("invalid bech32 length".into()));
    }
    let hrp = &lower[..sep];
    let data_part = &lower[sep + 1..];
    let mut vals = Vec::with_capacity(data_part.len());
    for b in data_part.bytes() {
        let pos = BECH32_CHARSET
            .iter()
            .position(|&c| c == b)
            .ok_or_else(|| WireError::InvalidAddress("invalid bech32 char".into()))?;
        vals.push(pos as u8);
    }
    let mut check = bech32_hrp_expand(hrp);
    check.extend_from_slice(&vals);
    if bech32_polymod(&check) != BECH32_CONST {
        return Err(WireError::InvalidChecksum);
    }
    let payload_5bit = &vals[..vals.len() - 6];
    if payload_5bit.is_empty() {
        return Err(WireError::InvalidAddress("empty bech32 data".into()));
    }
    let version = payload_5bit[0];
    let prog = convert_bits(&payload_5bit[1..], 5, 8, false)?;
    Ok((hrp.to_string(), version, prog))
}

/// QSB Bech32 HRP per network (`QSB-ADOPTION.md` §1): `qs`, `qst`, `qsrt`.
pub fn qsb_hrp(network: Network) -> &'static str {
    match network {
        Network::Mainnet => "qs",
        Network::Testnet => "qst",
        Network::Regtest => "qsrt",
    }
}

/// Encode a 20-byte QSB commitment-set Hash160 as a `qs1...` / `qst1...` / `qsrt1...` address.
pub fn encode_qsb_address(qsb_id: &[u8; 20], network: Network) -> Result<String, WireError> {
    bech32_encode_v0(qsb_hrp(network), qsb_id)
}

/// Decode a `qs1` / `qst1` / `qsrt1` QSB address into `(Network, [u8; 20])`.
pub fn decode_qsb_address(addr: &str) -> Result<(Network, [u8; 20]), WireError> {
    let (hrp, version, prog) = bech32_decode_v0(addr)?;
    if version != 0 || prog.len() != 20 {
        return Err(WireError::InvalidAddress(
            "QSB address must be version 0 with 20-byte payload".into(),
        ));
    }
    let net = match hrp.as_str() {
        "qs" => Network::Mainnet,
        "qst" => Network::Testnet,
        "qsrt" => Network::Regtest,
        other => {
            return Err(WireError::InvalidAddress(format!(
                "unknown QSB HRP '{}'",
                other
            )));
        }
    };
    let mut id = [0u8; 20];
    id.copy_from_slice(&prog);
    Ok((net, id))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QsbRecognition {
    pub commitments: Vec<[u8; 20]>,
    pub qsb_id: [u8; 20],
}

/// Pure-Rust port of `SolverQSB` + `SerializeHORSCommitments` (`src/omnicore/script.cpp:286-368`).
/// Returns `Some(QsbRecognition)` if `script` matches `TX_QSB_BARE`.
pub fn recognize_qsb_bare(script: &[u8]) -> Option<QsbRecognition> {
    if script.len() < QSB_MIN_SCRIPT_LEN || script.len() > QSB_MAX_SCRIPT_LEN {
        return None;
    }

    let search_limit = script.len().min(QSB_PIN_SEARCH_LIMIT);
    let mut pin_end: Option<usize> = None;
    for i in 0..=search_limit.saturating_sub(5) {
        let w = &script[i..i + 5];
        if w == PIN_PATTERN_RIPEMD || w == PIN_PATTERN_SHA256 {
            pin_end = Some(i + 5);
            break;
        }
    }
    let mut pc = pin_end?;

    let mut commitments: Vec<[u8; 20]> = Vec::new();
    while pc < script.len() && commitments.len() < QSB_MAX_COMMITMENTS {
        let op = script[pc];
        pc += 1;
        let data_len: usize = match op {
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
            0x4e => {
                if pc + 4 > script.len() {
                    break;
                }
                let l = u32::from_le_bytes([
                    script[pc],
                    script[pc + 1],
                    script[pc + 2],
                    script[pc + 3],
                ]) as usize;
                pc += 4;
                l
            }
            _ => 0,
        };

        if pc + data_len > script.len() {
            break;
        }
        let data = &script[pc..pc + data_len];
        pc += data_len;

        // HORS commitments are exactly 20 bytes pushed with direct opcode 0x14
        if op == 0x14 && data.len() == 20 {
            let mut c = [0u8; 20];
            c.copy_from_slice(data);
            commitments.push(c);
        }
    }

    if commitments.len() < QSB_MIN_COMMITMENTS {
        return None;
    }

    let mut serialized = Vec::with_capacity(commitments.len() * 20);
    for c in &commitments {
        serialized.extend_from_slice(c);
    }
    let qsb_id = hash160(&serialized);

    Some(QsbRecognition {
        commitments,
        qsb_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_qsb_script(sha256_mode: bool, n_commitments: usize) -> Vec<u8> {
        // Mirrors BuildQSBBareScript in src/omnicore/test/qsb_recognition_tests.cpp
        let mut s = Vec::new();
        s.push(71);
        s.extend_from_slice(&[0x00u8; 71]);
        s.extend_from_slice(if sha256_mode {
            &PIN_PATTERN_SHA256
        } else {
            &PIN_PATTERN_RIPEMD
        });
        for i in 0..n_commitments {
            s.push(20);
            for j in 0..20 {
                s.push(((i * 20 + j) & 0xff) as u8);
            }
        }
        while s.len() < 6000 {
            s.push(64);
            s.extend_from_slice(&[0x01u8; 64]);
        }
        s
    }

    #[test]
    fn test_qsb_recognition_and_bech32_roundtrip() {
        let script_r = build_synthetic_qsb_script(false, 40);
        let rec = recognize_qsb_bare(&script_r).unwrap();
        assert_eq!(rec.commitments.len(), 40);

        let script_s = build_synthetic_qsb_script(true, 40);
        let rec_s = recognize_qsb_bare(&script_s).unwrap();
        assert_eq!(rec_s.qsb_id, rec.qsb_id);

        // Too few commitments -> rejected
        let too_few = build_synthetic_qsb_script(false, 19);
        assert!(recognize_qsb_bare(&too_few).is_none());

        // Too small -> rejected
        let tiny = vec![0x78, 0xad, 0xa6, 0x7c, 0xad];
        assert!(recognize_qsb_bare(&tiny).is_none());

        // Bech32 qs1 / qst1 / qsrt1 roundtrip
        for (net, prefix) in [
            (Network::Mainnet, "qs1"),
            (Network::Testnet, "qst1"),
            (Network::Regtest, "qsrt1"),
        ] {
            let addr = encode_qsb_address(&rec.qsb_id, net).unwrap();
            assert!(addr.starts_with(prefix));
            let (dec_net, dec_id) = decode_qsb_address(&addr).unwrap();
            assert_eq!(dec_net, net);
            assert_eq!(dec_id, rec.qsb_id);
        }
    }
}
