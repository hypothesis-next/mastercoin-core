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
    if hrp.is_empty() || hrp.len() > 83 || hrp.bytes().any(|b| !(33..=126).contains(&b)) {
        return Err(WireError::InvalidAddress("invalid bech32 HRP".into()));
    }
    let hrp_lower = hrp.to_ascii_lowercase();
    let mut data = vec![0u8]; // version 0
    data.extend(convert_bits(program, 8, 5, true)?);
    if hrp_lower.len() + 1 + data.len() + 6 > 90 {
        return Err(WireError::InvalidAddress("bech32 string exceeds 90 chars".into()));
    }
    let mut values = bech32_hrp_expand(&hrp_lower);
    values.extend_from_slice(&data);
    values.extend_from_slice(&[0u8; 6]);
    let polymod = bech32_polymod(&values) ^ BECH32_CONST;

    let mut out = String::with_capacity(hrp_lower.len() + 1 + data.len() + 6);
    out.push_str(&hrp_lower);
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
    if addr.len() > 90 {
        return Err(WireError::InvalidAddress("bech32 string exceeds 90 chars".into()));
    }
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
    if hrp.bytes().any(|b| !(33..=126).contains(&b)) {
        return Err(WireError::InvalidAddress("invalid bech32 HRP".into()));
    }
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

/// Encode a 20-byte full-script QSBHash (`Hash160(scriptPubKey)`) as `qs1...` / `qst1...` / `qsrt1...`.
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

const MAX_SCRIPT_ELEMENT_SIZE: usize = 520;
const MAX_OPS_PER_SCRIPT: i32 = 201;

fn is_disallowed_qsb_opcode(op: u8) -> bool {
    if op > 0xb9 {
        return true; // > OP_NOP10 (OP_CHECKSIGADD, undefined opcodes)
    }
    matches!(
        op,
        0x50 // OP_RESERVED
            | 0x62 // OP_VER
            | 0x63..=0x68 // OP_IF..OP_ENDIF
            | 0x6a // OP_RETURN
            | 0x7e..=0x81 // OP_CAT..OP_RIGHT
            | 0x83..=0x86 // OP_INVERT..OP_XOR
            | 0x89..=0x8a // OP_RESERVED1..OP_RESERVED2
            | 0x8d..=0x8e // OP_2MUL..OP_2DIV
            | 0x95..=0x99 // OP_MUL..OP_RSHIFT
            | 0xab // OP_CODESEPARATOR
    )
}

fn decode_small_push_int(op: u8, data: &[u8]) -> i32 {
    if op == 0x00 {
        return 0;
    }
    if (0x51..=0x60).contains(&op) {
        return (op - 0x51 + 1) as i32;
    }
    if op == 0x01 && data.len() == 1 && (1..=20).contains(&data[0]) {
        return data[0] as i32;
    }
    -1
}

/// Pure-Rust port of `MatchQSBBare` / `SolverQSB` (`src/script/standard.cpp`, `src/omnicore/script.cpp`).
/// Enforces full-script opcode-boundary parsing (no control-flow/disabled/reserved opcodes,
/// push elements <= 520 bytes, consensus op count <= 201, pinning immediately after a non-empty
/// <= 73-byte push within the first 200 bytes, 20..=400 20-byte HORS commitments) and derives
/// `qsb_id = Hash160(script)` over the full script.
pub fn recognize_qsb_bare(script: &[u8]) -> Option<QsbRecognition> {
    if script.len() < QSB_MIN_SCRIPT_LEN || script.len() > QSB_MAX_SCRIPT_LEN {
        return None;
    }

    let mut window_ops = [0u8; 6];
    let mut window_offsets = [0usize; 6];
    let mut window_is_sig_push = [false; 6];
    let mut window_len = 0usize;
    let mut found_pinning = false;
    let mut commitments: Vec<[u8; 20]> = Vec::new();
    let mut op_count: i32 = 0;
    let mut prev_push_int: i32 = -1;

    let mut pc = 0usize;
    while pc < script.len() {
        let op_offset = pc;
        let op = script[pc];
        pc += 1;
        let data_len: usize = match op {
            0x01..=0x4b => op as usize,
            0x4c => {
                if script.len() - pc < 1 {
                    return None;
                }
                let l = script[pc] as usize;
                pc += 1;
                l
            }
            0x4d => {
                if script.len() - pc < 2 {
                    return None;
                }
                let l = u16::from_le_bytes([script[pc], script[pc + 1]]) as usize;
                pc += 2;
                l
            }
            0x4e => {
                if script.len() - pc < 4 {
                    return None;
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

        if data_len > script.len() - pc {
            return None;
        }
        let data = &script[pc..pc + data_len];
        pc += data_len;

        if data.len() > MAX_SCRIPT_ELEMENT_SIZE || is_disallowed_qsb_opcode(op) {
            return None;
        }

        if op > 0x60 {
            op_count += 1;
            if op_count > MAX_OPS_PER_SCRIPT {
                return None;
            }
            if op == 0xae || op == 0xaf {
                if prev_push_int >= 0 {
                    op_count += prev_push_int;
                    if op_count > MAX_OPS_PER_SCRIPT {
                        return None;
                    }
                }
            }
        }
        prev_push_int = decode_small_push_int(op, data);

        let is_sig_push = (0x01..=0x4e).contains(&op) && !data.is_empty() && data.len() <= 73;
        if !found_pinning {
            if window_len < 6 {
                window_ops[window_len] = op;
                window_offsets[window_len] = op_offset;
                window_is_sig_push[window_len] = is_sig_push;
                window_len += 1;
            } else {
                window_ops.copy_within(1..6, 0);
                window_offsets.copy_within(1..6, 0);
                window_is_sig_push.copy_within(1..6, 0);
                window_ops[5] = op;
                window_offsets[5] = op_offset;
                window_is_sig_push[5] = is_sig_push;
            }
            if window_len == 6
                && window_is_sig_push[0]
                && window_offsets[1] <= QSB_PIN_SEARCH_LIMIT
                && (window_ops[1..6] == PIN_PATTERN_RIPEMD
                    || window_ops[1..6] == PIN_PATTERN_SHA256)
            {
                found_pinning = true;
            }
        } else if op == 0x14 && data.len() == 20 {
            if commitments.len() >= QSB_MAX_COMMITMENTS {
                return None;
            }
            let mut c = [0u8; 20];
            c.copy_from_slice(data);
            commitments.push(c);
        }
    }

    if !found_pinning || commitments.len() < QSB_MIN_COMMITMENTS {
        return None;
    }

    let qsb_id = hash160(script);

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
        assert_eq!(rec.qsb_id, hash160(&script_r));

        let script_s = build_synthetic_qsb_script(true, 40);
        let rec_s = recognize_qsb_bare(&script_s).unwrap();
        assert_eq!(rec_s.qsb_id, hash160(&script_s));
        assert_ne!(rec_s.qsb_id, rec.qsb_id);

        // Issue #93 Finding 1: OP_FALSE OP_IF ... OP_ENDIF attacker wrapper MUST be rejected
        let mut spoof = vec![0x00, 0x63]; // OP_FALSE OP_IF
        spoof.extend_from_slice(&script_r);
        spoof.push(0x68); // OP_ENDIF
        spoof.push(33);
        spoof.extend_from_slice(&[0x02u8; 33]);
        spoof.push(0xac); // OP_CHECKSIG
        assert!(recognize_qsb_bare(&spoof).is_none());

        // Issue #93 Finding 4: pinning bytes embedded inside sig_nonce push must NOT desync
        let mut nonce_with_pin = Vec::new();
        nonce_with_pin.push(71);
        nonce_with_pin.extend_from_slice(&PIN_PATTERN_RIPEMD);
        nonce_with_pin.extend_from_slice(&[0x00u8; 66]);
        // Append real pinning + commitments + padding
        nonce_with_pin.extend_from_slice(&script_r[72..]);
        let rec_pin = recognize_qsb_bare(&nonce_with_pin).unwrap();
        assert_eq!(rec_pin.commitments.len(), 40);
        assert_eq!(rec_pin.qsb_id, hash160(&nonce_with_pin));
        assert_ne!(rec_pin.qsb_id, rec.qsb_id);

        // Truncated trailing push -> rejected
        let mut truncated = script_r.clone();
        truncated.push(0x40); // claims 64 bytes
        truncated.extend_from_slice(&[0xaa; 10]); // only 10 bytes
        assert!(recognize_qsb_bare(&truncated).is_none());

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

        // OP_PUSHDATA4 0xffffffff must safely return None (no 32-bit overflow panic)
        let mut pushdata4_overflow = script_r.clone();
        pushdata4_overflow.extend_from_slice(&[0x4e, 0xff, 0xff, 0xff, 0xff]);
        assert!(recognize_qsb_bare(&pushdata4_overflow).is_none());

        // Push > 520 bytes (MAX_SCRIPT_ELEMENT_SIZE) -> rejected
        let mut big_push = script_r.clone();
        big_push.push(0x4d); // OP_PUSHDATA2
        big_push.extend_from_slice(&521u16.to_le_bytes());
        big_push.extend_from_slice(&[0x42u8; 521]);
        assert!(recognize_qsb_bare(&big_push).is_none());

        // Disabled opcode (OP_CAT = 0x7e) -> rejected
        let mut with_cat = script_r.clone();
        with_cat.push(0x7e);
        assert!(recognize_qsb_bare(&with_cat).is_none());

        // > 201 consensus ops (OP_NOP = 0x61) -> rejected
        let mut too_many_ops = script_r.clone();
        too_many_ops.extend_from_slice(&[0x61u8; 200]); // 5 pin ops + 200 = 205 > 201
        assert!(recognize_qsb_bare(&too_many_ops).is_none());

        // Non-adjacent pinning push (<push> OP_NOP <pinning>) -> rejected
        let mut non_adj = Vec::new();
        non_adj.push(71);
        non_adj.extend_from_slice(&[0x00u8; 71]);
        non_adj.push(0x61); // OP_NOP breaks adjacency
        non_adj.extend_from_slice(&script_r[72..]);
        assert!(recognize_qsb_bare(&non_adj).is_none());

        // BIP 173 max-length (> 90 chars) and non-printable HRP rejected
        assert!(bech32_encode_v0("qs\x01", &[0u8; 20]).is_err());
        assert!(bech32_decode_v0(&"a".repeat(91)).is_err());
    }
}
