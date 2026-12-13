//! Base58 and Base58Check encoding/decoding.

use crate::error::WireError;
use crate::hash::sha256d;

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

pub fn encode(input: &[u8]) -> String {
    let zeros = input.iter().take_while(|&&b| b == 0).count();
    let mut digits: Vec<u8> = Vec::with_capacity(input.len() * 138 / 100 + 1);
    for &byte in input {
        let mut carry = byte as u32;
        for d in &mut digits {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(zeros + digits.len());
    for _ in 0..zeros {
        out.push('1');
    }
    for &d in digits.iter().rev() {
        out.push(ALPHABET[d as usize] as char);
    }
    out
}

/// Maximum general Base58 string length accepted by `decode` to bound `O(N^2)` radix conversion.
pub const MAX_BASE58_LEN: usize = 4_096;

/// Maximum Base58Check string length accepted by `decode_check` (covers addresses, WIF, and BIP32 xpubs).
pub const MAX_BASE58CHECK_LEN: usize = 128;

pub fn decode(s: &str) -> Result<Vec<u8>, WireError> {
    if s.len() > MAX_BASE58_LEN {
        return Err(WireError::InvalidBase58(format!(
            "base58 input length {} exceeds maximum {}",
            s.len(),
            MAX_BASE58_LEN
        )));
    }
    let bytes = s.as_bytes();
    let zeros = bytes.iter().take_while(|&&b| b == b'1').count();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len() * 733 / 1000 + 1);
    for &ch in bytes {
        let val = ALPHABET
            .iter()
            .position(|&a| a == ch)
            .ok_or_else(|| WireError::InvalidBase58(format!("invalid char '{}'", ch as char)))?
            as u32;
        let mut carry = val;
        for b in &mut out {
            carry += (*b as u32) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            out.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut res = vec![0u8; zeros];
    res.extend(out.into_iter().rev());
    Ok(res)
}

pub fn encode_check(payload: &[u8]) -> String {
    let checksum = sha256d(payload);
    let mut buf = Vec::with_capacity(payload.len() + 4);
    buf.extend_from_slice(payload);
    buf.extend_from_slice(&checksum[..4]);
    encode(&buf)
}

pub fn decode_check(s: &str) -> Result<Vec<u8>, WireError> {
    if s.len() > MAX_BASE58CHECK_LEN {
        return Err(WireError::InvalidBase58(format!(
            "base58check input length {} exceeds maximum {}",
            s.len(),
            MAX_BASE58CHECK_LEN
        )));
    }
    let raw = decode(s)?;
    if raw.len() < 4 {
        return Err(WireError::InvalidChecksum);
    }
    let (payload, checksum) = raw.split_at(raw.len() - 4);
    let expected = sha256d(payload);
    if checksum != &expected[..4] {
        return Err(WireError::InvalidChecksum);
    }
    Ok(payload.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    #[test]
    fn test_exodus_address_base58check() {
        // 1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P -> 00 + 946cb2e08075bcbaf157e47bcb67eb2b2339d242
        let decoded = decode_check("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P").unwrap();
        assert_eq!(
            hex::encode(&decoded),
            "00946cb2e08075bcbaf157e47bcb67eb2b2339d242"
        );
        assert_eq!(encode_check(&decoded), "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P");
    }

    #[test]
    fn test_rejects_oversized_base58_inputs() {
        let too_long_check = "1".repeat(MAX_BASE58CHECK_LEN + 1);
        assert!(decode_check(&too_long_check).is_err());
        let too_long_raw = "1".repeat(MAX_BASE58_LEN + 1);
        assert!(decode(&too_long_raw).is_err());
    }
}
