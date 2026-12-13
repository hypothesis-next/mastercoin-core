//! Bitcoin transaction data structures, BIP141 serialization/deserialization,
//! txid/wtxid calculation, weight, and virtual size (vsize).

use crate::error::WireError;
use crate::hash::sha256d;
use crate::hex;

pub const DEFAULT_SEQUENCE: u32 = 0xffff_fffe; // RBF-off, nLockTime-enabled

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutPoint {
    /// Internal byte order (little-endian relative to display txid).
    pub txid: [u8; 32],
    pub vout: u32,
}

impl OutPoint {
    /// Parse a display-order (big-endian) hex txid and output index.
    pub fn from_display_hex(txid_hex: &str, vout: u32) -> Result<Self, WireError> {
        let mut bytes = hex::decode(txid_hex)?;
        if bytes.len() != 32 {
            return Err(WireError::InvalidTransaction(format!(
                "txid must be 32 bytes, got {}",
                bytes.len()
            )));
        }
        bytes.reverse();
        let mut txid = [0u8; 32];
        txid.copy_from_slice(&bytes);
        Ok(Self { txid, vout })
    }

    /// Format txid in standard Bitcoin display (big-endian) hex.
    pub fn display_txid(&self) -> String {
        let mut rev = self.txid;
        rev.reverse();
        hex::encode(&rev)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxIn {
    pub previous_output: OutPoint,
    pub script_sig: Vec<u8>,
    pub sequence: u32,
    pub witness: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxOut {
    pub value: u64,
    pub script_pubkey: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    pub version: i32,
    pub inputs: Vec<TxIn>,
    pub outputs: Vec<TxOut>,
    pub lock_time: u32,
}

pub fn compact_size_len(n: usize) -> usize {
    if n < 253 {
        1
    } else if n <= 0xffff {
        3
    } else if n <= 0xffff_ffff {
        5
    } else {
        9
    }
}

pub fn write_compact_size(out: &mut Vec<u8>, n: usize) {
    if n < 253 {
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(0xfd);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        out.push(0xfe);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&(n as u64).to_le_bytes());
    }
}

/// Maximum Bitcoin serialized object size (`MAX_SIZE` = 32 MiB).
pub const MAX_SERIALIZED_SIZE: usize = 0x0200_0000;

/// Maximum consensus `CAmount` / `TxOut` value (`21,000,000 BTC` in satoshis).
pub const MAX_MONEY_SATS: u64 = 2_100_000_000_000_000;

fn read_bytes<'a>(data: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], WireError> {
    let end = pos.checked_add(len).ok_or(WireError::UnexpectedEof)?;
    if end > data.len() {
        return Err(WireError::UnexpectedEof);
    }
    let slice = &data[*pos..end];
    *pos = end;
    Ok(slice)
}

pub fn read_compact_size(data: &[u8], pos: &mut usize) -> Result<usize, WireError> {
    let first = read_bytes(data, pos, 1)?[0];
    let n: u64 = match first {
        0..=252 => u64::from(first),
        0xfd => {
            let b = read_bytes(data, pos, 2)?;
            let v = u16::from_le_bytes([b[0], b[1]]);
            if v < 253 {
                return Err(WireError::InvalidTransaction(
                    "non-canonical CompactSize (0xfd < 253)".to_string(),
                ));
            }
            u64::from(v)
        }
        0xfe => {
            let b = read_bytes(data, pos, 4)?;
            let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            if v < 0x1_0000 {
                return Err(WireError::InvalidTransaction(
                    "non-canonical CompactSize (0xfe < 0x10000)".to_string(),
                ));
            }
            u64::from(v)
        }
        0xff => {
            let b = read_bytes(data, pos, 8)?;
            let v = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
            if v < 0x1_0000_0000 {
                return Err(WireError::InvalidTransaction(
                    "non-canonical CompactSize (0xff < 0x100000000)".to_string(),
                ));
            }
            v
        }
    };
    let n_usize = usize::try_from(n).map_err(|_| {
        WireError::InvalidTransaction("CompactSize overflows platform usize".to_string())
    })?;
    if n_usize > MAX_SERIALIZED_SIZE {
        return Err(WireError::InvalidTransaction(format!(
            "CompactSize {} exceeds MAX_SIZE {}",
            n_usize, MAX_SERIALIZED_SIZE
        )));
    }
    Ok(n_usize)
}

impl Transaction {
    pub fn has_witness(&self) -> bool {
        self.inputs.iter().any(|i| !i.witness.is_empty())
    }

    /// Serialize without witness (legacy format, used for txid and base size).
    pub fn serialize_legacy(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.version.to_le_bytes());
        write_compact_size(&mut out, self.inputs.len());
        for inp in &self.inputs {
            out.extend_from_slice(&inp.previous_output.txid);
            out.extend_from_slice(&inp.previous_output.vout.to_le_bytes());
            write_compact_size(&mut out, inp.script_sig.len());
            out.extend_from_slice(&inp.script_sig);
            out.extend_from_slice(&inp.sequence.to_le_bytes());
        }
        write_compact_size(&mut out, self.outputs.len());
        for txo in &self.outputs {
            out.extend_from_slice(&txo.value.to_le_bytes());
            write_compact_size(&mut out, txo.script_pubkey.len());
            out.extend_from_slice(&txo.script_pubkey);
        }
        out.extend_from_slice(&self.lock_time.to_le_bytes());
        out
    }

    /// Serialize in BIP141 format (includes marker+flag+witness iff any input has witness).
    pub fn serialize(&self) -> Vec<u8> {
        if !self.has_witness() {
            return self.serialize_legacy();
        }
        let mut out = Vec::new();
        out.extend_from_slice(&self.version.to_le_bytes());
        out.push(0x00); // segwit marker
        out.push(0x01); // segwit flag
        write_compact_size(&mut out, self.inputs.len());
        for inp in &self.inputs {
            out.extend_from_slice(&inp.previous_output.txid);
            out.extend_from_slice(&inp.previous_output.vout.to_le_bytes());
            write_compact_size(&mut out, inp.script_sig.len());
            out.extend_from_slice(&inp.script_sig);
            out.extend_from_slice(&inp.sequence.to_le_bytes());
        }
        write_compact_size(&mut out, self.outputs.len());
        for txo in &self.outputs {
            out.extend_from_slice(&txo.value.to_le_bytes());
            write_compact_size(&mut out, txo.script_pubkey.len());
            out.extend_from_slice(&txo.script_pubkey);
        }
        for inp in &self.inputs {
            write_compact_size(&mut out, inp.witness.len());
            for item in &inp.witness {
                write_compact_size(&mut out, item.len());
                out.extend_from_slice(item);
            }
        }
        out.extend_from_slice(&self.lock_time.to_le_bytes());
        out
    }

    /// Deserialize a legacy or BIP141 SegWit transaction.
    pub fn deserialize(data: &[u8]) -> Result<Self, WireError> {
        if data.len() > MAX_SERIALIZED_SIZE {
            return Err(WireError::InvalidTransaction(format!(
                "transaction size {} exceeds MAX_SIZE {}",
                data.len(),
                MAX_SERIALIZED_SIZE
            )));
        }
        let mut pos = 0usize;
        let vb = read_bytes(data, &mut pos, 4)?;
        let version = i32::from_le_bytes([vb[0], vb[1], vb[2], vb[3]]);

        let mut segwit = false;
        let in_count = {
            let peek = read_bytes(data, &mut pos, 1)?[0];
            if peek == 0x00 {
                let flag = read_bytes(data, &mut pos, 1)?[0];
                if flag != 0x01 {
                    return Err(WireError::InvalidTransaction(format!(
                        "unsupported segwit flag 0x{:02x}",
                        flag
                    )));
                }
                segwit = true;
                let count = read_compact_size(data, &mut pos)?;
                if count == 0 {
                    return Err(WireError::InvalidTransaction(
                        "segwit marker present with zero inputs".to_string(),
                    ));
                }
                count
            } else {
                pos -= 1;
                read_compact_size(data, &mut pos)?
            }
        };

        // Minimum serialized TxIn is 32 (txid) + 4 (vout) + 1 (script len) + 4 (seq) = 41 bytes.
        if in_count > (data.len() - pos) / 41 {
            return Err(WireError::UnexpectedEof);
        }
        let mut inputs = Vec::with_capacity(in_count);
        for _ in 0..in_count {
            let txid_slice = read_bytes(data, &mut pos, 32)?;
            let mut txid = [0u8; 32];
            txid.copy_from_slice(txid_slice);
            let vout_b = read_bytes(data, &mut pos, 4)?;
            let vout = u32::from_le_bytes([vout_b[0], vout_b[1], vout_b[2], vout_b[3]]);
            let script_len = read_compact_size(data, &mut pos)?;
            let script_sig = read_bytes(data, &mut pos, script_len)?.to_vec();
            let seq_b = read_bytes(data, &mut pos, 4)?;
            let sequence = u32::from_le_bytes([seq_b[0], seq_b[1], seq_b[2], seq_b[3]]);
            inputs.push(TxIn {
                previous_output: OutPoint { txid, vout },
                script_sig,
                sequence,
                witness: Vec::new(),
            });
        }

        let out_count = read_compact_size(data, &mut pos)?;
        // Minimum serialized TxOut is 8 (value) + 1 (script len) = 9 bytes.
        if out_count > (data.len() - pos) / 9 {
            return Err(WireError::UnexpectedEof);
        }
        let mut outputs = Vec::with_capacity(out_count);
        for _ in 0..out_count {
            let val_b = read_bytes(data, &mut pos, 8)?;
            let value = u64::from_le_bytes([
                val_b[0], val_b[1], val_b[2], val_b[3], val_b[4], val_b[5], val_b[6], val_b[7],
            ]);
            if value > i64::MAX as u64 {
                return Err(WireError::InvalidTransaction(format!(
                    "TxOut value {} overflows signed 64-bit CAmount",
                    value
                )));
            }
            let script_len = read_compact_size(data, &mut pos)?;
            let script_pubkey = read_bytes(data, &mut pos, script_len)?.to_vec();
            outputs.push(TxOut {
                value,
                script_pubkey,
            });
        }

        if segwit {
            for inp in &mut inputs {
                let stack_len = read_compact_size(data, &mut pos)?;
                // Each witness stack item needs at least 1 byte for its CompactSize length.
                if stack_len > data.len() - pos {
                    return Err(WireError::UnexpectedEof);
                }
                let mut stack = Vec::with_capacity(stack_len);
                for _ in 0..stack_len {
                    let item_len = read_compact_size(data, &mut pos)?;
                    stack.push(read_bytes(data, &mut pos, item_len)?.to_vec());
                }
                inp.witness = stack;
            }
            if !inputs.iter().any(|i| !i.witness.is_empty()) {
                return Err(WireError::InvalidTransaction(
                    "BIP141 segwit flag set with all-empty witnesses".to_string(),
                ));
            }
        }

        let lt_b = read_bytes(data, &mut pos, 4)?;
        let lock_time = u32::from_le_bytes([lt_b[0], lt_b[1], lt_b[2], lt_b[3]]);

        if pos != data.len() {
            return Err(WireError::InvalidTransaction(format!(
                "trailing {} bytes after transaction",
                data.len() - pos
            )));
        }

        Ok(Self {
            version,
            inputs,
            outputs,
            lock_time,
        })
    }

    /// Internal-order txid (`sha256d(serialize_legacy)`).
    pub fn txid_bytes(&self) -> [u8; 32] {
        sha256d(&self.serialize_legacy())
    }

    /// Standard display-order hex txid.
    pub fn txid_hex(&self) -> String {
        let mut id = self.txid_bytes();
        id.reverse();
        hex::encode(&id)
    }

    /// BIP141 transaction weight = `base_size * 3 + total_size`.
    pub fn weight(&self) -> usize {
        let base = self.serialize_legacy().len();
        let total = self.serialize().len();
        base * 3 + total
    }

    /// BIP141 virtual size = `ceil(weight / 4)`.
    pub fn vsize(&self) -> usize {
        (self.weight() + 3) / 4
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tx_roundtrip_legacy_and_segwit() {
        let mut tx = Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint::from_display_hex(
                    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
                    1,
                )
                .unwrap(),
                script_sig: vec![0x16, 0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20],
                sequence: DEFAULT_SEQUENCE,
                witness: Vec::new(),
            }],
            outputs: vec![TxOut {
                value: 1_620,
                script_pubkey: vec![0xa9, 0x14, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 0x87],
            }],
            lock_time: 0,
        };

        let raw_legacy = tx.serialize();
        assert_eq!(Transaction::deserialize(&raw_legacy).unwrap(), tx);

        tx.inputs[0].witness = vec![vec![0x30; 72], vec![0x02; 33]];
        let raw_segwit = tx.serialize();
        assert!(raw_segwit.len() > raw_legacy.len());
        assert_eq!(Transaction::deserialize(&raw_segwit).unwrap(), tx);
        // Weight = base*3 + total
        assert_eq!(tx.weight(), raw_legacy.len() * 3 + raw_segwit.len());
    }

    #[test]
    fn test_deserialize_rejects_oom_noncanonical_and_dummy_segwit() {
        // 1. OOM bomb: 0xff + u64::MAX input count in tiny 13-byte payload must fail without allocating
        let oom_in = [
            0x02, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ];
        assert!(Transaction::deserialize(&oom_in).is_err());

        // 2. Non-canonical CompactSize: 0xfd encoding value 1 (< 253)
        let non_canon = [0x02, 0x00, 0x00, 0x00, 0xfd, 0x01, 0x00];
        assert!(Transaction::deserialize(&non_canon).is_err());

        // 3. Dummy SegWit marker (0x00, 0x01) with all-empty witnesses must be rejected per BIP-141
        let mut dummy_sw = Vec::new();
        dummy_sw.extend_from_slice(&2i32.to_le_bytes());
        dummy_sw.extend_from_slice(&[0x00, 0x01]); // marker + flag
        dummy_sw.push(1); // 1 input
        dummy_sw.extend_from_slice(&[0x11u8; 32]);
        dummy_sw.extend_from_slice(&0u32.to_le_bytes());
        dummy_sw.push(0); // empty scriptSig
        dummy_sw.extend_from_slice(&DEFAULT_SEQUENCE.to_le_bytes());
        dummy_sw.push(1); // 1 output
        dummy_sw.extend_from_slice(&1_000u64.to_le_bytes());
        dummy_sw.push(0); // empty scriptPubKey
        dummy_sw.push(0); // 0 witness items!
        dummy_sw.extend_from_slice(&0u32.to_le_bytes());
        assert!(Transaction::deserialize(&dummy_sw).is_err());

        // 4. TxOut value > i64::MAX must be rejected
        let mut bad_val = Vec::new();
        bad_val.extend_from_slice(&2i32.to_le_bytes());
        bad_val.push(0); // 0 inputs
        bad_val.push(1); // 1 output
        bad_val.extend_from_slice(&(u64::MAX).to_le_bytes());
        bad_val.push(0);
        bad_val.extend_from_slice(&0u32.to_le_bytes());
        assert!(Transaction::deserialize(&bad_val).is_err());
    }
}
