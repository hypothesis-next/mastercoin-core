//! Durable append-only WAL for shielded pool transcripts + 48-byte pool-bound `MSC1`
//! L1 checkpoint codec (M4.1; legacy 40-byte payloads remain decodable).
//!
//! Frame layout:
//!   `magic ("MCWL", 4 B) || record_len (u32 BE, 4 B) || payload (record_len B) || sha256(payload) (32 B)`
//! Truncated trailing frames (e.g. crash mid-write) are safely detected and ignored on replay.

#![allow(dead_code)]

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use crate::sha256::sha256;

pub const WAL_MAGIC: [u8; 4] = *b"MCWL";
pub const CHECKPOINT_MAGIC: [u8; 4] = *b"MSC1";
/// M4.1 pool-bound payload: `"MSC1" || pool_tag(8) || epoch_u32_be || state_root(32)`.
/// Mirrors poc/v2.py `PoolCheckpoint.encode_opreturn_payload` byte-for-byte.
pub const CHECKPOINT_PAYLOAD_LEN: usize = 48;
/// Legacy pre-M4.1 payload length (`"MSC1" || epoch || state_root`, no pool binding).
pub const LEGACY_CHECKPOINT_PAYLOAD_LEN: usize = 40;

/// Truncated pool binding: `SHA256("Mastercoin:CheckpointPoolTag:v1" || pool_id)[:8]`
/// (mirrors poc/v2.py `compute_pool_tag`).
pub fn checkpoint_pool_tag(pool_id: &[u8; 32]) -> [u8; 8] {
    let mut buf = Vec::with_capacity(29 + 32);
    buf.extend_from_slice(b"Mastercoin:CheckpointPoolTag:v1");
    buf.extend_from_slice(pool_id);
    let digest = sha256(&buf);
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&digest[..8]);
    tag
}

/// Encode a 48-byte pool-bound L1 `OP_RETURN` state-root checkpoint.
pub fn encode_checkpoint_opreturn(
    pool_id: &[u8; 32],
    epoch: u32,
    state_root: &[u8; 32],
) -> [u8; CHECKPOINT_PAYLOAD_LEN] {
    let mut out = [0u8; CHECKPOINT_PAYLOAD_LEN];
    out[0..4].copy_from_slice(&CHECKPOINT_MAGIC);
    out[4..12].copy_from_slice(&checkpoint_pool_tag(pool_id));
    out[12..16].copy_from_slice(&epoch.to_be_bytes());
    out[16..48].copy_from_slice(state_root);
    out
}

/// Decode an `MSC1` L1 checkpoint payload -> (pool_tag | None, epoch, state_root).
/// Accepts the 48-byte pool-bound form and the legacy 40-byte form (tag None),
/// mirroring poc/v2.py `PoolCheckpoint.decode_opreturn_payload`.
pub fn decode_checkpoint_opreturn(
    data: &[u8],
) -> Result<(Option<[u8; 8]>, u32, [u8; 32]), String> {
    if data.len() != CHECKPOINT_PAYLOAD_LEN && data.len() != LEGACY_CHECKPOINT_PAYLOAD_LEN {
        return Err(format!("invalid checkpoint length {}", data.len()));
    }
    if data[0..4] != CHECKPOINT_MAGIC {
        return Err("invalid checkpoint magic (expected MSC1)".to_string());
    }
    let mut root = [0u8; 32];
    if data.len() == CHECKPOINT_PAYLOAD_LEN {
        let mut tag = [0u8; 8];
        tag.copy_from_slice(&data[4..12]);
        let epoch = u32::from_be_bytes([data[12], data[13], data[14], data[15]]);
        root.copy_from_slice(&data[16..48]);
        Ok((Some(tag), epoch, root))
    } else {
        let epoch = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        root.copy_from_slice(&data[8..40]);
        Ok((None, epoch, root))
    }
}

/// Maximum single WAL record payload size (16 MiB) to prevent u32 truncation / OOM.
pub const MAX_WAL_RECORD_LEN: usize = 16 * 1024 * 1024;

/// Append a single checksummed record to `path` and fsync.
pub fn append_wal_record(path: &Path, payload: &[u8]) -> Result<(), String> {
    if payload.len() > MAX_WAL_RECORD_LEN {
        return Err(format!(
            "wal payload {} bytes exceeds MAX_WAL_RECORD_LEN ({})",
            payload.len(),
            MAX_WAL_RECORD_LEN
        ));
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("wal open failed: {}", e))?;
    let digest = sha256(payload);
    let len_be = (payload.len() as u32).to_be_bytes();
    file.write_all(&WAL_MAGIC)
        .and_then(|_| file.write_all(&len_be))
        .and_then(|_| file.write_all(payload))
        .and_then(|_| file.write_all(&digest))
        .and_then(|_| file.sync_data())
        .map_err(|e| format!("wal write/sync failed: {}", e))
}

/// Replay all valid checksummed records from `path`, tolerating an incomplete trailing frame.
/// Returns `(records, truncated_tail_bytes)`.
pub fn replay_wal(path: &Path) -> Result<(Vec<Vec<u8>>, usize), String> {
    let mut file = File::open(path).map_err(|e| format!("wal open failed: {}", e))?;
    let mut data = Vec::new();
    file.read_to_end(&mut data)
        .map_err(|e| format!("wal read failed: {}", e))?;

    let mut records = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        if pos + 8 > data.len() {
            return Ok((records, data.len() - pos));
        }
        if data[pos..pos + 4] != WAL_MAGIC {
            return Err(format!("corrupt WAL magic at offset {}", pos));
        }
        let len = u32::from_be_bytes([
            data[pos + 4],
            data[pos + 5],
            data[pos + 6],
            data[pos + 7],
        ]) as usize;
        if len > MAX_WAL_RECORD_LEN {
            return Err(format!("WAL record length {} exceeds limit at offset {}", len, pos));
        }
        let frame_end = pos.saturating_add(8).saturating_add(len).saturating_add(32);
        if frame_end > data.len() {
            return Ok((records, data.len() - pos));
        }
        let payload = &data[pos + 8..pos + 8 + len];
        let stored_hash = &data[pos + 8 + len..frame_end];
        let computed = sha256(payload);
        if stored_hash != computed {
            return Err(format!("WAL checksum mismatch at offset {}", pos));
        }
        records.push(payload.to_vec());
        pos = frame_end;
    }
    Ok((records, 0))
}

/// Replay valid WAL records and physically truncate any incomplete trailing crash frame
/// (plus `sync_all`) so subsequent `append_wal_record` calls never corrupt the file (P4-F4).
pub fn recover_wal_truncate(path: &Path) -> Result<(Vec<Vec<u8>>, usize), String> {
    let (records, torn_bytes) = replay_wal(path)?;
    if torn_bytes > 0 {
        let meta = std::fs::metadata(path).map_err(|e| format!("wal metadata failed: {}", e))?;
        let valid_len = meta.len().saturating_sub(torn_bytes as u64);
        let file = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| format!("wal open for truncate failed: {}", e))?;
        file.set_len(valid_len)
            .and_then(|_| file.sync_all())
            .map_err(|e| format!("wal truncate/sync failed: {}", e))?;
    }
    Ok((records, torn_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wal_append_replay_and_torn_tail_recovery() {
        let tmp = std::env::temp_dir().join("mastercoin_poc_rs_wal_test.bin");
        let _ = std::fs::remove_file(&tmp);

        append_wal_record(&tmp, b"record-1").unwrap();
        append_wal_record(&tmp, b"record-2-longer").unwrap();

        let (recs, tail) = replay_wal(&tmp).unwrap();
        assert_eq!(tail, 0);
        assert_eq!(recs, vec![b"record-1".to_vec(), b"record-2-longer".to_vec()]);

        // Simulate torn crash write at tail
        let mut f = OpenOptions::new().append(true).open(&tmp).unwrap();
        f.write_all(&WAL_MAGIC).unwrap();
        f.write_all(&100u32.to_be_bytes()).unwrap();
        f.write_all(b"partial").unwrap();
        drop(f);

        let (recs2, tail2) = replay_wal(&tmp).unwrap();
        assert_eq!(recs2.len(), 2);
        assert_eq!(tail2, 4 + 4 + 7);

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn test_msc1_checkpoint_codec() {
        let root = [0xabu8; 32];
        let pool_id = [0x42u8; 32];
        let enc = encode_checkpoint_opreturn(&pool_id, 42, &root);
        assert_eq!(enc.len(), 48);
        let (tag, ep, dec_root) = decode_checkpoint_opreturn(&enc).unwrap();
        assert_eq!(tag, Some(checkpoint_pool_tag(&pool_id)));
        assert_eq!(ep, 42);
        assert_eq!(dec_root, root);
        // Legacy 40-byte payloads (no pool tag) still decode
        let mut legacy = Vec::with_capacity(40);
        legacy.extend_from_slice(b"MSC1");
        legacy.extend_from_slice(&42u32.to_be_bytes());
        legacy.extend_from_slice(&root);
        let (tag2, ep2, root2) = decode_checkpoint_opreturn(&legacy).unwrap();
        assert_eq!(tag2, None);
        assert_eq!(ep2, 42);
        assert_eq!(root2, root);
    }
}
