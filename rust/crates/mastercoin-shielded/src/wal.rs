//! Durable append-only WAL for shielded pool transcripts + 48-byte pool-bound `MSC1`
//! L1 checkpoint codec (M4.1; legacy 40-byte payloads remain decodable).
//!
//! Frame layout:
//!   `magic ("MCWL", 4 B) || record_len (u32 BE, 4 B) || payload (record_len B) || sha256(payload) (32 B)`
//! Truncated trailing frames (e.g. crash mid-write) are safely detected and ignored on replay.

#![allow(dead_code)]

use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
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

/// Flush parent directory metadata on POSIX when creating a new WAL file so its directory
/// entry survives sudden power loss.
fn sync_wal_parent_dir(path: &Path) {
    #[cfg(unix)]
    {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        if let Ok(dir_file) = File::open(parent) {
            let _ = dir_file.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Append a single checksummed record to `path` via one contiguous write and `sync_all`
/// (plus parent-directory `fsync` on POSIX when creating `path` for the first time).
pub fn append_wal_record(path: &Path, payload: &[u8]) -> Result<(), String> {
    if payload.len() > MAX_WAL_RECORD_LEN {
        return Err(format!(
            "wal payload {} bytes exceeds MAX_WAL_RECORD_LEN ({})",
            payload.len(),
            MAX_WAL_RECORD_LEN
        ));
    }
    let existed = path.exists();
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("wal open failed: {}", e))?;
    let digest = sha256(payload);
    let len_be = (payload.len() as u32).to_be_bytes();
    let mut frame = Vec::with_capacity(8 + payload.len() + 32);
    frame.extend_from_slice(&WAL_MAGIC);
    frame.extend_from_slice(&len_be);
    frame.extend_from_slice(payload);
    frame.extend_from_slice(&digest);
    file.write_all(&frame)
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("wal write/sync failed: {}", e))?;
    if !existed {
        sync_wal_parent_dir(path);
    }
    Ok(())
}

/// Check whether `tail` contains a complete valid checksummed WAL frame (`MCWL || len || payload || sha256`).
fn tail_contains_valid_frame(tail: &[u8]) -> bool {
    let mut idx = 0usize;
    while idx + 40 <= tail.len() {
        let Some(rel) = tail[idx..].windows(4).position(|w| w == WAL_MAGIC) else {
            return false;
        };
        let cand = idx + rel;
        if cand + 40 <= tail.len() {
            let len = u32::from_be_bytes([
                tail[cand + 4],
                tail[cand + 5],
                tail[cand + 6],
                tail[cand + 7],
            ]) as usize;
            if len <= MAX_WAL_RECORD_LEN {
                if let Some(end) = cand.checked_add(8).and_then(|x| x.checked_add(len)).and_then(|x| x.checked_add(32)) {
                    if end <= tail.len() {
                        let payload = &tail[cand + 8..cand + 8 + len];
                        let stored = &tail[cand + 8 + len..end];
                        if sha256(payload) == stored {
                            return true;
                        }
                    }
                }
            }
        }
        idx = cand + 1;
    }
    false
}

fn replay_wal_handle(file: &mut File) -> Result<(Vec<Vec<u8>>, u64, usize), String> {
    let file_len = file
        .metadata()
        .map_err(|e| format!("wal metadata failed: {}", e))?
        .len();
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("wal seek failed: {}", e))?;

    let mut reader = BufReader::new(file);
    let mut records = Vec::new();
    let mut pos: u64 = 0;

    while pos < file_len {
        let rem = file_len - pos;
        if rem < 8 {
            return Ok((records, pos, rem as usize));
        }
        let mut hdr = [0u8; 8];
        reader
            .read_exact(&mut hdr)
            .map_err(|e| format!("wal header read failed at {}: {}", pos, e))?;
        if hdr[0..4] != WAL_MAGIC {
            return Err(format!("corrupt WAL magic at offset {}", pos));
        }
        let len = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        if len > MAX_WAL_RECORD_LEN {
            return Err(format!(
                "WAL record length {} exceeds limit at offset {}",
                len, pos
            ));
        }
        let frame_len = (8 + len + 32) as u64;
        if pos.saturating_add(frame_len) > file_len {
            // Distinguish a genuine torn trailing crash write from mid-file corruption of `record_len`:
            // `rem - 8 < len + 32 <= MAX_WAL_RECORD_LEN + 32`, so reading `tail` is strictly bounded.
            let mut tail = Vec::with_capacity((rem - 8) as usize);
            reader
                .read_to_end(&mut tail)
                .map_err(|e| format!("wal tail read failed at {}: {}", pos, e))?;
            if tail_contains_valid_frame(&tail) {
                return Err(format!(
                    "mid-file WAL record_len corruption ({} bytes) at offset {} precedes valid committed frame",
                    len, pos
                ));
            }
            return Ok((records, pos, rem as usize));
        }
        let mut payload = vec![0u8; len];
        reader
            .read_exact(&mut payload)
            .map_err(|e| format!("wal payload read failed at {}: {}", pos, e))?;
        let mut stored_hash = [0u8; 32];
        reader
            .read_exact(&mut stored_hash)
            .map_err(|e| format!("wal hash read failed at {}: {}", pos, e))?;
        let computed = sha256(&payload);
        if stored_hash != computed {
            return Err(format!("WAL checksum mismatch at offset {}", pos));
        }
        records.push(payload);
        pos += frame_len;
    }

    Ok((records, pos, 0))
}

/// Stream and replay all valid checksummed records from `path`, tolerating an incomplete trailing frame
/// while rejecting mid-file `record_len` corruption. Returns `(records, truncated_tail_bytes)`.
pub fn replay_wal(path: &Path) -> Result<(Vec<Vec<u8>>, usize), String> {
    let mut file = File::open(path).map_err(|e| format!("wal open failed: {}", e))?;
    let (records, _valid_offset, torn_bytes) = replay_wal_handle(&mut file)?;
    Ok((records, torn_bytes))
}

/// Replay valid WAL records and physically truncate any incomplete trailing crash frame on the
/// same open file descriptor (plus `sync_all`) so subsequent `append_wal_record` calls never corrupt the file.
pub fn recover_wal_truncate(path: &Path) -> Result<(Vec<Vec<u8>>, usize), String> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| format!("wal open for recovery failed: {}", e))?;
    let (records, valid_offset, torn_bytes) = replay_wal_handle(&mut file)?;
    if torn_bytes > 0 {
        file.set_len(valid_offset)
            .and_then(|_| file.sync_all())
            .map_err(|e| format!("wal truncate/sync failed: {}", e))?;
    }
    Ok((records, torn_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_wal_tmp(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "mastercoin_wal_{}_{}_{}.bin",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn test_wal_append_replay_torn_tail_and_midfile_corruption_detection() {
        let tmp = unique_wal_tmp("recovery");
        let _ = std::fs::remove_file(&tmp);

        append_wal_record(&tmp, b"record-1").unwrap();
        append_wal_record(&tmp, b"record-2-longer").unwrap();

        let (recs, tail) = replay_wal(&tmp).unwrap();
        assert_eq!(tail, 0);
        assert_eq!(recs, vec![b"record-1".to_vec(), b"record-2-longer".to_vec()]);

        // 1. Simulate torn crash write at tail -> truncated safely
        let mut f = OpenOptions::new().append(true).open(&tmp).unwrap();
        f.write_all(&WAL_MAGIC).unwrap();
        f.write_all(&100u32.to_be_bytes()).unwrap();
        f.write_all(b"partial").unwrap();
        drop(f);

        let (recs2, tail2) = recover_wal_truncate(&tmp).unwrap();
        assert_eq!(recs2.len(), 2);
        assert_eq!(tail2, 4 + 4 + 7);
        let (_, tail_after) = replay_wal(&tmp).unwrap();
        assert_eq!(tail_after, 0);

        // 2. Mid-file corrupted `record_len` followed by a valid committed frame MUST return Err
        //    and MUST NOT truncate committed record-2!
        let mut raw = std::fs::read(&tmp).unwrap();
        // Inflate record-1's length (bytes 4..8) to 5000 (> total file size, <= MAX_WAL_RECORD_LEN)
        raw[4..8].copy_from_slice(&5000u32.to_be_bytes());
        std::fs::write(&tmp, &raw).unwrap();
        assert!(replay_wal(&tmp).is_err());
        assert!(recover_wal_truncate(&tmp).is_err());
        assert_eq!(std::fs::read(&tmp).unwrap().len(), raw.len());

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
