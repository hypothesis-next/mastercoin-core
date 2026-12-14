//! Regression tests for `ShieldedPoolState` single-frame atomic WAL epoch persistence,
//! fail-closed `flush_epoch` atomicity under operator quorum loss, `submit_transfer_m2`
//! pending-nullifier race protection, and strict `WAL_REC_EPOCH` decoding validation.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use mastercoin_shielded::operator::{
    OperatorEndpoint, OperatorSigner, OperatorSignerServer, QuorumCoordinator,
};
use mastercoin_shielded::pool_server::ShieldedPoolState;
use mastercoin_shielded::secp256k1::{mul_g_ct, pedersen_commit_asset, Scalar};
use mastercoin_shielded::shielded_m2::{
    prove_transfer_m2, BlindedOutputSpecM2, DecoyInputWitnessM2,
};
use mastercoin_shielded::wal::{append_wal_record, WAL_MAGIC};
use mastercoin_wire::hex;

struct TempWalGuard(PathBuf);

impl TempWalGuard {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        Self(std::env::temp_dir().join(format!(
            "msc-wal-epoch-{label}-{}-{nanos}.wal",
            std::process::id()
        )))
    }
}

impl Drop for TempWalGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn make_pegin_note(
    asset_id: u32,
    amount: u64,
    seed: u64,
) -> (Scalar, Scalar, [u8; 33], [u8; 33]) {
    let blind = Scalar::from_u64(seed * 97 + 13);
    let note_sk = Scalar::from_u64(seed * 131 + 29);
    let commitment = pedersen_commit_asset(amount, blind, asset_id).to_bytes();
    let note_pk = mul_g_ct(note_sk).to_bytes();
    (blind, note_sk, commitment, note_pk)
}

fn make_raw_epoch_record(
    epoch: u32,
    state_root: [u8; 32],
    txs: &[&[u8]],
    attestations: &[(&[u8], &[u8])],
) -> Vec<u8> {
    let mut rec = vec![0x03u8];
    rec.extend_from_slice(&epoch.to_be_bytes());
    rec.extend_from_slice(&state_root);
    rec.extend_from_slice(&(txs.len() as u32).to_be_bytes());
    for tx in txs {
        rec.extend_from_slice(&(tx.len() as u32).to_be_bytes());
        rec.extend_from_slice(tx);
    }
    rec.extend_from_slice(&(attestations.len() as u16).to_be_bytes());
    for (op_id, sig) in attestations {
        rec.extend_from_slice(&(op_id.len() as u16).to_be_bytes());
        rec.extend_from_slice(op_id);
        rec.extend_from_slice(&(sig.len() as u16).to_be_bytes());
        rec.extend_from_slice(sig);
    }
    rec
}

#[test]
fn wal_persists_epoch_checkpoints_and_quorum_failure_is_atomic() {
    let wal = TempWalGuard::new("atomic");
    let pool_id = [0x42u8; 32];
    let asset_id = 3u32;

    // Spin up 3 operator servers (2-of-3 quorum).
    let mut op_servers = Vec::new();
    let mut endpoints = Vec::new();
    let mut pubkeys = BTreeMap::new();
    for i in 1u64..=3 {
        let token = [i as u8; 32];
        let signer = OperatorSigner::new(format!("op{i}"), Scalar::from_u64(i * 1009 + 7), token)
            .expect("operator signer");
        let pk = signer.pubkey_bytes;
        let srv = OperatorSignerServer::start("127.0.0.1:0", signer).expect("start operator");
        endpoints.push(OperatorEndpoint {
            operator_id: format!("op{i}"),
            addr: srv.bind_addr.clone(),
            pubkey_bytes: pk,
            bearer_token_hex: hex::encode(&token),
        });
        pubkeys.insert(format!("op{i}"), pk);
        op_servers.push(Some(srv));
    }
    let coord = QuorumCoordinator::new(endpoints, 2);

    // Seed 4 notes (decoy ring size 4) and build two independent M2 transfers.
    let mut pool = ShieldedPoolState::new(pool_id, vec![1, asset_id], 4, Some(wal.0.clone()))
        .expect("pool init");
    let mut notes_meta = Vec::new();
    for i in 0..4u64 {
        let (blind, sk, c, p) = make_pegin_note(asset_id, 100, i + 1);
        pool.peg_in(c, p, vec![0xAA; 16]).expect("peg_in");
        notes_meta.push((blind, sk));
    }

    let ring_pts = pool.ring_points().expect("ring points");
    let (tx1, _) = prove_transfer_m2(
        &ring_pts,
        pool_id,
        &[1, asset_id],
        &[DecoyInputWitnessM2 {
            ring_indices: vec![0, 1, 2, 3],
            secret_pos_in_ring: 0,
            amount: 100,
            asset_id,
            blinding: notes_meta[0].0,
            note_sk: notes_meta[0].1,
        }],
        &[BlindedOutputSpecM2 {
            amount: 100,
            asset_id,
            note_pk: mul_g_ct(Scalar::from_u64(9001)).to_bytes(),
            envelope_bytes: vec![0xBB; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .expect("build tx1");
    let tx1_bytes = tx1.serialize();
    pool.queue_transfer_m2(&tx1_bytes).expect("queue tx1");

    // H2 regression: direct submit_transfer_m2 MUST reject a tx whose nullifier is already
    // queued in pending_epoch_txs (preventing permanent flush_epoch deadlock).
    let race_err = pool
        .submit_transfer_m2(&tx1_bytes)
        .expect_err("direct submit must not race a queued tx");
    assert!(
        race_err.contains("already spent or queued"),
        "expected pending-nullifier rejection, got: {race_err}"
    );

    // Epoch 1 flush with 3/3 operators succeeds and persists a single atomic WAL_REC_EPOCH frame.
    let (cp1, _opret1) = pool.flush_epoch(Some(&coord)).expect("epoch 1 flush");
    assert_eq!(cp1.epoch, 1);
    assert_eq!(cp1.attestations.len(), 3);
    assert!(cp1.verify_quorum(&pubkeys, 2));

    // Kill 2 of 3 operators -> quorum lost (1/3 left).
    if let Some(mut s) = op_servers[1].take() {
        s.stop();
    }
    if let Some(mut s) = op_servers[2].take() {
        s.stop();
    }

    let ring_pts_after_ep1 = pool.ring_points().expect("ring points after ep1");
    let (tx2, _) = prove_transfer_m2(
        &ring_pts_after_ep1,
        pool_id,
        &[1, asset_id],
        &[DecoyInputWitnessM2 {
            ring_indices: vec![0, 1, 2, 3],
            secret_pos_in_ring: 1,
            amount: 100,
            asset_id,
            blinding: notes_meta[1].0,
            note_sk: notes_meta[1].1,
        }],
        &[BlindedOutputSpecM2 {
            amount: 100,
            asset_id,
            note_pk: mul_g_ct(Scalar::from_u64(9002)).to_bytes(),
            envelope_bytes: vec![0xCC; 16],
            r_a: None,
            r_v: None,
        }],
        &[],
    )
    .expect("build tx2");
    let tx2_bytes = tx2.serialize();
    pool.queue_transfer_m2(&tx2_bytes).expect("queue tx2");

    let notes_before_fail = pool.notes.len();
    let nullifiers_before_fail = pool.nullifiers.len();
    let root_before_fail = pool.state_root();
    let wal_len_before_fail = std::fs::metadata(&wal.0).expect("wal meta").len();

    // flush_epoch MUST fail closed without mutating pool state, pending queue, or WAL!
    let err = pool
        .flush_epoch(Some(&coord))
        .expect_err("flush must fail with only 1/3 operators");
    assert!(
        err.to_lowercase().contains("quorum"),
        "expected explicit quorum failure error, got: {err}"
    );
    assert_eq!(pool.epoch, 1);
    assert_eq!(pool.notes.len(), notes_before_fail);
    assert_eq!(pool.nullifiers.len(), nullifiers_before_fail);
    assert_eq!(pool.state_root(), root_before_fail);
    assert_eq!(pool.pending_epoch_txs.len(), 1);
    assert_eq!(
        std::fs::metadata(&wal.0).expect("wal meta after fail").len(),
        wal_len_before_fail,
        "failed flush must not append unattested records to WAL"
    );

    // pending_nullifiers must still be preserved after a failed flush (re-queuing tx2 fails).
    let dup_err = pool
        .queue_transfer_m2(&tx2_bytes)
        .expect_err("re-queuing tx2 after failed flush must still be rejected");
    assert!(
        dup_err.contains("already spent or queued"),
        "expected queued nullifier rejection, got: {dup_err}"
    );

    // H1 regression: simulate a torn crash write of a subsequent epoch frame; recover_wal_truncate
    // must cleanly drop the torn tail and recover exact Epoch 1 state + checkpoint!
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&wal.0)
            .expect("open wal for torn tail");
        f.write_all(&WAL_MAGIC).unwrap();
        f.write_all(&500u32.to_be_bytes()).unwrap();
        f.write_all(&[0x03, 0x00, 0x00, 0x00, 0x02]).unwrap();
    }

    let (mut recovered, torn) =
        ShieldedPoolState::replay_from_wal(pool_id, vec![1, asset_id], 4, &wal.0)
            .expect("replay from WAL with torn tail");
    assert_eq!(torn, 13);
    assert_eq!(recovered.epoch, 1);
    assert_eq!(recovered.notes.len(), notes_before_fail);
    assert_eq!(recovered.nullifiers.len(), nullifiers_before_fail);
    assert_eq!(recovered.state_root(), root_before_fail);
    let rec_cp = recovered
        .latest_checkpoint
        .as_ref()
        .expect("latest_checkpoint must survive WAL recovery");
    assert_eq!(rec_cp, &cp1);
    assert!(rec_cp.verify_quorum(&pubkeys, 2));

    // Because tx2 was NOT committed during the failed flush, re-queueing tx2 and flushing
    // succeeds and advances cleanly to epoch 2 (no epoch rollback!).
    recovered
        .queue_transfer_m2(&tx2_bytes)
        .expect("re-queue tx2 after WAL restart");
    let (cp2, _opret2) = recovered.flush_epoch(None).expect("epoch 2 flush");
    assert_eq!(cp2.epoch, 2);

    // Verify u32::MAX epoch fails closed with overflow error instead of saturating/re-signing.
    recovered.epoch = u32::MAX;
    let ovf_err = recovered
        .flush_epoch(None)
        .expect_err("u32::MAX epoch must fail closed on overflow");
    assert!(
        ovf_err.contains("overflow"),
        "expected overflow error, got: {ovf_err}"
    );

    if let Some(mut s) = op_servers[0].take() {
        s.stop();
    }
}

#[test]
fn wal_rejects_malformed_and_tampered_epoch_records() {
    let pool_id = [0x99u8; 32];
    let valid_sig = [0x55u8; 65];

    let check_rejected = |label: &str, bad_rec: Vec<u8>, expected_substr: &str| {
        let wal = TempWalGuard::new(label);
        let mut pool = ShieldedPoolState::new(pool_id, vec![1], 2, Some(wal.0.clone())).unwrap();
        let (cp1, _) = pool.flush_epoch(None).unwrap();
        assert_eq!(cp1.epoch, 1);
        append_wal_record(&wal.0, &bad_rec).unwrap();
        let err = ShieldedPoolState::replay_from_wal(pool_id, vec![1], 2, &wal.0)
            .err()
            .unwrap_or_else(|| panic!("case '{label}' must be rejected"));
        assert!(
            err.contains(expected_substr),
            "case '{label}': expected error containing '{expected_substr}', got: {err}"
        );
    };

    let empty_pool = ShieldedPoolState::new(pool_id, vec![1], 2, None).unwrap();
    let root = empty_pool.state_root();

    // 1. State root mismatch
    check_rejected(
        "bad-root",
        make_raw_epoch_record(2, [0xFFu8; 32], &[], &[]),
        "state_root mismatch",
    );
    // 2. Non-contiguous rollback (epoch 1 repeated)
    check_rejected(
        "rollback",
        make_raw_epoch_record(1, root, &[], &[]),
        "non-contiguous",
    );
    // 3. Non-contiguous forward gap (epoch 1 -> 5)
    check_rejected(
        "gap",
        make_raw_epoch_record(5, root, &[], &[]),
        "non-contiguous",
    );
    // 4. Truncated header
    check_rejected("trunc", vec![0x03, 0x00, 0x00], "truncated");
    // 5. Empty operator_id
    check_rejected(
        "empty-op",
        make_raw_epoch_record(2, root, &[], &[(b"", &valid_sig)]),
        "operator_id",
    );
    // 6. Invalid UTF-8 operator_id
    check_rejected(
        "bad-utf8",
        make_raw_epoch_record(2, root, &[], &[(&[0xFF, 0xFE], &valid_sig)]),
        "UTF-8",
    );
    // 7. JSON-unsafe operator_id (contains quote)
    check_rejected(
        "quote-op",
        make_raw_epoch_record(2, root, &[], &[(b"op\"1", &valid_sig)]),
        "invalid characters",
    );
    // 8. Wrong signature length (not 65 bytes)
    check_rejected(
        "bad-sig-len",
        make_raw_epoch_record(2, root, &[], &[(b"op1", &[0x11u8; 32])]),
        "signature",
    );
    // 9. Duplicate operator_id
    check_rejected(
        "dup-op",
        make_raw_epoch_record(2, root, &[], &[(b"op1", &valid_sig), (b"op1", &valid_sig)]),
        "duplicate",
    );
    // 10. Trailing garbage bytes
    let mut trailing = make_raw_epoch_record(2, root, &[], &[(b"op1", &valid_sig)]);
    trailing.push(0x99);
    check_rejected("trailing", trailing, "trailing");
}
