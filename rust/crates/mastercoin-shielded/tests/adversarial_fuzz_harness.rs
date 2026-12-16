//! Privacy Assurance & Adversarial Fuzz / Mutation Test Harness for `mastercoin-shielded`:
//! 1. Statistical verification of recency-weighted decoy ring sampling (proving decoys are
//!    concentrated near recent notes rather than oldest notes `[0,1,2,...]`).
//! 2. Canonical power-of-10 denomination splitting & epoch-delayed shuffled L1 peg-out batching.
//! 3. 1,000+ adversarial fuzz/mutation probes across every untrusted parser and decryption boundary
//!    (zero panics, zero OOMs, 100% rejection of tampered proofs/ciphertexts).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread;

use mastercoin_shielded::bulletproofs::BulletproofRangeProof;
use mastercoin_shielded::l1_bridge::{
    split_canonical_denominations, L1BridgeWatcher, OmniRpcClient,
};
use mastercoin_shielded::secp256k1::Scalar;
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::shielded::RingProof;
use mastercoin_shielded::shielded_m2::ShieldedTransferM2;
use mastercoin_shielded::shielded_v2::ShieldedTransferV2;
use mastercoin_shielded::surjection::AssetSurjectionProof;
use mastercoin_shielded::triptych::TriptychProof;
use mastercoin_shielded::wal::decode_checkpoint_opreturn;
use mastercoin_shielded::wallet_daemon::{
    encrypt_hybrid_note_envelope, select_decoy_ring_recency_weighted, ShieldedWallet,
};
use mastercoin_shielded::wallet_store::{load_encrypted_wallet, save_encrypted_wallet};

/// Deterministic xorshift64* PRNG for reproducible fuzzing corpora.
struct XorShift64(u64);
impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

#[test]
fn test_recency_weighted_decoy_sampling_distribution() {
    let pool_size = 200usize;
    let ring_size = 16usize;
    let real_idx = 185usize; // recent note near tip

    let mut all_decoys = Vec::new();
    let mut real_was_max_count = 0usize;
    let trials = 300usize;

    for _ in 0..trials {
        let (ring, pos) =
            select_decoy_ring_recency_weighted(pool_size, real_idx, ring_size).unwrap();
        assert_eq!(ring.len(), ring_size);
        assert_eq!(ring[pos] as usize, real_idx);
        // Strictly ascending & unique
        for w in ring.windows(2) {
            assert!(w[0] < w[1]);
        }
        if pos == ring_size - 1 {
            real_was_max_count += 1;
        }
        for (i, &idx) in ring.iter().enumerate() {
            if i != pos {
                all_decoys.push(idx);
            }
        }
    }

    all_decoys.sort_unstable();
    let median_decoy = all_decoys[all_decoys.len() / 2];
    // With 75% quadratic recency bias + 25% uniform, median decoy is well above 115 (vs 7 for naive prefix!)
    assert!(
        median_decoy > 115,
        "expected recency-weighted median decoy > 115, got {median_decoy}"
    );
    // Real note (185/200) must NOT deterministically be the newest member of the ring
    assert!(
        real_was_max_count < trials / 2,
        "real note was newest in {real_was_max_count}/{trials} rings (age leak!)"
    );
}

#[test]
fn test_canonical_denomination_split_and_delayed_shuffled_pegouts() {
    // 1. Canonical splitting preserves exact sum and breaks unique amounts into standard power-of-10 chunks
    let amt = 73_4182_9000u64; // 73.41829000 MSC
    let chunks = split_canonical_denominations(amt, 6);
    assert_eq!(chunks.iter().sum::<u64>(), amt);
    assert!(chunks.len() <= 6);
    assert_eq!(chunks[0], 1_000_000_000); // 10 MSC canonical chunk

    // 2. Epoch-delayed & canonical-split peg-out dispatch via mock omnicored
    let sent_calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let sent_bg = sent_calls.clone();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let ep = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();

    let h = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    sent_bg
                        .lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&buf[..n]).to_string());
                    let body = r#"{"result":"tx_split_out","error":null,"id":"mc-bridge"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let mut watcher = L1BridgeWatcher::new(
        OmniRpcClient::new(ep),
        "127.0.0.1:1",
        "00",
        "tb1qpeg",
        &[1],
        1,
    );
    watcher.pegout_delay_epochs = 2;
    watcher.canonical_split_enabled = true;

    // Turnstile (#271): model the verified L1 reserve backing this exit, then queue.
    watcher.credit_reserve(1, "fuzz-mint-txid", 200, 25_0000_0000);
    // Queue at epoch 1 -> matures at epoch 3
    watcher.queue_pegout_at_epoch(1, 25_0000_0000, "tb1qbob", 1).unwrap(); // 25 MSC -> [10, 10, 1, 1, 1, 2]
    let (sent_e2, _) = watcher.flush_pegouts_for_epoch(2).unwrap();
    assert!(sent_e2.is_empty(), "must NOT release before delay expires");
    assert_eq!(watcher.pending_pegouts.len(), 1);

    let (sent_e3, _) = watcher.flush_pegouts_for_epoch(3).unwrap();
    assert_eq!(sent_e3.len(), 6, "25 MSC splits into 6 canonical chunks");
    assert!(watcher.pending_pegouts.is_empty());

    stop.store(true, Ordering::Relaxed);
    let _ = h.join();
}

#[test]
fn test_adversarial_fuzz_wire_parsers_and_crypto_boundaries() {
    let mut rng = XorShift64(0xCAFE_BABE_1337_0001);

    // 1. Fuzz all wire deserializers with 300 random/malformed buffers (zero panics / zero OOMs)
    for iter in 0..300usize {
        let len = (rng.next_u64() as usize) % 256;
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);
        if iter % 5 == 0 && len >= 4 {
            // Inject extreme length prefixes to probe OOM allocation guards
            buf[0] = 0x22;
            buf[1] = 0xFF;
            buf[2] = 0xFF;
            buf[3] = 0xFF;
        }
        let _ = ShieldedTransferM2::deserialize(&buf);
        let _ = ShieldedTransferV2::deserialize(&buf);
        let _ = TriptychProof::deserialize(&buf);
        let _ = BulletproofRangeProof::deserialize(&buf);
        let _ = AssetSurjectionProof::deserialize(&buf);
        let _ = RingProof::deserialize(&buf);
        let _ = decode_checkpoint_opreturn(&buf);
    }

    // 2. Fuzz Hybrid PQ note envelope decryption (bit-flips across ML-KEM CT, MAC, and payload)
    let wallet = ShieldedWallet::from_seed(&sha256(b"fuzz-wallet"), "127.0.0.1:18700");
    let addr = wallet.address();
    let auditor = wallet.export_auditor_view_key();
    let (note_pk, valid_env) =
        encrypt_hybrid_note_envelope(&addr, 1, 123_456_789, Scalar::from_u64(42), b"fuzz-memo")
            .unwrap();
    assert!(auditor.try_decrypt_note(&note_pk, &valid_env).is_some());

    // Every single bit-flip across 64 random byte positions in the envelope MUST fail MAC/decryption
    for _ in 0..64 {
        let mut tampered = valid_env.clone();
        let pos = (rng.next_u64() as usize) % tampered.len();
        tampered[pos] ^= 1u8 << ((rng.next_u64() as usize) % 8);
        assert!(
            auditor.try_decrypt_note(&note_pk, &tampered).is_none(),
            "tampered Hybrid PQ envelope at byte {pos} should fail"
        );
    }

    // 3. Fuzz encrypted MCW1 wallet file decryption (truncation + bit-flips must fail MAC)
    let tmp = std::env::temp_dir().join("mastercoin_fuzz_wallet.mcw");
    let _ = std::fs::remove_file(&tmp);
    let seed = sha256(b"fuzz-mcw-seed");
    save_encrypted_wallet(&tmp, &seed, "127.0.0.1:18700", "fuzz-pass", 500).unwrap();
    let valid_file = std::fs::read(&tmp).unwrap();
    for _ in 0..32 {
        let mut tampered = valid_file.clone();
        let pos = (rng.next_u64() as usize) % tampered.len();
        tampered[pos] ^= 0x01;
        std::fs::write(&tmp, &tampered).unwrap();
        assert!(
            load_encrypted_wallet(&tmp, "fuzz-pass").is_err(),
            "tampered MCW1 wallet at byte {pos} should fail"
        );
    }
    let _ = std::fs::remove_file(&tmp);
}
