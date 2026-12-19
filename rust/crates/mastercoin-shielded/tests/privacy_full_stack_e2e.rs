//! Full-stack production privacy integration tests covering:
//! 1. Encrypted on-disk wallet storage (`MCW1`, `0600` perms, wrong-passphrase rejection, recovery).
//! 2. RFC 1928 SOCKS5/Tor `.onion` routing + Shuffled Epoch Batching (`/v2/epoch/submit` -> `/v2/epoch/flush`).
//! 3. Rust L1 Bridge Watcher (`L1BridgeWatcher` + `OmniRpcClient`) against a localhost mock `omnicored`:
//!    - Automated confirmed Omni Type-0 SimpleSend peg-in minting into `ShieldedPoolServer`,
//!    - Bitcoin L1 reorg detection & rollback,
//!    - Freeze-safe batched L1 peg-out dispatch + `RustL1AnchorVerifier` equivocation check.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread;

use mastercoin_shielded::l1_bridge::{
    L1BridgeWatcher, OmniRpcClient, PendingPegout, RustL1AnchorVerifier,
};
use mastercoin_shielded::pool_server::{ShieldedPoolServer, ShieldedPoolState};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::wal::encode_checkpoint_opreturn;
use mastercoin_shielded::wallet_daemon::{build_hybrid_pegin_note, http_request, ShieldedWallet};
use mastercoin_shielded::wallet_store::{load_encrypted_wallet, save_encrypted_wallet};
use mastercoin_wire::hex;

struct MockServer {
    endpoint: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn start_mock_socks5(upstream: String) -> MockServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();

    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut client, _)) => {
                    let _ = client.set_nonblocking(false);
                    let mut greet = [0u8; 3];
                    if client.read_exact(&mut greet).is_err() {
                        continue;
                    }
                    let _ = client.write_all(&[0x05, 0x00]);
                    let mut hdr = [0u8; 4];
                    if client.read_exact(&mut hdr).is_err() {
                        continue;
                    }
                    match hdr[3] {
                        0x01 => {
                            let mut skip = [0u8; 6];
                            let _ = client.read_exact(&mut skip);
                        }
                        0x03 => {
                            let mut len = [0u8; 1];
                            let _ = client.read_exact(&mut len);
                            let mut skip = vec![0u8; (len[0] as usize) + 2];
                            let _ = client.read_exact(&mut skip);
                        }
                        _ => continue,
                    }
                    let _ = client.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]);
                    if let Ok(mut up) = TcpStream::connect(&upstream) {
                        let _ = up.set_read_timeout(Some(std::time::Duration::from_secs(30)));
                        let mut buf = [0u8; 16384];
                        if let Ok(n) = client.read(&mut buf) {
                            let _ = up.write_all(&buf[..n]);
                            let mut resp = Vec::new();
                            let _ = up.read_to_end(&mut resp);
                            let _ = client.write_all(&resp);
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    MockServer {
        endpoint,
        stop,
        handle: Some(handle),
    }
}

#[test]
fn test_encrypted_wallet_persistence_and_recovery() {
    let tmp = std::env::temp_dir().join("mastercoin_shielded_encrypted_wallet.mcw");
    let _ = std::fs::remove_file(&tmp);

    let seed = sha256(b"alice-recovery-seed");
    let orig = ShieldedWallet::from_seed(&seed, "127.0.0.1:18700");

    save_encrypted_wallet(&tmp, &seed, "127.0.0.1:18700", "correct-horse-battery", 1_000).unwrap();

    // Wrong passphrase must fail MAC verification
    assert!(load_encrypted_wallet(&tmp, "wrong-passphrase").is_err());

    // Correct passphrase recovers identical seed, pool_addr, and Hybrid PQ keys
    let loaded = load_encrypted_wallet(&tmp, "correct-horse-battery").unwrap();
    assert_eq!(loaded.pool_addr, "127.0.0.1:18700");
    let recovered = ShieldedWallet::from_seed(loaded.seed.as_bytes(), loaded.pool_addr);
    assert_eq!(recovered.address(), orig.address());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&tmp).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn test_socks5_tor_routing_and_shuffled_epoch_batching() {
    let pool_id = sha256(b"shuffled-epoch-pool");
    let admin_tok = sha256(b"shuffled-admin");
    let admin_hex = hex::encode(&admin_tok);
    let state = ShieldedPoolState::new(pool_id, vec![1], 4, None).unwrap();
    let mut pool = ShieldedPoolServer::start("127.0.0.1:0", state, admin_tok, None).unwrap();

    // Start localhost RFC 1928 SOCKS5 proxy forwarding `.onion` requests to `pool`
    let socks5 = start_mock_socks5(pool.bind_addr.clone());

    let mut alice = ShieldedWallet::from_seed(&sha256(b"tor-alice"), "poolhidden1234.onion:18700")
        .with_socks5_proxy(socks5.endpoint.clone());
    let mut bob = ShieldedWallet::from_seed(&sha256(b"tor-bob"), "poolhidden1234.onion:18700")
        .with_socks5_proxy(socks5.endpoint.clone());
    let alice_addr = alice.address();
    let bob_addr = bob.address();

    // Peg in 4 notes (note 0 = Alice 50 MSC, note 1 = Bob 50 MSC, notes 2..4 = decoys)
    let decoy = ShieldedWallet::from_seed(&sha256(b"tor-decoy"), pool.bind_addr.clone()).address();
    let amt = 50 * 100_000_000u64;
    for (i, dest) in [&alice_addr, &bob_addr, &decoy, &decoy].iter().enumerate() {
        let (c, p, env) = build_hybrid_pegin_note(dest, 1, amt + i as u64, b"init").unwrap();
        let body = format!(
            r#"{{"commitment":"{}","note_pk":"{}","envelope_hex":"{}"}}"#,
            hex::encode(&c),
            hex::encode(&p),
            hex::encode(&env)
        );
        http_request(&pool.bind_addr, "POST", "/v2/pegin", Some(&admin_hex), Some(&body)).unwrap();
    }

    // Both Alice and Bob sync through SOCKS5 `.onion` and queue transfers into the epoch batch!
    assert_eq!(alice.sync_from_pool().unwrap(), 1);
    assert_eq!(bob.sync_from_pool().unwrap(), 1);

    let pay = 20 * 100_000_000u64;
    alice.send_private_batched(&bob_addr, 1, pay, b"from-alice-via-tor").unwrap();
    bob.send_private_batched(&alice_addr, 1, pay, b"from-bob-via-tor").unwrap();

    // Before epoch flush: neither transfer is visible in `/v2/notes` yet!
    assert_eq!(pool.state.lock().unwrap().notes.len(), 4);
    assert_eq!(pool.state.lock().unwrap().pending_epoch_txs.len(), 2);

    // Flush epoch -> Fisher-Yates shuffles and commits both transfers atomically!
    let flush = http_request(
        &pool.bind_addr,
        "POST",
        "/v2/epoch/flush",
        Some(&admin_hex),
        Some("{}"),
    )
    .unwrap();
    assert!(flush.contains(r#""epoch":1"#));
    assert_eq!(pool.state.lock().unwrap().notes.len(), 8); // 4 initial + 4 new outputs
    assert_eq!(pool.state.lock().unwrap().nullifiers.len(), 2);

    pool.stop();
}

#[test]
fn test_l1_bridge_watcher_pegin_reorg_and_freeze_safe_pegout() {
    let pool_id = sha256(b"bridge-test-pool");
    let admin_tok = sha256(b"bridge-admin");
    let admin_hex = hex::encode(&admin_tok);
    let state = ShieldedPoolState::new(pool_id, vec![1, 31], 4, None).unwrap();
    let mut pool = ShieldedPoolServer::start("127.0.0.1:0", state, admin_tok, None).unwrap();

    // Shared mutable chain state for mock `omnicored` JSON-RPC
    let reorg_flag = Arc::new(AtomicBool::new(false));
    let sent_pegouts: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let reorg_bg = reorg_flag.clone();
    let sent_bg = sent_pegouts.clone();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let omni_ep = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();

    let omni_handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let reorged = reorg_bg.load(Ordering::Relaxed);
                    let body = if req.contains(r#""getblockcount""#) {
                        // Tip 102: with min_confirmations = 2 the bridge scans up to 101,
                        // so the 1-block reorg below hits a block it has scanned (#375).
                        r#"{"result":102,"error":null,"id":"mc-bridge"}"#.to_string()
                    } else if req.contains(r#""getblockhash""#) {
                        if req.contains("[102]") {
                            // A reorg at 101 also replaces every block above it.
                            if reorged {
                                r#"{"result":"hash_102_reorged","error":null,"id":"mc-bridge"}"#
                                    .to_string()
                            } else {
                                r#"{"result":"hash_102_orig","error":null,"id":"mc-bridge"}"#
                                    .to_string()
                            }
                        } else if req.contains("[100]") {
                            r#"{"result":"hash_100","error":null,"id":"mc-bridge"}"#.to_string()
                        } else if reorged {
                            r#"{"result":"hash_101_reorged","error":null,"id":"mc-bridge"}"#
                                .to_string()
                        } else {
                            r#"{"result":"hash_101_orig","error":null,"id":"mc-bridge"}"#.to_string()
                        }
                    } else if req.contains(r#""omni_listblocktransactions""#) {
                        if req.contains("[100]") {
                            r#"{"result":["tx_pegin_alice"],"error":null,"id":"mc-bridge"}"#
                                .to_string()
                        } else {
                            r#"{"result":[],"error":null,"id":"mc-bridge"}"#.to_string()
                        }
                    } else if req.contains(r#""omni_gettransaction""#) {
                        r#"{"result":{"txid":"tx_pegin_alice","sendingaddress":"tb1qalice","referenceaddress":"tb1qpeg2of3","propertyid":1,"amount":"25.00000000","valid":true,"confirmations":2,"block":100},"error":null,"id":"mc-bridge"}"#.to_string()
                    } else if req.contains(r#""omni_send""#) {
                        sent_bg.lock().unwrap().push(req.to_string());
                        r#"{"result":"tx_pegout_clean","error":null,"id":"mc-bridge"}"#.to_string()
                    } else {
                        r#"{"result":null,"error":{"code":-1,"message":"unknown"},"id":"mc-bridge"}"#
                            .to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let alice_wallet = ShieldedWallet::from_seed(&sha256(b"bridge-alice"), pool.bind_addr.clone());
    let mut watcher = L1BridgeWatcher::new(
        OmniRpcClient::new(omni_ep),
        pool.bind_addr.clone(),
        admin_hex,
        "tb1qpeg2of3",
        &[1, 31],
        2,
    );
    watcher.register_pegin_intent("tb1qalice", alice_wallet.address());
    watcher.frozen_exit_addresses.insert("tb1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq0l98cr".to_string());

    // 1. Scan blocks 100..=101 -> auto-mints Alice's 25.0 MSC peg-in note into ShieldedPoolServer!
    let (minted, reorged) = watcher.scan_and_mint_pegins(100).unwrap();
    assert_eq!(minted, 1);
    assert!(!reorged);
    assert_eq!(pool.state.lock().unwrap().notes.len(), 1);

    // 2. Rescan without reorg -> idempotent (0 newly minted)
    let (minted2, reorged2) = watcher.scan_and_mint_pegins(100).unwrap();
    assert_eq!(minted2, 0);
    assert!(!reorged2);

    // 3. Simulate L1 1-block reorg at height 101 -> watcher detects reorg & rewinds cleanly!
    reorg_flag.store(true, Ordering::Relaxed);
    let (_minted3, reorged3) = watcher.scan_and_mint_pegins(100).unwrap();
    assert!(reorged3);
    assert_eq!(watcher.block_hashes.get(&101).unwrap(), "hash_101_reorged");

    // 4. Freeze-safe batched peg-outs: clean address broadcasts, frozen address blocked
    watcher.queue_pegout(PendingPegout {
        asset_id: 1,
        amount_atomic: 10 * 100_000_000,
        exit_address: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string(),
        release_after_epoch: 0,
    }).unwrap();
    watcher.queue_pegout(PendingPegout {
        asset_id: 1,
        amount_atomic: 5 * 100_000_000,
        exit_address: "tb1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq0l98cr".to_string(),
        release_after_epoch: 0,
    }).unwrap();
    let (sent, blocked) = watcher.flush_pegouts().unwrap();
    assert_eq!(sent, vec!["tx_pegout_clean".to_string()]);
    assert_eq!(blocked.len(), 1);
    assert_eq!(blocked[0].exit_address, "tb1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq0l98cr");

    // 5. RustL1AnchorVerifier reorg rollback + equivocation rejection
    let mut anchor_v = RustL1AnchorVerifier::default();
    let p1 = encode_checkpoint_opreturn(&pool_id, 1, &sha256(b"root-a"));
    let p1_conflict = encode_checkpoint_opreturn(&pool_id, 1, &sha256(b"root-b"));
    anchor_v.ingest_opreturn_payload(101, &p1).unwrap();
    assert!(anchor_v.ingest_opreturn_payload(101, &p1_conflict).is_err());
    assert_eq!(anchor_v.rollback_above(100), 1);
    anchor_v.ingest_opreturn_payload(101, &p1_conflict).unwrap();

    // 6. Bridge CLI smoke test
    let bridge_bin = env!("CARGO_BIN_EXE_mastercoin-shielded-bridge");
    let out = Command::new(bridge_bin).arg("--help").output().unwrap();
    assert!(out.status.success());

    stop.store(true, Ordering::Relaxed);
    let _ = omni_handle.join();
    pool.stop();
}
