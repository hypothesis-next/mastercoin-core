//! E2E tests for Tor/SOCKS5 operator quorum routing and minimum-batch / timed epoch auto-flushing:
//! 1. 2-of-3 `QuorumCoordinator` routed entirely through an RFC 1928 SOCKS5/Tor proxy (including
//!    failover when `op3` is stopped).
//! 2. `EpochFlushPolicy { min_batch_size: 2, flush_interval_secs: 1 }`: blocks premature single-tx
//!    flush with HTTP 409 Conflict, allows `{"force":true}` only if requested, and automatically
//!    flushes the shuffled epoch once 2 transfers are queued without manual admin calls.
//! 3. `mastercoin-shielded-pool` CLI validation for `--socks5`, `--min-batch-size`, and
//!    `--flush-interval-secs`.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use mastercoin_shielded::operator::{
    OperatorEndpoint, OperatorSigner, OperatorSignerServer, QuorumCoordinator,
};
use mastercoin_shielded::pool_server::{EpochFlushPolicy, ShieldedPoolServer, ShieldedPoolState};
use mastercoin_shielded::secp256k1::Scalar;
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::wallet_daemon::{build_hybrid_pegin_note, http_request, ShieldedWallet};
use mastercoin_wire::hex;

/// Minimal localhost RFC 1928 SOCKS5 proxy counting forwarded connections.
fn spawn_counting_socks5_proxy(max_conns: usize) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind socks5");
    let addr = listener.local_addr().unwrap().to_string();
    let count = Arc::new(AtomicUsize::new(0));
    let count_bg = count.clone();
    thread::spawn(move || {
        for _ in 0..max_conns {
            let Ok((mut client, _)) = listener.accept() else {
                break;
            };
            let cnt = count_bg.clone();
            thread::spawn(move || {
                let mut greet = [0u8; 3];
                if client.read_exact(&mut greet).is_err() || greet[0] != 0x05 {
                    return;
                }
                let _ = client.write_all(&[0x05, 0x00]);
                let mut hdr = [0u8; 4];
                if client.read_exact(&mut hdr).is_err() || hdr[1] != 0x01 {
                    return;
                }
                let target = match hdr[3] {
                    0x01 => {
                        let mut b = [0u8; 6];
                        if client.read_exact(&mut b).is_err() {
                            return;
                        }
                        let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
                        let port = u16::from_be_bytes([b[4], b[5]]);
                        format!("{ip}:{port}")
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        if client.read_exact(&mut len).is_err() {
                            return;
                        }
                        let mut dom = vec![0u8; len[0] as usize + 2];
                        if client.read_exact(&mut dom).is_err() {
                            return;
                        }
                        let host = String::from_utf8_lossy(&dom[..len[0] as usize]).to_string();
                        let port =
                            u16::from_be_bytes([dom[len[0] as usize], dom[len[0] as usize + 1]]);
                        format!("{host}:{port}")
                    }
                    _ => return,
                };
                cnt.fetch_add(1, Ordering::AcqRel);
                let Ok(mut upstream) = TcpStream::connect(&target) else {
                    let _ = client.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                    return;
                };
                let _ = client.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]);
                let mut c2 = client.try_clone().unwrap();
                let mut u2 = upstream.try_clone().unwrap();
                let t1 = thread::spawn(move || {
                    let _ = std::io::copy(&mut client, &mut upstream);
                    let _ = upstream.shutdown(std::net::Shutdown::Write);
                });
                let _ = std::io::copy(&mut u2, &mut c2);
                let _ = c2.shutdown(std::net::Shutdown::Write);
                let _ = t1.join();
            });
        }
    });
    (addr, count)
}

#[test]
fn test_tor_socks5_2of3_operator_quorum_and_failover() {
    let mut op_servers = Vec::new();
    let mut op_endpoints = Vec::new();
    for i in 1u8..=3 {
        let sk = Scalar::from_be_bytes_mod_n(&sha256(&[b't', b'o', b'r', i]));
        let tok = sha256(&[b'k', b't', b'o', b'r', i]);
        let signer = OperatorSigner::new(format!("op{i}"), sk, tok).unwrap();
        let srv = OperatorSignerServer::start("127.0.0.1:0", signer).unwrap();
        op_endpoints.push(OperatorEndpoint {
            operator_id: srv.operator_id.clone(),
            addr: srv.bind_addr.clone(),
            pubkey_bytes: srv.pubkey_bytes,
            bearer_token_hex: hex::encode(&tok),
        });
        op_servers.push(srv);
    }

    let (socks5_addr, socks5_conns) = spawn_counting_socks5_proxy(10);
    let pool_id = sha256(b"tor-quorum-pool");
    let admin_tok = sha256(b"tor-quorum-admin");
    let admin_hex = hex::encode(&admin_tok);
    let state = ShieldedPoolState::new(pool_id, vec![1, 31], 4, None).unwrap();
    let coord = QuorumCoordinator::new(op_endpoints, 2).with_socks5_proxy(socks5_addr);
    let mut pool = ShieldedPoolServer::start("127.0.0.1:0", state, admin_tok, Some(coord)).unwrap();

    // Stop op3 -> 2-of-3 quorum over SOCKS5 proxy MUST succeed!
    op_servers[2].stop();
    let flush = http_request(
        &pool.bind_addr,
        "POST",
        "/v2/epoch/flush",
        Some(&admin_hex),
        Some("{}"),
    )
    .expect("2-of-3 quorum flush over SOCKS5 proxy");
    assert!(flush.contains(r#""epoch":1"#), "got: {flush}");
    assert!(flush.contains(r#""attestation_count":2"#), "got: {flush}");
    assert!(
        socks5_conns.load(Ordering::Acquire) >= 3,
        "all 3 operator requests must traverse the SOCKS5 proxy"
    );

    pool.stop();
    for s in &mut op_servers {
        s.stop();
    }
}

#[test]
fn test_min_batch_size_gate_and_timed_auto_flush() {
    let pool_id = sha256(b"auto-flush-pool");
    let admin_tok = sha256(b"auto-flush-admin");
    let admin_hex = hex::encode(&admin_tok);
    let state = ShieldedPoolState::new(pool_id, vec![1, 31], 4, None).unwrap();
    let policy = EpochFlushPolicy {
        min_batch_size: 2,
        flush_interval_secs: 1,
        batch_only: false,
    };
    let mut pool =
        ShieldedPoolServer::start_with_policy("127.0.0.1:0", state, admin_tok, None, policy)
            .unwrap();

    // Verify /v2/status exposes the configured batch policy
    let status = http_request(&pool.bind_addr, "GET", "/v2/status", None, None).unwrap();
    assert!(status.contains(r#""min_batch_size":2"#), "got: {status}");
    assert!(status.contains(r#""flush_interval_secs":1"#), "got: {status}");

    // Seed 4 peg-in notes (Alice & Bob each get 100.0 MSC + 2 decoys)
    let mut alice = ShieldedWallet::from_seed(&sha256(b"batch-alice"), pool.bind_addr.clone());
    let mut bob = ShieldedWallet::from_seed(&sha256(b"batch-bob"), pool.bind_addr.clone());
    let alice_addr = alice.address();
    let bob_addr = bob.address();
    let initial = 100 * 100_000_000;
    for (idx, target) in [&alice_addr, &bob_addr, &alice_addr, &bob_addr]
        .iter()
        .enumerate()
    {
        let (c, pk, env) = build_hybrid_pegin_note(target, 1, initial, format!("p{idx}").as_bytes())
            .expect("pegin");
        pool.state
            .lock()
            .unwrap()
            .peg_in(c, pk, env)
            .unwrap();
    }
    alice.sync_from_pool().unwrap();
    bob.sync_from_pool().unwrap();

    // Queue 1 transfer -> below min_batch_size (2)
    alice
        .send_private_batched(&bob_addr, 1, 10 * 100_000_000, b"tx1")
        .expect("queue tx1");

    // Manual flush without force MUST be rejected with HTTP 409 Conflict!
    let err = http_request(
        &pool.bind_addr,
        "POST",
        "/v2/epoch/flush",
        Some(&admin_hex),
        Some("{}"),
    )
    .expect_err("flush below min_batch_size must return 409");
    assert!(
        err.contains("409") && err.contains("min_batch_size"),
        "expected 409 min_batch_size error, got: {err}"
    );

    // Wait >1.1s -> auto-flush MUST NOT fire while pending == 1 < min_batch_size (2)
    thread::sleep(Duration::from_millis(1_150));
    assert_eq!(pool.state.lock().unwrap().epoch, 0);
    assert_eq!(pool.state.lock().unwrap().pending_epoch_txs.len(), 1);

    // Queue 2nd transfer -> reaches min_batch_size (2) -> background timer auto-flushes!
    bob.send_private_batched(&alice_addr, 1, 20 * 100_000_000, b"tx2")
        .expect("queue tx2");

    let deadline = Instant::now() + Duration::from_secs(5);
    while pool.state.lock().unwrap().epoch == 0 {
        assert!(
            Instant::now() < deadline,
            "timed auto-flush did not trigger after reaching min_batch_size"
        );
        thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(pool.state.lock().unwrap().epoch, 1);
    assert_eq!(pool.state.lock().unwrap().pending_epoch_txs.len(), 0);
    assert_eq!(pool.state.lock().unwrap().nullifiers.len(), 2);

    // Explicit {"force":true} overrides min_batch_size even with 0 pending txs
    let forced = http_request(
        &pool.bind_addr,
        "POST",
        "/v2/epoch/flush",
        Some(&admin_hex),
        Some(r#"{"force": true}"#),
    )
    .expect("forced flush must succeed");
    assert!(forced.contains(r#""epoch":2"#), "got: {forced}");

    pool.stop();
}

#[test]
fn test_pool_cli_socks5_and_batch_flag_validation() {
    let pool_bin = env!("CARGO_BIN_EXE_mastercoin-shielded-pool");
    let admin_tok = hex::encode(&sha256(b"cli-tor-admin"));
    let sk = Scalar::from_be_bytes_mod_n(&sha256(b"onion-op-sk"));
    let pk_hex = hex::encode(&mastercoin_shielded::secp256k1::mul_g(sk).to_bytes());
    let onion_spec = format!("op1,examplehiddenservice.onion:18701,{pk_hex},{admin_tok}");

    for bad_args in [
        vec!["--admin-token-hex", &admin_tok, "--socks5", "127.0.0.1:9050"], // requires --operator
        vec!["--admin-token-hex", &admin_tok, "--socks5", "bad-no-port"],
        vec!["--admin-token-hex", &admin_tok, "--min-batch-size", "abc"],
        vec!["--admin-token-hex", &admin_tok, "--flush-interval-secs", "xyz"],
        vec!["--admin-token-hex", &admin_tok, "--min-batch-size", "2", "--min-batch-size", "4"],
        vec!["--admin-token-hex", &admin_tok, "--operator", &onion_spec], // .onion without --socks5 must fail closed
    ] {
        let out = Command::new(pool_bin).args(&bad_args).output().unwrap();
        assert!(
            !out.status.success(),
            "expected failure for args: {bad_args:?}"
        );
    }
}
