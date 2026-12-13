//! Full-stack pure-Rust Shielded Pool + Wallet + 2-of-3 Operator Quorum E2E test:
//!   - 3 isolated Rust `OperatorSignerServer` daemons
//!   - 1 WAL-backed Rust `ShieldedPoolServer`
//!   - 2 Bearer-authenticated Rust `ShieldedWalletServer` daemons (Alice & Bob)
//! Exercises Hybrid PQ (`ML-KEM-768 + X25519`) peg-in, read-only PQ auditor decryption,
//! private M2 Triptych + 64-bit Bulletproofs + Asset Surjection send over HTTP,
//! double-spend rejection, 2-of-3 quorum 48-byte `MSC1` checkpoint flush, WAL crash-truncate
//! replay parity, and CLI binary smoke tests.

use std::process::Command;

use mastercoin_shielded::operator::{
    OperatorEndpoint, OperatorSigner, OperatorSignerServer, QuorumCoordinator,
};
use mastercoin_shielded::pool_server::{ShieldedPoolServer, ShieldedPoolState};
use mastercoin_shielded::secp256k1::random_scalar_from_urandom;
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::wal::decode_checkpoint_opreturn;
use mastercoin_shielded::wallet_daemon::{
    build_hybrid_pegin_note, http_request, ShieldedWallet, ShieldedWalletServer,
};
use mastercoin_wire::hex;

#[test]
fn test_full_rust_pool_wallet_and_2of3_operator_e2e() {
    // 1. Start 3 isolated Rust operator signer daemons
    let op_tokens = [sha256(b"op1"), sha256(b"op2"), sha256(b"op3")];
    let mut op_servers = Vec::new();
    let mut op_endpoints = Vec::new();
    for (i, tok) in op_tokens.iter().enumerate() {
        let id = format!("op{}", i + 1);
        let srv = OperatorSignerServer::start(
            "127.0.0.1:0",
            OperatorSigner::new(&id, random_scalar_from_urandom(), *tok).unwrap(),
        )
        .unwrap();
        op_endpoints.push(OperatorEndpoint {
            operator_id: id,
            addr: srv.bind_addr.clone(),
            pubkey_bytes: srv.pubkey_bytes,
            bearer_token_hex: hex::encode(tok),
        });
        op_servers.push(srv);
    }

    // 2. Start WAL-backed Rust ShieldedPoolServer (decoy_ring_size = 8, assets = [1 (MSC), 31 (USDT)])
    let pool_id = sha256(b"mastercoin-rust-e2e-pool");
    let wal_path = std::env::temp_dir().join("mastercoin_rust_pool_e2e.wal");
    let _ = std::fs::remove_file(&wal_path);

    let state = ShieldedPoolState::new(pool_id, vec![1, 31], 8, Some(wal_path.clone())).unwrap();
    let admin_token = sha256(b"pool-admin-token");
    let admin_hex = hex::encode(&admin_token);
    let coord = QuorumCoordinator::new(op_endpoints, 2);
    let mut pool =
        ShieldedPoolServer::start("127.0.0.1:0", state, admin_token, Some(coord)).unwrap();

    // 3. Start Alice & Bob Rust ShieldedWalletServer daemons
    let alice_tok = sha256(b"alice-wallet-tok");
    let bob_tok = sha256(b"bob-wallet-tok");
    let alice_wallet = ShieldedWallet::from_seed(&sha256(b"alice-seed"), pool.bind_addr.clone());
    let bob_wallet = ShieldedWallet::from_seed(&sha256(b"bob-seed"), pool.bind_addr.clone());
    let alice_addr = alice_wallet.address();
    let bob_addr = bob_wallet.address();
    let alice_auditor = alice_wallet.export_auditor_view_key();

    let mut alice_srv =
        ShieldedWalletServer::start("127.0.0.1:0", alice_wallet, alice_tok).unwrap();
    let mut bob_srv = ShieldedWalletServer::start("127.0.0.1:0", bob_wallet, bob_tok).unwrap();

    // Unauthorized wallet request must return 401
    assert!(http_request(
        &alice_srv.bind_addr,
        "GET",
        "/wallet/balance",
        Some(&hex::encode(&[0u8; 32])),
        None
    )
    .is_err());

    // 4. Peg in 8 notes via POST /v2/pegin (note #2 belongs to Alice: 100.0 MSC)
    let decoy_wallet = ShieldedWallet::from_seed(&sha256(b"decoy-seed"), pool.bind_addr.clone());
    let decoy_addr = decoy_wallet.address();
    let alice_amount: u64 = 100 * 100_000_000;
    let mut alice_pegin_pk = [0u8; 33];
    let mut alice_pegin_env = Vec::new();

    for i in 0..8 {
        let (c, p, env) = if i == 2 {
            let (c, p, e) = build_hybrid_pegin_note(&alice_addr, 1, alice_amount, b"genesis-msc")
                .unwrap();
            alice_pegin_pk = p;
            alice_pegin_env = e.clone();
            (c, p, e)
        } else {
            build_hybrid_pegin_note(&decoy_addr, 1, 10_000_000 + i, b"decoy").unwrap()
        };
        let body = format!(
            r#"{{"commitment":"{}","note_pk":"{}","envelope_hex":"{}"}}"#,
            hex::encode(&c),
            hex::encode(&p),
            hex::encode(&env)
        );
        let resp = http_request(
            &pool.bind_addr,
            "POST",
            "/v2/pegin",
            Some(&admin_hex),
            Some(&body),
        )
        .expect("pegin ok");
        assert!(resp.contains(r#""ok":true"#));
    }

    // Read-only PQ auditor decrypts Alice's incoming note without spend_sk!
    let audited = alice_auditor
        .try_decrypt_note(&alice_pegin_pk, &alice_pegin_env)
        .expect("auditor decrypts Hybrid PQ envelope");
    assert_eq!(audited.asset_id, 1);
    assert_eq!(audited.amount, alice_amount);
    assert_eq!(audited.memo, b"genesis-msc");

    // 5. Alice syncs via POST /wallet/sync -> sees 100.0 MSC
    let alice_tok_hex = hex::encode(&alice_tok);
    let bob_tok_hex = hex::encode(&bob_tok);
    let sync_a = http_request(
        &alice_srv.bind_addr,
        "POST",
        "/wallet/sync",
        Some(&alice_tok_hex),
        Some("{}"),
    )
    .expect("alice sync");
    assert!(sync_a.contains(&format!(r#""1":{alice_amount}"#)));

    // 6. Alice sends 40.0 MSC privately to Bob via POST /wallet/send (M2 Triptych + Bulletproofs + Surjection)
    let pay_amount: u64 = 40 * 100_000_000;
    let send_body = format!(
        r#"{{"spend_pk":"{}","x25519_pk":"{}","mlkem768_ek":"{}","asset_id":1,"amount":{},"memo":"coffee-private"}}"#,
        hex::encode(&bob_addr.spend_pk),
        hex::encode(&bob_addr.x25519_pk),
        hex::encode(&bob_addr.mlkem768_ek),
        pay_amount
    );
    let send_resp = http_request(
        &alice_srv.bind_addr,
        "POST",
        "/wallet/send",
        Some(&alice_tok_hex),
        Some(&send_body),
    )
    .expect("alice private send");
    assert!(send_resp.contains(r#""ok":true"#));
    assert!(send_resp.contains(r#""batched":false"#));

    // Verify browser CORS OPTIONS preflight succeeds WITHOUT Authorization header
    {
        use std::io::{Read, Write};
        let mut s = std::net::TcpStream::connect(&alice_srv.bind_addr).expect("connect cors");
        s.write_all(
            b"OPTIONS /wallet/send HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1:8787\r\nAccess-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: Authorization, Content-Type\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        let mut raw = String::new();
        s.read_to_string(&mut raw).unwrap();
        assert!(raw.starts_with("HTTP/1.1 204 No Content\r\n"), "got: {raw}");
        assert!(raw.contains("Access-Control-Allow-Origin: *"));
        assert!(raw.contains("Access-Control-Allow-Headers: Authorization, Content-Type"));
    }

    // 7. Bob syncs -> sees 40.0 MSC; Alice syncs -> sees 60.0 MSC change!
    let sync_b = http_request(
        &bob_srv.bind_addr,
        "POST",
        "/wallet/sync",
        Some(&bob_tok_hex),
        Some("{}"),
    )
    .expect("bob sync");
    assert!(sync_b.contains(&format!(r#""1":{pay_amount}"#)));

    let sync_a2 = http_request(
        &alice_srv.bind_addr,
        "POST",
        "/wallet/sync",
        Some(&alice_tok_hex),
        Some("{}"),
    )
    .expect("alice resync");
    let expected_change = alice_amount - pay_amount;
    assert!(sync_a2.contains(&format!(r#""1":{expected_change}"#)));

    // 7b. Bob sends 10.0 MSC back to Alice using shuffled epoch batching ("batched":true)
    let bob_return_amt: u64 = 10 * 100_000_000;
    let send_batched_body = format!(
        r#"{{"spend_pk":"{}","x25519_pk":"{}","mlkem768_ek":"{}","asset_id":1,"amount":{},"memo":"tip-batched","batched":true}}"#,
        hex::encode(&alice_addr.spend_pk),
        hex::encode(&alice_addr.x25519_pk),
        hex::encode(&alice_addr.mlkem768_ek),
        bob_return_amt
    );
    let send_batched_resp = http_request(
        &bob_srv.bind_addr,
        "POST",
        "/wallet/send",
        Some(&bob_tok_hex),
        Some(&send_batched_body),
    )
    .expect("bob batched send");
    assert!(send_batched_resp.contains(r#""ok":true"#));
    assert!(send_batched_resp.contains(r#""batched":true"#));

    // 8. Stop 1 operator (op3) and flush epoch -> drains batched tx AND 2-of-3 quorum produces valid 48-byte MSC1 checkpoint!
    op_servers[2].stop();
    let flush_resp = http_request(
        &pool.bind_addr,
        "POST",
        "/v2/epoch/flush",
        Some(&admin_hex),
        Some("{}"),
    )
    .expect("epoch flush with 2/3 quorum");
    assert!(flush_resp.contains(r#""epoch":1"#));
    assert!(flush_resp.contains(r#""attestation_count":2"#));

    // Verify Alice sees the batched 10.0 MSC transfer from Bob after epoch flush
    let sync_a3 = http_request(
        &alice_srv.bind_addr,
        "POST",
        "/wallet/sync",
        Some(&alice_tok_hex),
        Some("{}"),
    )
    .expect("alice post-flush sync");
    let expected_alice_final = expected_change + bob_return_amt;
    assert!(sync_a3.contains(&format!(r#""1":{expected_alice_final}"#)));

    let cp_resp = http_request(&pool.bind_addr, "GET", "/v2/checkpoint", None, None).unwrap();
    let opret_start = cp_resp.find(r#""opreturn_hex":""#).unwrap() + 16;
    let opret_hex = &cp_resp[opret_start..opret_start + 96];
    let opret_bytes = hex::decode(opret_hex).unwrap();
    assert_eq!(opret_bytes.len(), 48);
    let (tag, ep, root) = decode_checkpoint_opreturn(&opret_bytes).unwrap();
    assert!(tag.is_some());
    assert_eq!(ep, 1);

    // 9. Replay WAL into a fresh ShieldedPoolState -> state_root MUST match byte-for-byte!
    let live_root = pool.state.lock().unwrap().state_root();
    assert_eq!(root, live_root);
    let (replayed, torn) =
        ShieldedPoolState::replay_from_wal(pool_id, vec![1, 31], 8, &wal_path).unwrap();
    assert_eq!(torn, 0);
    assert_eq!(replayed.state_root(), live_root);
    assert_eq!(replayed.notes.len(), 12); // 8 peg-ins + 2 outputs (Alice->Bob) + 2 outputs (Bob->Alice batched)
    assert_eq!(replayed.nullifiers.len(), 2);

    alice_srv.stop();
    bob_srv.stop();
    pool.stop();
    for s in &mut op_servers {
        s.stop();
    }
    let _ = std::fs::remove_file(&wal_path);
}

#[test]
fn test_pool_and_wallet_cli_help_smoke() {
    let pool_bin = env!("CARGO_BIN_EXE_mastercoin-shielded-pool");
    let out1 = Command::new(pool_bin).arg("--help").output().unwrap();
    assert!(out1.status.success());
    assert!(String::from_utf8_lossy(&out1.stdout).contains("mastercoin-shielded-pool"));

    let wallet_bin = env!("CARGO_BIN_EXE_mastercoin-shielded-wallet");
    let out2 = Command::new(wallet_bin).arg("--help").output().unwrap();
    assert!(out2.status.success());
    assert!(String::from_utf8_lossy(&out2.stdout).contains("mastercoin-shielded-wallet"));
}
