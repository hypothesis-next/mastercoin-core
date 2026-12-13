//! E2E tests for incremental private note sync (`GET /v2/notes?since=<N>`),
//! strict `--batch-only` pool mode (HTTP 403 on `POST /v2/transfer`), and
//! wallet dummy cover traffic (`POST /wallet/cover`).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::thread;

use mastercoin_shielded::pool_server::{EpochFlushPolicy, ShieldedPoolServer, ShieldedPoolState};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::wallet_daemon::{
    build_hybrid_pegin_note, http_request, ShieldedWallet, ShieldedWalletServer,
};
use mastercoin_wire::hex;

#[test]
fn test_incremental_private_sync_batch_only_and_cover_traffic() {
    let pool_id = sha256(b"inc-sync-batch-only-pool");
    let admin_tok = sha256(b"inc-sync-admin");
    let admin_hex = hex::encode(&admin_tok);
    let state = ShieldedPoolState::new(pool_id, vec![1, 31], 4, None).unwrap();
    let policy = EpochFlushPolicy {
        min_batch_size: 2,
        flush_interval_secs: 0,
        batch_only: true,
    };
    let mut pool =
        ShieldedPoolServer::start_with_policy("127.0.0.1:0", state, admin_tok, None, policy)
            .unwrap();

    // 1. /v2/status exposes batch_only: true
    let status = http_request(&pool.bind_addr, "GET", "/v2/status", None, None).unwrap();
    assert!(status.contains(r#""batch_only":true"#), "got: {status}");

    // 2. Malformed ?since= queries return HTTP 400 (including +, empty, trailing params)
    for bad_path in [
        "/v2/notes?",
        "/v2/notes?since=",
        "/v2/notes?since=abc",
        "/v2/notes?since=+1",
        "/v2/notes?since=-1",
        "/v2/notes?since=1&foo=bar",
    ] {
        let bad_q = http_request(&pool.bind_addr, "GET", bad_path, None, None);
        assert!(
            bad_q.is_err() && bad_q.unwrap_err().contains("400"),
            "malformed query {bad_path} must return 400"
        );
    }

    // 3. Seed 4 initial peg-ins (Alice gets 100.0 MSC + 100.0 MSC, Bob gets 1 willet + 100.0 MSC)
    let mut alice = ShieldedWallet::from_seed(&sha256(b"inc-alice"), pool.bind_addr.clone());
    let bob = ShieldedWallet::from_seed(&sha256(b"inc-bob"), pool.bind_addr.clone());
    let alice_addr = alice.address();
    let bob_addr = bob.address();
    let initial: u64 = 100 * 100_000_000;
    let seed_spec = [
        (&alice_addr, initial),
        (&bob_addr, 1u64), // 1-willet note to prove cover traffic still emits uniform 2 outputs!
        (&alice_addr, initial),
        (&bob_addr, initial),
    ];
    for (idx, (target, amt)) in seed_spec.iter().enumerate() {
        let (c, pk, env) =
            build_hybrid_pegin_note(target, 1, *amt, format!("init-{idx}").as_bytes()).unwrap();
        pool.state.lock().unwrap().peg_in(c, pk, env).unwrap();
    }

    // Verify GET /v2/notes?since=2 returns only indices 2 and 3 (not 0 or 1)
    let slice = http_request(&pool.bind_addr, "GET", "/v2/notes?since=2", None, None).unwrap();
    assert!(!slice.contains(r#""index":0"#));
    assert!(!slice.contains(r#""index":1"#));
    assert!(slice.contains(r#""index":2"#));
    assert!(slice.contains(r#""index":3"#));
    assert!(slice.contains(r#""total_notes":4"#));
    assert!(slice.contains(r#""next_since":4"#));

    // Verify beyond-end ?since=<usize::MAX> returns empty notes cleanly (no panic/overflow)
    let max_path = format!("/v2/notes?since={}", usize::MAX);
    let empty = http_request(&pool.bind_addr, "GET", &max_path, None, None).unwrap();
    assert!(empty.contains(r#""notes":[]"#));
    assert!(empty.contains(r#""total_notes":4"#));

    // 4. Alice syncs incrementally -> cursor advances to 4
    let new1 = alice.sync_from_pool().unwrap();
    assert_eq!(new1, 2);
    assert_eq!(alice.synced_note_count, 4);
    assert_eq!(alice.balances().get(&1).copied(), Some(2 * initial));

    // Second sync with no new notes returns 0 newly found and keeps cursor at 4
    let new2 = alice.sync_from_pool().unwrap();
    assert_eq!(new2, 0);
    assert_eq!(alice.synced_note_count, 4);

    // 5. Immediate (unbatched) send MUST be rejected with HTTP 403 in batch_only mode!
    let immediate_err = alice
        .send_private(&bob_addr, 1, 25 * 100_000_000, b"unbatched")
        .expect_err("unbatched send must be rejected in batch_only mode");
    assert!(
        immediate_err.contains("403") && immediate_err.contains("batch_only"),
        "expected 403 batch_only error, got: {immediate_err}"
    );

    // 6. Start Bob's wallet daemon; verify unauthenticated POST /wallet/cover returns 401
    let bob_tok = sha256(b"inc-bob-tok");
    let bob_tok_hex = hex::encode(&bob_tok);
    let mut bob_srv = ShieldedWalletServer::start("127.0.0.1:0", bob, bob_tok).unwrap();

    let unauth_cover = http_request(
        &bob_srv.bind_addr,
        "POST",
        "/wallet/cover",
        None,
        Some(r#"{"asset_id":1}"#),
    )
    .expect_err("unauthenticated /wallet/cover must fail");
    assert!(unauth_cover.contains("401"), "got: {unauth_cover}");

    // Cover on asset with 0 balance returns 400
    let zero_bal_cover = http_request(
        &bob_srv.bind_addr,
        "POST",
        "/wallet/cover",
        Some(&bob_tok_hex),
        Some(r#"{"asset_id":31}"#),
    )
    .expect_err("cover with 0 balance must fail");
    assert!(zero_bal_cover.contains("400"), "got: {zero_bal_cover}");

    // Sync Bob -> has 1 willet + 100.0 MSC
    let bob_initial_total = initial + 1;
    let bob_sync = http_request(
        &bob_srv.bind_addr,
        "POST",
        "/wallet/sync",
        Some(&bob_tok_hex),
        Some("{}"),
    )
    .unwrap();
    assert!(bob_sync.contains(&format!(r#""1":{bob_initial_total}"#)));

    // Alice queues 1 real transfer + Bob queues 1 cover transfer spending his 1-willet note
    let pay_amt: u64 = 25 * 100_000_000;
    alice
        .send_private_batched(&bob_addr, 1, pay_amt, b"real-batched-tx")
        .expect("alice batched send");

    let cover_resp = http_request(
        &bob_srv.bind_addr,
        "POST",
        "/wallet/cover",
        Some(&bob_tok_hex),
        Some(r#"{"asset_id":1}"#),
    )
    .expect("bob cover traffic");
    assert!(cover_resp.contains(r#""ok":true"#), "got: {cover_resp}");
    assert!(cover_resp.contains(r#""cover":true"#), "got: {cover_resp}");

    // 7. Flush epoch (pending == 2 >= min_batch_size 2) -> succeeds!
    //    BOTH txs (including Bob's 1-willet cover self-send!) emit 2 outputs -> total notes = 4 + 4 = 8!
    let flush = http_request(
        &pool.bind_addr,
        "POST",
        "/v2/epoch/flush",
        Some(&admin_hex),
        Some("{}"),
    )
    .expect("flush epoch with 1 real tx + 1 cover tx");
    assert!(flush.contains(r#""epoch":1"#), "got: {flush}");
    assert_eq!(
        pool.state.lock().unwrap().notes.len(),
        8,
        "cover traffic on 1-willet note MUST emit uniform 2 outputs (no output-count leak)"
    );

    // 8. Incremental resync on both Alice & Bob:
    alice.sync_from_pool().unwrap();
    assert_eq!(alice.synced_note_count, 8);
    assert_eq!(alice.balances().get(&1).copied(), Some(2 * initial - pay_amt));

    let bob_sync2 = http_request(
        &bob_srv.bind_addr,
        "POST",
        "/wallet/sync",
        Some(&bob_tok_hex),
        Some("{}"),
    )
    .unwrap();
    assert!(
        bob_sync2.contains(&format!(r#""1":{}"#, bob_initial_total + pay_amt)),
        "bob balance must be preserved after cover self-send, got: {bob_sync2}"
    );

    bob_srv.stop();
    pool.stop();
}

#[test]
fn test_incremental_sync_rejects_misaligned_legacy_indices_and_handles_rewind() {
    // Mock server that ignores ?since=1 and returns index 0 (simulating a legacy or malicious pool)
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_addr = listener.local_addr().unwrap().to_string();

    let w_tmp = ShieldedWallet::from_seed(&sha256(b"legacy-check-wallet"), mock_addr.clone());
    let (c, pk, env) = build_hybrid_pegin_note(&w_tmp.address(), 1, 1000, b"n0").unwrap();
    let note0_json = format!(
        r#"{{"index":0,"commitment":"{}","note_pk":"{}","envelope_hex":"{}"}}"#,
        hex::encode(&c),
        hex::encode(&pk),
        hex::encode(&env)
    );
    let resp_full_1 = format!(r#"{{"notes":[{note0_json}],"nullifiers":[],"total_notes":1,"next_since":1}}"#);
    let resp_misaligned = format!(r#"{{"notes":[{note0_json}],"nullifiers":[],"total_notes":2,"next_since":2}}"#);
    let resp_rewound = r#"{"notes":[],"nullifiers":[],"total_notes":0,"next_since":0}"#.to_string();

    let srv_thread = thread::spawn(move || {
        // 1st req: /v2/notes -> returns 1 valid note (index 0)
        // 2nd req: /v2/notes?since=1 -> lies and returns index 0 again (must be rejected!)
        // 3rd req: /v2/notes?since=1 -> reports total_notes: 0 (pool rewind!)
        // 4th req: /v2/notes -> returns empty clean pool after rewind
        let responses = [resp_full_1, resp_misaligned, resp_rewound.clone(), resp_rewound];
        for body in responses {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(http.as_bytes());
        }
    });

    let mut wallet = ShieldedWallet::from_seed(&sha256(b"legacy-check-wallet"), mock_addr);
    assert_eq!(wallet.sync_from_pool().unwrap(), 1);
    assert_eq!(wallet.synced_note_count, 1);
    assert_eq!(wallet.balances().get(&1).copied(), Some(1000));

    // 2nd sync receives index 0 when expecting index 1 -> MUST fail closed (no balance doubling!)
    let err = wallet
        .sync_from_pool()
        .expect_err("misaligned legacy note index must be rejected");
    assert!(
        err.contains("non-contiguous note index"),
        "unexpected error: {err}"
    );
    assert_eq!(wallet.synced_note_count, 1);
    assert_eq!(wallet.balances().get(&1).copied(), Some(1000));

    // 3rd sync observes pool rewind (total_notes == 0 < synced_note_count == 1) -> resets cleanly!
    assert_eq!(wallet.sync_from_pool().unwrap(), 0);
    assert_eq!(wallet.synced_note_count, 0);
    assert!(wallet.balances().is_empty());

    srv_thread.join().unwrap();
}

#[test]
fn test_pool_cli_batch_only_flag_validation() {
    let pool_bin = env!("CARGO_BIN_EXE_mastercoin-shielded-pool");
    let admin_tok = hex::encode(&sha256(b"cli-batch-only-admin"));

    let help = Command::new(pool_bin).arg("--help").output().unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("--batch-only"));

    // Duplicate --batch-only must be rejected
    let dup = Command::new(pool_bin)
        .args(["--admin-token-hex", &admin_tok, "--batch-only", "--batch-only"])
        .output()
        .unwrap();
    assert!(!dup.status.success());
}
