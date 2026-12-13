//! E2E tests for incremental private note sync (`GET /v2/notes?since=<N>`),
//! strict `--batch-only` pool mode (HTTP 403 on `POST /v2/transfer`), and
//! wallet dummy cover traffic (`POST /wallet/cover`).

use std::process::Command;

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

    // 2. Malformed ?since= query returns HTTP 400
    let bad_q = http_request(&pool.bind_addr, "GET", "/v2/notes?since=abc", None, None);
    assert!(
        bad_q.is_err() && bad_q.unwrap_err().contains("400"),
        "malformed ?since must return 400"
    );

    // 3. Seed 4 initial peg-ins (Alice gets 100.0 MSC, Bob gets 100.0 MSC + 2 decoys)
    let mut alice = ShieldedWallet::from_seed(&sha256(b"inc-alice"), pool.bind_addr.clone());
    let bob = ShieldedWallet::from_seed(&sha256(b"inc-bob"), pool.bind_addr.clone());
    let alice_addr = alice.address();
    let bob_addr = bob.address();
    let initial: u64 = 100 * 100_000_000;
    for (idx, target) in [&alice_addr, &bob_addr, &alice_addr, &bob_addr]
        .iter()
        .enumerate()
    {
        let (c, pk, env) =
            build_hybrid_pegin_note(target, 1, initial, format!("init-{idx}").as_bytes()).unwrap();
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

    // Verify beyond-end ?since=999 returns empty notes cleanly (no panic)
    let empty = http_request(&pool.bind_addr, "GET", "/v2/notes?since=999", None, None).unwrap();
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

    // 6. Start Bob's wallet daemon and have Alice queue 1 real transfer + Bob queue 1 cover self-send
    //    via POST /wallet/cover -> reaches min_batch_size (2)!
    let bob_tok = sha256(b"inc-bob-tok");
    let bob_tok_hex = hex::encode(&bob_tok);
    let mut bob_srv = ShieldedWalletServer::start("127.0.0.1:0", bob, bob_tok).unwrap();

    // Sync Bob before cover traffic
    let bob_sync = http_request(
        &bob_srv.bind_addr,
        "POST",
        "/wallet/sync",
        Some(&bob_tok_hex),
        Some("{}"),
    )
    .unwrap();
    assert!(bob_sync.contains(&format!(r#""1":{}"#, 2 * initial)));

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
    let flush = http_request(
        &pool.bind_addr,
        "POST",
        "/v2/epoch/flush",
        Some(&admin_hex),
        Some("{}"),
    )
    .expect("flush epoch with 1 real tx + 1 cover tx");
    assert!(flush.contains(r#""epoch":1"#), "got: {flush}");

    // 8. Incremental resync on both Alice & Bob:
    //    - Alice's cursor advances from 4 -> 8 (4 new notes: 2 outputs from real tx + 2 from cover)
    //    - Bob's net balance == 2*initial + pay_amt (cover self-send preserved 100% of his balance!)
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
        bob_sync2.contains(&format!(r#""1":{}"#, 2 * initial + pay_amt)),
        "bob balance must be preserved after cover self-send, got: {bob_sync2}"
    );

    bob_srv.stop();
    pool.stop();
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
