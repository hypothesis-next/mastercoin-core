//! Functional, safety, CLI, and `#[ignore]` response-time distribution tests for
//! network response-timing equalization across `ShieldedPoolServer`, `OperatorSignerServer`,
//! `ShieldedWalletServer`, and `L1BridgeWatcher`.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use mastercoin_shielded::l1_bridge::{L1BridgeWatcher, OmniRpcClient};
use mastercoin_shielded::operator::{OperatorSigner, OperatorSignerServer};
use mastercoin_shielded::pool_server::{EpochFlushPolicy, ShieldedPoolServer, ShieldedPoolState};
use mastercoin_shielded::secp256k1::{pedersen_commit_asset, random_scalar_from_urandom, Scalar};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::shielded_m2::{
    prove_transfer_m2, BlindedOutputSpecM2, DecoyInputWitnessM2,
};
use mastercoin_shielded::subaddress::{encrypt_subaddress_note_envelope, SubaddressIndex};
use mastercoin_shielded::timing::{
    BridgeTimingPolicy, OperatorTimingPolicy, PoolTimingPolicy, WalletTimingPolicy,
};
use mastercoin_shielded::wallet_daemon::{
    build_hybrid_pegin_note, encrypt_hybrid_note_envelope, http_request, ShieldedWallet,
    ShieldedWalletServer,
};
use mastercoin_wire::hex;

#[test]
fn test_pool_timing_config_status_cli_and_safety_preserved() {
    let pool_id = sha256(b"timing-cfg-pool");
    let admin_tok = sha256(b"timing-cfg-admin");
    let admin_hex = hex::encode(&admin_tok);
    let bad_hex = hex::encode(&sha256(b"wrong-admin"));
    let state = ShieldedPoolState::new(pool_id, vec![1, 31], 4, None).unwrap();

    let policy = EpochFlushPolicy {
        min_batch_size: 2,
        flush_interval_secs: 0,
        batch_only: true,
    };
    let timing = PoolTimingPolicy {
        transfer_pad_ms: 40,
        admin_pad_ms: 25,
        tick_ms: 25,
    };
    let mut pool = ShieldedPoolServer::start_with_policies(
        "127.0.0.1:0",
        state,
        admin_tok,
        None,
        policy,
        timing,
    )
    .unwrap();

    // /v2/status exposes timing policy and remains unpadded (public metadata)
    let t_st = Instant::now();
    let status = http_request(&pool.bind_addr, "GET", "/v2/status", None, None).unwrap();
    assert!(status.contains(r#""batch_only":true"#), "got: {status}");
    assert!(status.contains(r#""response_pad_ms":40"#), "got: {status}");
    assert!(status.contains(r#""admin_pad_ms":25"#), "got: {status}");
    assert!(status.contains(r#""response_tick_ms":25"#), "got: {status}");
    assert!(
        t_st.elapsed() < Duration::from_millis(200),
        "public /v2/status should stay fast"
    );

    // Existing batch_only 403 safety behavior is preserved and padded >= transfer_pad_ms
    let t_403 = Instant::now();
    let err_403 = http_request(
        &pool.bind_addr,
        "POST",
        "/v2/transfer",
        None,
        Some(r#"{"tx_hex":"00"}"#),
    )
    .expect_err("batch_only must still reject /v2/transfer with 403");
    assert!(err_403.contains("403"), "got: {err_403}");
    assert!(t_403.elapsed() >= Duration::from_millis(38));

    // Auth failure (401) and bad-body (400) on /v2/pegin both hold >= admin_pad_ms
    let t_401 = Instant::now();
    let err_401 = http_request(&pool.bind_addr, "POST", "/v2/pegin", Some(&bad_hex), Some("{}"))
        .expect_err("bad bearer token must return 401");
    assert!(err_401.contains("401"), "got: {err_401}");
    assert!(t_401.elapsed() >= Duration::from_millis(23));

    // Existing min_batch_size 409 safety behavior is preserved and padded >= admin_pad_ms
    let t_409 = Instant::now();
    let err_409 = http_request(
        &pool.bind_addr,
        "POST",
        "/v2/epoch/flush",
        Some(&admin_hex),
        Some("{}"),
    )
    .expect_err("flush below min_batch_size must return 409");
    assert!(err_409.contains("409"), "got: {err_409}");
    assert!(t_409.elapsed() >= Duration::from_millis(23));

    pool.stop();

    // CLI flag validation on mastercoin-shielded-pool
    let pool_bin = env!("CARGO_BIN_EXE_mastercoin-shielded-pool");
    let help = Command::new(pool_bin).arg("--help").output().unwrap();
    assert!(help.status.success());
    let help_str = String::from_utf8_lossy(&help.stdout);
    assert!(help_str.contains("--response-pad-ms"));
    assert!(help_str.contains("--admin-pad-ms"));
    assert!(help_str.contains("--response-tick-ms"));

    for bad_args in [
        vec!["--admin-token-hex", &admin_hex, "--response-pad-ms", "abc"],
        vec!["--admin-token-hex", &admin_hex, "--admin-pad-ms", "-1"],
        vec!["--admin-token-hex", &admin_hex, "--response-tick-ms", "nope"],
        vec![
            "--admin-token-hex",
            &admin_hex,
            "--response-pad-ms",
            "10",
            "--response-pad-ms",
            "20",
        ],
    ] {
        let out = Command::new(pool_bin).args(&bad_args).output().unwrap();
        assert!(!out.status.success(), "expected failure for {bad_args:?}");
    }
}

#[test]
fn test_operator_wallet_and_bridge_timing_cli_and_safety_preserved() {
    // 1. OperatorSignerServer: /health stays unpadded, /sign/checkpoint pads both 401 and 200
    let sk = Scalar::from_be_bytes_mod_n(&sha256(b"op-timing-sk"));
    let tok = sha256(b"op-timing-tok");
    let tok_hex = hex::encode(&tok);
    let bad_hex = hex::encode(&sha256(b"op-timing-wrong"));
    let signer = OperatorSigner::new("op-timing", sk, tok).unwrap();
    let mut op_srv = OperatorSignerServer::start_with_timing(
        "127.0.0.1:0",
        signer,
        OperatorTimingPolicy {
            sign_pad_ms: 35,
            tick_ms: 0,
        },
    )
    .unwrap();

    let health = http_request(&op_srv.bind_addr, "GET", "/health", None, None).unwrap();
    assert!(health.contains(r#""ok":true"#));

    let body = format!(
        r#"{{"pool_id":"{}","epoch":1,"state_root":"{}"}}"#,
        hex::encode(&sha256(b"p")),
        hex::encode(&sha256(b"r"))
    );
    let t_401 = Instant::now();
    let err = http_request(
        &op_srv.bind_addr,
        "POST",
        "/sign/checkpoint",
        Some(&bad_hex),
        Some(&body),
    )
    .expect_err("bad auth must return 401");
    assert!(err.contains("401"));
    assert!(t_401.elapsed() >= Duration::from_millis(33));

    let t_200 = Instant::now();
    let ok = http_request(
        &op_srv.bind_addr,
        "POST",
        "/sign/checkpoint",
        Some(&tok_hex),
        Some(&body),
    )
    .unwrap();
    assert!(ok.contains(r#""signature""#));
    assert!(t_200.elapsed() >= Duration::from_millis(33));
    op_srv.stop();

    // 2. ShieldedWalletServer: OPTIONS stays unpadded; 401 and 200 on /wallet/balance both pad
    let w_tok = sha256(b"w-timing-tok");
    let w_tok_hex = hex::encode(&w_tok);
    let w = ShieldedWallet::from_seed(&sha256(b"w-timing-seed"), "127.0.0.1:18700");
    let mut w_srv = ShieldedWalletServer::start_with_timing(
        "127.0.0.1:0",
        w,
        w_tok,
        WalletTimingPolicy {
            fast_pad_ms: 30,
            sync_pad_ms: 40,
            sync_per_note_ms: 5,
            sync_max_extra_ms: 500,
            kdf_pad_ms: 50,
            send_pad_ms: 60,
            tick_ms: 0,
        },
    )
    .unwrap();

    // Raw OPTIONS CORS preflight must succeed without auth
    let mut raw_stream = TcpStream::connect(&w_srv.bind_addr).unwrap();
    raw_stream
        .write_all(b"OPTIONS /wallet/balance HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut opt_resp = String::new();
    raw_stream.read_to_string(&mut opt_resp).unwrap();
    assert!(opt_resp.contains("204 No Content"), "got: {opt_resp}");

    // 401 on /wallet/send takes >= send_pad_ms (same tier as authenticated /wallet/send!)
    let t_send_401 = Instant::now();
    let err_send_401 = http_request(
        &w_srv.bind_addr,
        "POST",
        "/wallet/send",
        Some(&bad_hex),
        Some("{}"),
    )
    .expect_err("unauth /wallet/send must fail with 401");
    assert!(err_send_401.contains("401"));
    assert!(t_send_401.elapsed() >= Duration::from_millis(55));

    // 200 on /wallet/balance takes >= fast_pad_ms
    let t_bal = Instant::now();
    let bal = http_request(&w_srv.bind_addr, "GET", "/wallet/balance", Some(&w_tok_hex), None)
        .unwrap();
    assert!(bal.contains(r#""balances""#));
    assert!(t_bal.elapsed() >= Duration::from_millis(28));
    w_srv.stop();

    // 3. L1BridgeWatcher::with_timing_policy equalizes scan duration on a mock L1 RPC server
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_rpc = listener.local_addr().unwrap().to_string();
    let rpc_thread = thread::spawn(move || {
        // Respond to getblockcount -> 0, getblockhash(0) -> 00..00, omni_listblocktransactions(0) -> []
        let replies = [
            r#"{"result":0,"error":null,"id":"mc-bridge"}"#,
            r#"{"result":"0000000000000000000000000000000000000000000000000000000000000000","error":null,"id":"mc-bridge"}"#,
            r#"{"result":[],"error":null,"id":"mc-bridge"}"#,
        ];
        for body in replies {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(http.as_bytes());
        }
    });
    let mut watcher = L1BridgeWatcher::new(
        OmniRpcClient::new(mock_rpc),
        "127.0.0.1:18700",
        &tok_hex,
        "tb1qpegaddr",
        &[1],
        1,
    )
    .with_timing_policy(BridgeTimingPolicy {
        scan_pad_ms: 40,
        pegout_pace_ms: 0,
        tick_ms: 0,
    });
    let t_scan = Instant::now();
    let (minted, reorged) = watcher.scan_and_mint_pegins(0).unwrap();
    assert_eq!(minted, 0);
    assert!(!reorged);
    assert!(t_scan.elapsed() >= Duration::from_millis(38));
    rpc_thread.join().unwrap();

    // 4. CLI --help and invalid-arg checks for operator, wallet, and bridge binaries
    let op_bin = env!("CARGO_BIN_EXE_mastercoin-shielded-operator");
    let op_help = Command::new(op_bin).arg("--help").output().unwrap();
    assert!(String::from_utf8_lossy(&op_help.stdout).contains("--response-pad-ms"));
    let op_bad = Command::new(op_bin)
        .args([
            "--operator-id",
            "op1",
            "--token-hex",
            &tok_hex,
            "--response-pad-ms",
            "xyz",
        ])
        .output()
        .unwrap();
    assert!(!op_bad.status.success());

    let w_bin = env!("CARGO_BIN_EXE_mastercoin-shielded-wallet");
    let w_help = Command::new(w_bin).arg("--help").output().unwrap();
    let w_help_s = String::from_utf8_lossy(&w_help.stdout);
    assert!(w_help_s.contains("--response-pad-ms"));
    assert!(w_help_s.contains("--sync-pad-ms"));
    assert!(w_help_s.contains("--send-pad-ms"));
    let w_bad = Command::new(w_bin)
        .args(["--token-hex", &tok_hex, "--send-pad-ms", "nope"])
        .output()
        .unwrap();
    assert!(!w_bad.status.success());

    let b_bin = env!("CARGO_BIN_EXE_mastercoin-shielded-bridge");
    let b_help = Command::new(b_bin).arg("--help").output().unwrap();
    let b_help_s = String::from_utf8_lossy(&b_help.stdout);
    assert!(b_help_s.contains("--scan-pad-ms"));
    assert!(b_help_s.contains("--pegout-pace-ms"));
    assert!(b_help_s.contains("--tick-ms"));
}

#[test]
fn test_concurrent_requests_have_no_head_of_line_blocking_across_daemons() {
    // 1. Pool: a 250ms padded POST /v2/transfer must NOT stall concurrent GET /v2/status
    //    or POST /v2/pegin (20ms slot) in the accept loop.
    let pool_id = sha256(b"hol-pool");
    let admin_tok = sha256(b"hol-admin");
    let bad_hex = hex::encode(&sha256(b"hol-wrong"));
    let st = ShieldedPoolState::new(pool_id, vec![1], 4, None).unwrap();
    let mut pool = ShieldedPoolServer::start_with_policies(
        "127.0.0.1:0",
        st,
        admin_tok,
        None,
        EpochFlushPolicy::default(),
        PoolTimingPolicy {
            transfer_pad_ms: 250,
            admin_pad_ms: 20,
            tick_ms: 0,
        },
    )
    .unwrap();

    let pool_addr = pool.bind_addr.clone();
    let slow_pool = thread::spawn(move || {
        let t0 = Instant::now();
        let _ = http_request(&pool_addr, "POST", "/v2/transfer", None, Some(r#"{"tx_hex":"00"}"#));
        t0.elapsed()
    });
    thread::sleep(Duration::from_millis(25));
    let t_status = Instant::now();
    let status_res = http_request(&pool.bind_addr, "GET", "/v2/status", None, None);
    let status_elapsed = t_status.elapsed();
    assert!(status_res.is_ok());
    assert!(
        status_elapsed < Duration::from_millis(120),
        "GET /v2/status suffered HOL blocking behind slow POST /v2/transfer: {status_elapsed:?}"
    );
    let t_pegin = Instant::now();
    let _ = http_request(&pool.bind_addr, "POST", "/v2/pegin", Some(&bad_hex), Some("{}"));
    let pegin_elapsed = t_pegin.elapsed();
    assert!(pegin_elapsed >= Duration::from_millis(18));
    assert!(
        pegin_elapsed < Duration::from_millis(120),
        "POST /v2/pegin suffered HOL blocking behind slow POST /v2/transfer: {pegin_elapsed:?}"
    );
    let slow_pool_elapsed = slow_pool.join().unwrap();
    assert!(slow_pool_elapsed >= Duration::from_millis(245));
    pool.stop();

    // 2. Operator: a 220ms padded POST /sign/checkpoint must NOT stall concurrent GET /health.
    let sk = Scalar::from_be_bytes_mod_n(&sha256(b"hol-op-sk"));
    let op_tok = sha256(b"hol-op-tok");
    let signer = OperatorSigner::new("hol-op", sk, op_tok).unwrap();
    let mut op = OperatorSignerServer::start_with_timing(
        "127.0.0.1:0",
        signer,
        OperatorTimingPolicy {
            sign_pad_ms: 220,
            tick_ms: 0,
        },
    )
    .unwrap();
    let op_addr = op.bind_addr.clone();
    let slow_op = thread::spawn(move || {
        let t0 = Instant::now();
        let _ = http_request(&op_addr, "POST", "/sign/checkpoint", Some(&bad_hex), Some("{}"));
        t0.elapsed()
    });
    thread::sleep(Duration::from_millis(25));
    let t_health = Instant::now();
    let health = http_request(&op.bind_addr, "GET", "/health", None, None).unwrap();
    let health_elapsed = t_health.elapsed();
    assert!(health.contains(r#""ok":true"#));
    assert!(
        health_elapsed < Duration::from_millis(120),
        "GET /health suffered HOL blocking behind slow POST /sign/checkpoint: {health_elapsed:?}"
    );
    assert!(slow_op.join().unwrap() >= Duration::from_millis(215));
    op.stop();

    // 3. Wallet: a 250ms padded POST /wallet/send must NOT stall concurrent GET /wallet/balance (20ms).
    let w_tok = sha256(b"hol-w-tok");
    let w_tok_hex = hex::encode(&w_tok);
    let w = ShieldedWallet::from_seed(&sha256(b"hol-w-seed"), "127.0.0.1:18700");
    let mut w_srv = ShieldedWalletServer::start_with_timing(
        "127.0.0.1:0",
        w,
        w_tok,
        WalletTimingPolicy {
            fast_pad_ms: 20,
            sync_pad_ms: 40,
            sync_per_note_ms: 0,
            sync_max_extra_ms: 0,
            kdf_pad_ms: 60,
            send_pad_ms: 250,
            tick_ms: 0,
        },
    )
    .unwrap();
    let w_addr = w_srv.bind_addr.clone();
    let w_tok_c = w_tok_hex.clone();
    let slow_w = thread::spawn(move || {
        let t0 = Instant::now();
        let _ = http_request(&w_addr, "POST", "/wallet/send", Some(&w_tok_c), Some("{}"));
        t0.elapsed()
    });
    thread::sleep(Duration::from_millis(25));
    let t_bal = Instant::now();
    let bal = http_request(&w_srv.bind_addr, "GET", "/wallet/balance", Some(&w_tok_hex), None).unwrap();
    let bal_elapsed = t_bal.elapsed();
    assert!(bal.contains(r#""balances""#));
    assert!(bal_elapsed >= Duration::from_millis(18));
    assert!(
        bal_elapsed < Duration::from_millis(120),
        "GET /wallet/balance suffered HOL blocking behind slow POST /wallet/send: {bal_elapsed:?}"
    );
    assert!(slow_w.join().unwrap() >= Duration::from_millis(245));
    w_srv.stop();
}

#[test]
fn test_slowloris_60_burst_padded_503_shutdown_join_and_poison_fail_closed() {
    let pool_id = sha256(b"hardening-pool");
    let admin_tok = sha256(b"hardening-admin");
    let bad_hex = hex::encode(&sha256(b"hardening-bad"));
    let st = ShieldedPoolState::new(pool_id, vec![1], 4, None).unwrap();
    let mut pool = ShieldedPoolServer::start_with_policies(
        "127.0.0.1:0",
        st,
        admin_tok,
        None,
        EpochFlushPolicy::default(),
        PoolTimingPolicy {
            transfer_pad_ms: 80,
            admin_pad_ms: 35,
            tick_ms: 0,
        },
    )
    .unwrap();

    // 1. Slowloris defense (#6): open 36 silent TCP sockets that send 0 bytes.
    //    /v2/status must respond immediately (< 150ms, zero resets), and the silent
    //    sockets must time out cleanly with HTTP 408 within ~600ms.
    let mut silent_sockets = Vec::with_capacity(36);
    for _ in 0..36 {
        let s = TcpStream::connect(&pool.bind_addr).unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        silent_sockets.push(s);
    }
    let t_status = Instant::now();
    let status = http_request(&pool.bind_addr, "GET", "/v2/status", None, None)
        .expect("GET /v2/status must not reset or block under 36 silent Slowloris sockets");
    assert!(status.contains(r#""pool_id""#));
    assert!(
        t_status.elapsed() < Duration::from_millis(180),
        "GET /v2/status stalled under Slowloris: {:?}",
        t_status.elapsed()
    );
    let mut resp_408 = String::new();
    silent_sockets[0].read_to_string(&mut resp_408).unwrap();
    assert!(
        resp_408.contains("408 Request Timeout"),
        "silent Slowloris socket must receive 408 Request Timeout, got: {resp_408}"
    );
    drop(silent_sockets);

    // 1b. RFC 9112 §6.1-6.3 anti-smuggling framing: Transfer-Encoding and duplicate Content-Length
    //     are rejected with HTTP 400 Bad Request before reaching route handlers.
    for smuggled in [
        format!(
            "POST /v2/transfer HTTP/1.1\r\nHost: {}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            pool.bind_addr
        ),
        format!(
            "POST /v2/transfer HTTP/1.1\r\nHost: {}\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{{}}",
            pool.bind_addr
        ),
    ] {
        let mut s = TcpStream::connect(&pool.bind_addr).unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        s.write_all(smuggled.as_bytes()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 400 "),
            "smuggled HTTP/1.1 framing must fail closed with 400, got: {resp}"
        );
    }

    // 2. 60-request burst (#7): zero TCP connection resets; overflow 503s are read-and-drained,
    //    padded >= admin_pad_ms (35ms), and carry `Retry-After: 1`.
    let burst_handles: Vec<_> = (0..60)
        .map(|_| {
            let addr = pool.bind_addr.clone();
            let bad = bad_hex.clone();
            thread::spawn(move || {
                let t0 = Instant::now();
                let mut stream = TcpStream::connect(&addr).unwrap();
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let req = format!(
                    "POST /v2/pegin HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {bad}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                );
                stream.write_all(req.as_bytes()).unwrap();
                let mut raw = String::new();
                stream
                    .read_to_string(&mut raw)
                    .expect("60-request burst must never produce TCP ECONNRESET");
                (raw, t0.elapsed())
            })
        })
        .collect();

    let mut count_401 = 0usize;
    let mut count_503 = 0usize;
    for h in burst_handles {
        let (raw, elapsed) = h.join().unwrap();
        assert!(
            elapsed >= Duration::from_millis(32),
            "response returned unpadded ({elapsed:?}): {raw}"
        );
        if raw.starts_with("HTTP/1.1 401 ") {
            count_401 += 1;
        } else if raw.starts_with("HTTP/1.1 503 ") {
            assert!(
                raw.contains("Retry-After: 1\r\n"),
                "503 response missing Retry-After header: {raw}"
            );
            count_503 += 1;
        } else {
            panic!("unexpected HTTP response in 60-request burst: {raw}");
        }
    }
    assert!(count_401 >= 1, "expected at least 1 processed request");
    assert!(
        count_503 >= 1,
        "expected per-peer/global cap to shed overflow cleanly with 503"
    );
    assert_eq!(count_401 + count_503, 60);

    // 3. Poisoned state lock fails closed with 500 (#9) instead of serving half-mutated state.
    let state_clone = pool.state.clone();
    let _ = thread::spawn(move || {
        let _guard = state_clone.lock().unwrap();
        panic!("simulated worker panic while holding pool state lock");
    })
    .join();
    let err_status = http_request(&pool.bind_addr, "GET", "/v2/status", None, None)
        .expect_err("poisoned pool state must fail closed with HTTP 500");
    assert!(err_status.contains("500"), "got: {err_status}");
    let t_p500 = Instant::now();
    let err_pegin = http_request(&pool.bind_addr, "POST", "/v2/pegin", Some(&bad_hex), Some("{}"))
        .expect_err("poisoned pool pegin must fail closed");
    assert!(t_p500.elapsed() >= Duration::from_millis(32));
    assert!(err_pegin.contains("401") || err_pegin.contains("500"));
    pool.stop();

    // 4. Shutdown cancellation & full worker join (#8) + wallet poison fail-closed (#9):
    //    Launch a 1,500ms padded /wallet/send, call stop() after 40ms, and verify stop()
    //    cancels the padding sleep and joins all workers within < 600ms (plus poisoned 500).
    let w_tok = sha256(b"hardening-w-tok");
    let w_tok_hex = hex::encode(&w_tok);
    let w = ShieldedWallet::from_seed(&sha256(b"hardening-w-seed"), "127.0.0.1:18700");
    let mut w_srv = ShieldedWalletServer::start_with_timing(
        "127.0.0.1:0",
        w,
        w_tok,
        WalletTimingPolicy {
            fast_pad_ms: 20,
            sync_pad_ms: 40,
            sync_per_note_ms: 5,
            sync_max_extra_ms: 500,
            kdf_pad_ms: 50,
            send_pad_ms: 1_500,
            tick_ms: 0,
        },
    )
    .unwrap();

    // Poison wallet lock first and verify fail-closed 500 on authenticated /wallet/balance
    let w_lock = w_srv.wallet.clone();
    let _ = thread::spawn(move || {
        let _g = w_lock.lock().unwrap();
        panic!("simulated wallet panic while holding mutex");
    })
    .join();
    let w_err = http_request(&w_srv.bind_addr, "GET", "/wallet/balance", Some(&w_tok_hex), None)
        .expect_err("poisoned wallet lock must fail closed with 500");
    assert!(w_err.contains("500"), "got: {w_err}");

    // Launch a 1,500ms padded request and verify stop() wakes & joins it promptly
    let w_addr = w_srv.bind_addr.clone();
    let w_tok_c = w_tok_hex.clone();
    let inflight = thread::spawn(move || {
        let _ = http_request(&w_addr, "POST", "/wallet/send", Some(&w_tok_c), Some("{}"));
    });
    thread::sleep(Duration::from_millis(40));
    let t_stop = Instant::now();
    w_srv.stop();
    let stop_elapsed = t_stop.elapsed();
    inflight.join().unwrap();
    assert!(
        stop_elapsed < Duration::from_millis(600),
        "stop() must cancel artificial padding sleep and join promptly, took {stop_elapsed:?}"
    );

    // 5. Off-lock M2 proof verification (Topic #3 / u/keenlyyawningdentist):
    //    While a valid heavy M2 proof is actively verifying inside POST /v2/transfer,
    //    concurrent unpadded GET /v2/status must not wait behind Mutex<ShieldedPoolState>.
    let (mut m2_pool, valid_txs, _) = prebuild_pool_and_txs(
        PoolTimingPolicy {
            transfer_pad_ms: 150,
            admin_pad_ms: 20,
            tick_ms: 0,
        },
        1,
    );
    let m2_addr = m2_pool.bind_addr.clone();
    let valid_body = format!(r#"{{"tx_hex":"{}"}}"#, valid_txs[0]);
    let m2_submit = thread::spawn(move || {
        http_request(&m2_addr, "POST", "/v2/transfer", None, Some(&valid_body))
    });
    // Probe /v2/status 5ms into active M2 proof verification
    thread::sleep(Duration::from_millis(5));
    let t_probe = Instant::now();
    let probe_res = http_request(&m2_pool.bind_addr, "GET", "/v2/status", None, None).unwrap();
    let probe_elapsed = t_probe.elapsed();
    assert!(probe_res.contains(r#""pool_id""#));
    assert!(
        probe_elapsed < Duration::from_millis(25),
        "GET /v2/status contended on pool state mutex during active M2 proof verify: {probe_elapsed:?}"
    );
    let submit_ok = m2_submit.join().unwrap().expect("valid M2 transfer must succeed");
    assert!(submit_ok.contains(r#""ok":true"#), "got: {submit_ok}");
    m2_pool.stop();
}

// ---------------------------------------------------------------------------
// #[ignore] Before-vs-After Response-Time Distribution Benchmark (Welch's t)
// ---------------------------------------------------------------------------

struct DistStats {
    mean_us: f64,
    p50_us: f64,
    p99_us: f64,
    var_us2: f64,
}

fn compute_stats(samples: &[f64]) -> DistStats {
    let mut s = samples.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = s.len() as f64;
    let mean_us = s.iter().sum::<f64>() / n;
    let var_us2 = s.iter().map(|x| (x - mean_us).powi(2)).sum::<f64>() / (n - 1.0).max(1.0);
    let p50_us = s[(s.len() * 50) / 100];
    let p99_us = s[((s.len() * 99) / 100).min(s.len() - 1)];
    DistStats {
        mean_us,
        p50_us,
        p99_us,
        var_us2,
    }
}

fn welch_t_raw(a: &[f64], b: &[f64]) -> f64 {
    let sa = compute_stats(a);
    let sb = compute_stats(b);
    let denom = (sa.var_us2 / a.len() as f64 + sb.var_us2 / b.len() as f64).sqrt();
    if denom == 0.0 {
        0.0
    } else {
        (sa.mean_us - sb.mean_us).abs() / denom
    }
}

/// Combined 95th-percentile cropped Welch's |t| (standard dudect tail crop to suppress
/// occasional OS/VM preemption spikes while preserving genuine distribution shifts).
fn welch_t_p95(a: &[f64], b: &[f64]) -> f64 {
    let mut combined = Vec::with_capacity(a.len() + b.len());
    combined.extend_from_slice(a);
    combined.extend_from_slice(b);
    combined.sort_by(|x, y| x.partial_cmp(y).unwrap());
    let cutoff = combined[((combined.len() * 95) / 100).min(combined.len() - 1)];
    let ca: Vec<f64> = a.iter().copied().filter(|&x| x <= cutoff).collect();
    let cb: Vec<f64> = b.iter().copied().filter(|&x| x <= cutoff).collect();
    if ca.len() < 3 || cb.len() < 3 {
        return welch_t_raw(a, b);
    }
    welch_t_raw(&ca, &cb)
}

fn report_comparison(
    label: &str,
    a_name: &str,
    b_name: &str,
    before_a: &[f64],
    before_b: &[f64],
    after_a: &[f64],
    after_b: &[f64],
) -> (f64, f64) {
    let ba = compute_stats(before_a);
    let bb = compute_stats(before_b);
    let bt_raw = welch_t_raw(before_a, before_b);
    let bt_p95 = welch_t_p95(before_a, before_b);

    let aa = compute_stats(after_a);
    let ab = compute_stats(after_b);
    let at_raw = welch_t_raw(after_a, after_b);
    let at_p95 = welch_t_p95(after_a, after_b);

    let added_a_ms = (aa.mean_us - ba.mean_us) / 1_000.0;
    let added_b_ms = (ab.mean_us - bb.mean_us) / 1_000.0;

    println!("\n[{label}]");
    println!(
        "  BEFORE (unpadded) | {a_name:<12}: mean={:8.1}us p50={:8.1}us p99={:8.1}us | {b_name:<12}: mean={:8.1}us p50={:8.1}us p99={:8.1}us | |t|_raw={:6.2} |t|_p95={:6.2}",
        ba.mean_us, ba.p50_us, ba.p99_us, bb.mean_us, bb.p50_us, bb.p99_us, bt_raw, bt_p95
    );
    println!(
        "  AFTER  (padded)   | {a_name:<12}: mean={:8.1}us p50={:8.1}us p99={:8.1}us | {b_name:<12}: mean={:8.1}us p50={:8.1}us p99={:8.1}us | |t|_raw={:6.2} |t|_p95={:6.2}",
        aa.mean_us, aa.p50_us, aa.p99_us, ab.mean_us, ab.p50_us, ab.p99_us, at_raw, at_p95
    );
    println!(
        "  ADDED LATENCY     | {a_name}: {added_a_ms:+7.2} ms | {b_name}: {added_b_ms:+7.2} ms"
    );
    (bt_p95, at_p95)
}

fn measure_operator_sign(timing: OperatorTimingPolicy, n: usize) -> (Vec<f64>, Vec<f64>) {
    let sk = Scalar::from_be_bytes_mod_n(&sha256(b"bench-op-sk"));
    let tok = sha256(b"bench-op-tok");
    let tok_hex = hex::encode(&tok);
    let bad_hex = hex::encode(&sha256(b"bench-op-bad"));
    let signer = OperatorSigner::new("op-bench", sk, tok).unwrap();
    let mut srv = OperatorSignerServer::start_with_timing("127.0.0.1:0", signer, timing).unwrap();
    let body = format!(
        r#"{{"pool_id":"{}","epoch":1,"state_root":"{}"}}"#,
        hex::encode(&sha256(b"bp")),
        hex::encode(&sha256(b"br"))
    );
    // Warmup
    for _ in 0..3 {
        let _ = http_request(&srv.bind_addr, "POST", "/sign/checkpoint", Some(&tok_hex), Some(&body));
        let _ = http_request(&srv.bind_addr, "POST", "/sign/checkpoint", Some(&bad_hex), Some(&body));
    }
    let mut ok = Vec::with_capacity(n);
    let mut err = Vec::with_capacity(n);
    for _ in 0..n {
        let t0 = Instant::now();
        assert!(http_request(&srv.bind_addr, "POST", "/sign/checkpoint", Some(&tok_hex), Some(&body)).is_ok());
        ok.push(t0.elapsed().as_secs_f64() * 1e6);

        let t1 = Instant::now();
        assert!(http_request(&srv.bind_addr, "POST", "/sign/checkpoint", Some(&bad_hex), Some(&body)).is_err());
        err.push(t1.elapsed().as_secs_f64() * 1e6);
    }
    srv.stop();
    (ok, err)
}

fn measure_pool_pegin_wal(timing: PoolTimingPolicy, n: usize) -> (Vec<f64>, Vec<f64>) {
    let pool_id = sha256(b"bench-pegin-pool");
    let admin_tok = sha256(b"bench-pegin-admin");
    let admin_hex = hex::encode(&admin_tok);
    let bad_hex = hex::encode(&sha256(b"bench-pegin-bad"));
    let wal_path = std::env::temp_dir().join(format!(
        "mc-timing-pegin-wal-{}-{}.wal",
        std::process::id(),
        timing.admin_pad_ms
    ));
    let _ = std::fs::remove_file(&wal_path);
    let st = ShieldedPoolState::new(pool_id, vec![1], 4, Some(wal_path.clone())).unwrap();
    let mut pool = ShieldedPoolServer::start_with_policies(
        "127.0.0.1:0",
        st,
        admin_tok,
        None,
        EpochFlushPolicy::default(),
        timing,
    )
    .unwrap();
    let w = ShieldedWallet::from_seed(&sha256(b"bench-pegin-w"), pool.bind_addr.clone());
    let (c, pk, env) = build_hybrid_pegin_note(&w.address(), 1, 1000, b"wal").unwrap();
    let body = format!(
        r#"{{"commitment":"{}","note_pk":"{}","envelope_hex":"{}"}}"#,
        hex::encode(&c),
        hex::encode(&pk),
        hex::encode(&env)
    );
    let mut ok = Vec::with_capacity(n);
    let mut err = Vec::with_capacity(n);
    for _ in 0..n {
        let t0 = Instant::now();
        assert!(http_request(&pool.bind_addr, "POST", "/v2/pegin", Some(&admin_hex), Some(&body)).is_ok());
        ok.push(t0.elapsed().as_secs_f64() * 1e6);

        let t1 = Instant::now();
        assert!(http_request(&pool.bind_addr, "POST", "/v2/pegin", Some(&bad_hex), Some(&body)).is_err());
        err.push(t1.elapsed().as_secs_f64() * 1e6);
    }
    pool.stop();
    let _ = std::fs::remove_file(&wal_path);
    (ok, err)
}

fn prebuild_pool_and_txs(
    timing: PoolTimingPolicy,
    n_valid: usize,
) -> (ShieldedPoolServer, Vec<String>, Vec<String>) {
    let pool_id = sha256(b"bench-m2-pool");
    let admin_tok = sha256(b"bench-m2-admin");
    let st = ShieldedPoolState::new(pool_id, vec![1], 4, None).unwrap();
    let pool = ShieldedPoolServer::start_with_policies(
        "127.0.0.1:0",
        st,
        admin_tok,
        None,
        EpochFlushPolicy::default(),
        timing,
    )
    .unwrap();

    let mut alice = ShieldedWallet::from_seed(&sha256(b"bench-m2-alice"), pool.bind_addr.clone());
    let bob = ShieldedWallet::from_seed(&sha256(b"bench-m2-bob"), pool.bind_addr.clone());
    let alice_addr = alice.address();
    let bob_addr = bob.address();

    let total_notes = n_valid * 2 + 4;
    for i in 0..total_notes {
        let (c, pk, env) =
            build_hybrid_pegin_note(&alice_addr, 1, 10_000, &(i as u32).to_be_bytes()).unwrap();
        pool.state.lock().unwrap().peg_in(c, pk, env).unwrap();
    }
    alice.sync_from_pool().unwrap();
    let ring_pts = pool.state.lock().unwrap().ring_points().unwrap();

    let build_tx = |note_idx: usize, tamper_early: bool| -> String {
        let note = &alice.owned_notes[note_idx];
        let ring_indices = vec![
            note_idx as u32,
            ((note_idx + 1) % total_notes) as u32,
            ((note_idx + 2) % total_notes) as u32,
            ((note_idx + 3) % total_notes) as u32,
        ];
        let witness = DecoyInputWitnessM2 {
            ring_indices,
            secret_pos_in_ring: 0,
            amount: note.amount,
            asset_id: 1,
            blinding: *note.total_blinding.expose_ref(),
            note_sk: *note.note_sk.expose_ref(),
        };
        let mk_out = |target: &_, val: u64| {
            let r_a = random_scalar_from_urandom();
            let r_v = random_scalar_from_urandom();
            let total_bl = Scalar::from_u64(val).mul(r_a).add(r_v);
            let (note_pk, env) = encrypt_hybrid_note_envelope(target, 1, val, total_bl, b"x").unwrap();
            BlindedOutputSpecM2 {
                amount: val,
                asset_id: 1,
                note_pk,
                envelope_bytes: env,
                r_a: Some(r_a),
                r_v: Some(r_v),
            }
        };
        let outs = vec![mk_out(&bob_addr, 6_000), mk_out(&alice_addr, 4_000)];
        let (tx, _) = prove_transfer_m2(&ring_pts, pool_id, &[1], &[witness], &outs, &[]).unwrap();
        let mut raw = tx.serialize();
        if tamper_early {
            // Corrupt early Triptych proof bytes (after header/ring/nullifier, triggers early
            // Triptych verify rejection BEFORE Bulletproofs/surjection run!).
            let pos = raw.len().min(90);
            raw[pos] ^= 0xff;
        }
        hex::encode(&raw)
    };

    let valid: Vec<String> = (0..n_valid).map(|i| build_tx(i, false)).collect();
    let bad_early: Vec<String> = (n_valid..n_valid * 2).map(|i| build_tx(i, true)).collect();
    (pool, valid, bad_early)
}

fn measure_pool_submit(
    path: &str,
    timing: PoolTimingPolicy,
    n: usize,
) -> (Vec<f64>, Vec<f64>, Vec<f64>) {
    let (mut pool, valid_txs, bad_early_txs) = prebuild_pool_and_txs(timing, n);
    let mut ok = Vec::with_capacity(n);
    let mut nf_hit = Vec::with_capacity(n);
    let mut bad_pf = Vec::with_capacity(n);

    for i in 0..n {
        let valid_body = format!(r#"{{"tx_hex":"{}"}}"#, valid_txs[i]);
        let t0 = Instant::now();
        assert!(http_request(&pool.bind_addr, "POST", path, None, Some(&valid_body)).is_ok());
        ok.push(t0.elapsed().as_secs_f64() * 1e6);

        // Immediately replay same tx -> spent/pending nullifier hit
        let t1 = Instant::now();
        assert!(http_request(&pool.bind_addr, "POST", path, None, Some(&valid_body)).is_err());
        nf_hit.push(t1.elapsed().as_secs_f64() * 1e6);

        // Fresh unspent nullifier with early-corrupted Triptych proof
        let bad_body = format!(r#"{{"tx_hex":"{}"}}"#, bad_early_txs[i]);
        let t2 = Instant::now();
        assert!(http_request(&pool.bind_addr, "POST", path, None, Some(&bad_body)).is_err());
        bad_pf.push(t2.elapsed().as_secs_f64() * 1e6);
    }
    pool.stop();
    (ok, nf_hit, bad_pf)
}

fn measure_wallet_endpoints(
    timing: WalletTimingPolicy,
    n_sync: usize,
    n_bal: usize,
    n_send: usize,
) -> (
    (Vec<f64>, Vec<f64>),
    (Vec<f64>, Vec<f64>),
    (Vec<f64>, Vec<f64>),
    (Vec<f64>, Vec<f64>),
) {
    let pool_id = sha256(b"bench-w-pool");
    let admin_tok = sha256(b"bench-w-admin");
    let st = ShieldedPoolState::new(pool_id, vec![1], 4, None).unwrap();
    // Pool timing disabled during wallet-side isolation measurement (and also tested end-to-end below)
    let mut pool = ShieldedPoolServer::start_with_policies(
        "127.0.0.1:0",
        st,
        admin_tok,
        None,
        EpochFlushPolicy::default(),
        PoolTimingPolicy::disabled(),
    )
    .unwrap();

    let mut alice = ShieldedWallet::from_seed(&sha256(b"bench-w-alice"), pool.bind_addr.clone());
    let mut bob = ShieldedWallet::from_seed(&sha256(b"bench-w-bob"), pool.bind_addr.clone());
    let alice_addr = alice.address();
    let bob_addr = bob.address();
    let alice_sub = alice.subaddress(SubaddressIndex::new(0, 1)).unwrap();
    let bob_sub = bob.subaddress(SubaddressIndex::new(0, 1)).unwrap();

    let w_tok = sha256(b"bench-w-tok");
    let w_tok_hex = hex::encode(&w_tok);
    let bad_hex = hex::encode(&sha256(b"bench-w-bad"));
    let mut srv = ShieldedWalletServer::start_with_timing("127.0.0.1:0", alice, w_tok, timing).unwrap();

    // 1. Envelope v2 4-note hit vs 4-note miss
    let mut v2_hit = Vec::with_capacity(n_sync);
    let mut v2_miss = Vec::with_capacity(n_sync);
    for r in 0..n_sync {
        for j in 0..4u8 {
            let (c, pk, env) = build_hybrid_pegin_note(&alice_addr, 1, 1000, &[r as u8, j]).unwrap();
            pool.state.lock().unwrap().peg_in(c, pk, env).unwrap();
        }
        let t0 = Instant::now();
        assert!(http_request(&srv.bind_addr, "POST", "/wallet/sync", Some(&w_tok_hex), Some("{}")).is_ok());
        v2_hit.push(t0.elapsed().as_secs_f64() * 1e6);

        for j in 0..4u8 {
            let (c, pk, env) = build_hybrid_pegin_note(&bob_addr, 1, 1000, &[r as u8, j]).unwrap();
            pool.state.lock().unwrap().peg_in(c, pk, env).unwrap();
        }
        let t1 = Instant::now();
        assert!(http_request(&srv.bind_addr, "POST", "/wallet/sync", Some(&w_tok_hex), Some("{}")).is_ok());
        v2_miss.push(t1.elapsed().as_secs_f64() * 1e6);
    }

    // 2. Envelope v3 subaddress 4-note hit vs 4-note miss
    let mut v3_hit = Vec::with_capacity(n_sync);
    let mut v3_miss = Vec::with_capacity(n_sync);
    for r in 0..n_sync {
        for j in 0..4u8 {
            let bl = random_scalar_from_urandom();
            let c = pedersen_commit_asset(1000, bl, 1).to_bytes();
            let (pk, env) = encrypt_subaddress_note_envelope(&alice_sub, 1, 1000, bl, &[r as u8, j]).unwrap();
            pool.state.lock().unwrap().peg_in(c, pk, env).unwrap();
        }
        let t0 = Instant::now();
        assert!(http_request(&srv.bind_addr, "POST", "/wallet/sync", Some(&w_tok_hex), Some("{}")).is_ok());
        v3_hit.push(t0.elapsed().as_secs_f64() * 1e6);

        for j in 0..4u8 {
            let bl = random_scalar_from_urandom();
            let c = pedersen_commit_asset(1000, bl, 1).to_bytes();
            let (pk, env) = encrypt_subaddress_note_envelope(&bob_sub, 1, 1000, bl, &[r as u8, j]).unwrap();
            pool.state.lock().unwrap().peg_in(c, pk, env).unwrap();
        }
        let t1 = Instant::now();
        assert!(http_request(&srv.bind_addr, "POST", "/wallet/sync", Some(&w_tok_hex), Some("{}")).is_ok());
        v3_miss.push(t1.elapsed().as_secs_f64() * 1e6);
    }

    // 3. GET /wallet/balance (populated wallet vs 401 auth failure)
    let mut bal_ok = Vec::with_capacity(n_bal);
    let mut bal_401 = Vec::with_capacity(n_bal);
    for _ in 0..n_bal {
        let t0 = Instant::now();
        assert!(http_request(&srv.bind_addr, "GET", "/wallet/balance", Some(&w_tok_hex), None).is_ok());
        bal_ok.push(t0.elapsed().as_secs_f64() * 1e6);

        let t1 = Instant::now();
        assert!(http_request(&srv.bind_addr, "GET", "/wallet/balance", Some(&bad_hex), None).is_err());
        bal_401.push(t1.elapsed().as_secs_f64() * 1e6);
    }

    // 4. POST /wallet/send (200 ok vs 400 insufficient balance)
    let ok_send = format!(
        r#"{{"address":"{}","asset_id":1,"amount":500,"batched":true}}"#,
        bob_addr.encode_unified().unwrap()
    );
    let insuf_send = format!(
        r#"{{"address":"{}","asset_id":31,"amount":500,"batched":true}}"#,
        bob_addr.encode_unified().unwrap()
    );
    let mut send_ok = Vec::with_capacity(n_send);
    let mut send_fail = Vec::with_capacity(n_send);
    for _ in 0..n_send {
        let t0 = Instant::now();
        assert!(http_request(&srv.bind_addr, "POST", "/wallet/send", Some(&w_tok_hex), Some(&ok_send)).is_ok());
        send_ok.push(t0.elapsed().as_secs_f64() * 1e6);

        let t1 = Instant::now();
        assert!(http_request(&srv.bind_addr, "POST", "/wallet/send", Some(&w_tok_hex), Some(&insuf_send)).is_err());
        send_fail.push(t1.elapsed().as_secs_f64() * 1e6);
    }

    srv.stop();
    pool.stop();
    ((v2_hit, v2_miss), (v3_hit, v3_miss), (bal_ok, bal_401), (send_ok, send_fail))
}

#[test]
#[ignore]
fn test_network_timing_before_after_welch_t() {
    println!("\n===============================================================================");
    println!("  MASTERCOIN SHIELDED NETWORK RESPONSE-TIMING EQUALIZATION BENCHMARK (Welch t) ");
    println!("===============================================================================");

    // 1. Operator POST /sign/checkpoint (200 ok vs 401 auth)
    let (op_b_ok, op_b_401) = measure_operator_sign(OperatorTimingPolicy::disabled(), 60);
    let (op_a_ok, op_a_401) = measure_operator_sign(OperatorTimingPolicy::default(), 60);
    let t_op = report_comparison(
        "Operator POST /sign/checkpoint",
        "200 ok",
        "401 auth",
        &op_b_ok,
        &op_b_401,
        &op_a_ok,
        &op_a_401,
    );

    // 2. Pool POST /v2/pegin with WAL fsync (200 ok vs 401 auth)
    let (pg_b_ok, pg_b_401) = measure_pool_pegin_wal(PoolTimingPolicy::disabled(), 20);
    let (pg_a_ok, pg_a_401) = measure_pool_pegin_wal(PoolTimingPolicy::default(), 20);
    let t_pg = report_comparison(
        "Pool POST /v2/pegin (WAL)",
        "200 ok",
        "401 auth",
        &pg_b_ok,
        &pg_b_401,
        &pg_a_ok,
        &pg_a_401,
    );

    // 3. Pool POST /v2/epoch/submit (200 valid vs 400 pending-nf-hit & 400 early-bad-proof)
    let (es_b_ok, es_b_nf, es_b_bad) =
        measure_pool_submit("/v2/epoch/submit", PoolTimingPolicy::disabled(), 12);
    let (es_a_ok, es_a_nf, es_a_bad) =
        measure_pool_submit("/v2/epoch/submit", PoolTimingPolicy::default(), 12);
    let t_es_nf = report_comparison(
        "Pool POST /v2/epoch/submit (valid vs pending-nf-hit)",
        "200 valid",
        "400 nf-hit",
        &es_b_ok,
        &es_b_nf,
        &es_a_ok,
        &es_a_nf,
    );
    let t_es_bad = report_comparison(
        "Pool POST /v2/epoch/submit (valid vs early-bad-proof)",
        "200 valid",
        "400 bad-pf",
        &es_b_ok,
        &es_b_bad,
        &es_a_ok,
        &es_a_bad,
    );

    // 4. Pool POST /v2/epoch/submit in FIXED-TICK mode (transfer_pad_ms=150, tick_ms=50)
    let tick_policy = PoolTimingPolicy {
        transfer_pad_ms: 150,
        admin_pad_ms: 20,
        tick_ms: 50,
    };
    let (est_a_ok, est_a_nf, _) = measure_pool_submit("/v2/epoch/submit", tick_policy, 12);
    let t_es_tick = report_comparison(
        "Pool POST /v2/epoch/submit [fixed-tick 50ms]",
        "200 valid",
        "400 nf-hit",
        &es_b_ok,
        &es_b_nf,
        &est_a_ok,
        &est_a_nf,
    );

    // 5. Pool POST /v2/transfer (200 valid vs 400 spent-nf-hit)
    let (tr_b_ok, tr_b_nf, _) =
        measure_pool_submit("/v2/transfer", PoolTimingPolicy::disabled(), 12);
    let (tr_a_ok, tr_a_nf, _) =
        measure_pool_submit("/v2/transfer", PoolTimingPolicy::default(), 12);
    let t_tr_nf = report_comparison(
        "Pool POST /v2/transfer (valid vs spent-nf-hit)",
        "200 valid",
        "400 nf-hit",
        &tr_b_ok,
        &tr_b_nf,
        &tr_a_ok,
        &tr_a_nf,
    );

    // 6-9. Wallet endpoints (sync v2, sync v3, balance, send)
    let ((v2_b_h, v2_b_m), (v3_b_h, v3_b_m), (bal_b_ok, bal_b_401), (snd_b_ok, snd_b_f)) =
        measure_wallet_endpoints(WalletTimingPolicy::disabled(), 15, 30, 6);
    let ((v2_a_h, v2_a_m), (v3_a_h, v3_a_m), (bal_a_ok, bal_a_401), (snd_a_ok, snd_a_f)) =
        measure_wallet_endpoints(WalletTimingPolicy::default(), 15, 30, 6);

    let t_v2 = report_comparison(
        "Wallet POST /wallet/sync (Envelope v2, 4 notes)",
        "4-hit",
        "4-miss",
        &v2_b_h,
        &v2_b_m,
        &v2_a_h,
        &v2_a_m,
    );
    let t_v3 = report_comparison(
        "Wallet POST /wallet/sync (Envelope v3 subaddr, 4 notes)",
        "4-hit",
        "4-miss",
        &v3_b_h,
        &v3_b_m,
        &v3_a_h,
        &v3_a_m,
    );
    let t_bal = report_comparison(
        "Wallet GET /wallet/balance",
        "200 ok",
        "401 auth",
        &bal_b_ok,
        &bal_b_401,
        &bal_a_ok,
        &bal_a_401,
    );
    let t_snd = report_comparison(
        "Wallet POST /wallet/send",
        "200 ok",
        "400 insuf",
        &snd_b_ok,
        &snd_b_f,
        &snd_a_ok,
        &snd_a_f,
    );

    println!("\n=== SUMMARY: UNPADDED POSITIVE CONTROL vs POST-EQUALIZATION |t|_p95 (threshold < 4.5) ===");
    let rows: [(&str, (f64, f64), bool); 10] = [
        ("Operator POST /sign/checkpoint", t_op, false),
        ("Pool POST /v2/pegin (WAL)", t_pg, false),
        ("Pool POST /v2/epoch/submit (nf-hit)", t_es_nf, true),
        ("Pool POST /v2/epoch/submit (bad-proof)", t_es_bad, true),
        ("Pool POST /v2/epoch/submit (fixed-tick 50ms)", t_es_tick, true),
        ("Pool POST /v2/transfer (nf-hit)", t_tr_nf, true),
        ("Wallet POST /wallet/sync (v2 4n)", t_v2, false),
        ("Wallet POST /wallet/sync (v3 4n)", t_v3, false),
        ("Wallet GET /wallet/balance", t_bal, false),
        ("Wallet POST /wallet/send", t_snd, true),
    ];
    let mut positive_controls_triggered = 0usize;
    for (name, (t_before, t_after), is_strong_control) in rows {
        println!(
            "  {name:<46} unpadded={t_before:6.2} -> padded={t_after:5.2}{}",
            if is_strong_control { "  [pos-ctrl]" } else { "" }
        );
        if is_strong_control {
            assert!(
                t_before >= 4.5,
                "unpadded positive control did NOT fail as expected on {name}: |t|_p95 = {t_before:.2} < 4.5"
            );
            positive_controls_triggered += 1;
        }
        assert!(
            t_after < 4.5,
            "timing leak remains on {name}: |t|_p95 = {t_after:.2} >= 4.5"
        );
    }
    assert!(
        positive_controls_triggered >= 4,
        "expected >= 4 unpadded positive controls to trigger >= 4.5"
    );
}
