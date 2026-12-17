//! Crash-Restart Durability, Tamper Detection (Fail-Closed), Reorg Persistence,
//! and CLI `--state-file` End-to-End Tests for `L1BridgeWatcher` & `mastercoin-shielded-bridge`.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use mastercoin_shielded::l1_bridge::{
    L1BridgeWatcher, OmniRpcClient, PendingPegout, ReserveCredit, BTC_ASSET_ID,
};
use mastercoin_shielded::pool_server::{ShieldedPoolServer, ShieldedPoolState};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::wallet_daemon::ShieldedWallet;
use mastercoin_wire::hex;

fn unique_state_path(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "mc-bridge-state-{tag}-{}-{nanos}.json",
        std::process::id()
    ))
}

#[test]
fn bridge_state_survives_restart_prevents_double_mint_and_persists_pegouts_and_reorgs() {
    let pool_id = sha256(b"durable-bridge-pool");
    let admin_token = sha256(b"durable-bridge-admin");
    let admin_hex = hex::encode(&admin_token);
    let state = ShieldedPoolState::new(pool_id, vec![BTC_ASSET_ID, 1], 4, None).unwrap();
    let pool = ShieldedPoolServer::start("127.0.0.1:0", state, admin_token, None).unwrap();

    let david = ShieldedWallet::from_seed(&sha256(b"david-durable"), pool.bind_addr.clone());

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let rpc_addr = listener.local_addr().unwrap().to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let reorg_flag = Arc::new(AtomicBool::new(false));
    let reorg_c = reorg_flag.clone();

    let txid = "c".repeat(64);
    let h400_orig = "4".repeat(64);
    let h400_reorg = "5".repeat(64);
    let block_400_json = format!(
        r#"{{"result":{{"hash":"{h}","height":400,"tx":[{{"txid":"{tx}","vin":[{{"txid":"{p}","vout":0}}],"vout":[{{"value":0.00200000,"n":0,"scriptPubKey":{{"address":"tb1qdavidbridge"}}}}]}}]}},"error":null}}"#,
        h = h400_orig,
        tx = txid,
        p = "8".repeat(64),
    );
    let h400_o = h400_orig.clone();
    let h400_r = h400_reorg.clone();
    let b400_j = block_400_json.clone();

    let rpc_thread = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let mut buf = [0u8; 8192];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let resp_body = if req.contains(r#""method":"getblockcount""#) {
                        r#"{"result":400,"error":null}"#.to_string()
                    } else if req.contains(r#""method":"getblockhash""#) {
                        let hash = if reorg_c.load(Ordering::Relaxed) {
                            &h400_r
                        } else {
                            &h400_o
                        };
                        format!(r#"{{"result":"{}","error":null}}"#, hash)
                    } else if req.contains(r#""method":"getblock""#) {
                        b400_j.clone()
                    } else {
                        r#"{"result":[],"error":null}"#.to_string()
                    };
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = s.write_all(http.as_bytes());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let state_file = unique_state_path("restart");
    let _ = fs::remove_file(&state_file);

    // 1. First process scans block 400 -> mints 1 note + queues a delayed peg-out
    {
        let mut w1 = L1BridgeWatcher::new(
            OmniRpcClient::new(rpc_addr.clone()),
            pool.bind_addr.clone(),
            admin_hex.clone(),
            "tb1qpeg",
            &[BTC_ASSET_ID],
            1,
        )
        .with_state_file(&state_file)
        .unwrap();
        w1.register_btc_deposit_address("tb1qdavidbridge", david.address());

        let (minted, reorged) = w1.scan_and_mint_pegins(400).unwrap();
        assert_eq!(minted, 1);
        assert!(!reorged);
        assert_eq!(pool.state.lock().unwrap().notes.len(), 1);
        // Finding 2: the BTC mint site records the mint key + block height.
        assert_eq!(
            w1.reserve_credits,
            vec![ReserveCredit {
                asset_id: BTC_ASSET_ID,
                txid: format!("btc:{txid}:0"),
                height: 400,
                amount_atomic: 200_000,
            }]
        );
        assert_eq!(
            w1.reserve_credited.get(&BTC_ASSET_ID).copied(),
            Some(200_000)
        );

        w1.queue_pegout(PendingPegout {
            asset_id: BTC_ASSET_ID,
            amount_atomic: 50_000,
            exit_address: "tb1qdelayedexit".to_string(),
            release_after_epoch: 5,
        }).unwrap();
        assert!(state_file.is_file());
    }

    // 2. Second fresh process loads same state_file -> MUST NOT double-mint even if start_if_empty=400!
    {
        let mut w2 = L1BridgeWatcher::new(
            OmniRpcClient::new(rpc_addr.clone()),
            pool.bind_addr.clone(),
            admin_hex.clone(),
            "tb1qpeg",
            &[BTC_ASSET_ID],
            1,
        )
        .with_state_file(&state_file)
        .unwrap();
        w2.register_btc_deposit_address("tb1qdavidbridge", david.address());

        assert_eq!(w2.last_scanned_height, Some(400));
        assert_eq!(w2.minted_txids.len(), 1);
        assert_eq!(w2.pending_pegouts.len(), 1);
        assert_eq!(w2.pending_pegouts[0].exit_address, "tb1qdelayedexit");
        // Itemized credits survive save -> reload.
        assert_eq!(w2.reserve_credits.len(), 1);
        assert_eq!(w2.reserve_credits[0].txid, format!("btc:{txid}:0"));
        assert_eq!(w2.reserve_credits[0].height, 400);
        assert_eq!(
            w2.reserve_credited.get(&BTC_ASSET_ID).copied(),
            Some(200_000)
        );

        let (minted_again, reorged) = w2.scan_and_mint_pegins(400).unwrap();
        assert_eq!(minted_again, 0, "restarted watcher must NEVER double-mint");
        assert!(!reorged);
        assert_eq!(pool.state.lock().unwrap().notes.len(), 1);

        // 3. Reorg at height 400 detected across persisted block_hashes (still zero double-mint!)
        reorg_flag.store(true, Ordering::Relaxed);
        let (minted_reorg, reorg_detected) = w2.scan_and_mint_pegins(400).unwrap();
        assert!(reorg_detected, "reorg must be detected against persisted block hash");
        assert_eq!(minted_reorg, 0, "already-minted outpoint must stay idempotent across reorg");
        assert_eq!(w2.block_hashes.get(&400), Some(&h400_reorg));
        // Finding 2 + re-review point 1: the reorg replaced block 400, but the
        // replacement block still contains the same deposit. The mint key
        // stays (no second note is minted), and the re-scanned deposit is
        // re-verified and re-CREDITED at its new height, so real funds are
        // not frozen by a one-block reorg.
        assert_eq!(
            w2.reserve_credits,
            vec![ReserveCredit {
                asset_id: BTC_ASSET_ID,
                txid: format!("btc:{txid}:0"),
                height: 400,
                amount_atomic: 200_000,
            }]
        );
        assert_eq!(
            w2.reserve_credited.get(&BTC_ASSET_ID).copied(),
            Some(200_000)
        );
        assert_eq!(w2.minted_txids.len(), 1);
        assert_eq!(pool.state.lock().unwrap().notes.len(), 1, "re-credit must not re-mint");
    }

    // 4. Tampering with 1 byte of the persisted state file MUST fail closed!
    let orig = fs::read_to_string(&state_file).unwrap();
    let tampered = orig.replacen("tb1qdelayedexit", "tb1qattacker999", 1);
    assert_ne!(orig, tampered);
    fs::write(&state_file, &tampered).unwrap();

    let err = L1BridgeWatcher::new(
        OmniRpcClient::new(rpc_addr.clone()),
        pool.bind_addr.clone(),
        admin_hex.clone(),
        "tb1qpeg",
        &[BTC_ASSET_ID],
        1,
    )
    .with_state_file(&state_file)
    .err()
    .expect("tampered bridge state file must fail closed");
    assert!(
        err.contains("integrity_sha256 mismatch"),
        "expected integrity mismatch error, got: {err}"
    );

    // 5. Truncated state file MUST also fail closed!
    fs::write(&state_file, &orig[..orig.len() / 2]).unwrap();
    assert!(
        L1BridgeWatcher::new(
            OmniRpcClient::new(rpc_addr),
            pool.bind_addr.clone(),
            admin_hex,
            "tb1qpeg",
            &[BTC_ASSET_ID],
            1,
        )
        .with_state_file(&state_file)
        .is_err()
    );

    let _ = fs::remove_file(&state_file);
    stop.store(true, Ordering::Relaxed);
    let _ = rpc_thread.join();
}

#[test]
fn cli_bridge_watch_once_persists_state_file_and_prevents_double_mint() {
    let bin = env!("CARGO_BIN_EXE_mastercoin-shielded-bridge");

    let pool_id = sha256(b"cli-bridge-pool");
    let admin_token = sha256(b"cli-bridge-admin");
    let admin_hex = hex::encode(&admin_token);
    let state = ShieldedPoolState::new(pool_id, vec![BTC_ASSET_ID], 4, None).unwrap();
    let pool = ShieldedPoolServer::start("127.0.0.1:0", state, admin_token, None).unwrap();

    let antony = ShieldedWallet::from_seed(&sha256(b"antony-cli-bridge"), pool.bind_addr.clone());
    let antony_mscs1 = antony.address().encode_unified().unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let rpc_addr = listener.local_addr().unwrap().to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();

    let txid = "e".repeat(64);
    let bhash = "7".repeat(64);
    let block_json = format!(
        r#"{{"result":{{"hash":"{h}","height":555,"tx":[{{"txid":"{tx}","vin":[{{"txid":"{p}","vout":0}}],"vout":[{{"value":0.00150000,"n":0,"scriptPubKey":{{"address":"tb1qantonycli"}}}}]}}]}},"error":null}}"#,
        h = bhash,
        tx = txid,
        p = "6".repeat(64),
    );
    let bhash_c = bhash.clone();
    let bjson_c = block_json.clone();

    let rpc_thread = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let mut buf = [0u8; 8192];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let resp_body = if req.contains(r#""method":"getblockcount""#) {
                        r#"{"result":555,"error":null}"#.to_string()
                    } else if req.contains(r#""method":"getblockhash""#) {
                        format!(r#"{{"result":"{}","error":null}}"#, bhash_c)
                    } else if req.contains(r#""method":"getblock""#) {
                        bjson_c.clone()
                    } else {
                        r#"{"result":[],"error":null}"#.to_string()
                    };
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = s.write_all(http.as_bytes());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let state_file = unique_state_path("cli");
    let _ = fs::remove_file(&state_file);

    let deposit_arg = format!("tb1qantonycli={antony_mscs1}");
    let run_once = || {
        Command::new(bin)
            .args([
                "watch",
                "--omni-rpc",
                &rpc_addr,
                "--pool",
                &pool.bind_addr,
                "--pool-admin-token",
                &admin_hex,
                "--peg-address",
                "tb1qpeg",
                "--state-file",
                state_file.to_str().unwrap(),
                "--assets",
                "0",
                "--min-conf",
                "1",
                "--start-height",
                "555",
                "--btc-deposit",
                &deposit_arg,
                "--once",
            ])
            .output()
            .expect("run mastercoin-shielded-bridge watch --once")
    };

    // Run 1: mints 1 shielded sBTC note and writes state_file
    let out1 = run_once();
    assert!(
        out1.status.success(),
        "run 1 failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let stdout1 = String::from_utf8_lossy(&out1.stdout);
    assert!(stdout1.contains(r#""minted":1"#), "got: {stdout1}");
    assert_eq!(pool.state.lock().unwrap().notes.len(), 1);

    // Run 2 (fresh OS process): loads state_file -> mints 0 duplicates!
    let out2 = run_once();
    assert!(
        out2.status.success(),
        "run 2 failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(stdout2.contains(r#""minted":0"#), "got: {stdout2}");
    assert!(stdout2.contains(r#""minted_total":1"#), "got: {stdout2}");
    assert_eq!(pool.state.lock().unwrap().notes.len(), 1);

    let _ = fs::remove_file(&state_file);
    stop.store(true, Ordering::Relaxed);
    let _ = rpc_thread.join();
}

// Re-review point 4 (CLI): `clear-shortfall` clears a persisted shortfall
// halt through the integrity-checked load/save path (no JSON editing), and
// peg-outs for the property work again afterwards.
#[test]
fn rereview_cli_clear_shortfall_clears_persisted_halt() {
    let bin = env!("CARGO_BIN_EXE_mastercoin-shielded-bridge");
    let state_file = unique_state_path("clear-shortfall");
    let _ = fs::remove_file(&state_file);
    {
        let mut w = L1BridgeWatcher::new(
            OmniRpcClient::new("127.0.0.1:1"),
            "127.0.0.1:1",
            "00",
            "tb1qpeg",
            &[1],
            1,
        )
        .with_state_file(&state_file)
        .unwrap();
        w.credit_reserve(1, "mint-cli-shortfall", 100, 1_000);
        w.exits_dispatched.insert(1, 1_000);
        w.rollback_to_height(Some(50));
        assert!(w.pegouts_halted.contains(&1));
        w.credit_reserve(1, "mint-cli-new", 60, 1_500);
        w.save_state().unwrap();
    }
    let out = Command::new(bin)
        .args([
            "clear-shortfall",
            "--state-file",
            state_file.to_str().unwrap(),
            "--asset",
            "1",
        ])
        .output()
        .expect("run mastercoin-shielded-bridge clear-shortfall");
    assert!(
        out.status.success(),
        "clear-shortfall failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(r#""cleared":[1]"#), "got: {stdout}");

    let mut w2 = L1BridgeWatcher::new(
        OmniRpcClient::new("127.0.0.1:1"),
        "127.0.0.1:1",
        "00",
        "tb1qpeg",
        &[1],
        1,
    )
    .with_state_file(&state_file)
    .unwrap();
    assert!(!w2.pegouts_halted.contains(&1), "halt must stay cleared after reload");
    assert!(w2
        .queue_pegout(PendingPegout {
            asset_id: 1,
            amount_atomic: 500,
            exit_address: "tb1qexit".to_string(),
            release_after_epoch: 0,
        })
        .is_ok());
    let _ = fs::remove_file(&state_file);
}
