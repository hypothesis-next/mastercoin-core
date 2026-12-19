//! End-to-End Integration & Adversarial Tests for Native Bitcoin / Signet sBTC
//! (`BTC_ASSET_ID = 0`) Shielded Peg-In, Private Hybrid-PQ Transfer (`mscs1...`),
//! Reorg Safety, Coinbase Rejection, and Native `sendtoaddress` Peg-Out.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use mastercoin_shielded::l1_bridge::{
    parse_btc_decimal_to_sats, parse_native_btc_deposits, L1BridgeWatcher, OmniRpcClient,
    PendingPegout, BTC_ASSET_ID,
};
use mastercoin_shielded::pool_server::{ShieldedPoolServer, ShieldedPoolState};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::wallet_daemon::{HybridShieldedAddress, ShieldedWallet};
use mastercoin_wire::hex;

#[test]
fn parse_btc_decimal_to_sats_handles_exact_decimals_scientific_and_rejects_bad_inputs() {
    assert_eq!(parse_btc_decimal_to_sats("0"), Some(0));
    assert_eq!(parse_btc_decimal_to_sats("0.00000001"), Some(1));
    assert_eq!(parse_btc_decimal_to_sats("0.00100000"), Some(100_000));
    assert_eq!(parse_btc_decimal_to_sats("0.001"), Some(100_000));
    assert_eq!(parse_btc_decimal_to_sats("1"), Some(100_000_000));
    assert_eq!(parse_btc_decimal_to_sats("21000000"), Some(2_100_000_000_000_000));
    assert_eq!(parse_btc_decimal_to_sats("1e-5"), Some(1_000));
    assert_eq!(parse_btc_decimal_to_sats("2.5E-4"), Some(25_000));
    assert_eq!(parse_btc_decimal_to_sats("1e-8"), Some(1));

    // Reject negatives, sub-satoshi fractions, overflow (>21M BTC), and malformed strings
    assert_eq!(parse_btc_decimal_to_sats("-0.001"), None);
    assert_eq!(parse_btc_decimal_to_sats("0.000000001"), None);
    assert_eq!(parse_btc_decimal_to_sats("1e-9"), None);
    assert_eq!(parse_btc_decimal_to_sats("21000000.00000001"), None);
    assert_eq!(parse_btc_decimal_to_sats("NaN"), None);
    assert_eq!(parse_btc_decimal_to_sats(""), None);
    assert_eq!(parse_btc_decimal_to_sats("1.2.3"), None);
}

#[test]
fn parse_native_btc_deposits_skips_coinbase_and_extracts_qsb_and_legacy_outputs() {
    let coinbase_txid = "0".repeat(64);
    let qsb_spend_txid = "a".repeat(64);
    let legacy_txid = "b".repeat(64);
    let block_json = format!(
        r#"{{
          "result": {{
            "hash": "{h}",
            "height": 500,
            "tx": [
              {{
                "txid": "{cb}",
                "vin": [{{"coinbase": "03f40100"}}],
                "vout": [
                  {{"value": 6.25, "n": 0, "scriptPubKey": {{"address": "tb1qdaviddeposit"}}}}
                ]
              }},
              {{
                "txid": "{qsb}",
                "vin": [
                  {{"txid": "{prev1}", "vout": 0}},
                  {{"txid": "{prev2}", "vout": 1, "scriptSig": {{"asm": "qsb_bare_hors_witness"}}}}
                ],
                "vout": [
                  {{"value": 0.00100000, "n": 0, "scriptPubKey": {{"address": "tb1qdaviddeposit"}}}},
                  {{"value": 1e-5, "n": 1, "scriptPubKey": {{"address": "tb1qunrelated"}}}},
                  {{"value": 0.00050000, "n": 2, "scriptPubKey": {{"address": "tb1qantonydeposit"}}}}
                ]
              }},
              {{
                "txid": "{leg}",
                "vin": [{{"txid": "{prev1}", "vout": 2}}],
                "vout": [
                  {{"value": 0.0025, "n": 0, "scriptPubKey": {{"addresses": ["tb1qdaviddeposit"]}}}}
                ]
              }}
            ]
          }},
          "error": null
        }}"#,
        h = "f".repeat(64),
        cb = coinbase_txid,
        qsb = qsb_spend_txid,
        leg = legacy_txid,
        prev1 = "1".repeat(64),
        prev2 = "2".repeat(64),
    );

    let mut addrs = BTreeSet::new();
    addrs.insert("tb1qdaviddeposit".to_string());
    addrs.insert("tb1qantonydeposit".to_string());

    let deps = parse_native_btc_deposits(&block_json, &addrs, 500).unwrap();
    assert_eq!(deps.len(), 3, "coinbase must be skipped, 3 user deposits extracted");
    assert_eq!(deps[0].txid, qsb_spend_txid);
    assert_eq!(deps[0].vout, 0);
    assert_eq!(deps[0].deposit_address, "tb1qdaviddeposit");
    assert_eq!(deps[0].amount_sat, 100_000);
    assert_eq!(deps[1].txid, qsb_spend_txid);
    assert_eq!(deps[1].vout, 2);
    assert_eq!(deps[1].deposit_address, "tb1qantonydeposit");
    assert_eq!(deps[1].amount_sat, 50_000);
    assert_eq!(deps[2].txid, legacy_txid);
    assert_eq!(deps[2].amount_sat, 250_000);
}

#[test]
fn qsb_sbtc_l1_pegin_private_mscs1_transfer_and_native_btc_pegout_e2e() {
    // 1. Start ShieldedPoolServer supporting native BTC/sBTC (asset_id = 0) + MSC (1)
    let pool_id = sha256(b"signet-sbtc-qsb-shielded-pool");
    let admin_token = sha256(b"signet-sbtc-admin-token");
    let admin_hex = hex::encode(&admin_token);
    let state = ShieldedPoolState::new(pool_id, vec![BTC_ASSET_ID, 1], 4, None).unwrap();
    let pool = ShieldedPoolServer::start("127.0.0.1:0", state, admin_token, None).unwrap();

    // 2. Create David (sender), Antony (receiver), and 3 decoy wallets (ring_size = 4)
    let mut david = ShieldedWallet::from_seed(&sha256(b"david-signet-sbtc"), pool.bind_addr.clone());
    let mut antony =
        ShieldedWallet::from_seed(&sha256(b"antony-signet-sbtc"), pool.bind_addr.clone());
    let antony_msc1 = antony.address().encode_unified().unwrap();
    assert!(antony_msc1.starts_with("msc1"));
    let decoded_antony = HybridShieldedAddress::decode_unified(&antony_msc1).unwrap();

    let decoy1 = ShieldedWallet::from_seed(&sha256(b"decoy-sbtc-1"), pool.bind_addr.clone());
    let decoy2 = ShieldedWallet::from_seed(&sha256(b"decoy-sbtc-2"), pool.bind_addr.clone());
    let decoy3 = ShieldedWallet::from_seed(&sha256(b"decoy-sbtc-3"), pool.bind_addr.clone());

    // 3. Mock Signet pruned mastercoind RPC (getblockcount, getblockhash, getblock verbosity=2, sendtoaddress)
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let rpc_addr = listener.local_addr().unwrap().to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let sent_btc_calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let sent_btc_c = sent_btc_calls.clone();

    let qsb_txid = "d".repeat(64);
    let block_300_hash = "3".repeat(64);
    let block_300_json = format!(
        r#"{{"result":{{"hash":"{h}","height":300,"tx":[{{"txid":"{tx}","vin":[{{"txid":"{p}","vout":0}}],"vout":[{{"value":0.00100000,"n":0,"scriptPubKey":{{"address":"tb1qdavidbridge"}}}},{{"value":0.00050000,"n":1,"scriptPubKey":{{"address":"tb1qdecoy1"}}}},{{"value":0.00050000,"n":2,"scriptPubKey":{{"address":"tb1qdecoy2"}}}},{{"value":0.00050000,"n":3,"scriptPubKey":{{"address":"tb1qdecoy3"}}}}]}}]}},"error":null}}"#,
        h = block_300_hash,
        tx = qsb_txid,
        p = "9".repeat(64),
    );
    let b300_h_c = block_300_hash.clone();
    let b300_j_c = block_300_json.clone();

    let rpc_thread = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let mut buf = [0u8; 8192];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let resp_body = if req.contains(r#""method":"getblockcount""#) {
                        r#"{"result":300,"error":null}"#.to_string()
                    } else if req.contains(r#""method":"getblockhash""#) {
                        format!(r#"{{"result":"{}","error":null}}"#, b300_h_c)
                    } else if req.contains(r#""method":"getblock""#) {
                        b300_j_c.clone()
                    } else if req.contains(r#""method":"sendtoaddress""#) {
                        sent_btc_c.lock().unwrap().push(req.to_string());
                        r#"{"result":"e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0","error":null}"#.to_string()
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

    // 4. L1BridgeWatcher configured for native BTC/sBTC ONLY (no omni_listblocktransactions needed!)
    let rpc = OmniRpcClient::new(rpc_addr);
    let mut watcher = L1BridgeWatcher::new(
        rpc,
        pool.bind_addr.clone(),
        admin_hex,
        "tb1qbridgepeg",
        &[BTC_ASSET_ID],
        1,
    );
    watcher.register_btc_deposit_address("tb1qdavidbridge", david.address());
    watcher.register_btc_deposit_address("tb1qdecoy1", decoy1.address());
    watcher.register_btc_deposit_address("tb1qdecoy2", decoy2.address());
    watcher.register_btc_deposit_address("tb1qdecoy3", decoy3.address());

    // 5. Bridge scans Signet block 300 -> mints David's 100,000 sat QSB sBTC deposit + 3 decoys!
    let (minted, reorged) = watcher.scan_and_mint_pegins(300).unwrap();
    assert_eq!(minted, 4);
    assert!(!reorged);

    // Idempotent rescan mints 0 duplicates
    let (minted_again, _) = watcher.scan_and_mint_pegins(300).unwrap();
    assert_eq!(minted_again, 0);

    // 6. David syncs and sees 100,000 sats of Shielded sBTC (asset_id = 0)
    assert_eq!(david.sync_from_pool().unwrap(), 1);
    assert_eq!(david.balances().get(&BTC_ASSET_ID).copied(), Some(100_000));

    // 7. David sends 60,000 sats of Shielded Quantum-Safe sBTC to Antony's mscs1... address!
    let _txid = david
        .send_private(&decoded_antony, BTC_ASSET_ID, 60_000, b"qsb-shielded-sbtc-for-antony")
        .unwrap();

    // 8. Antony syncs -> receives 60,000 sats of Shielded Quantum-Safe sBTC (asset_id = 0)
    //    and David keeps 40,000 sats shielded change!
    assert_eq!(antony.sync_from_pool().unwrap(), 1);
    assert_eq!(antony.balances().get(&BTC_ASSET_ID).copied(), Some(60_000));
    assert_eq!(david.sync_from_pool().unwrap(), 1);
    assert_eq!(david.balances().get(&BTC_ASSET_ID).copied(), Some(40_000));

    // 9. Native BTC/sBTC peg-out dispatches via `sendtoaddress` (respecting freeze list!)
    watcher.frozen_exit_addresses.insert("tb1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq0l98cr".to_string());
    watcher.queue_pegout(PendingPegout {
        asset_id: BTC_ASSET_ID,
        amount_atomic: 60_000,
        exit_address: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string(),
        release_after_epoch: 0,
    }).unwrap();
    watcher.queue_pegout(PendingPegout {
        asset_id: BTC_ASSET_ID,
        amount_atomic: 10_000,
        exit_address: "tb1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq0l98cr".to_string(),
        release_after_epoch: 0,
    }).unwrap();
    let (sent, blocked) = watcher.flush_pegouts().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(blocked.len(), 1);
    assert_eq!(blocked[0].exit_address, "tb1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq0l98cr");
    let calls = sent_btc_calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert!(calls[0].contains(r#"["tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx","0.00060000"]"#), "got: {}", calls[0]);

    stop.store(true, Ordering::Relaxed);
    let _ = rpc_thread.join();
}
