//! Regression tests for #375: with `min_confirmations` above 1, a deposit the bridge
//! scans before it has enough confirmations must still be minted once it has them.
//!
//! The mock node serves one deposit at block 300 and empty blocks elsewhere; the tip
//! is moved between scans to simulate the chain growing.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use mastercoin_shielded::l1_bridge::{L1BridgeWatcher, OmniRpcClient, BTC_ASSET_ID};
use mastercoin_shielded::pool_server::{ShieldedPoolServer, ShieldedPoolState};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::wallet_daemon::ShieldedWallet;
use mastercoin_wire::hex;

const DEPOSIT_HEIGHT: u64 = 300;
const BTC_DEPOSIT_ADDR: &str = "tb1qminconfdeposit";
const OMNI_SENDER: &str = "tb1qminconfsender";
const PEG_ADDR: &str = "tb1qminconfpeg";
const OMNI_TXID: &str = "tx_minconf_omni_pegin";

struct MockNode {
    addr: String,
    tip: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockNode {
    fn start(initial_tip: u64) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        listener.set_nonblocking(true).unwrap();
        let tip = Arc::new(AtomicU64::new(initial_tip));
        let stop = Arc::new(AtomicBool::new(false));
        let (tip_c, stop_c) = (tip.clone(), stop.clone());
        let handle = thread::spawn(move || {
            while !stop_c.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let mut buf = [0u8; 8192];
                        let n = s.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]).to_string();
                        let body = respond(&req, tip_c.load(Ordering::SeqCst));
                        let http = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(http.as_bytes());
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self { addr, tip, stop, handle: Some(handle) }
    }

    fn set_tip(&self, h: u64) {
        self.tip.store(h, Ordering::SeqCst);
    }
}

impl Drop for MockNode {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// First integer inside `"params":[...]`, or the quoted block hash for `getblock`.
fn first_param(req: &str) -> &str {
    let start = req.find(r#""params":["#).map(|i| i + 10).unwrap_or(req.len());
    let rest = &req[start..];
    let end = rest.find([',', ']']).unwrap_or(rest.len());
    rest[..end].trim_matches('"')
}

fn block_hash(h: u64) -> String {
    format!("{h:064x}")
}

fn respond(req: &str, tip: u64) -> String {
    if req.contains(r#""method":"getblockcount""#) {
        format!(r#"{{"result":{tip},"error":null}}"#)
    } else if req.contains(r#""method":"getblockhash""#) {
        let h: u64 = first_param(req).parse().unwrap();
        assert!(h <= tip, "bridge asked for block {h} above tip {tip}");
        format!(r#"{{"result":"{}","error":null}}"#, block_hash(h))
    } else if req.contains(r#""method":"getblock""#) {
        let h = u64::from_str_radix(first_param(req), 16).unwrap();
        let txs = if h == DEPOSIT_HEIGHT {
            format!(
                r#"[{{"txid":"{}","vin":[{{"txid":"{}","vout":0}}],"vout":[{{"value":0.00100000,"n":0,"scriptPubKey":{{"address":"{BTC_DEPOSIT_ADDR}"}}}}]}}]"#,
                "d".repeat(64),
                "9".repeat(64)
            )
        } else {
            "[]".to_string()
        };
        format!(
            r#"{{"result":{{"hash":"{}","height":{h},"tx":{txs}}},"error":null}}"#,
            block_hash(h)
        )
    } else if req.contains(r#""method":"omni_listblocktransactions""#) {
        let h: u64 = first_param(req).parse().unwrap();
        if h == DEPOSIT_HEIGHT {
            format!(r#"{{"result":["{OMNI_TXID}"],"error":null}}"#)
        } else {
            r#"{"result":[],"error":null}"#.to_string()
        }
    } else if req.contains(r#""method":"omni_gettransaction""#) {
        let confs = tip + 1 - DEPOSIT_HEIGHT;
        format!(
            r#"{{"result":{{"txid":"{OMNI_TXID}","sendingaddress":"{OMNI_SENDER}","referenceaddress":"{PEG_ADDR}","propertyid":1,"amount":"5.00000000","valid":true,"confirmations":{confs},"block":{DEPOSIT_HEIGHT}}},"error":null}}"#
        )
    } else {
        r#"{"result":null,"error":{"code":-32601,"message":"unknown"}}"#.to_string()
    }
}

struct Setup {
    node: MockNode,
    watcher: L1BridgeWatcher,
    _pool: ShieldedPoolServer,
}

/// `kind` is "btc" (native deposit address) or "omni" (SimpleSend to the peg address).
fn setup(kind: &str, min_conf: u64, initial_tip: u64) -> Setup {
    let admin = sha256(b"minconf-admin");
    let state =
        ShieldedPoolState::new(sha256(b"minconf-pool"), vec![BTC_ASSET_ID, 1], 4, None).unwrap();
    let pool = ShieldedPoolServer::start("127.0.0.1:0", state, admin, None).unwrap();
    let node = MockNode::start(initial_tip);
    let user = ShieldedWallet::from_seed(&sha256(b"minconf-user"), pool.bind_addr.clone());
    let assets: &[u32] = if kind == "btc" { &[BTC_ASSET_ID] } else { &[1] };
    let mut watcher = L1BridgeWatcher::new(
        OmniRpcClient::new(node.addr.clone()),
        pool.bind_addr.clone(),
        hex::encode(&admin),
        PEG_ADDR,
        assets,
        min_conf,
    );
    if kind == "btc" {
        watcher.register_btc_deposit_address(BTC_DEPOSIT_ADDR, user.address());
    } else {
        watcher.register_pegin_intent(OMNI_SENDER, user.address());
    }
    Setup { node, watcher, _pool: pool }
}

/// The deposit is scanned while it has 1 and then 2 confirmations, mints exactly once
/// at the third, and never again as the tip keeps moving.
fn deposit_seen_early_is_minted_once_confirmed(kind: &str) {
    let mut s = setup(kind, 3, DEPOSIT_HEIGHT);

    assert_eq!(s.watcher.scan_and_mint_pegins(DEPOSIT_HEIGHT).unwrap().0, 0, "1 conf");
    s.node.set_tip(DEPOSIT_HEIGHT + 1);
    assert_eq!(s.watcher.scan_and_mint_pegins(DEPOSIT_HEIGHT).unwrap().0, 0, "2 confs");

    s.node.set_tip(DEPOSIT_HEIGHT + 2);
    let (minted, reorged) = s.watcher.scan_and_mint_pegins(DEPOSIT_HEIGHT).unwrap();
    assert_eq!(minted, 1, "{kind}: deposit must mint once it reaches 3 confirmations");
    assert!(!reorged);
    assert_eq!(s.watcher.minted_txids.len(), 1);

    s.node.set_tip(DEPOSIT_HEIGHT + 10);
    assert_eq!(s.watcher.scan_and_mint_pegins(DEPOSIT_HEIGHT).unwrap().0, 0);
    assert_eq!(s.watcher.minted_txids.len(), 1);
}

#[test]
fn native_btc_deposit_scanned_early_is_minted_once_confirmed() {
    deposit_seen_early_is_minted_once_confirmed("btc");
}

#[test]
fn omni_deposit_scanned_early_is_minted_once_confirmed() {
    deposit_seen_early_is_minted_once_confirmed("omni");
}

/// The issue's reproduction: one scan at 1 confirmation, then a jump to 11.
#[test]
fn deposit_mints_after_a_jump_from_one_to_many_confirmations() {
    for kind in ["btc", "omni"] {
        let mut s = setup(kind, 3, DEPOSIT_HEIGHT);
        assert_eq!(s.watcher.scan_and_mint_pegins(DEPOSIT_HEIGHT).unwrap().0, 0);
        s.node.set_tip(DEPOSIT_HEIGHT + 10);
        assert_eq!(s.watcher.scan_and_mint_pegins(DEPOSIT_HEIGHT).unwrap().0, 1, "{kind}");
    }
}

/// The scan cursor never moves past a block that lacks `min_confirmations`.
#[test]
fn scan_cursor_stays_behind_unconfirmed_blocks() {
    let mut s = setup("btc", 3, DEPOSIT_HEIGHT + 5);
    s.watcher.scan_and_mint_pegins(DEPOSIT_HEIGHT).unwrap();
    // Tip 305 with 3 confirmations required: 303 is the highest confirmed block.
    assert_eq!(s.watcher.last_scanned_height, Some(DEPOSIT_HEIGHT + 3));
    assert!(s.watcher.block_hashes.keys().all(|&h| h <= DEPOSIT_HEIGHT + 3));
}

/// A chain shorter than `min_confirmations` scans nothing and does not underflow.
#[test]
fn chain_shorter_than_min_confirmations_scans_nothing() {
    let mut s = setup("btc", 5, 2);
    assert_eq!(s.watcher.scan_and_mint_pegins(0).unwrap(), (0, false));
    assert_eq!(s.watcher.last_scanned_height, None);
    assert!(s.watcher.block_hashes.is_empty());
}

/// The default of 1 (and 0, which means the same) still mints at the tip.
#[test]
fn min_confirmations_one_and_zero_still_mint_at_the_tip() {
    for min_conf in [1, 0] {
        for kind in ["btc", "omni"] {
            let mut s = setup(kind, min_conf, DEPOSIT_HEIGHT);
            let (minted, _) = s.watcher.scan_and_mint_pegins(DEPOSIT_HEIGHT).unwrap();
            assert_eq!(minted, 1, "{kind} min_conf={min_conf}");
            assert_eq!(s.watcher.last_scanned_height, Some(DEPOSIT_HEIGHT));
        }
    }
}
