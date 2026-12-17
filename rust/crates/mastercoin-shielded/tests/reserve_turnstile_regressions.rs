//! Regression tests for the L1 reserve turnstile (#345): what must stay true when a
//! send, a save, a scan or the chain itself goes wrong.
//!
//! The watcher talks to a localhost mock of the node's JSON-RPC and to a real
//! in-process `ShieldedPoolServer`. "Restart" means dropping the watcher and loading a
//! new one from the same state file.
//!
//! Point numbers refer to the second review of #345.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use mastercoin_shielded::l1_bridge::{L1BridgeWatcher, OmniRpcClient, PendingPegout, BTC_ASSET_ID};
use mastercoin_shielded::pool_server::{ShieldedPoolServer, ShieldedPoolState};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::wallet_daemon::ShieldedWallet;
use mastercoin_wire::hex;

/// One whole unit in atomic units.
const UNIT: u64 = 100_000_000;
const ASSET: u32 = 1;

// Valid testnet P2WPKH addresses, so these tests still work once exit addresses are checked,
// in the bridge or with the node's `validateaddress`.
const PEG: &str = "tb1qqyqszqgpqyqszqgpqyqszqgpqyqszqgpw0yxjz";
const DEPOSIT: &str = "tb1qqgpqyqszqgpqyqszqgpqyqszqgpqyqszltzre5";
const USER_A: &str = "tb1qqvpsxqcrqvpsxqcrqvpsxqcrqvpsxqcr7mrzn4";
const USER_B: &str = "tb1qqszqgpqyqszqgpqyqszqgpqyqszqgpqy7ty85f";
const USER_C: &str = "tb1qq5zs2pg9q5zs2pg9q5zs2pg9q5zs2pg9lm9x7g";
const USER_D: &str = "tb1qqcrqvpsxqcrqvpsxqcrqvpsxqcrqvpsxwlrr47";

// ------------------------------------------------------------------ mock node

#[derive(Clone, Copy)]
enum SendReply {
    Ok,
    /// The node takes the payment, but the connection drops before it answers.
    Lost,
    InsufficientFunds,
}

#[derive(Default)]
struct Chain {
    tip: u64,
    hashes: BTreeMap<u64, String>,
    /// Omni deposits per height: (txid, whole units of `ASSET`).
    omni: BTreeMap<u64, Vec<(String, u64)>>,
    /// BTC deposit per height: (txid, decimal value).
    btc: BTreeMap<u64, (String, String)>,
    /// Omni transactions the node reports as invalid.
    invalid: BTreeSet<String>,
    /// Drop the connection when this transaction is looked up.
    fail_lookup_of: Option<String>,
    /// Params of every payment the node received.
    sends: Vec<String>,
    /// Reply to the n-th payment; `Ok` when not listed.
    replies: Vec<SendReply>,
    /// Runs when a payment arrives, before the reply.
    on_send: Option<Box<dyn Fn() + Send>>,
}

impl Chain {
    /// Set the block at `height` on branch `fork` (one hex digit) and raise the tip to it.
    fn set(&mut self, height: u64, fork: char, deposits: &[(&str, u64)]) {
        self.hashes.insert(height, format!("{fork}{height:063}"));
        self.omni.insert(
            height,
            deposits.iter().map(|(t, a)| (t.to_string(), *a)).collect(),
        );
        self.btc.remove(&height);
        self.tip = self.tip.max(height);
    }

    /// Answer one request; `None` drops the connection.
    fn answer(&mut self, req: &str) -> Option<String> {
        let is = |m: &str| req.contains(&format!("\"method\":\"{m}\""));
        let params = req.split("\"params\":").nth(1).unwrap_or("");
        let height = || -> u64 {
            let digits: String = params[1..].chars().take_while(|c| c.is_ascii_digit()).collect();
            digits.parse().unwrap()
        };
        let result = if is("getblockcount") {
            self.tip.to_string()
        } else if is("getblockhash") {
            let h = height();
            if h > self.tip {
                return Some(error(-8, "Block height out of range"));
            }
            format!("\"{}\"", self.hashes[&h])
        } else if is("getblock") {
            let (h, hash) = self.hashes.iter().find(|(_, v)| req.contains(v.as_str())).unwrap();
            let txs = match self.btc.get(h) {
                Some((txid, value)) => format!(
                    r#"{{"txid":"{txid}","vin":[{{"txid":"{}","vout":0}}],"vout":[{{"value":{value},"n":0,"scriptPubKey":{{"address":"{DEPOSIT}"}}}}]}}"#,
                    "8".repeat(64)
                ),
                None => String::new(),
            };
            format!(r#"{{"hash":"{hash}","height":{h},"tx":[{txs}]}}"#)
        } else if is("omni_listblocktransactions") {
            let txids: Vec<String> = self
                .omni
                .get(&height())
                .into_iter()
                .flatten()
                .map(|(t, _)| format!("\"{t}\""))
                .collect();
            format!("[{}]", txids.join(","))
        } else if is("omni_gettransaction") {
            if self.fail_lookup_of.as_ref().is_some_and(|t| req.contains(t.as_str())) {
                return None;
            }
            let (h, (txid, units)) = self
                .omni
                .iter()
                .flat_map(|(h, v)| v.iter().map(move |d| (h, d)))
                .find(|(_, d)| req.contains(&d.0))
                .unwrap();
            format!(
                r#"{{"txid":"{txid}","sendingaddress":"alice","referenceaddress":"{PEG}","propertyid":{ASSET},"amount":"{units}.00000000","valid":{},"confirmations":{},"block":{h}}}"#,
                !self.invalid.contains(txid),
                self.tip + 1 - h
            )
        } else if is("omni_send") || is("sendtoaddress") {
            let n = self.sends.len();
            self.sends.push(params.to_string());
            if let Some(hook) = &self.on_send {
                hook();
            }
            match self.replies.get(n).copied().unwrap_or(SendReply::Ok) {
                SendReply::Ok => format!("\"sent-{n}\""),
                SendReply::Lost => return None,
                SendReply::InsufficientFunds => return Some(error(-6, "Insufficient funds")),
            }
        } else if is("validateaddress") {
            format!(r#"{{"isvalid":{}}}"#, !params.contains("not an address"))
        } else {
            "[]".to_string()
        };
        Some(format!(r#"{{"result":{result},"error":null}}"#))
    }
}

fn error(code: i32, message: &str) -> String {
    format!(r#"{{"result":null,"error":{{"code":{code},"message":"{message}"}}}}"#)
}

/// Read one HTTP request, waiting for the whole body.
fn read_request(stream: &mut TcpStream) -> String {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let text = String::from_utf8_lossy(&raw).to_string();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let want: usize = head
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .map_or(0, |(_, v)| v.trim().parse().unwrap());
            if body.len() >= want {
                return text;
            }
        }
        match stream.read(&mut buf) {
            Ok(n) if n > 0 => raw.extend_from_slice(&buf[..n]),
            _ => return text,
        }
    }
}

// --------------------------------------------------------------- test bench

struct Bench {
    /// One bench at a time: the pool server drops slow requests, which a busy machine
    /// running many debug-build tests at once can cause.
    _turn: MutexGuard<'static, ()>,
    chain: Arc<Mutex<Chain>>,
    rpc: String,
    pool: ShieldedPoolServer,
    admin_token: String,
    wallet: ShieldedWallet,
    stop: Arc<AtomicBool>,
    dir: PathBuf,
}

impl Drop for Bench {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = fs::remove_dir_all(&self.dir);
    }
}

static NEXT_ID: AtomicU64 = AtomicU64::new(0);
static TURN: Mutex<()> = Mutex::new(());

impl Bench {
    fn new() -> Self {
        let turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
        let chain = Arc::new(Mutex::new(Chain::default()));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let rpc = listener.local_addr().unwrap().to_string();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (node, stopped) = (chain.clone(), stop.clone());
        thread::spawn(move || {
            while !stopped.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                };
                let req = read_request(&mut stream);
                let answer = node.lock().unwrap().answer(&req);
                if let Some(body) = answer {
                    let _ = stream.write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    );
                }
            }
        });

        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let token = sha256(format!("turnstile admin {id}").as_bytes());
        let state =
            ShieldedPoolState::new(sha256(format!("turnstile pool {id}").as_bytes()), vec![0, 1], 4, None)
                .unwrap();
        let pool = ShieldedPoolServer::start("127.0.0.1:0", state, token, None).unwrap();
        let wallet = ShieldedWallet::from_seed(&sha256(b"turnstile wallet"), pool.bind_addr.clone());
        let dir = std::env::temp_dir().join(format!("mc-turnstile-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self { _turn: turn, chain, rpc, pool, admin_token: hex::encode(&token), wallet, stop, dir }
    }

    /// A bench whose block 100 holds one deposit of `units`, and a watcher that scanned it.
    fn funded(units: u64) -> (Self, L1BridgeWatcher) {
        let b = Self::new();
        b.chain(|c| {
            c.set(99, 'a', &[]);
            c.set(100, 'a', &[("dep1", units)]);
        });
        let mut w = b.watcher();
        assert_eq!(w.scan_and_mint_pegins(99).unwrap().0, 1);
        assert_eq!(credited(&w), atomic(units));
        (b, w)
    }

    fn chain<T>(&self, f: impl FnOnce(&mut Chain) -> T) -> T {
        f(&mut self.chain.lock().unwrap())
    }

    fn state_path(&self) -> PathBuf {
        self.dir.join("bridge_state.json")
    }

    fn load(&self, path: &Path, assets: &[u32]) -> Result<L1BridgeWatcher, String> {
        let mut w = L1BridgeWatcher::new(
            OmniRpcClient::new(self.rpc.clone()),
            self.pool.bind_addr.clone(),
            self.admin_token.clone(),
            PEG,
            assets,
            1,
        );
        w.register_pegin_intent("alice", self.wallet.address());
        w.register_btc_deposit_address(DEPOSIT, self.wallet.address());
        w.with_state_file(path)
    }

    fn watcher(&self) -> L1BridgeWatcher {
        self.load(&self.state_path(), &[ASSET]).unwrap()
    }

    fn restart(&self, w: L1BridgeWatcher) -> L1BridgeWatcher {
        drop(w);
        self.watcher()
    }

    /// Notes minted in the pool so far.
    fn notes(&self) -> usize {
        self.pool.state.lock().unwrap().notes.len()
    }

    fn sends(&self) -> usize {
        self.chain(|c| c.sends.len())
    }

    /// Copy the state file whenever the node receives a payment: what a crash would leave.
    fn copy_state_at_send(&self) -> PathBuf {
        let (from, to) = (self.state_path(), self.dir.join("at_send.json"));
        let copy = to.clone();
        self.chain(|c| {
            c.on_send = Some(Box::new(move || {
                fs::copy(&from, &copy).unwrap();
            }))
        });
        to
    }

    fn was_paid(&self, address: &str) -> bool {
        self.chain(|c| c.sends.iter().any(|s| s.contains(address)))
    }
}

fn exit(amount_atomic: u64, address: &str) -> PendingPegout {
    PendingPegout {
        asset_id: ASSET,
        amount_atomic,
        exit_address: address.to_string(),
        release_after_epoch: 0,
    }
}

fn atomic(units: u64) -> u128 {
    u128::from(units) * u128::from(UNIT)
}

fn credited(w: &L1BridgeWatcher) -> u128 {
    w.reserve_credited.get(&ASSET).copied().unwrap_or(0)
}

fn dispatched(w: &L1BridgeWatcher) -> u128 {
    w.exits_dispatched.get(&ASSET).copied().unwrap_or(0)
}

/// Make every save fail by putting a non-empty folder where the state file belongs.
/// Unlike a read-only folder, this also works when the tests run as root.
fn break_saves(state: &Path) {
    fs::rename(state, state.with_extension("aside")).unwrap();
    fs::create_dir(state).unwrap();
    fs::write(state.join("in-the-way"), b"x").unwrap();
}

/// Undo `break_saves`, leaving the last file that was saved.
fn repair_saves(state: &Path) {
    fs::remove_dir_all(state).unwrap();
    fs::rename(state.with_extension("aside"), state).unwrap();
}

/// Write a state file with a correct checksum. `ledger` is appended to the older fields.
fn write_state(path: &Path, minted: &str, ledger: &str) {
    let payload = format!(
        "{{\"schema\":\"mastercoin-bridge-state-v1\",\"last_scanned_height\":null,\"block_hashes\":{{}},\"minted_txids\":{minted},\"pending_pegouts\":[]{ledger}}}"
    );
    let digest = hex::encode(&sha256(payload.as_bytes()));
    fs::write(path, format!("{{\"integrity_sha256\":\"{digest}\",\"state\":{payload}}}\n")).unwrap();
}

// ------------------------------------------------- counting, restarts and the ledger

/// After a restart: the node has one payment of 5 out of a reserve of 20. The spare
/// reserve matters. Without it, the limit would hide an exit that is still queued.
fn assert_paid_once_and_counted(b: &Bench, mut w: L1BridgeWatcher) {
    assert_eq!((b.sends(), credited(&w), dispatched(&w)), (1, atomic(20), atomic(5)));
    let _ = w.flush_pegouts();
    assert_eq!(b.sends(), 1, "the exit was paid twice");
    assert!(w.queue_pegout(exit(15 * UNIT + 1, USER_B)).is_err());
    w.queue_pegout(exit(15 * UNIT, USER_B)).unwrap();
}

#[test]
fn lost_reply_keeps_the_exit_counted_after_restart() {
    let (b, mut w) = Bench::funded(20);
    b.chain(|c| c.replies = vec![SendReply::Lost]);
    w.queue_pegout(exit(5 * UNIT, USER_A)).unwrap();
    assert!(w.flush_pegouts().is_err());
    assert_paid_once_and_counted(&b, b.restart(w));
}

#[test]
fn failed_save_after_the_send_keeps_the_exit_counted_after_restart() {
    let (b, mut w) = Bench::funded(20);
    w.queue_pegout(exit(5 * UNIT, USER_A)).unwrap();
    let path = b.state_path();
    b.chain(|c| c.on_send = Some(Box::new(move || break_saves(&path))));
    let result = w.flush_pegouts();
    repair_saves(&b.state_path());
    assert!(result.is_err(), "the save after the send must fail here");
    assert_paid_once_and_counted(&b, b.restart(w));
}

/// Fails if the count moves to after the pre-broadcast save.
#[test]
fn exit_is_already_counted_on_disk_when_the_node_receives_it() {
    let (b, mut w) = Bench::funded(20);
    w.queue_pegout(exit(5 * UNIT, USER_A)).unwrap();
    let at_send = b.copy_state_at_send();
    w.flush_pegouts().unwrap();
    assert_paid_once_and_counted(&b, b.load(&at_send, &[ASSET]).unwrap());
}

#[test]
fn orphaned_deposit_loses_its_credit_after_restart_too() {
    let b = Bench::new();
    b.chain(|c| {
        c.set(100, 'a', &[("dep1", 10)]);
        c.set(101, 'a', &[("dep2", 5)]);
    });
    let mut w = b.watcher();
    assert_eq!(w.scan_and_mint_pegins(100).unwrap().0, 2);
    w.queue_pegout(exit(12 * UNIT, USER_A)).unwrap();
    w.flush_pegouts().unwrap();

    b.chain(|c| c.set(101, 'b', &[]));
    assert!(w.scan_and_mint_pegins(100).unwrap().1, "reorg must be detected");
    assert_eq!((credited(&w), dispatched(&w)), (atomic(10), atomic(12)));
    assert!(w.queue_pegout(exit(1, USER_B)).is_err());

    let mut w = b.restart(w);
    assert_eq!((credited(&w), dispatched(&w)), (atomic(10), atomic(12)));
    assert!(w.queue_pegout(exit(1, USER_B)).is_err());
}

/// Follows the branch's choice to keep blocked exits in the queue, not return them.
#[test]
fn exit_blocked_by_the_reserve_stays_queued_until_it_is_backed() {
    let b = Bench::new();
    b.chain(|c| c.set(99, 'a', &[]));
    let mut w = b.watcher();
    w.pending_pegouts.push(exit(7 * UNIT, USER_A));
    for _ in 0..3 {
        assert!(w.flush_pegouts().unwrap().0.is_empty());
        w = b.restart(w);
        assert_eq!(w.pending_pegouts, vec![exit(7 * UNIT, USER_A)]);
    }

    b.chain(|c| c.set(100, 'a', &[("dep1", 7)]));
    w.scan_and_mint_pegins(99).unwrap();
    assert_eq!(w.flush_pegouts().unwrap().0.len(), 1);
    assert!(w.pending_pegouts.is_empty());
    assert_eq!(b.sends(), 1);
}

#[test]
fn unbacked_exit_does_not_block_the_backed_ones_behind_it() {
    let (b, mut w) = Bench::funded(10);
    w.pending_pegouts =
        vec![exit(15 * UNIT, USER_A), exit(5 * UNIT, USER_B), exit(5 * UNIT, USER_C), exit(1, USER_D)];
    w.flush_pegouts().unwrap();
    assert!(b.was_paid(USER_B) && b.was_paid(USER_C));
    assert!(!b.was_paid(USER_A) && !b.was_paid(USER_D));
    assert_eq!(dispatched(&w), atomic(10));
}

#[test]
fn incomplete_ledgers_are_refused_and_the_file_is_left_alone() {
    let b = Bench::new();
    let path = b.state_path();
    let fields =
        [r#","reserve_credited":{}"#, r#","exits_dispatched":{}"#, r#","reserve_credits":[]"#];

    // Control: the same file with the whole ledger loads. A new required field must be
    // added to `fields` too.
    write_state(&path, r#"["old"]"#, &fields.concat());
    b.load(&path, &[ASSET]).unwrap();

    // No ledger at all, although deposits were minted.
    write_state(&path, r#"["old"]"#, "");
    let before = fs::read(&path).unwrap();
    assert!(b.load(&path, &[ASSET]).is_err());
    assert_eq!(before, fs::read(&path).unwrap());

    for mask in 1u8..7 {
        let part: String = (0..3).filter(|i| mask & (1 << i) != 0).map(|i| fields[i]).collect();
        write_state(&path, "[]", &part);
        assert!(b.load(&path, &[ASSET]).is_err(), "accepted: {part}");
    }
    for bad in ["null", "0", "[]", "\"x\""] {
        let ledger =
            format!(r#","reserve_credited":{{}},"exits_dispatched":{bad},"reserve_credits":[]"#);
        write_state(&path, "[]", &ledger);
        assert!(b.load(&path, &[ASSET]).is_err(), "accepted exits_dispatched {bad}");
    }
}

/// The other side of point 2: dropping the half-scanned block's credits must
/// not lose them when the same block is scanned again.
#[test]
fn retrying_a_half_scanned_block_credits_each_deposit_once() {
    let b = Bench::new();
    b.chain(|c| {
        c.set(99, 'a', &[]);
        c.set(100, 'a', &[("dep1", 10), ("dep2", 1)]);
        c.fail_lookup_of = Some("dep2".into());
    });
    let mut w = b.watcher();
    assert!(w.scan_and_mint_pegins(99).is_err());
    b.chain(|c| c.fail_lookup_of = None);
    w.scan_and_mint_pegins(99).unwrap();
    assert_eq!(credited(&w), atomic(11));
    assert_eq!(credited(&b.restart(w)), atomic(11));
}

/// The other side of point 1: the deposit must be checked again, not just
/// credited again.
#[test]
fn deposit_that_became_invalid_is_not_credited_when_mined_again() {
    let (b, mut w) = Bench::funded(10);
    b.chain(|c| {
        c.set(100, 'b', &[("dep1", 10)]);
        c.invalid.insert("dep1".into());
    });
    assert_eq!(w.scan_and_mint_pegins(99).unwrap(), (0, true));
    assert_eq!(credited(&w), 0);
}

// ------------------------------- point 1: a deposit that is mined again is credited again

fn deposit_mined_again(new_height: u64) {
    let (b, mut w) = Bench::funded(10);
    b.chain(|c| {
        c.set(100, 'b', &[]);
        c.set(new_height, 'b', &[("dep1", 10)]);
    });
    let (minted, reorg) = w.scan_and_mint_pegins(99).unwrap();
    assert!(reorg);
    assert_eq!((minted, b.notes()), (0, 1), "the deposit must not be minted twice");
    assert_eq!(credited(&w), atomic(10), "the deposit is confirmed on the active chain");

    let mut w = b.restart(w);
    w.queue_pegout(exit(10 * UNIT, USER_A)).unwrap();
    assert_eq!(w.flush_pegouts().unwrap().0.len(), 1);

    // The new credit belongs to the new height, so another reorg there removes it.
    b.chain(|c| c.set(new_height, 'c', &[]));
    w.scan_and_mint_pegins(99).unwrap();
    assert_eq!(credited(&w), 0);
}

#[test]
fn deposit_mined_again_at_the_same_height_keeps_its_reserve() {
    deposit_mined_again(100);
}

#[test]
fn deposit_mined_again_one_block_later_keeps_its_reserve() {
    deposit_mined_again(101);
}

#[test]
fn btc_deposit_mined_again_keeps_its_reserve() {
    let deposit = ("c".repeat(64), "0.00200000".to_string());
    let b = Bench::new();
    b.chain(|c| {
        c.set(99, 'a', &[]);
        c.set(100, 'a', &[]);
        c.btc.insert(100, deposit.clone());
    });
    let mut w = b.load(&b.state_path(), &[BTC_ASSET_ID]).unwrap();
    assert_eq!(w.scan_and_mint_pegins(99).unwrap().0, 1);
    assert_eq!(w.reserve_credited.get(&BTC_ASSET_ID), Some(&200_000));

    b.chain(|c| {
        c.set(100, 'b', &[]);
        c.btc.insert(100, deposit);
    });
    assert_eq!(w.scan_and_mint_pegins(99).unwrap(), (0, true));
    assert_eq!(b.notes(), 1, "the deposit must not be minted twice");
    assert_eq!(w.reserve_credited.get(&BTC_ASSET_ID), Some(&200_000));
}

#[test]
fn node_one_block_behind_for_a_moment_keeps_the_reserve() {
    let (b, mut w) = Bench::funded(10);
    b.chain(|c| c.tip = 99);
    w.scan_and_mint_pegins(99).unwrap();
    b.chain(|c| c.tip = 100); // same chain, same hashes
    w.scan_and_mint_pegins(99).unwrap();
    assert_eq!(credited(&w), atomic(10), "no block was ever replaced");
}

// --------------------------------- point 2: credits from a block that was only half scanned

#[test]
fn credit_from_a_half_scanned_block_does_not_survive_its_reorg() {
    let b = Bench::new();
    b.chain(|c| {
        c.set(99, 'a', &[]);
        c.set(100, 'a', &[("dep1", 10), ("dep2", 1)]);
        c.fail_lookup_of = Some("dep2".into());
    });
    let mut w = b.watcher();
    assert!(w.scan_and_mint_pegins(99).is_err(), "the node drops out on the second deposit");
    assert_eq!(w.last_scanned_height, Some(99));

    b.chain(|c| {
        c.fail_lookup_of = None;
        c.set(100, 'b', &[]);
        c.set(101, 'b', &[]);
    });
    w.scan_and_mint_pegins(99).unwrap();
    assert_eq!(credited(&w), 0, "neither deposit is on the active chain");
    assert!(w.queue_pegout(exit(10 * UNIT, USER_A)).is_err());
    w.flush_pegouts().unwrap();
    assert_eq!(b.sends(), 0);
}

// ----------------------------------------- point 3: one failed send must not lose the rest

/// Every exit is either with the node and counted, or still queued and not counted.
fn assert_no_exit_lost(b: &Bench, w: &L1BridgeWatcher, exits: usize, units_each: u64) {
    assert_eq!(b.sends() + w.pending_pegouts.len(), exits, "an exit that was never sent is gone");
    assert_eq!(dispatched(w), atomic(units_each) * b.sends() as u128);
}

#[test]
fn failed_send_keeps_the_rest_of_the_batch_queued() {
    let (b, mut w) = Bench::funded(9);
    for to in [USER_A, USER_B, USER_C] {
        w.queue_pegout(exit(3 * UNIT, to)).unwrap();
    }
    b.chain(|c| c.replies = vec![SendReply::InsufficientFunds]);
    let _ = w.flush_pegouts();
    assert!(b.sends() >= 1);
    assert_no_exit_lost(&b, &w, 3, 3);

    let mut w = b.restart(w);
    assert_no_exit_lost(&b, &w, 3, 3);
    w.flush_pegouts().unwrap();
    assert_eq!((b.sends(), dispatched(&w)), (3, atomic(9)));
    assert!([USER_A, USER_B, USER_C].iter().all(|to| b.was_paid(to)));
}

#[test]
fn failed_save_before_the_send_keeps_the_batch_queued() {
    let (b, mut w) = Bench::funded(10);
    for to in [USER_A, USER_B] {
        w.queue_pegout(exit(5 * UNIT, to)).unwrap();
    }
    break_saves(&b.state_path());
    let result = w.flush_pegouts();
    repair_saves(&b.state_path());
    assert!(result.is_err());
    assert_eq!(b.sends(), 0);
    assert_no_exit_lost(&b, &w, 2, 5);

    w.flush_pegouts().unwrap();
    assert_eq!((b.sends(), dispatched(&w)), (2, atomic(10)));
}

#[test]
fn invalid_exit_address_is_refused_when_queued() {
    let (_b, mut w) = Bench::funded(10);
    assert!(w.queue_pegout(exit(UNIT, "not an address")).is_err());
    assert!(w.queue_pegout_at_epoch(ASSET, UNIT, "not an address", 0).is_err());
    assert!(w.pending_pegouts.is_empty());
    w.queue_pegout(exit(UNIT, USER_A)).unwrap();
    w.queue_pegout_at_epoch(ASSET, UNIT, USER_B, 0).unwrap();
}

/// An invalid address can still be in the queue, for example from an older state file.
#[test]
fn invalid_address_already_queued_does_not_lose_other_exits() {
    // Sending order is random, and only an exit sent after the invalid one can be lost.
    for _ in 0..5 {
        let (b, mut w) = Bench::funded(9);
        w.pending_pegouts = vec![
            exit(3 * UNIT, "not an address"),
            exit(3 * UNIT, USER_A),
            exit(3 * UNIT, USER_B),
        ];
        let _ = w.flush_pegouts();
        let w = b.restart(w);
        for to in [USER_A, USER_B] {
            let queued = w.pending_pegouts.iter().any(|e| e.exit_address == to);
            assert!(b.was_paid(to) != queued, "{to}: neither paid nor queued, or both");
        }
    }
}

#[test]
fn state_file_names_the_exit_being_sent() {
    let (b, mut w) = Bench::funded(5);
    w.queue_pegout(exit(5 * UNIT, USER_A)).unwrap();
    let at_send = b.copy_state_at_send();
    w.flush_pegouts().unwrap();
    let saved = fs::read_to_string(&at_send).unwrap();
    assert!(saved.contains(USER_A), "after a crash here nothing says who was being paid: {saved}");
}

// -------------------------------- point 4: a shortfall stops peg-outs until an operator acts

#[test]
fn new_deposit_does_not_lift_the_stop_after_a_shortfall() {
    let (b, mut w) = Bench::funded(10);
    w.queue_pegout(exit(10 * UNIT, USER_A)).unwrap();
    w.flush_pegouts().unwrap();
    b.chain(|c| c.set(100, 'b', &[]));
    w.scan_and_mint_pegins(99).unwrap();
    assert!(credited(&w) < dispatched(&w), "paid out 10 that is no longer backed");

    b.chain(|c| c.set(101, 'b', &[("dep2", 15)]));
    w.scan_and_mint_pegins(99).unwrap();
    assert!(w.queue_pegout(exit(5 * UNIT, USER_B)).is_err());

    let mut w = b.restart(w);
    assert!(w.queue_pegout(exit(5 * UNIT, USER_B)).is_err(), "a restart must not lift it either");
    assert!(w.queue_pegout_at_epoch(ASSET, 5 * UNIT, USER_B, 0).is_err());
    w.pending_pegouts.push(exit(5 * UNIT, USER_B));
    let _ = w.flush_pegouts();
    assert_eq!(b.sends(), 1, "the stop must also cover exits that are already queued");
}

// ------------------------------------- point 5: check the whole exit before splitting it

#[test]
fn unbacked_exit_is_not_part_paid_when_splitting() {
    let (b, mut w) = Bench::funded(10);
    w.canonical_split_enabled = true;
    w.pending_pegouts = vec![exit(15 * UNIT, USER_A), exit(5 * UNIT, USER_B)];
    w.flush_pegouts().unwrap();
    assert!(!b.was_paid(USER_A), "15 does not fit in a reserve of 10");
    assert!(b.was_paid(USER_B));
    assert_eq!(dispatched(&w), atomic(5));
}

// ------------------------------------------------------------------- smaller points

#[test]
fn blocked_exit_is_not_both_kept_and_returned() {
    let (b, mut w) = Bench::funded(5);
    w.pending_pegouts.push(exit(6 * UNIT, USER_A));
    let (_, returned) = w.flush_pegouts().unwrap();
    assert_eq!(returned.len() + w.pending_pegouts.len(), 1);

    // A caller that queues what it got back must not cause a second payment.
    b.chain(|c| c.set(101, 'a', &[("dep2", 15)]));
    w.scan_and_mint_pegins(99).unwrap();
    for e in returned {
        w.queue_pegout(e).unwrap();
    }
    w.flush_pegouts().unwrap();
    assert_eq!(b.sends(), 1);
}

#[test]
fn huge_dispatched_total_does_not_wrap() {
    let b = Bench::new();
    let ledger = format!(
        r#","reserve_credited":{{"1":5}},"exits_dispatched":{{"1":{}}},"reserve_credits":[{{"asset_id":1,"txid":"d","height":1,"amount_atomic":5}}]"#,
        u128::MAX
    );
    write_state(&b.state_path(), r#"["d"]"#, &ledger);
    // Refusing the file is fine too.
    if let Ok(mut w) = b.load(&b.state_path(), &[ASSET]) {
        assert!(w.queue_pegout(exit(5, USER_A)).is_err());
        w.pending_pegouts.push(exit(5, USER_A));
        let _ = w.flush_pegouts();
    }
    assert_eq!(b.sends(), 0);
}
