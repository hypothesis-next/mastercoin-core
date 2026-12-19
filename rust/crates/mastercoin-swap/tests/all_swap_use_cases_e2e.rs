//! Comprehensive End-to-End & Adversarial Integration Suite Covering **All** Mastercoin Swap
//! & Privacy Use Cases:
//!
//! 1. **Shielded Bitcoin (`BTC_ASSET_ID = 0`, `sBTC`) <-> Monero (`XMR`)** via live
//!    `ShieldedPoolServer`, `MakerSwapServer`, `TakerSwapClient`, Monero-style PQ `msc1...`
//!    subaddresses (Envelope v3), automatic `monero-wallet-rpc` sweeping, and WAL crash replay.
//! 2. **Shielded Mastercoin Assets (`1` = `sMSC`, `31` = `sUSDT`, `#99` = Smart Property) <-> `XMR`**
//!    via `SwapSession<ShieldedPoolLeg, MoneroAdapterLeg>`.
//! 3. **Adversarial Shielded Swap Security**: Maker front-running / double-spend prevention,
//!    Taker zero-trust wrong-amount / wrong-asset envelope rejection, forged claim rejection,
//!    early refund rejection, and strictly disjoint `claim` (`epoch < refund_epoch`) vs.
//!    `refund` (`epoch >= refund_epoch`) timelock windows.
//! 4. **L1 Mastercoin / Omni Token (`MSC #1`, `USDT #31`) <-> `XMR`** via `MakerSwapServer`
//!    (`SwapAssetMode::L1Omni`), `OmniPropertyLeg`, Class C highest-`vout` `strReference` claim,
//!    on-chain Taproot witness secret extraction, and BIP-68 CSV Tapscript refund.
//! 5. **Cross-Layer Submarine Swaps (`L1 Taproot BTC <-> Shielded sUSDT / sBTC`)** via
//!    `SwapSession<BitcoinTaprootLeg, ShieldedPoolLeg>`, breaking L1 peg-in/peg-out linkability.
//! 6. **In-Pool Non-Custodial 2-Party Shielded <-> Shielded Atomic DEX Swaps (`sBTC <-> sMSC`,
//!    `sBTC <-> sUSDT`)** via 2-round Schnorr balance aggregation + independent Triptych proofs.
//! 7. **Shielded `sBTC` / L1 `BTC` <-> Litecoin (`LTC` `ltc1p...`)** via `UtxoTaprootLeg`.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mastercoin_shielded::l1_bridge::BTC_ASSET_ID;
use mastercoin_shielded::pool_server::{ShieldedPoolServer, ShieldedPoolState};
use mastercoin_shielded::sha256::sha256 as shielded_sha256;
use mastercoin_shielded::wallet_daemon::{
    build_hybrid_pegin_note, ShieldedRecipient, ShieldedWallet,
};

use mastercoin_swap::btc_rpc::BitcoinRpcClient;
use mastercoin_swap::daemon::{
    derive_2of2_monero_lock_spend_pk, MakerConfig, MakerLiveBackend, MakerSwapServer,
    SwapAssetMode, TakerSwapClient,
};
use mastercoin_swap::dleq::{
    ed_mul_g_ct, ed_point_to_bytes, ed_reduce_mod_l, generate_adaptor_secret,
    map_secp_adaptor_secret_to_ed_scalar, prove_cross_curve_dleq, ED_L, REQUIRED_DLEQ_ROUNDS, U256,
};
use mastercoin_swap::journal::{
    OmniJournalMeta, ShieldedJournalMeta, SwapJournal, SwapJournalRecord, SwapJournalSecrets,
    SwapPhase, SwapRole,
};
use mastercoin_swap::live::{
    broadcast_omni_taproot_claim, extract_secret_from_confirmed_taproot_tx,
    poll_omni_lock_confirmations, resume_swap_from_journal,
};
use mastercoin_swap::monero_leg::{
    combine_monero_spend_keys, encode_monero_standard_address, monero_public_from_secret_le,
    MoneroAdapterLeg, MoneroNetwork, MoneroWalletRpcClient,
};
use mastercoin_swap::omni_leg::{OmniPropertyLeg, OMNI_REFERENCE_DUST_SATS};
use mastercoin_swap::secp340::{
    bip340_adaptor_presign, mul_g_ct, taproot_tweak_seckey, AffinePoint, Bip340AdaptorPreSig,
    Scalar, N as SECP_N,
};
use mastercoin_swap::shielded_leg::{execute_2party_shielded_dex_swap, ShieldedPoolLeg};
use mastercoin_swap::swap_leg::{SwapLeg, SwapQuote, SwapSession, SwapState};
use mastercoin_swap::taproot_leg::{BitcoinTaprootLeg, TaprootLockDescriptor, TaprootNetwork};
use mastercoin_swap::utxo_leg::{UtxoChainParams, UtxoTaprootLeg, UtxoTaprootLockDescriptor};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::OutPoint;

fn unique_temp_path(prefix: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("{prefix}-{}-{nanos}.wal", std::process::id()))
}

fn seed_pegin(
    pool: &ShieldedPoolServer,
    wallet: &ShieldedWallet,
    asset_id: u32,
    amount: u64,
    memo: &[u8],
) {
    let (c, p, env) = build_hybrid_pegin_note(&wallet.address(), asset_id, amount, memo).unwrap();
    pool.state.lock().unwrap().peg_in(c, p, env).unwrap();
}

/// Spawn a minimal mock `monero-wallet-rpc` server recording `transfer`, `generate_from_keys`,
/// `get_transfers`, and `sweep_all`.
fn spawn_mock_monero_rpc(
    expected_piconero: u64,
) -> (
    String,
    Arc<AtomicBool>,
    Arc<Mutex<Vec<String>>>,
    thread::JoinHandle<()>,
) {
    spawn_mock_monero_rpc_with_confs(expected_piconero, 12)
}

fn spawn_mock_monero_rpc_with_confs(
    expected_piconero: u64,
    confs: u64,
) -> (
    String,
    Arc<AtomicBool>,
    Arc<Mutex<Vec<String>>>,
    thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let calls_bg = calls.clone();

    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 8192];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    calls_bg.lock().unwrap().push(req.clone());
                    let body = if req.contains(r#""method":"generate_from_keys""#) {
                        r#"{"jsonrpc":"2.0","id":"0","result":{"address":"5mock","info":"ok"}}"#
                            .to_string()
                    } else if req.contains(r#""method":"refresh""#) {
                        r#"{"jsonrpc":"2.0","id":"0","result":{"blocks_fetched":10}}"#.to_string()
                    } else if req.contains(r#""method":"transfer""#) {
                        format!(
                            r#"{{"jsonrpc":"2.0","id":"0","result":{{"tx_hash":"{}"}}}}"#,
                            "d".repeat(64)
                        )
                    } else if req.contains(r#""method":"sweep_all""#) {
                        format!(
                            r#"{{"jsonrpc":"2.0","id":"0","result":{{"tx_hash_list":["{}"]}}}}"#,
                            "e".repeat(64)
                        )
                    } else if req.contains(r#""method":"get_transfers""#) {
                        format!(
                            r#"{{"jsonrpc":"2.0","id":"0","result":{{"in":[{{"txid":"{}","amount":{},"confirmations":{}}}]}}}}"#,
                            "c".repeat(64),
                            expected_piconero,
                            confs
                        )
                    } else {
                        r#"{"jsonrpc":"2.0","id":"0","result":{"height":100}}"#.to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });
    (addr, stop, calls, handle)
}

#[test]
fn test_use_case_1_shielded_bitcoin_sbtc_to_monero_xmr_full_daemon_and_subaddress_e2e() {
    let wal_path = unique_temp_path("sbtc-xmr-swap");
    let pool_id = shielded_sha256(b"sbtc-xmr-multi-asset-pool");
    let admin_token = shielded_sha256(b"sbtc-admin");
    // Multi-asset shielded pool: 0 = Shielded BTC, 1 = Shielded MSC, 31 = Shielded USDT, 99 = Smart Property
    let allowed = vec![BTC_ASSET_ID, 1, 31, 99];
    let state = ShieldedPoolState::new(pool_id, allowed.clone(), 4, Some(wal_path.clone())).unwrap();
    let mut pool = ShieldedPoolServer::start("127.0.0.1:0", state, admin_token, None).unwrap();

    let maker_wallet = ShieldedWallet::from_seed(&sha256(b"maker-sbtc"), pool.bind_addr.clone());
    let taker_wallet = ShieldedWallet::from_seed(&sha256(b"taker-sbtc"), pool.bind_addr.clone());
    let decoy1 = ShieldedWallet::from_seed(&sha256(b"decoy1"), pool.bind_addr.clone());
    let decoy2 = ShieldedWallet::from_seed(&sha256(b"decoy2"), pool.bind_addr.clone());
    let decoy3 = ShieldedWallet::from_seed(&sha256(b"decoy3"), pool.bind_addr.clone());

    // Maker has 250,000 sats of Shielded Bitcoin (BTC_ASSET_ID = 0); decoys hold mixed assets
    seed_pegin(&pool, &maker_wallet, BTC_ASSET_ID, 250_000, b"pegin:sbtc");
    seed_pegin(&pool, &decoy1, 1, 100_000_000, b"pegin:smsc");
    seed_pegin(&pool, &decoy2, 31, 50_000_000, b"pegin:susdt");
    seed_pegin(&pool, &decoy3, 99, 10_000, b"pegin:prop99");

    // Mock Monero Stagenet RPC so Taker funds XMR, Maker verifies >=10 confs BEFORE locking sBTC,
    // and Maker automatically sweeps the 2-of-2 XMR lock once Taker claims sBTC!
    let (xmr_rpc_addr, stop_xmr, xmr_calls, xmr_handle) = spawn_mock_monero_rpc(750_000_000_000);

    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"maker-int-sk"));
    let refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"maker-ref-sk"));
    let view_sk = ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"maker-xmr-view")));
    let view_sk_le = view_sk.to_le_bytes();
    let xmr_view_pk = ed_point_to_bytes(ed_mul_g_ct(view_sk));
    let maker_xmr_dest =
        encode_monero_standard_address(MoneroNetwork::Stagenet, &[0x33u8; 32], &xmr_view_pk);

    let cfg = MakerConfig {
        internal_sk,
        refund_xonly: mul_g_ct(refund_sk).x_only_bytes(),
        xmr_view_pk,
        btc_network: TaprootNetwork::Signet,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 150_000,
        xmr_amount_piconero: 750_000_000_000,
        csv_refund_blocks: 144,
        context: "mastercoin-swap:sbtc-xmr:v1".to_string(),
    };
    let live = MakerLiveBackend {
        journal: None,
        btc_rpc: None,
        xmr_rpc: Some(MoneroWalletRpcClient::new(xmr_rpc_addr.clone())),
        refund_sk: Some(refund_sk),
        xmr_view_sk_le: Some(view_sk_le),
        xmr_claim_dest_address: Some(maker_xmr_dest),
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_fee_sats: 500,
    };
    let maker_w_arc = Arc::new(Mutex::new(maker_wallet));
    let mut maker_srv = MakerSwapServer::start_with_mode(
        "127.0.0.1:0",
        cfg,
        SwapAssetMode::ShieldedPool {
            pool_addr: pool.bind_addr.clone(),
            asset_id: BTC_ASSET_ID,
            shielded_amount: 150_000,
            refund_epoch_delta: 3,
        },
        Some(live),
        Some(maker_w_arc.clone()),
    )
    .unwrap();

    // Taker executes full sBTC <-> XMR swap receiving into a fresh Monero-style PQ subaddress (account 2)!
    let taker_w_arc = Arc::new(Mutex::new(taker_wallet));
    let taker_xmr_rpc = MoneroWalletRpcClient::new(xmr_rpc_addr);
    let client = TakerSwapClient::new(maker_srv.bind_addr.clone());
    let (quote, proposal, lock_resp, settlement) = client
        .execute_shielded_negotiation(taker_w_arc.clone(), pool_id, Some(&taker_xmr_rpc), Some(2))
        .unwrap();

    assert_eq!(proposal.shielded_asset_id, BTC_ASSET_ID);
    assert_eq!(proposal.shielded_amount, 150_000);
    assert_eq!(lock_resp.expected_pool_id, pool_id);
    assert_eq!(quote.xmr_amount_piconero, 750_000_000_000);
    assert_eq!(settlement.status, "claimed");
    assert!(settlement.cross_curve_secret_verified);

    // Verify Taker owns 150,000 sats of Shielded BTC on subaddress account 2 AND can spend it privately!
    {
        let mut tw = taker_w_arc.lock().unwrap();
        tw.sync_from_pool().unwrap();
        assert_eq!(tw.balances().get(&BTC_ASSET_ID).copied(), Some(150_000));
        assert_eq!(
            tw.subaddress_balances_by_account()
                .get(&2)
                .and_then(|m| m.get(&BTC_ASSET_ID))
                .copied(),
            Some(150_000)
        );
        // Spend 50,000 sats of claimed Shielded BTC to decoy1 to prove full note spendability
        tw.send_private(&decoy1.address(), BTC_ASSET_ID, 50_000, b"post-swap-sbtc-spend")
            .unwrap();
        tw.sync_from_pool().unwrap();
        assert_eq!(tw.balances().get(&BTC_ASSET_ID).copied(), Some(100_000));
    }

    // Verify Maker received their 100,000-sat Shielded BTC change AND swept XMR via monero-wallet-rpc!
    {
        let mut mw = maker_w_arc.lock().unwrap();
        mw.sync_from_pool().unwrap();
        assert_eq!(mw.balances().get(&BTC_ASSET_ID).copied(), Some(100_000));
    }
    let recorded_xmr = xmr_calls.lock().unwrap().join("\n");
    assert!(recorded_xmr.contains(r#""method":"transfer""#));
    assert!(recorded_xmr.contains(r#""method":"get_transfers""#));
    assert!(recorded_xmr.contains(r#""method":"generate_from_keys""#));
    assert!(recorded_xmr.contains(r#""method":"sweep_all""#));

    // Verify WAL crash replay matches live state_root byte-for-byte!
    let live_root = pool.state.lock().unwrap().state_root();
    let (replayed, torn) = ShieldedPoolState::replay_from_wal(pool_id, allowed, 4, &wal_path).unwrap();
    assert_eq!(torn, 0);
    assert_eq!(replayed.state_root(), live_root);

    maker_srv.stop();
    pool.stop();
    stop_xmr.store(true, Ordering::Relaxed);
    let _ = xmr_handle.join();
    let _ = std::fs::remove_file(&wal_path);
}

#[test]
fn test_use_case_2_shielded_msc_usdt_and_smart_property_to_xmr_swap_session_e2e() {
    let pool_id = shielded_sha256(b"shielded-tokens-xmr-pool");
    let admin_token = shielded_sha256(b"tokens-admin");
    let state = ShieldedPoolState::new(pool_id, vec![BTC_ASSET_ID, 1, 31, 777], 4, None).unwrap();
    let mut pool = ShieldedPoolServer::start("127.0.0.1:0", state, admin_token, None).unwrap();

    let mut maker = ShieldedWallet::from_seed(&sha256(b"maker-tokens"), pool.bind_addr.clone());
    let taker = ShieldedWallet::from_seed(&sha256(b"taker-tokens"), pool.bind_addr.clone());
    let d1 = ShieldedWallet::from_seed(&sha256(b"d1"), pool.bind_addr.clone());
    let d2 = ShieldedWallet::from_seed(&sha256(b"d2"), pool.bind_addr.clone());

    // Seed Maker with Shielded MSC (1), Shielded USDT (31), and Shielded Smart Property (#777)
    seed_pegin(&pool, &maker, 1, 500_000_000, b"smsc");
    seed_pegin(&pool, &maker, 31, 1_000_000_000, b"susdt");
    seed_pegin(&pool, &maker, 777, 42_000, b"sprop777");
    seed_pegin(&pool, &d1, BTC_ASSET_ID, 80_000, b"sbtc-decoy");
    seed_pegin(&pool, &d2, 1, 10_000, b"smsc-decoy");

    let (xmr_rpc_addr, stop_xmr, _xmr_calls, xmr_handle) =
        spawn_mock_monero_rpc(300_000_000_000);
    let taker_arc = Arc::new(Mutex::new(taker));

    for (asset_id, swap_amt) in [(1u32, 200_000_000u64), (31u32, 400_000_000u64), (777u32, 42_000u64)] {
        let (secret, t_secp, t_ed) = generate_adaptor_secret();
        let taker_addr_str = taker_arc
            .lock()
            .unwrap()
            .address()
            .encode_unified()
            .unwrap();
        let lock = maker
            .lock_adaptor_swap(
                &ShieldedRecipient::decode_unified(&taker_addr_str).unwrap(),
                asset_id,
                swap_amt,
                &t_secp,
                5,
                b"token-xmr",
            )
            .unwrap();

        // 2-party Monero spend key: S_lock = S_local + T_ed
        let local_share_scalar = ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"maker-xmr-share")));
        let local_share_le = local_share_scalar.to_le_bytes();
        let combined_expected_le =
            combine_monero_spend_keys(Some(&local_share_le), &secret.to_secp_scalar().to_be_bytes())
                .unwrap();
        let lock_spend_pk = monero_public_from_secret_le(&combined_expected_le);
        let lock_view_pk = [0x44u8; 32];
        let dest_addr =
            encode_monero_standard_address(MoneroNetwork::Stagenet, &[0x55u8; 32], &lock_view_pk);

        let leg_a = ShieldedPoolLeg {
            pool_addr: pool.bind_addr.clone(),
            expected_pool_id: pool_id,
            socks5_proxy: None,
            swap_id: lock.swap_id,
            asset_id,
            expected_amount: swap_amt,
            t_secp,
            expected_t_ed: Some(t_ed),
            taker_msc1_address: taker_addr_str,
            taker_wallet: Some(taker_arc.clone()),
            maker_wallet: None,
        };
        let leg_b = MoneroAdapterLeg {
            network: MoneroNetwork::Stagenet,
            lock_spend_pk,
            lock_view_pk,
            local_spend_share: Some(local_share_le),
            claim_wallet_provision: None,
            claim_dest_address: dest_addr.clone(),
            refund_dest_address: dest_addr,
            refund_provision: None,
            min_confs: 10,
            rpc: MoneroWalletRpcClient::new(xmr_rpc_addr.clone()),
        };
        let quote = SwapQuote {
            swap_id: lock.swap_id,
            leg_a_asset: leg_a.asset_symbol().to_string(),
            leg_a_amount: swap_amt,
            leg_b_asset: "XMR".to_string(),
            leg_b_amount: 300_000_000_000,
            leg_a_refund_blocks: 5,
            leg_b_refund_blocks: 10,
        };

        let mut session = SwapSession::new(quote, leg_a, leg_b);
        session.confirm_leg_a_lock().unwrap();
        session.confirm_leg_b_lock().unwrap();
        let (_claim_shielded, claim_xmr) = session
            .settle_atomic(&secret.to_secp_scalar().to_be_bytes())
            .unwrap();
        assert_eq!(session.state, SwapState::Claimed);
        assert_eq!(claim_xmr.txid_or_hex, "e".repeat(64));
    }

    let bals = taker_arc.lock().unwrap().balances();
    assert_eq!(bals.get(&1).copied(), Some(200_000_000));
    assert_eq!(bals.get(&31).copied(), Some(400_000_000));
    assert_eq!(bals.get(&777).copied(), Some(42_000));

    pool.stop();
    stop_xmr.store(true, Ordering::Relaxed);
    let _ = xmr_handle.join();
}

#[test]
fn test_use_case_3_shielded_swap_anti_frontrun_disjoint_timelock_and_timeout_refund_e2e() {
    let pool_id = shielded_sha256(b"adversarial-swap-pool");
    let admin_token = shielded_sha256(b"adv-admin");
    let state = ShieldedPoolState::new(pool_id, vec![BTC_ASSET_ID, 1], 4, None).unwrap();
    let mut pool = ShieldedPoolServer::start("127.0.0.1:0", state, admin_token, None).unwrap();

    let mut maker = ShieldedWallet::from_seed(&sha256(b"adv-maker"), pool.bind_addr.clone());
    // Separate clone of Maker wallet BEFORE lock to simulate malicious Maker attempting a double-spend!
    let mut malicious_maker_clone =
        ShieldedWallet::from_seed(&sha256(b"adv-maker"), pool.bind_addr.clone());
    let taker = ShieldedWallet::from_seed(&sha256(b"adv-taker"), pool.bind_addr.clone());
    let d1 = ShieldedWallet::from_seed(&sha256(b"adv-d1"), pool.bind_addr.clone());
    let d2 = ShieldedWallet::from_seed(&sha256(b"adv-d2"), pool.bind_addr.clone());
    let d3 = ShieldedWallet::from_seed(&sha256(b"adv-d3"), pool.bind_addr.clone());

    seed_pegin(&pool, &maker, BTC_ASSET_ID, 200_000, b"maker-sbtc");
    seed_pegin(&pool, &d1, BTC_ASSET_ID, 50_000, b"d1");
    seed_pegin(&pool, &d2, 1, 50_000, b"d2");
    seed_pegin(&pool, &d3, 1, 50_000, b"d3");

    // Pre-sync malicious clone so it caches the unspent note before Maker locks the swap
    malicious_maker_clone.sync_from_pool().unwrap();

    let (secret, t_secp, t_ed) = generate_adaptor_secret();
    let taker_addr_str = taker.address().encode_unified().unwrap();
    let lock = maker
        .lock_adaptor_swap(
            &ShieldedRecipient::Primary(taker.address()),
            BTC_ASSET_ID,
            120_000,
            &t_secp,
            2, // refund_epoch = 2 (current epoch = 0)
            b"sbtc-lock",
        )
        .unwrap();

    // 1. Adversarial front-run attempt: malicious Maker tries to spend the locked note directly!
    //    Because `POST /v2/swap/lock` reserved the canonical Triptych nullifier, sync marks it spent
    //    and even raw replay of `lock.refund_tx` via `submit_transfer_m2` is rejected!
    let raw_frontrun_err = pool
        .state
        .lock()
        .unwrap()
        .submit_transfer_m2(&lock.refund_tx.serialize())
        .unwrap_err();
    assert!(raw_frontrun_err.contains("nullifier already spent"));
    assert!(malicious_maker_clone
        .send_private(&d1.address(), BTC_ASSET_ID, 100_000, b"rug")
        .is_err());

    let taker_arc = Arc::new(Mutex::new(taker));
    let maker_arc = Arc::new(Mutex::new(maker));
    let leg = ShieldedPoolLeg {
        pool_addr: pool.bind_addr.clone(),
        expected_pool_id: pool_id,
        socks5_proxy: None,
        swap_id: lock.swap_id,
        asset_id: BTC_ASSET_ID,
        expected_amount: 120_000,
        t_secp,
        expected_t_ed: Some(t_ed),
        taker_msc1_address: taker_addr_str.clone(),
        taker_wallet: Some(taker_arc.clone()),
        maker_wallet: Some(maker_arc.clone()),
    };

    // 2. Zero-trust Taker verification catches wrong amount OR wrong asset_id!
    assert!(leg.verify_lock(120_000).is_ok());
    assert!(leg.verify_lock(120_001).is_err(), "must reject underfunded output");
    let mut wrong_asset_leg = leg.clone();
    wrong_asset_leg.asset_id = 1; // Taker expects sMSC, Maker locked sBTC
    assert!(
        wrong_asset_leg.verify_lock(120_000).is_err(),
        "must reject asset_id mismatch inside blinded envelope"
    );

    // 3. Forged secret claim rejected
    assert!(leg.claim_with_secret(&[0x55u8; 32]).is_err());

    // 4. Premature refund before refund_epoch (epoch 0 < 2, epoch 1 < 2) rejected!
    assert!(leg.build_refund().is_err());
    pool.state.lock().unwrap().flush_epoch(None).unwrap(); // epoch -> 1
    assert!(leg.build_refund().is_err());

    // 5. Advance pool to refund_epoch = 2 -> late Taker claim MUST be rejected (disjoint windows!)
    pool.state.lock().unwrap().flush_epoch(None).unwrap(); // epoch -> 2
    assert!(
        leg.claim_with_secret(&secret.to_secp_scalar().to_be_bytes())
            .is_err(),
        "late claim at/after refund_epoch must be rejected"
    );

    // 6. Maker timeout refund succeeds cleanly and restores Maker's full 200,000-sat sBTC balance!
    let refund_art = leg.build_refund().unwrap();
    assert!(!refund_art.txid_or_hex.is_empty());
    assert_eq!(
        maker_arc.lock().unwrap().balances().get(&BTC_ASSET_ID).copied(),
        Some(200_000)
    );
    assert_eq!(
        taker_arc.lock().unwrap().balances().get(&BTC_ASSET_ID).copied(),
        None
    );
    // Double-refund rejected
    assert!(leg.build_refund().is_err());

    pool.stop();
}

#[test]
fn test_use_case_4_l1_omni_property_to_monero_xmr_daemon_and_onchain_witness_extraction_e2e() {
    // Maker advertises 250.00000000 USDT (Omni Property #31) <-> 1.5 XMR via MakerSwapServer
    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"omni-l1-int"));
    let refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"omni-l1-ref"));
    let view_sk = ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"omni-l1-view")));
    let xmr_view_pk = ed_point_to_bytes(ed_mul_g_ct(view_sk));

    let cfg = MakerConfig {
        internal_sk,
        refund_xonly: mul_g_ct(refund_sk).x_only_bytes(),
        xmr_view_pk,
        btc_network: TaprootNetwork::Regtest,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: OMNI_REFERENCE_DUST_SATS + 1_200,
        xmr_amount_piconero: 1_500_000_000_000,
        csv_refund_blocks: 144,
        context: "mastercoin-swap:l1-omni-xmr:v1".to_string(),
    };
    let mut server = MakerSwapServer::start_with_mode(
        "127.0.0.1:0",
        cfg.clone(),
        SwapAssetMode::L1Omni {
            property_id: 31,
            property_amount: 25_000_000_000,
        },
        None,
        None,
    )
    .unwrap();

    let client = TakerSwapClient::new(server.bind_addr.clone());
    let quote = client.fetch_quote().unwrap();
    assert_eq!(
        quote.asset_mode,
        SwapAssetMode::L1Omni {
            property_id: 31,
            property_amount: 25_000_000_000
        }
    );

    // Construct real OmniPropertyLeg claim template so the negotiated sighash signs an actual
    // Class C `OP_RETURN` SimpleSend transaction!
    let desc = TaprootLockDescriptor::derive(
        quote.btc_network,
        quote.maker_internal_xonly,
        quote.maker_refund_xonly,
        quote.csv_refund_blocks,
    )
    .unwrap();
    let funding_txid = "a".repeat(64);
    let mut omni_leg = OmniPropertyLeg {
        property_id: 31,
        property_amount: 25_000_000_000,
        descriptor: desc.clone(),
        funding_outpoint: OutPoint::from_display_hex(&funding_txid, 0).unwrap(),
        funding_btc_sats: quote.btc_amount_sats,
        funding_confirmations: 2,
        min_confs: 1,
        claim_dest_script_pubkey: vec![0x51, 0x20, 0x99, 0x88],
        refund_dest_script_pubkey: vec![0x51, 0x20, 0x77, 0x66],
        fee_sats: 400,
        adaptor_point: AffinePoint::G,
        adaptor_presig: Bip340AdaptorPreSig {
            r_compressed: [0x02; 33],
            s_hat: [0u8; 32],
            negated_t: false,
        },
        maker_refund_sk: Some(refund_sk),
    };
    let claim_sighash = omni_leg.claim_sighash().unwrap();
    let (_q, proposal, settlement) = client.execute_full_negotiation(claim_sighash).unwrap();
    assert_eq!(settlement.status, "claimed");
    assert!(settlement.cross_curve_secret_verified);
    assert_eq!(proposal.btc_p2tr_address, desc.address);

    // Also verify live RPC helpers (`poll_omni_lock_confirmations`, `broadcast_omni_taproot_claim`,
    // and `extract_secret_from_confirmed_taproot_tx`) against a mock `omnicored` JSON-RPC endpoint!
    let (secret2, t_secp2, t_ed2) = generate_adaptor_secret();
    let t_pt2 = AffinePoint::lift_x(t_secp2[1..33].try_into().unwrap()).unwrap();
    let t_pt2 = if t_secp2[0] == 0x03 { t_pt2.neg() } else { t_pt2 };
    let (tweaked_sk, _) = taproot_tweak_seckey(internal_sk, Some(&desc.merkle_root)).unwrap();
    omni_leg.adaptor_point = t_pt2;
    omni_leg.adaptor_presig =
        bip340_adaptor_presign(tweaked_sk, t_pt2, &claim_sighash, &sha256(b"omni-nonce")).unwrap();

    let broadcasted_raw: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let broadcasted_c = broadcasted_raw.clone();
    let spk_hex = hex::encode(&desc.script_pubkey);
    let rpc_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let rpc_addr = rpc_listener.local_addr().unwrap().to_string();
    rpc_listener.set_nonblocking(true).unwrap();
    let stop_rpc = Arc::new(AtomicBool::new(false));
    let stop_rpc_c = stop_rpc.clone();

    let rpc_thread = thread::spawn(move || {
        while !stop_rpc_c.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = rpc_listener.accept() {
                let _ = s.set_nonblocking(false);
                let mut buf = [0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let body = if req.contains(r#""method":"gettxout""#) {
                    format!(
                        r#"{{"result":{{"confirmations":3,"value":0.00001746,"scriptPubKey":{{"hex":"{spk_hex}"}}}},"error":null}}"#
                    )
                } else if req.contains(r#""method":"omni_gettransaction""#) {
                    r#"{"result":{"valid":true,"propertyid":31,"amount":"250.00000000","confirmations":3},"error":null}"#
                        .to_string()
                } else if req.contains(r#""method":"omni_getbalance""#) {
                    r#"{"result":{"balance":"250.00000000","reserved":"0.00000000"},"error":null}"#
                        .to_string()
                } else if req.contains(r#""method":"sendrawtransaction""#) {
                    if let Some(p) = req.find(r#""params":[""#) {
                        let after = &req[p + 11..];
                        if let Some(end) = after.find('"') {
                            *broadcasted_c.lock().unwrap() = after[..end].to_string();
                        }
                    }
                    format!(r#"{{"result":"{}","error":null}}"#, "b".repeat(64))
                } else if req.contains(r#""method":"getrawtransaction""#) && req.contains(",true]") {
                    r#"{"result":{"confirmations":2},"error":null}"#.to_string()
                } else if req.contains(r#""method":"getrawtransaction""#) {
                    let raw_hex = broadcasted_c.lock().unwrap().clone();
                    format!(r#"{{"result":"{raw_hex}","error":null}}"#)
                } else {
                    r#"{"result":100,"error":null}"#.to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
            } else {
                thread::sleep(Duration::from_millis(2));
            }
        }
    });

    let btc_rpc = BitcoinRpcClient::new(rpc_addr);
    let confs = poll_omni_lock_confirmations(
        &btc_rpc,
        &omni_leg,
        Duration::from_millis(10),
        Duration::from_secs(2),
    )
    .unwrap();
    assert_eq!(confs, 3);

    let secret2_be = secret2.to_secp_scalar().to_be_bytes();
    let claim_tx = broadcast_omni_taproot_claim(&btc_rpc, &omni_leg, &secret2_be).unwrap();
    let extracted = extract_secret_from_confirmed_taproot_tx(
        &btc_rpc,
        &claim_tx.txid,
        &desc.output_xonly,
        &claim_sighash,
        &omni_leg.adaptor_presig,
        &t_secp2,
        &t_ed2,
        1,
        Duration::from_millis(10),
        Duration::from_secs(2),
    )
    .unwrap();
    assert_eq!(extracted.0, secret2_be);

    server.stop();
    stop_rpc.store(true, Ordering::Relaxed);
    let _ = rpc_thread.join();
}

#[test]
fn test_use_case_5_cross_layer_l1_taproot_btc_to_shielded_susdt_and_sbtc_submarine_swap() {
    // Cross-layer atomic swap: Leg A = Raw L1 Taproot BTC (`BitcoinTaprootLeg`),
    // Leg B = Shielded USDT (`31`) OR Shielded BTC (`0`) (`ShieldedPoolLeg`) — zero peg-in linkability!
    let pool_id = shielded_sha256(b"submarine-swap-pool");
    let admin_token = shielded_sha256(b"sub-admin");
    let state = ShieldedPoolState::new(pool_id, vec![BTC_ASSET_ID, 31], 4, None).unwrap();
    let mut pool = ShieldedPoolServer::start("127.0.0.1:0", state, admin_token, None).unwrap();

    let mut shielded_lp = ShieldedWallet::from_seed(&sha256(b"shielded-lp"), pool.bind_addr.clone());
    let mut user_wallet = ShieldedWallet::from_seed(&sha256(b"sub-user"), pool.bind_addr.clone());
    let d1 = ShieldedWallet::from_seed(&sha256(b"sub-d1"), pool.bind_addr.clone());
    let d2 = ShieldedWallet::from_seed(&sha256(b"sub-d2"), pool.bind_addr.clone());

    seed_pegin(&pool, &shielded_lp, 31, 500_000_000, b"lp-susdt");
    seed_pegin(&pool, &shielded_lp, BTC_ASSET_ID, 300_000, b"lp-sbtc");
    seed_pegin(&pool, &d1, 31, 10_000, b"d1");
    seed_pegin(&pool, &d2, BTC_ASSET_ID, 10_000, b"d2");

    // Shared secp256k1 adaptor secret `t` (no cross-curve DLEQ needed since both legs are secp256k1!)
    let t = Scalar::from_be_bytes_mod_n(&sha256(b"submarine-secp-t"));
    let t_pt = mul_g_ct(t);
    let mut t_secp = [0u8; 33];
    t_secp[0] = if t_pt.is_odd_y() { 0x03 } else { 0x02 };
    t_secp[1..33].copy_from_slice(&t_pt.x_only_bytes());

    // Leg A: User locks 200,000 sats raw L1 Taproot BTC
    let btc_int_sk = Scalar::from_be_bytes_mod_n(&sha256(b"user-l1-btc-int"));
    let btc_ref_sk = Scalar::from_be_bytes_mod_n(&sha256(b"user-l1-btc-ref"));
    let btc_desc = TaprootLockDescriptor::derive(
        TaprootNetwork::Signet,
        mul_g_ct(btc_int_sk).x_only_bytes(),
        mul_g_ct(btc_ref_sk).x_only_bytes(),
        144,
    )
    .unwrap();
    let (btc_tweaked_sk, _) =
        taproot_tweak_seckey(btc_int_sk, Some(&btc_desc.merkle_root)).unwrap();
    let mut leg_a = BitcoinTaprootLeg {
        descriptor: btc_desc,
        funding_outpoint: OutPoint {
            txid: [0x77u8; 32],
            vout: 0,
        },
        funding_amount_sats: 200_000,
        funding_confirmations: 2,
        min_confs: 1,
        claim_dest_script_pubkey: vec![0x51, 0x20, 0x11, 0x22],
        refund_dest_script_pubkey: vec![0x51, 0x20, 0x33, 0x44],
        fee_sats: 500,
        adaptor_point: t_pt,
        adaptor_presig: Bip340AdaptorPreSig {
            r_compressed: [0x02; 33],
            s_hat: [0u8; 32],
            negated_t: false,
        },
        maker_refund_sk: Some(btc_ref_sk),
    };
    let sh_a = leg_a.claim_sighash().unwrap();
    leg_a.adaptor_presig =
        bip340_adaptor_presign(btc_tweaked_sk, t_pt, &sh_a, &sha256(b"sub-nonce")).unwrap();

    // Leg B: LP locks 199,000 sats of Shielded BTC (asset_id = 0) to User's fresh PQ subaddress!
    let (_, user_sub) = user_wallet.next_receiving_subaddress(0).unwrap();
    let user_sub_str = user_sub.encode_unified().unwrap();
    let lock_b = shielded_lp
        .lock_adaptor_swap(
            &ShieldedRecipient::Subaddress(user_sub),
            BTC_ASSET_ID,
            199_000,
            &t_secp,
            4,
            b"submarine:l1->sbtc",
        )
        .unwrap();

    let user_arc = Arc::new(Mutex::new(user_wallet));
    let leg_b = ShieldedPoolLeg {
        pool_addr: pool.bind_addr.clone(),
        expected_pool_id: pool_id,
        socks5_proxy: None,
        swap_id: lock_b.swap_id,
        asset_id: BTC_ASSET_ID,
        expected_amount: 199_000,
        t_secp,
        expected_t_ed: None,
        taker_msc1_address: user_sub_str,
        taker_wallet: Some(user_arc.clone()),
        maker_wallet: None,
    };

    let quote = SwapQuote {
        swap_id: lock_b.swap_id,
        leg_a_asset: "BTC".to_string(),
        leg_a_amount: 200_000,
        leg_b_asset: "sBTC".to_string(),
        leg_b_amount: 199_000,
        leg_a_refund_blocks: 144,
        leg_b_refund_blocks: 4,
    };
    let mut session = SwapSession::new(quote, leg_a, leg_b);
    session.confirm_leg_a_lock().unwrap();
    session.confirm_leg_b_lock().unwrap();
    let (_claim_l1_btc, _claim_sbtc) = session.settle_atomic(&t.to_be_bytes()).unwrap();
    assert_eq!(session.state, SwapState::Claimed);
    assert_eq!(
        user_arc.lock().unwrap().balances().get(&BTC_ASSET_ID).copied(),
        Some(199_000)
    );

    pool.stop();
}

#[test]
fn test_use_case_6_in_pool_2party_non_custodial_shielded_sbtc_to_smsc_and_susdt_atomic_dex_swap() {
    let pool_id = shielded_sha256(b"in-pool-2party-dex");
    let admin_token = shielded_sha256(b"dex-admin");
    let state = ShieldedPoolState::new(pool_id, vec![BTC_ASSET_ID, 1, 31], 4, None).unwrap();
    let mut pool = ShieldedPoolServer::start("127.0.0.1:0", state, admin_token, None).unwrap();

    let mut alice = ShieldedWallet::from_seed(&sha256(b"alice-dex"), pool.bind_addr.clone());
    let mut bob = ShieldedWallet::from_seed(&sha256(b"bob-dex"), pool.bind_addr.clone());
    let d1 = ShieldedWallet::from_seed(&sha256(b"dex-d1"), pool.bind_addr.clone());
    let d2 = ShieldedWallet::from_seed(&sha256(b"dex-d2"), pool.bind_addr.clone());

    // Alice holds 300,000 sats of Shielded BTC (0); Bob holds 1,000 MSC (1) and 500 USDT (31)
    seed_pegin(&pool, &alice, BTC_ASSET_ID, 300_000, b"alice-sbtc");
    seed_pegin(&pool, &bob, 1, 100_000_000_000, b"bob-smsc");
    seed_pegin(&pool, &bob, 31, 50_000_000_000, b"bob-susdt");
    seed_pegin(&pool, &d1, BTC_ASSET_ID, 25_000, b"d1");
    seed_pegin(&pool, &d2, 1, 25_000, b"d2");

    // Swap 1 (immediate): Alice swaps 100,000 sats sBTC (0) <-> Bob's 250 MSC (1) using PQ subaddresses!
    let (_, alice_sub1) = alice.next_receiving_subaddress(0).unwrap();
    let (_, bob_sub1) = bob.next_receiving_subaddress(0).unwrap();
    let tx1_digest = execute_2party_shielded_dex_swap(
        &mut alice,
        &ShieldedRecipient::Subaddress(alice_sub1),
        BTC_ASSET_ID,
        100_000,
        &mut bob,
        &ShieldedRecipient::Subaddress(bob_sub1),
        1,
        25_000_000_000,
        false,
    )
    .unwrap();
    assert_ne!(tx1_digest, [0u8; 32]);

    assert_eq!(alice.balances().get(&BTC_ASSET_ID).copied(), Some(200_000));
    assert_eq!(alice.balances().get(&1).copied(), Some(25_000_000_000));
    assert_eq!(bob.balances().get(&BTC_ASSET_ID).copied(), Some(100_000));
    assert_eq!(bob.balances().get(&1).copied(), Some(75_000_000_000));

    // Swap 2 (shuffled epoch batch): Alice swaps 80,000 sats sBTC (0) <-> Bob's 120 USDT (31)!
    let (_, alice_sub2) = alice.next_receiving_subaddress(1).unwrap();
    let (_, bob_sub2) = bob.next_receiving_subaddress(1).unwrap();
    execute_2party_shielded_dex_swap(
        &mut alice,
        &ShieldedRecipient::Subaddress(alice_sub2),
        BTC_ASSET_ID,
        80_000,
        &mut bob,
        &ShieldedRecipient::Subaddress(bob_sub2),
        31,
        12_000_000_000,
        true, // batched into shuffled epoch!
    )
    .unwrap();
    pool.state.lock().unwrap().flush_epoch(None).unwrap();
    alice.sync_from_pool().unwrap();
    bob.sync_from_pool().unwrap();

    assert_eq!(alice.balances().get(&BTC_ASSET_ID).copied(), Some(120_000));
    assert_eq!(alice.balances().get(&31).copied(), Some(12_000_000_000));
    assert_eq!(bob.balances().get(&BTC_ASSET_ID).copied(), Some(180_000));
    assert_eq!(bob.balances().get(&31).copied(), Some(38_000_000_000));

    pool.stop();
}

#[test]
fn test_use_case_7_shielded_sbtc_to_litecoin_taproot_utxo_leg() {
    let pool_id = shielded_sha256(b"sbtc-ltc-pool");
    let admin_token = shielded_sha256(b"ltc-admin");
    let state = ShieldedPoolState::new(pool_id, vec![BTC_ASSET_ID, 1], 4, None).unwrap();
    let mut pool = ShieldedPoolServer::start("127.0.0.1:0", state, admin_token, None).unwrap();

    let mut maker = ShieldedWallet::from_seed(&sha256(b"sbtc-ltc-maker"), pool.bind_addr.clone());
    let taker = ShieldedWallet::from_seed(&sha256(b"sbtc-ltc-taker"), pool.bind_addr.clone());
    let d1 = ShieldedWallet::from_seed(&sha256(b"ltc-d1"), pool.bind_addr.clone());
    let d2 = ShieldedWallet::from_seed(&sha256(b"ltc-d2"), pool.bind_addr.clone());
    let d3 = ShieldedWallet::from_seed(&sha256(b"ltc-d3"), pool.bind_addr.clone());

    seed_pegin(&pool, &maker, BTC_ASSET_ID, 100_000, b"sbtc");
    seed_pegin(&pool, &d1, BTC_ASSET_ID, 10_000, b"d1");
    seed_pegin(&pool, &d2, 1, 10_000, b"d2");
    seed_pegin(&pool, &d3, 1, 10_000, b"d3");

    let t = Scalar::from_be_bytes_mod_n(&sha256(b"sbtc-ltc-secret-t"));
    let t_pt = mul_g_ct(t);
    let mut t_secp = [0u8; 33];
    t_secp[0] = if t_pt.is_odd_y() { 0x03 } else { 0x02 };
    t_secp[1..33].copy_from_slice(&t_pt.x_only_bytes());

    let taker_addr = taker.address().encode_unified().unwrap();
    let lock = maker
        .lock_adaptor_swap(
            &ShieldedRecipient::Primary(taker.address()),
            BTC_ASSET_ID,
            90_000,
            &t_secp,
            3,
            b"sbtc->ltc",
        )
        .unwrap();

    let taker_arc = Arc::new(Mutex::new(taker));
    let leg_a = ShieldedPoolLeg {
        pool_addr: pool.bind_addr.clone(),
        expected_pool_id: pool_id,
        socks5_proxy: None,
        swap_id: lock.swap_id,
        asset_id: BTC_ASSET_ID,
        expected_amount: 90_000,
        t_secp,
        expected_t_ed: None,
        taker_msc1_address: taker_addr,
        taker_wallet: Some(taker_arc.clone()),
        maker_wallet: None,
    };

    let ltc_int_sk = Scalar::from_be_bytes_mod_n(&sha256(b"ltc-int2"));
    let ltc_ref_sk = Scalar::from_be_bytes_mod_n(&sha256(b"ltc-ref2"));
    let ltc_desc = UtxoTaprootLockDescriptor::derive(
        UtxoChainParams::LITECOIN_MAINNET,
        mul_g_ct(ltc_int_sk).x_only_bytes(),
        mul_g_ct(ltc_ref_sk).x_only_bytes(),
        72,
    )
    .unwrap();
    let (ltc_tweaked_sk, _) =
        taproot_tweak_seckey(ltc_int_sk, Some(&ltc_desc.merkle_root)).unwrap();
    let mut leg_b = UtxoTaprootLeg {
        descriptor: ltc_desc,
        funding_outpoint: OutPoint {
            txid: [0x66u8; 32],
            vout: 0,
        },
        funding_amount_atomic: 150_000_000,
        funding_confirmations: 6,
        min_confs: 6,
        claim_dest_script_pubkey: vec![0x51, 0x20, 0xaa, 0x55],
        refund_dest_script_pubkey: vec![0x51, 0x20, 0x55, 0xaa],
        fee_atomic: 1_000,
        adaptor_point: t_pt,
        adaptor_presig: Bip340AdaptorPreSig {
            r_compressed: [0x02; 33],
            s_hat: [0u8; 32],
            negated_t: false,
        },
        refund_sk: Some(ltc_ref_sk),
    };
    let sh_b = leg_b.claim_sighash().unwrap();
    leg_b.adaptor_presig =
        bip340_adaptor_presign(ltc_tweaked_sk, t_pt, &sh_b, &sha256(b"ltc-n2")).unwrap();

    let quote = SwapQuote {
        swap_id: lock.swap_id,
        leg_a_asset: "sBTC".to_string(),
        leg_a_amount: 90_000,
        leg_b_asset: "LTC".to_string(),
        leg_b_amount: 150_000_000,
        leg_a_refund_blocks: 3,
        leg_b_refund_blocks: 72,
    };
    let mut session = SwapSession::new(quote, leg_a, leg_b.clone());
    session.confirm_leg_a_lock().unwrap();
    session.confirm_leg_b_lock().unwrap();
    let (_claim_sbtc, claim_ltc) = session.settle_atomic(&t.to_be_bytes()).unwrap();
    assert_eq!(session.state, SwapState::Claimed);
    assert_eq!(
        leg_b.extract_secret_from_claim(&claim_ltc).unwrap(),
        t.to_be_bytes()
    );
    assert_eq!(
        taker_arc.lock().unwrap().balances().get(&BTC_ASSET_ID).copied(),
        Some(90_000)
    );

    pool.stop();
}

#[test]
fn test_use_case_8_adversarial_qa_regressions_e2e() {
    use mastercoin_shielded::shielded_v2::ShieldedExitV2;
    use mastercoin_shielded::swap_lock::{
        dex_party_round1_prepare, verify_dex_party_public_half, verify_shielded_adaptor_lock,
    };
    use std::process::Command;

    // -------------------------------------------------------------------------
    // 1. [BLOCKING-4] Negative-Delta Cross-Curve Scalar Mapping (`SECP_N - u -> ED_L - u`)
    // -------------------------------------------------------------------------
    let u = U256::from_u64(7);
    let neg_t_secp_u256 = U256(SECP_N).sub(u).0;
    let neg_t_ed_expected = ED_L.sub(u).0;
    let neg_t_secp_be = neg_t_secp_u256.to_be_bytes();
    let mapped_ed = map_secp_adaptor_secret_to_ed_scalar(&neg_t_secp_be).unwrap();
    assert_eq!(
        mapped_ed, neg_t_ed_expected,
        "negative-Delta cross-curve scalar must map SECP_N - u to ED_L - u, never (SECP_N - u) mod ED_L"
    );
    let local_share = ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"qa-maker-share")));
    let local_share_le = local_share.to_le_bytes();
    let local_share_pk = ed_point_to_bytes(ed_mul_g_ct(local_share));
    let neg_t_ed_pk = ed_point_to_bytes(ed_mul_g_ct(neg_t_ed_expected));
    let expected_2of2_pk = derive_2of2_monero_lock_spend_pk(&local_share_pk, &neg_t_ed_pk).unwrap();
    let combined_sk_le = combine_monero_spend_keys(Some(&local_share_le), &neg_t_secp_be).unwrap();
    assert_eq!(
        monero_public_from_secret_le(&combined_sk_le),
        expected_2of2_pk,
        "2-of-2 Monero spend key must match S_maker + T_ed even for negative-Delta secrets"
    );

    // -------------------------------------------------------------------------
    // 2. [BLOCKING-1, BLOCKING-2, BLOCKING-3, BLOCKING-9]
    //    - 2-of-2 Monero lock key (`S_maker + T_ed != T_ed`)
    //    - `propose_shielded` locks ZERO shielded notes until `lock_shielded` verifies XMR confs
    //    - `lock_shielded` rejects under-confirmed XMR (`2 < 10`)
    //    - Taker rejects untrusted `pool_addr` / wrong `expected_pool_id`
    //    - `ShieldedPoolLeg::verify_lock` fails closed when `taker_wallet` is `None`
    // -------------------------------------------------------------------------
    let pool_id = shielded_sha256(b"qa-regression-pool");
    let admin_token = shielded_sha256(b"qa-admin");
    let state = ShieldedPoolState::new(pool_id, vec![BTC_ASSET_ID, 1, 31], 4, None).unwrap();
    let mut pool = ShieldedPoolServer::start("127.0.0.1:0", state, admin_token, None).unwrap();

    let maker_w = ShieldedWallet::from_seed(&sha256(b"qa-maker"), pool.bind_addr.clone());
    let taker_w = ShieldedWallet::from_seed(&sha256(b"qa-taker"), pool.bind_addr.clone());
    let d1 = ShieldedWallet::from_seed(&sha256(b"qa-d1"), pool.bind_addr.clone());
    let d2 = ShieldedWallet::from_seed(&sha256(b"qa-d2"), pool.bind_addr.clone());
    let d3 = ShieldedWallet::from_seed(&sha256(b"qa-d3"), pool.bind_addr.clone());

    seed_pegin(&pool, &maker_w, BTC_ASSET_ID, 200_000, b"m-sbtc");
    seed_pegin(&pool, &taker_w, 1, 500_000_000, b"t-smsc");
    seed_pegin(&pool, &d1, 31, 10_000, b"d1");
    seed_pegin(&pool, &d2, BTC_ASSET_ID, 10_000, b"d2");
    seed_pegin(&pool, &d3, 1, 10_000, b"d3");

    // Mock XMR RPC with only 2 confirmations (below xmr_min_confs = 10)
    let (underconf_xmr_addr, stop_under, _under_calls, under_handle) =
        spawn_mock_monero_rpc_with_confs(500_000_000_000, 2);

    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"qa-int-sk"));
    let refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"qa-ref-sk"));
    let view_sk = ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"qa-view-sk")));
    let xmr_view_pk = ed_point_to_bytes(ed_mul_g_ct(view_sk));
    let cfg = MakerConfig {
        internal_sk,
        refund_xonly: mul_g_ct(refund_sk).x_only_bytes(),
        xmr_view_pk,
        btc_network: TaprootNetwork::Signet,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 80_000,
        xmr_amount_piconero: 500_000_000_000,
        csv_refund_blocks: 144,
        context: "mastercoin-swap:qa-reg:v1".to_string(),
    };
    let live_underconf = MakerLiveBackend {
        journal: None,
        btc_rpc: None,
        xmr_rpc: Some(MoneroWalletRpcClient::new(underconf_xmr_addr)),
        refund_sk: Some(refund_sk),
        xmr_view_sk_le: Some(view_sk.to_le_bytes()),
        xmr_claim_dest_address: None,
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_fee_sats: 500,
    };
    let maker_w_arc = Arc::new(Mutex::new(maker_w));
    let mut maker_srv = MakerSwapServer::start_with_mode(
        "127.0.0.1:0",
        cfg.clone(),
        SwapAssetMode::ShieldedPool {
            pool_addr: pool.bind_addr.clone(),
            asset_id: BTC_ASSET_ID,
            shielded_amount: 80_000,
            refund_epoch_delta: 3,
        },
        Some(live_underconf),
        Some(maker_w_arc.clone()),
    )
    .unwrap();

    let client = TakerSwapClient::new(maker_srv.bind_addr.clone());
    let quote = client.fetch_quote().unwrap();
    assert_eq!(quote.maker_xmr_spend_pk, cfg.xmr_spend_pk());

    let (secret, t_secp, t_ed) = generate_adaptor_secret();
    let (_, _, dleq) =
        prove_cross_curve_dleq(&secret, quote.context.as_bytes(), REQUIRED_DLEQ_ROUNDS).unwrap();
    let taker_addr_str = taker_w.address().encode_unified().unwrap();
    let prop = client
        .propose_shielded_swap(&t_secp, &t_ed, &dleq, &taker_addr_str)
        .unwrap();

    // [BLOCKING-1] Monero lock address MUST be 2-of-2 (S_maker + T_ed), never 1-of-1 T_ed!
    let unsafe_1of1_xmr_addr =
        encode_monero_standard_address(quote.xmr_network, &t_ed, &quote.maker_xmr_view_pk);
    let expected_2of2_xmr_pk =
        derive_2of2_monero_lock_spend_pk(&quote.maker_xmr_spend_pk, &t_ed).unwrap();
    let expected_2of2_xmr_addr = encode_monero_standard_address(
        quote.xmr_network,
        &expected_2of2_xmr_pk,
        &quote.maker_xmr_view_pk,
    );
    assert_ne!(prop.xmr_lock_address, unsafe_1of1_xmr_addr);
    assert_eq!(prop.xmr_lock_address, expected_2of2_xmr_addr);

    // [BLOCKING-2] Zero shielded notes locked on `propose_shielded`!
    assert!(pool.state.lock().unwrap().swaps.is_empty());
    assert!(pool.state.lock().unwrap().nullifiers.is_empty());

    // [BLOCKING-2] `lock_shielded` MUST reject when XMR confirmations (2) < xmr_min_confs (10)!
    assert!(client.lock_shielded_swap(&prop.proposal_id, Some(0)).is_err());
    assert!(pool.state.lock().unwrap().swaps.is_empty());

    // [BLOCKING-3] Taker rejects mismatched `pool_addr` and mismatched `expected_pool_id`!
    let wrong_pool_taker = Arc::new(Mutex::new(ShieldedWallet::from_seed(
        &sha256(b"wrong-pool-taker"),
        "127.0.0.1:9".to_string(),
    )));
    assert!(
        client
            .execute_shielded_negotiation(wrong_pool_taker, pool_id, None, None)
            .is_err(),
        "must reject quote whose shielded_pool_addr differs from taker_wallet.pool_addr"
    );
    let right_pool_taker = Arc::new(Mutex::new(taker_w));
    assert!(
        client
            .execute_shielded_negotiation(right_pool_taker.clone(), [0xAAu8; 32], None, None)
            .is_err(),
        "must reject wrong expected_pool_id before contacting Maker"
    );

    // -------------------------------------------------------------------------
    // 3. [BLOCKING-7] CLI fail-closed check without persistent seed or `--expected-pool-id`
    // -------------------------------------------------------------------------
    let swap_bin = env!("CARGO_BIN_EXE_mastercoin-swap");
    let cli_missing_seed = Command::new(swap_bin)
        .args([
            "taker-swap",
            "--maker",
            &maker_srv.bind_addr,
            "--shielded-pool",
            &pool.bind_addr,
            "--expected-pool-id",
            &hex::encode(&pool_id),
        ])
        .output()
        .unwrap();
    assert!(
        !cli_missing_seed.status.success(),
        "CLI taker-swap must fail closed without a persistent --taker-shielded-seed-*"
    );

    // -------------------------------------------------------------------------
    // 4. [BLOCKING-6, BLOCKING-8, BLOCKING-9, MINOR-3]
    //    - `state_root()` commits to swap lock transitions
    //    - `verify_shielded_adaptor_lock` rejects non-empty `exits`
    //    - `ShieldedPoolLeg::verify_lock` fails closed when `taker_wallet` is `None`
    //    - `submit_transfer_m2` rejects nullifiers already reserved in `pending_nullifiers`
    //    - `SwapJournal` + `resume_swap_from_journal` executes shielded timeout refund
    // -------------------------------------------------------------------------
    let root_before_lock = pool.state.lock().unwrap().state_root();
    let lock = maker_w_arc
        .lock()
        .unwrap()
        .lock_adaptor_swap(
            &ShieldedRecipient::decode_unified(&taker_addr_str).unwrap(),
            BTC_ASSET_ID,
            50_000,
            &t_secp,
            2,
            b"qa-lock",
        )
        .unwrap();
    let root_locked = pool.state.lock().unwrap().state_root();
    assert_ne!(
        root_before_lock, root_locked,
        "ShieldedPoolState::state_root() must commit to active swap locks"
    );

    // [BLOCKING-8.1] Non-empty L1 exits inside a swap lock branch MUST be rejected!
    let mut bad_exit_lock = lock.clone();
    bad_exit_lock.claim_tx_unsigned.exits.push(ShieldedExitV2 {
        asset_id: BTC_ASSET_ID,
        amount: 1_000,
        exit_address: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string(),
    });
    let ring_pts = pool.state.lock().unwrap().ring_points().unwrap();
    assert!(
        verify_shielded_adaptor_lock(&ring_pts, &pool_id, &[BTC_ASSET_ID, 1, 31], 4, &bad_exit_lock)
            .is_err(),
        "verify_shielded_adaptor_lock must reject non-empty L1 exits"
    );

    // [BLOCKING-9] `ShieldedPoolLeg::verify_lock` fails closed without `taker_wallet`
    let blind_leg = ShieldedPoolLeg {
        pool_addr: pool.bind_addr.clone(),
        expected_pool_id: pool_id,
        socks5_proxy: None,
        swap_id: lock.swap_id,
        asset_id: BTC_ASSET_ID,
        expected_amount: 50_000,
        t_secp,
        expected_t_ed: Some(t_ed),
        taker_msc1_address: taker_addr_str.clone(),
        taker_wallet: None,
        maker_wallet: None,
    };
    assert!(
        blind_leg.verify_lock(50_000).is_err(),
        "ShieldedPoolLeg::verify_lock must fail closed when taker_wallet is None"
    );

    // [BLOCKING-6] Queuing a batched tx reserves its nullifier against immediate `submit_transfer_m2`!
    {
        let mut tw = right_pool_taker.lock().unwrap();
        tw.sync_from_pool().unwrap();
        tw.send_private_batched(&d1.address(), 1, 10_000_000, b"batched")
            .unwrap();
    }
    let queued_tx_bytes = pool.state.lock().unwrap().pending_epoch_txs[0].clone();
    let pending_conflict_err = pool
        .state
        .lock()
        .unwrap()
        .submit_transfer_m2(&queued_tx_bytes)
        .unwrap_err();
    assert!(
        pending_conflict_err.contains("already spent or queued"),
        "submit_transfer_m2 must reject nullifiers queued in pending_nullifiers: {pending_conflict_err}"
    );

    // Advance 2 epochs -> `flush_epoch` commits queued tx AND unlocks timeout refund (`epoch = 2 >= 2`)
    pool.state.lock().unwrap().flush_epoch(None).unwrap();
    pool.state.lock().unwrap().flush_epoch(None).unwrap();

    // [MINOR-3] Persist `ShieldedJournalMeta` + `OmniJournalMeta` in `SwapJournal` and recover via `resume_swap_from_journal`!
    let journal_dir = unique_temp_path("qa-journal-dir");
    let journal = SwapJournal::open(&journal_dir).unwrap();
    let jrec = SwapJournalRecord {
        version: 1,
        role: SwapRole::Maker,
        swap_id: lock.swap_id,
        phase: SwapPhase::BtcFunded,
        btc_network: TaprootNetwork::Signet,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 50_000,
        xmr_amount_piconero: 500_000_000_000,
        csv_refund_blocks: 144,
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_internal_xonly: [0x11u8; 32],
        btc_refund_xonly: [0x22u8; 32],
        btc_p2tr_address: String::new(),
        btc_output_xonly: [0x33u8; 32],
        xmr_lock_spend_pk: expected_2of2_xmr_pk,
        xmr_lock_view_pk: xmr_view_pk,
        xmr_lock_address: expected_2of2_xmr_addr,
        t_secp,
        t_ed,
        claim_sighash: [0x44u8; 32],
        presig: None,
        btc_funding_txid: None,
        btc_funding_vout: None,
        btc_funding_sats: None,
        btc_funding_height: None,
        btc_fee_sats: 500,
        btc_claim_dest_spk: None,
        btc_refund_dest_spk: None,
        btc_claim_txid: None,
        btc_refund_txid: None,
        xmr_lock_txid: None,
        xmr_restore_height: Some(0),
        xmr_claim_dest_address: None,
        xmr_sweep_txid: None,
        omni_property: Some(OmniJournalMeta {
            property_id: 31,
            property_amount: 1_000_000,
        }),
        shielded_swap: Some(ShieldedJournalMeta {
            pool_addr: pool.bind_addr.clone(),
            expected_pool_id: pool_id,
            shielded_swap_id: lock.swap_id,
            asset_id: BTC_ASSET_ID,
            shielded_amount: 50_000,
            refund_epoch: 2,
            taker_msc1_address: taker_addr_str.clone(),
        }),
        secrets: SwapJournalSecrets::default(),
    };
    journal.save(&jrec).unwrap();
    let loaded = journal.load(&lock.swap_id).unwrap();
    assert_eq!(loaded.omni_property, jrec.omni_property);
    assert_eq!(loaded.shielded_swap, jrec.shielded_swap);

    let dummy_btc_rpc = BitcoinRpcClient::new("127.0.0.1:9");
    let recovered = resume_swap_from_journal(
        &journal,
        &lock.swap_id,
        &dummy_btc_rpc,
        None,
        true, // force_refund
        Duration::from_millis(10),
        Duration::from_secs(2),
    )
    .unwrap();
    assert_eq!(recovered.phase, SwapPhase::BtcRefunded);
    let root_refunded = pool.state.lock().unwrap().state_root();
    assert_ne!(root_locked, root_refunded);

    // -------------------------------------------------------------------------
    // 5. [BLOCKING-5] 2-Party DEX MuSig2 + Schnorr PoK + Incoming Payout Verification
    // -------------------------------------------------------------------------
    let mut alice = ShieldedWallet::from_seed(&sha256(b"qa-dex-a"), pool.bind_addr.clone());
    let mut bob = ShieldedWallet::from_seed(&sha256(b"qa-dex-b"), pool.bind_addr.clone());
    seed_pegin(&pool, &alice, BTC_ASSET_ID, 100_000, b"a-sbtc");
    seed_pegin(&pool, &bob, 31, 500_000_000, b"b-susdt");
    alice.sync_from_pool().unwrap();
    bob.sync_from_pool().unwrap();

    let ring_pts_now = pool.state.lock().unwrap().ring_points().unwrap();
    let allowed_now = vec![BTC_ASSET_ID, 1, 31];
    let (_note_pos_a, nf_a, wit_a, specs_a) = alice
        .prepare_dex_swap_on_snapshot(
            pool_id,
            &allowed_now,
            4,
            &ring_pts_now,
            &ShieldedRecipient::Primary(d1.address()), // Malicious Alice pays d1 instead of Bob!
            BTC_ASSET_ID,
            60_000,
            b"rug-bob",
        )
        .unwrap();
    let (half_a, _sec_a) = dex_party_round1_prepare(
        &ring_pts_now,
        pool_id,
        &allowed_now,
        &wit_a,
        &specs_a,
        &nf_a,
        0,
    )
    .unwrap();

    // Valid ZK half, BUT pays `d1` instead of `bob` -> `bob.verify_dex_counterparty_payout` MUST reject!
    assert!(verify_dex_party_public_half(&pool_id, &allowed_now, &nf_a, 0, &half_a).is_ok());
    assert!(
        bob.verify_dex_counterparty_payout(&half_a, BTC_ASSET_ID, 60_000)
            .is_err(),
        "Bob must refuse to mint DexCounterpartyPayoutVerified when Alice's output does not pay Bob"
    );

    // Infinity / rogue `balance_pub_share` or `nonce_point_1` or forged `balance_pok` MUST fail Round-1 verification!
    let mut inf_half = half_a.clone();
    inf_half.balance_pub_share = [0u8; 33];
    assert!(verify_dex_party_public_half(&pool_id, &allowed_now, &nf_a, 0, &inf_half).is_err());

    let mut bad_nonce_half = half_a.clone();
    bad_nonce_half.nonce_point_1 = [0u8; 33];
    assert!(
        verify_dex_party_public_half(&pool_id, &allowed_now, &nf_a, 0, &bad_nonce_half).is_err()
    );

    let mut bad_pok_half = half_a.clone();
    bad_pok_half.balance_pok.r_point = half_a.nonce_point_1;
    assert!(verify_dex_party_public_half(&pool_id, &allowed_now, &nf_a, 0, &bad_pok_half).is_err());

    // [RE-AUDIT-BLOCKING-4a] Bait-and-switch output replay: mint `DexCounterpartyPayoutVerified`
    // on an honest Round-1 half from Alice paying Bob, then attempt to reuse that token against
    // `half_a` (same input nullifier `nf_a`, but outputs diverted to `d1`) -> MUST fail closed!
    let (_pos_honest, nf_honest, wit_honest, specs_honest) = alice
        .prepare_dex_swap_on_snapshot(
            pool_id,
            &allowed_now,
            4,
            &ring_pts_now,
            &ShieldedRecipient::Primary(bob.address()),
            BTC_ASSET_ID,
            60_000,
            b"honest-offer",
        )
        .unwrap();
    assert_eq!(nf_honest, nf_a);
    let (honest_half_a, _honest_sec_a) = dex_party_round1_prepare(
        &ring_pts_now,
        pool_id,
        &allowed_now,
        &wit_honest,
        &specs_honest,
        &nf_a,
        0,
    )
    .unwrap();
    let honest_payout_token = bob
        .verify_dex_counterparty_payout(&honest_half_a, BTC_ASSET_ID, 60_000)
        .unwrap();
    let (_pos_b, _nf_b, wit_b, specs_b) = bob
        .prepare_dex_swap_on_snapshot(
            pool_id,
            &allowed_now,
            4,
            &ring_pts_now,
            &ShieldedRecipient::Primary(alice.address()),
            31,
            100_000_000,
            b"bob-leg",
        )
        .unwrap();
    let (half_b, sec_b) = dex_party_round1_prepare(
        &ring_pts_now,
        pool_id,
        &allowed_now,
        &wit_b,
        &specs_b,
        &nf_a,
        honest_half_a.outputs.len(),
    )
    .unwrap();
    assert!(
        mastercoin_shielded::swap_lock::dex_party_round2_sign(
            &ring_pts_now,
            pool_id,
            &allowed_now,
            &half_a, // Bait-and-switch outputs paying d1 instead of Bob!
            &half_b,
            1,
            &honest_payout_token,
            sec_b,
        )
        .is_err(),
        "dex_party_round2_sign must reject bait-and-switch counterparty outputs"
    );

    // -------------------------------------------------------------------------
    // 5b. [RE-AUDIT-BLOCKING-1 & 2b] Concurrent `POST /swap/lock_shielded` Multi-Lock Race
    //     Prevention + Cross-Proposal `xmr_lock_txid` Reuse Rejection
    // -------------------------------------------------------------------------
    let (conf_xmr_addr, stop_conf_xmr, _conf_calls, conf_xmr_handle) =
        spawn_mock_monero_rpc_with_confs(500_000_000_000, 12);
    // Seed Maker with 3 distinct sBTC notes so an unguarded race could lock multiple notes!
    let race_maker_w = ShieldedWallet::from_seed(&sha256(b"race-maker"), pool.bind_addr.clone());
    seed_pegin(&pool, &race_maker_w, BTC_ASSET_ID, 90_000, b"rm1");
    seed_pegin(&pool, &race_maker_w, BTC_ASSET_ID, 90_000, b"rm2");
    seed_pegin(&pool, &race_maker_w, BTC_ASSET_ID, 90_000, b"rm3");

    let live_conf = MakerLiveBackend {
        journal: None,
        btc_rpc: None,
        xmr_rpc: Some(MoneroWalletRpcClient::new(conf_xmr_addr)),
        refund_sk: Some(refund_sk),
        xmr_view_sk_le: Some(view_sk.to_le_bytes()),
        xmr_claim_dest_address: None,
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_fee_sats: 500,
    };
    let mut race_srv = MakerSwapServer::start_with_mode(
        "127.0.0.1:0",
        cfg.clone(),
        SwapAssetMode::ShieldedPool {
            pool_addr: pool.bind_addr.clone(),
            asset_id: BTC_ASSET_ID,
            shielded_amount: 80_000,
            refund_epoch_delta: 3,
        },
        Some(live_conf),
        Some(Arc::new(Mutex::new(race_maker_w))),
    )
    .unwrap();
    let race_client = TakerSwapClient::new(race_srv.bind_addr.clone());

    let (sec_r1, ts_r1, te_r1) = generate_adaptor_secret();
    let (_, _, dleq_r1) =
        prove_cross_curve_dleq(&sec_r1, cfg.context.as_bytes(), REQUIRED_DLEQ_ROUNDS).unwrap();
    let prop_r1 = race_client
        .propose_shielded_swap(&ts_r1, &te_r1, &dleq_r1, &taker_addr_str)
        .unwrap();

    let (sec_r2, ts_r2, te_r2) = generate_adaptor_secret();
    let (_, _, dleq_r2) =
        prove_cross_curve_dleq(&sec_r2, cfg.context.as_bytes(), REQUIRED_DLEQ_ROUNDS).unwrap();
    let prop_r2 = race_client
        .propose_shielded_swap(&ts_r2, &te_r2, &dleq_r2, &taker_addr_str)
        .unwrap();

    let swaps_before_race = pool.state.lock().unwrap().swaps.len();
    let mut race_threads = Vec::new();
    for _ in 0..4 {
        let c = race_client.clone();
        let pid = prop_r1.proposal_id;
        race_threads.push(thread::spawn(move || c.lock_shielded_swap(&pid, Some(0))));
    }
    let mut ok_locks = Vec::new();
    for th in race_threads {
        if let Ok(r) = th.join().unwrap() {
            ok_locks.push(r.shielded_swap_id);
        }
    }
    assert!(
        !ok_locks.is_empty(),
        "at least one concurrent lock_shielded request must succeed"
    );
    for id in &ok_locks {
        assert_eq!(*id, ok_locks[0], "any idempotent lock responses must share one swap_id");
    }
    assert_eq!(
        pool.state.lock().unwrap().swaps.len(),
        swaps_before_race + 1,
        "concurrent POST /swap/lock_shielded calls for one proposal_id must lock at most ONE Maker note"
    );

    // Cross-proposal reuse of the exact same Monero txid ("c".repeat(64)) MUST fail with 409 Conflict!
    let cross_reuse_err = race_client
        .lock_shielded_swap(&prop_r2.proposal_id, Some(0))
        .unwrap_err();
    assert!(
        cross_reuse_err.to_string().contains("already claimed by another swap"),
        "cross-proposal xmr_lock_txid reuse must be rejected before locking Maker notes: {cross_reuse_err}"
    );
    assert_eq!(
        pool.state.lock().unwrap().swaps.len(),
        swaps_before_race + 1,
        "rejected cross-proposal xmr_lock_txid reuse must lock ZERO Maker notes"
    );
    race_srv.stop();
    stop_conf_xmr.store(true, Ordering::Relaxed);
    let _ = conf_xmr_handle.join();

    // -------------------------------------------------------------------------
    // 6. [MINOR-2] `poll_omni_lock_confirmations` rejects invalid Omni tx even if BTC UTXO + prior balance exist
    // -------------------------------------------------------------------------
    let omni_int_sk = Scalar::from_be_bytes_mod_n(&sha256(b"qa-omni-int"));
    let omni_ref_sk = Scalar::from_be_bytes_mod_n(&sha256(b"qa-omni-ref"));
    let omni_desc = TaprootLockDescriptor::derive(
        TaprootNetwork::Regtest,
        mul_g_ct(omni_int_sk).x_only_bytes(),
        mul_g_ct(omni_ref_sk).x_only_bytes(),
        144,
    )
    .unwrap();
    let spk_hex = hex::encode(&omni_desc.script_pubkey);
    let bad_omni_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let bad_omni_addr = bad_omni_listener.local_addr().unwrap().to_string();
    bad_omni_listener.set_nonblocking(true).unwrap();
    let stop_bad_omni = Arc::new(AtomicBool::new(false));
    let stop_bad_omni_c = stop_bad_omni.clone();
    let bad_omni_thread = thread::spawn(move || {
        while !stop_bad_omni_c.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = bad_omni_listener.accept() {
                let _ = s.set_nonblocking(false);
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.contains(r#""method":"gettxout""#) {
                    format!(
                        r#"{{"result":{{"confirmations":5,"value":0.00001746,"scriptPubKey":{{"hex":"{spk_hex}"}}}},"error":null}}"#
                    )
                } else if req.contains(r#""method":"omni_gettransaction""#) {
                    r#"{"result":{"valid":false,"propertyid":31,"amount":"250.00000000","confirmations":5},"error":null}"#
                        .to_string()
                } else {
                    r#"{"result":{"balance":"250.00000000","reserved":"0.00000000"},"error":null}"#
                        .to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
            } else {
                thread::sleep(Duration::from_millis(2));
            }
        }
    });

    let bad_omni_leg = OmniPropertyLeg {
        property_id: 31,
        property_amount: 25_000_000_000,
        descriptor: omni_desc,
        funding_outpoint: OutPoint::from_display_hex(&"f".repeat(64), 0).unwrap(),
        funding_btc_sats: OMNI_REFERENCE_DUST_SATS + 1_200,
        funding_confirmations: 5,
        min_confs: 2,
        claim_dest_script_pubkey: vec![0x51, 0x20, 0x11, 0x22],
        refund_dest_script_pubkey: vec![0x51, 0x20, 0x33, 0x44],
        fee_sats: 400,
        adaptor_point: AffinePoint::G,
        adaptor_presig: Bip340AdaptorPreSig {
            r_compressed: [0x02; 33],
            s_hat: [0u8; 32],
            negated_t: false,
        },
        maker_refund_sk: None,
    };
    let bad_omni_rpc = BitcoinRpcClient::new(bad_omni_addr);
    let invalid_omni_err = poll_omni_lock_confirmations(
        &bad_omni_rpc,
        &bad_omni_leg,
        Duration::from_millis(10),
        Duration::from_secs(2),
    )
    .unwrap_err();
    assert!(
        invalid_omni_err.to_string().contains("valid=false"),
        "poll_omni_lock_confirmations must reject invalid Omni funding tx: {invalid_omni_err}"
    );

    stop_bad_omni.store(true, Ordering::Relaxed);
    let _ = bad_omni_thread.join();
    maker_srv.stop();
    pool.stop();
    stop_under.store(true, Ordering::Relaxed);
    let _ = under_handle.join();
    let _ = std::fs::remove_dir_all(&journal_dir);
}

