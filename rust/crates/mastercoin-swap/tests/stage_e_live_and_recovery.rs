//! Issue #30 Stage E — Crash-safe journal, live RPC execution, and adversarial security tests.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mastercoin_swap::btc_rpc::BitcoinRpcClient;
use mastercoin_swap::daemon::{MakerConfig, MakerLiveBackend, MakerSwapServer, TakerSwapClient};
use mastercoin_swap::dleq::{
    ed_mul_g_ct, ed_point_to_bytes, ed_reduce_mod_l, generate_adaptor_secret, U256,
};
use mastercoin_swap::journal::{
    SwapJournal, SwapJournalRecord, SwapJournalSecrets, SwapPhase, SwapRole,
    JOURNAL_SCHEMA_VERSION,
};
use mastercoin_swap::live::{
    broadcast_taproot_claim, execute_csv_refund, extract_secret_from_confirmed_taproot_tx,
    poll_btc_lock_confirmations, rebuild_taproot_leg_from_journal, resume_swap_from_journal,
    sweep_monero_lock_with_secret,
};
use mastercoin_swap::monero_leg::{
    combine_monero_spend_keys, encode_monero_standard_address, monero_public_from_secret_le,
    MoneroNetwork, MoneroWalletRpcClient,
};
use mastercoin_swap::secp340::{
    bip340_adaptor_presign, mul_g_ct, taproot_tweak_seckey, Scalar,
};
use mastercoin_swap::swap_leg::SwapError;
use mastercoin_swap::taproot_leg::{BitcoinTaprootLeg, TaprootLockDescriptor, TaprootNetwork};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::OutPoint;

struct MockHttpServer {
    addr: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockHttpServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(&str) -> String + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock rpc");
        let addr = listener.local_addr().unwrap().to_string();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let handler = Arc::new(handler);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = vec![0u8; 65536];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]).to_string();
                        let body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                        let resp_body = handler(body);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            resp_body.len(),
                            resp_body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[derive(Default)]
struct MockBtcState {
    utxo_present: bool,
    utxo_confs: u64,
    utxo_sats_btc: String,
    utxo_spk_hex: String,
    broadcast_txs: Vec<(String, String)>, // (txid, raw_hex)
    claim_confs: u64,
}

#[derive(Default)]
struct MockXmrState {
    generated_spend_hex: Option<String>,
    generated_view_hex: Option<String>,
    generated_addr: Option<String>,
    refreshed: bool,
    swept_dest: Option<String>,
}

#[test]
fn test_stage_e_crash_recovery_witness_extraction_xmr_sweep_and_csv_refund() {
    // 1. Setup keys and Taproot adaptor lock
    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"stage-e-internal-sk"));
    let internal_x = mul_g_ct(internal_sk).x_only_bytes();
    let refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"stage-e-refund-sk"));
    let refund_x = mul_g_ct(refund_sk).x_only_bytes();
    let csv_blocks = 6u32;

    let desc = TaprootLockDescriptor::derive(
        TaprootNetwork::Regtest,
        internal_x,
        refund_x,
        csv_blocks,
    )
    .expect("derive desc");

    let (secret, t_secp, t_ed) = generate_adaptor_secret();
    let t_secp_pt = mul_g_ct(secret.to_secp_scalar());

    let local_xmr_share = ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"stage-e-xmr-share")))
        .to_le_bytes();
    let combined_sk_le =
        combine_monero_spend_keys(Some(&local_xmr_share), &secret.to_secp_scalar().to_be_bytes())
            .expect("combine");
    let lock_spend_pk = monero_public_from_secret_le(&combined_sk_le);
    let view_sk_le = ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"stage-e-xmr-view")))
        .to_le_bytes();
    let lock_view_pk = monero_public_from_secret_le(&view_sk_le);
    let xmr_lock_addr =
        encode_monero_standard_address(MoneroNetwork::Stagenet, &lock_spend_pk, &lock_view_pk);

    let funding_txid = "11".repeat(32);
    let funding_outpoint = OutPoint::from_display_hex(&funding_txid, 0).unwrap();
    let claim_dest_spk = desc.script_pubkey.to_vec();
    let refund_dest_spk = desc.script_pubkey.to_vec();

    let mut leg = BitcoinTaprootLeg {
        descriptor: desc.clone(),
        funding_outpoint,
        funding_amount_sats: 100_000,
        funding_confirmations: 1,
        min_confs: 1,
        claim_dest_script_pubkey: claim_dest_spk.clone(),
        refund_dest_script_pubkey: refund_dest_spk.clone(),
        fee_sats: 500,
        adaptor_point: t_secp_pt,
        adaptor_presig: mastercoin_swap::secp340::Bip340AdaptorPreSig {
            r_compressed: [0x02; 33],
            s_hat: [0u8; 32],
            negated_t: false,
        },
        maker_refund_sk: Some(refund_sk),
    };
    let claim_sighash = leg.claim_sighash().unwrap();
    let (tweaked_sk, _) = taproot_tweak_seckey(internal_sk, Some(&desc.merkle_root)).unwrap();
    let presig = bip340_adaptor_presign(
        tweaked_sk,
        t_secp_pt,
        &claim_sighash,
        &sha256(b"stage-e-nonce"),
    )
    .unwrap();
    leg.adaptor_presig = presig.clone();

    // 2. Start mock bitcoind and mock monero-wallet-rpc
    let btc_state = Arc::new(Mutex::new(MockBtcState {
        utxo_present: true,
        utxo_confs: 1,
        utxo_sats_btc: "0.00100000".to_string(),
        utxo_spk_hex: hex::encode(&desc.script_pubkey),
        broadcast_txs: Vec::new(),
        claim_confs: 0,
    }));
    let btc_st_bg = btc_state.clone();
    let btc_server = MockHttpServer::start(move |body| {
        let mut st = btc_st_bg.lock().unwrap();
        if body.contains(r#""method":"gettxout""#) {
            if !st.utxo_present {
                return r#"{"result":null,"error":null,"id":"mastercoin-swap"}"#.to_string();
            }
            return format!(
                r#"{{"result":{{"confirmations":{},"value":{},"scriptPubKey":{{"hex":"{}"}}}},"error":null,"id":"mastercoin-swap"}}"#,
                st.utxo_confs, st.utxo_sats_btc, st.utxo_spk_hex
            );
        }
        if body.contains(r#""method":"sendrawtransaction""#) {
            let start = body.find(r#"["#).unwrap() + 2;
            let end = body[start..].find('"').unwrap() + start;
            let raw_hex = body[start..end].to_string();
            let txid = hex::encode(&sha256(raw_hex.as_bytes()));
            st.utxo_present = false;
            st.broadcast_txs.push((txid.clone(), raw_hex));
            return format!(r#"{{"result":"{txid}","error":null,"id":"mastercoin-swap"}}"#);
        }
        if body.contains(r#""method":"getrawtransaction""#) {
            let (txid, raw_hex) = st.broadcast_txs.last().cloned().unwrap_or_default();
            if body.contains(",true]") {
                return format!(
                    r#"{{"result":{{"txid":"{txid}","confirmations":{}}},"error":null,"id":"mastercoin-swap"}}"#,
                    st.claim_confs
                );
            }
            return format!(r#"{{"result":"{raw_hex}","error":null,"id":"mastercoin-swap"}}"#);
        }
        if body.contains(r#""method":"getrawmempool""#) {
            let ids: Vec<String> = st
                .broadcast_txs
                .iter()
                .map(|(id, _)| format!(r#""{id}""#))
                .collect();
            return format!(r#"{{"result":[{}],"error":null,"id":"mastercoin-swap"}}"#, ids.join(","));
        }
        if body.contains(r#""method":"getblockcount""#) {
            return r#"{"result":120,"error":null,"id":"mastercoin-swap"}"#.to_string();
        }
        r#"{"result":null,"error":{"code":-32601,"message":"unknown"},"id":"mastercoin-swap"}"#.to_string()
    });

    let xmr_state = Arc::new(Mutex::new(MockXmrState::default()));
    let xmr_st_bg = xmr_state.clone();
    let xmr_server = MockHttpServer::start(move |body| {
        let mut st = xmr_st_bg.lock().unwrap();
        if body.contains(r#""method":"generate_from_keys""#) {
            st.generated_spend_hex = extract_simple_str(body, "spendkey");
            st.generated_view_hex = extract_simple_str(body, "viewkey");
            st.generated_addr = extract_simple_str(body, "address");
            return r#"{"id":"0","jsonrpc":"2.0","result":{"info":"ok"}}"#.to_string();
        }
        if body.contains(r#""method":"refresh""#) {
            st.refreshed = true;
            return r#"{"id":"0","jsonrpc":"2.0","result":{"blocks_fetched":1,"received_money":true}}"#.to_string();
        }
        if body.contains(r#""method":"get_balance""#) {
            return r#"{"id":"0","jsonrpc":"2.0","result":{"balance":50000000000,"unlocked_balance":50000000000}}"#.to_string();
        }
        if body.contains(r#""method":"sweep_all""#) {
            st.swept_dest = extract_simple_str(body, "address");
            return r#"{"id":"0","jsonrpc":"2.0","result":{"tx_hash_list":["cc11223344556677889900aabbccddeeff0011223344556677889900aabbccdd"]}}"#.to_string();
        }
        r#"{"id":"0","jsonrpc":"2.0","result":{}}"#.to_string()
    });

    let btc_rpc = BitcoinRpcClient::new(btc_server.addr.clone());
    let xmr_rpc = MoneroWalletRpcClient::new(xmr_server.addr.clone());

    // 3. Adversarial lock verification checks
    // Reject wrong scriptPubKey
    let mut bad_spk = desc.script_pubkey;
    bad_spk[33] ^= 1;
    assert!(matches!(
        poll_btc_lock_confirmations(
            &btc_rpc,
            &funding_txid,
            0,
            &bad_spk,
            100_000,
            1,
            Duration::from_millis(5),
            Duration::from_millis(20),
        ),
        Err(SwapError::InvalidProof(_))
    ));
    // Reject underfunded amount
    assert!(matches!(
        poll_btc_lock_confirmations(
            &btc_rpc,
            &funding_txid,
            0,
            &desc.script_pubkey,
            200_000,
            1,
            Duration::from_millis(5),
            Duration::from_millis(20),
        ),
        Err(SwapError::InvalidProof(_))
    ));
    // Valid lock passes
    assert_eq!(
        poll_btc_lock_confirmations(
            &btc_rpc,
            &funding_txid,
            0,
            &desc.script_pubkey,
            100_000,
            1,
            Duration::from_millis(5),
            Duration::from_millis(50),
        )
        .unwrap(),
        1
    );

    // 4. Adversarial CSV refund before timeout MUST fail
    assert!(matches!(
        execute_csv_refund(&btc_rpc, &leg, false, Duration::from_millis(5), Duration::from_millis(10)),
        Err(SwapError::InsufficientConfirmations { have: 1, need: 6 })
    ));

    // 5. Persist swap to atomic journal, then simulate crash & resume after counterparty claims!
    let journal_dir = std::env::temp_dir().join(format!("mc-stage-e-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&journal_dir);
    let journal = SwapJournal::open(&journal_dir).unwrap();
    let swap_id = sha256(b"stage-e-happy-path");
    let rec = SwapJournalRecord {
        version: JOURNAL_SCHEMA_VERSION,
        role: SwapRole::Taker,
        swap_id,
        phase: SwapPhase::XmrFunded,
        btc_network: TaprootNetwork::Regtest,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        xmr_amount_piconero: 50_000_000_000,
        csv_refund_blocks: csv_blocks,
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_internal_xonly: internal_x,
        btc_refund_xonly: refund_x,
        btc_p2tr_address: desc.address.clone(),
        btc_output_xonly: desc.output_xonly,
        xmr_lock_spend_pk: lock_spend_pk,
        xmr_lock_view_pk: lock_view_pk,
        xmr_lock_address: xmr_lock_addr.clone(),
        t_secp,
        t_ed,
        claim_sighash,
        presig: Some(presig.clone()),
        btc_funding_txid: Some(funding_txid.clone()),
        btc_funding_vout: Some(0),
        btc_funding_sats: Some(100_000),
        btc_funding_height: None,
        btc_fee_sats: 500,
        btc_claim_dest_spk: Some(claim_dest_spk),
        btc_refund_dest_spk: Some(refund_dest_spk),
        btc_claim_txid: None,
        btc_refund_txid: None,
        xmr_lock_txid: Some("22".repeat(32)),
        xmr_restore_height: Some(2_271_340),
        xmr_claim_dest_address: Some("5TakerDestAddress".to_string()),
        xmr_sweep_txid: None,
        omni_property: None,
        shielded_swap: None,
        secrets: SwapJournalSecrets {
            adaptor_secret_be: None,
            btc_internal_sk_be: None,
            btc_refund_sk_be: Some(refund_sk.to_be_bytes()),
            xmr_view_sk_le: Some(view_sk_le),
            xmr_spend_share_le: Some(local_xmr_share),
        },
    };
    journal.save(&rec).unwrap();

    // Counterparty broadcasts Taproot claim tx on-chain
    let claim_res =
        broadcast_taproot_claim(&btc_rpc, &leg, &secret.to_secp_scalar().to_be_bytes()).unwrap();

    // Unconfirmed claim tx MUST be rejected when min_confs=1
    assert!(matches!(
        extract_secret_from_confirmed_taproot_tx(
            &btc_rpc,
            &claim_res.txid,
            &desc.output_xonly,
            &claim_sighash,
            &presig,
            &t_secp,
            &t_ed,
            1,
            Duration::from_millis(5),
            Duration::from_millis(20),
        ),
        Err(SwapError::InsufficientConfirmations { .. })
    ));

    // Confirm claim tx on-chain, then resume from disk journal after crash!
    btc_state.lock().unwrap().claim_confs = 1;
    let resumed = resume_swap_from_journal(
        &journal,
        &swap_id,
        &btc_rpc,
        Some(&xmr_rpc),
        false,
        Duration::from_millis(5),
        Duration::from_secs(2),
    )
    .expect("resume after crash");

    assert_eq!(resumed.phase, SwapPhase::XmrSwept);
    assert_eq!(resumed.btc_claim_txid.as_deref(), Some(claim_res.txid.as_str()));
    assert!(resumed.xmr_sweep_txid.is_some());
    assert!(resumed.secrets.is_empty(), "secrets must be scrubbed after terminal sweep");

    let xmr_st = xmr_state.lock().unwrap();
    assert!(xmr_st.refreshed);
    assert_eq!(xmr_st.generated_spend_hex.as_deref(), Some(hex::encode(&combined_sk_le).as_str()));
    assert_eq!(xmr_st.generated_addr.as_deref(), Some(xmr_lock_addr.as_str()));
    assert_eq!(xmr_st.swept_dest.as_deref(), Some("5TakerDestAddress"));

    // 6. Test CSV timeout refund path from persisted journal after crash
    let refund_swap_id = sha256(b"stage-e-refund-path");
    let mut refund_rec = rec.clone();
    refund_rec.swap_id = refund_swap_id;
    refund_rec.phase = SwapPhase::BtcFunded;
    journal.save(&refund_rec).unwrap();

    {
        let mut st = btc_state.lock().unwrap();
        st.utxo_present = true;
        st.utxo_confs = 6;
    }
    let refunded = resume_swap_from_journal(
        &journal,
        &refund_swap_id,
        &btc_rpc,
        None,
        true,
        Duration::from_millis(5),
        Duration::from_secs(2),
    )
    .expect("csv refund resume");
    assert_eq!(refunded.phase, SwapPhase::BtcRefunded);
    assert!(refunded.btc_refund_txid.is_some());
    assert!(refunded.secrets.is_empty());

    // 7. Adversarial: tampered journal descriptor must be rejected
    let mut tampered = rec.clone();
    tampered.btc_output_xonly[0] ^= 0xff;
    assert!(matches!(
        rebuild_taproot_leg_from_journal(&tampered),
        Err(SwapError::InvalidProof(_))
    ));

    // 8. Adversarial: wrong adaptor secret rejected before touching Monero RPC
    let mut bad_secret = secret.to_secp_scalar().to_be_bytes();
    bad_secret[31] ^= 1;
    assert!(matches!(
        sweep_monero_lock_with_secret(
            &xmr_rpc,
            MoneroNetwork::Stagenet,
            &lock_spend_pk,
            &lock_view_pk,
            Some(&local_xmr_share),
            &view_sk_le,
            2_271_340,
            "bad-wallet",
            "",
            "5Dest",
            &bad_secret,
            false,
            Duration::from_millis(5),
            Duration::from_millis(50),
        ),
        Err(SwapError::InvalidProof(_))
    ));

    let _ = std::fs::remove_dir_all(&journal_dir);
}

#[test]
fn test_stage_e_maker_daemon_with_atomic_journal_persistence() {
    let journal_dir = std::env::temp_dir().join(format!("mc-stage-e-daemon-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&journal_dir);
    let journal = SwapJournal::open(&journal_dir).unwrap();

    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"daemon-e-internal"));
    let refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"daemon-e-refund"));
    let view_sk_scalar = ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"daemon-e-view")));
    let cfg = MakerConfig {
        internal_sk,
        refund_xonly: mul_g_ct(refund_sk).x_only_bytes(),
        xmr_view_pk: ed_point_to_bytes(ed_mul_g_ct(view_sk_scalar)),
        btc_network: TaprootNetwork::Regtest,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        xmr_amount_piconero: 50_000_000_000,
        csv_refund_blocks: 6,
        context: "mastercoin-swap:stage-e:test".to_string(),
    };
    let live = MakerLiveBackend {
        journal: Some(journal.clone()),
        btc_rpc: None,
        xmr_rpc: None,
        refund_sk: Some(refund_sk),
        xmr_view_sk_le: Some(view_sk_scalar.to_le_bytes()),
        xmr_claim_dest_address: None,
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_fee_sats: 500,
    };

    let server = MakerSwapServer::start_with_live("127.0.0.1:0", cfg, live).unwrap();
    let client = TakerSwapClient::new(server.bind_addr.clone());
    let (_quote, proposal, settlement) = client
        .execute_full_negotiation(sha256(b"stage-e-daemon-sighash"))
        .unwrap();
    assert_eq!(settlement.status, "claimed");

    let persisted = journal.load(&proposal.swap_id).expect("persisted in journal");
    assert_eq!(persisted.phase, SwapPhase::BtcClaimed);
    assert_eq!(persisted.btc_p2tr_address, proposal.btc_p2tr_address);

    let _ = std::fs::remove_dir_all(&journal_dir);
}

fn post_raw_http(addr: &str, path: &str, body: &str) -> String {
    let mut stream = std::net::TcpStream::connect(addr).expect("connect maker");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();
    resp
}

#[test]
fn test_stage_e_daemon_security_guards_txid_validation_and_idempotent_settle() {
    use std::sync::atomic::AtomicUsize;

    let journal_dir = std::env::temp_dir().join(format!("mc-stage-e-sec-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&journal_dir);
    let journal = SwapJournal::open(&journal_dir).unwrap();

    // Mock Monero RPC that counts how many times `sweep_all` is invoked.
    let sweep_calls = Arc::new(AtomicUsize::new(0));
    let sweep_calls_bg = sweep_calls.clone();
    let xmr_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let xmr_addr = xmr_listener.local_addr().unwrap().to_string();
    xmr_listener.set_nonblocking(true).unwrap();
    let stop_xmr = Arc::new(AtomicBool::new(false));
    let stop_xmr_bg = stop_xmr.clone();
    let xmr_thread = thread::spawn(move || {
        while !stop_xmr_bg.load(Ordering::Relaxed) {
            match xmr_listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = vec![0u8; 8192];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let resp_body = if req.contains("\"sweep_all\"") {
                        sweep_calls_bg.fetch_add(1, Ordering::SeqCst);
                        r#"{"id":"0","jsonrpc":"2.0","result":{"tx_hash_list":["1111111111111111111111111111111111111111111111111111111111111111"]}}"#
                    } else {
                        r#"{"id":"0","jsonrpc":"2.0","result":{}}"#
                    };
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = stream.write_all(http.as_bytes());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"daemon-sec-internal"));
    let refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"daemon-sec-refund"));
    let view_sk_scalar = ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"daemon-sec-view")));
    let cfg = MakerConfig {
        internal_sk,
        refund_xonly: mul_g_ct(refund_sk).x_only_bytes(),
        xmr_view_pk: ed_point_to_bytes(ed_mul_g_ct(view_sk_scalar)),
        btc_network: TaprootNetwork::Regtest,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        xmr_amount_piconero: 50_000_000_000,
        csv_refund_blocks: 6,
        context: "mastercoin-swap:stage-e:sec".to_string(),
    };
    let live = MakerLiveBackend {
        journal: Some(journal.clone()),
        btc_rpc: None,
        xmr_rpc: Some(MoneroWalletRpcClient::new(xmr_addr)),
        refund_sk: Some(refund_sk),
        xmr_view_sk_le: Some(view_sk_scalar.to_le_bytes()),
        xmr_claim_dest_address: Some("5dest".to_string()),
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_fee_sats: 500,
    };

    let server = MakerSwapServer::start_with_live("127.0.0.1:0", cfg, live).unwrap();
    let client = TakerSwapClient::new(server.bind_addr.clone());

    // Propose a swap manually so we can test /swap/fund and /swap/settle guards directly.
    let quote = client.fetch_quote().unwrap();
    let mut t_bytes = sha256(b"stage-e-sec-adaptor-t");
    t_bytes[..8].fill(0);
    let adaptor_secret = mastercoin_swap::dleq::AdaptorSecret::from_be_bytes(&t_bytes).unwrap();
    let t_scalar = Scalar::from_be_bytes_mod_n(&t_bytes);
    let (t_secp, t_ed, proof) = mastercoin_swap::dleq::prove_cross_curve_dleq(
        &adaptor_secret,
        quote.context.as_bytes(),
        mastercoin_swap::dleq::DEFAULT_DLEQ_ROUNDS,
    )
    .unwrap();
    let claim_sighash = sha256(b"stage-e-sec-claim-sighash");
    let swap_id = mastercoin_swap::daemon::compute_swap_id(&t_secp, &t_ed, &claim_sighash);
    let proposal = client
        .propose_swap(&swap_id, &t_secp, &t_ed, &proof, &claim_sighash)
        .unwrap();
    let swap_id_hex = hex::encode(&swap_id);

    // 1. Reject JSON-RPC injection / non-64-hex txids and overflowing vout on /swap/fund
    let bad_fund_txid = post_raw_http(
        &server.bind_addr,
        "/swap/fund",
        &format!(r#"{{"swap_id":"{swap_id_hex}","btc_funding_txid":"aa\",true]"}}"#),
    );
    assert!(bad_fund_txid.starts_with("HTTP/1.1 400"), "got: {bad_fund_txid}");

    let bad_fund_vout = post_raw_http(
        &server.bind_addr,
        "/swap/fund",
        &format!(r#"{{"swap_id":"{swap_id_hex}","btc_funding_vout":4294967296}}"#),
    );
    assert!(bad_fund_vout.starts_with("HTTP/1.1 400"), "got: {bad_fund_vout}");

    // Valid funding works, and conflicting overwrite is rejected with 409 Conflict
    let good_txid_1 = "aa".repeat(32);
    let good_txid_2 = "bb".repeat(32);
    let ok_fund = post_raw_http(
        &server.bind_addr,
        "/swap/fund",
        &format!(r#"{{"swap_id":"{swap_id_hex}","btc_funding_txid":"{good_txid_1}","btc_funding_vout":0}}"#),
    );
    assert!(ok_fund.starts_with("HTTP/1.1 200"), "got: {ok_fund}");

    let conflict_fund = post_raw_http(
        &server.bind_addr,
        "/swap/fund",
        &format!(r#"{{"swap_id":"{swap_id_hex}","btc_funding_txid":"{good_txid_2}"}}"#),
    );
    assert!(conflict_fund.starts_with("HTTP/1.1 409"), "got: {conflict_fund}");

    // 2. Reject invalid/injection btc_claim_txid on /swap/settle
    let final_sig = mastercoin_swap::secp340::bip340_adaptor_complete(
        &proposal.presig,
        t_scalar,
        mul_g_ct(t_scalar),
    )
    .unwrap();
    let sig_hex = hex::encode(&final_sig);
    let bad_settle_txid = post_raw_http(
        &server.bind_addr,
        "/swap/settle",
        &format!(r#"{{"swap_id":"{swap_id_hex}","bip340_sig":"{sig_hex}","btc_claim_txid":"bad\",true]"}}"#),
    );
    assert!(bad_settle_txid.starts_with("HTTP/1.1 400"), "got: {bad_settle_txid}");

    // 3. First valid settle triggers exactly 1 Monero sweep and scrubs secrets on disk
    let settle_1 = post_raw_http(
        &server.bind_addr,
        "/swap/settle",
        &format!(r#"{{"swap_id":"{swap_id_hex}","bip340_sig":"{sig_hex}"}}"#),
    );
    assert!(settle_1.starts_with("HTTP/1.1 200"), "got: {settle_1}");
    assert_eq!(sweep_calls.load(Ordering::SeqCst), 1);

    // 4. Duplicate settle replay returns 200 OK idempotently WITHOUT re-triggering sweep_all!
    let settle_2 = post_raw_http(
        &server.bind_addr,
        "/swap/settle",
        &format!(r#"{{"swap_id":"{swap_id_hex}","bip340_sig":"{sig_hex}"}}"#),
    );
    assert!(settle_2.starts_with("HTTP/1.1 200"), "got: {settle_2}");
    assert_eq!(sweep_calls.load(Ordering::SeqCst), 1, "duplicate settle must not re-sweep XMR");

    // 5. Post-settlement /swap/fund is rejected with 409 Conflict and journal remains XmrSwept with scrubbed secrets!
    let post_settle_fund = post_raw_http(
        &server.bind_addr,
        "/swap/fund",
        &format!(r#"{{"swap_id":"{swap_id_hex}","xmr_lock_txid":"{good_txid_2}"}}"#),
    );
    assert!(post_settle_fund.starts_with("HTTP/1.1 409"), "got: {post_settle_fund}");

    let persisted = journal.load(&swap_id).unwrap();
    assert_eq!(persisted.phase, SwapPhase::XmrSwept);
    assert!(persisted.secrets.is_empty(), "scrubbed secrets must not be re-persisted");

    stop_xmr.store(true, Ordering::Relaxed);
    let _ = xmr_thread.join();
    let _ = std::fs::remove_dir_all(&journal_dir);
}

fn extract_simple_str(json: &str, key: &str) -> Option<String> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let inner = &after[1..];
    let end = inner.find('"')?;
    Some(inner[..end].to_string())
}

/// Live end-to-end Stage E test against real local `omnicored -regtest` and
/// `monero-wallet-rpc --stagenet`. Ignored by default in offline CI; run with:
/// `cargo test --release -p mastercoin-swap --test stage_e_live_and_recovery -- --ignored --nocapture`
#[test]
#[ignore]
fn test_stage_e_live_regtest_and_stagenet_e2e() {
    use mastercoin_swap::dleq::{
        prove_cross_curve_dleq, verify_cross_curve_dleq, DEFAULT_DLEQ_ROUNDS,
    };
    use mastercoin_swap::live::{fund_monero_lock, fund_taproot_lock};

    let btc_ep = std::env::var("MASTERCOIN_LIVE_BTC_RPC")
        .unwrap_or_else(|_| "127.0.0.1:18443".to_string());
    let btc_auth = std::env::var("MASTERCOIN_LIVE_BTC_AUTH")
        .unwrap_or_else(|_| "swapuser:swappass".to_string());
    let xmr_ep = std::env::var("MASTERCOIN_LIVE_XMR_RPC")
        .unwrap_or_else(|_| "127.0.0.1:38084".to_string());

    let mut btc_rpc = BitcoinRpcClient::new(btc_ep);
    if let Some((u, p)) = btc_auth.split_once(':') {
        btc_rpc = btc_rpc.with_basic_auth(u, p);
    }
    let xmr_rpc = MoneroWalletRpcClient::new(xmr_ep);

    // Ensure regtest wallet exists and has mature coins
    let _ = btc_rpc.call_raw("createwallet", r#"["stage_e_wallet"]"#);
    let _ = btc_rpc.call_raw("loadwallet", r#"["stage_e_wallet"]"#);
    let miner_addr = btc_rpc
        .get_new_address("miner", "bech32m")
        .expect("getnewaddress miner");
    let height = btc_rpc.get_block_count().expect("getblockcount");
    if height < 105 {
        btc_rpc
            .generate_to_address((105 - height) as u32, &miner_addr)
            .expect("mine maturity blocks");
    }

    let claim_dest_addr = btc_rpc
        .get_new_address("claim_dest", "bech32m")
        .expect("claim_dest");
    let claim_dest_spk = btc_rpc
        .get_address_script_pubkey(&claim_dest_addr)
        .expect("claim_dest spk");
    let refund_dest_addr = btc_rpc
        .get_new_address("refund_dest", "bech32m")
        .expect("refund_dest");
    let refund_dest_spk = btc_rpc
        .get_address_script_pubkey(&refund_dest_addr)
        .expect("refund_dest spk");

    // Journal directory for live crash-recovery test
    let journal_dir = std::env::temp_dir().join(format!(
        "mastercoin-stage-e-live-journal-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&journal_dir);
    let journal = SwapJournal::open(&journal_dir).expect("open live journal");

    // -----------------------------------------------------------------------
    // PART 1: HAPPY-PATH ATOMIC SWAP (BTC Regtest P2TR <-> XMR Stagenet)
    // -----------------------------------------------------------------------
    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"live-stage-e-internal-sk-v1"));
    let internal_x = mul_g_ct(internal_sk).x_only_bytes();
    let refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"live-stage-e-refund-sk-v1"));
    let refund_x = mul_g_ct(refund_sk).x_only_bytes();
    let csv_blocks = 6u32;
    let desc = TaprootLockDescriptor::derive(
        TaprootNetwork::Regtest,
        internal_x,
        refund_x,
        csv_blocks,
    )
    .expect("derive live P2TR");

    let (secret, t_secp, t_ed) = generate_adaptor_secret();
    let t_secp_pt = mul_g_ct(secret.to_secp_scalar());
    let ctx = b"mastercoin-swap:stage-e:live-regtest-stagenet";
    let (p_secp, p_ed, dleq) =
        prove_cross_curve_dleq(&secret, ctx, DEFAULT_DLEQ_ROUNDS).expect("prove DLEQ");
    assert_eq!(p_secp, t_secp);
    assert_eq!(p_ed, t_ed);
    assert!(verify_cross_curve_dleq(&t_secp, &t_ed, &dleq, ctx));

    // Monero stagenet lock address (S_lock = S_taker + T_ed, shared V_lock)
    let taker_xmr_share =
        ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"live-stage-e-taker-share"))).to_le_bytes();
    let combined_sk_le =
        combine_monero_spend_keys(Some(&taker_xmr_share), &secret.to_secp_scalar().to_be_bytes())
            .expect("combine xmr spend");
    let lock_spend_pk = monero_public_from_secret_le(&combined_sk_le);
    let view_sk_le =
        ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"live-stage-e-shared-view"))).to_le_bytes();
    let lock_view_pk = monero_public_from_secret_le(&view_sk_le);
    let xmr_lock_addr =
        encode_monero_standard_address(MoneroNetwork::Stagenet, &lock_spend_pk, &lock_view_pk);

    // Fund P2TR lock on live omnicored regtest
    let btc_sats = 100_000u64;
    let btc_fund = fund_taproot_lock(&btc_rpc, &desc, btc_sats).expect("fund live P2TR");
    btc_rpc
        .generate_to_address(1, &miner_addr)
        .expect("mine btc funding block");
    let btc_confs = poll_btc_lock_confirmations(
        &btc_rpc,
        &btc_fund.txid,
        btc_fund.vout,
        &desc.script_pubkey,
        btc_sats,
        1,
        Duration::from_millis(200),
        Duration::from_secs(10),
    )
    .expect("confirm live P2TR funding");
    println!(
        "[LIVE-E2E] BTC Regtest P2TR funded: addr={} txid={}:{} sats={} confs={}",
        desc.address, btc_fund.txid, btc_fund.vout, btc_fund.amount_sats, btc_confs
    );

    // Build Taproot leg + BIP-340 adaptor presig for the real funding outpoint
    let mut leg = BitcoinTaprootLeg {
        descriptor: desc.clone(),
        funding_outpoint: OutPoint::from_display_hex(&btc_fund.txid, btc_fund.vout).unwrap(),
        funding_amount_sats: btc_fund.amount_sats,
        funding_confirmations: btc_confs,
        min_confs: 1,
        claim_dest_script_pubkey: claim_dest_spk.clone(),
        refund_dest_script_pubkey: refund_dest_spk.clone(),
        fee_sats: 500,
        adaptor_point: t_secp_pt,
        adaptor_presig: mastercoin_swap::secp340::Bip340AdaptorPreSig {
            r_compressed: [0x02; 33],
            s_hat: [0u8; 32],
            negated_t: false,
        },
        maker_refund_sk: Some(refund_sk),
    };
    let claim_sighash = leg.claim_sighash().expect("claim_sighash");
    let (tweaked_sk, _) = taproot_tweak_seckey(internal_sk, Some(&desc.merkle_root)).unwrap();
    let presig = bip340_adaptor_presign(
        tweaked_sk,
        t_secp_pt,
        &claim_sighash,
        &sha256(b"live-stage-e-presig-nonce"),
    )
    .expect("presign");
    leg.adaptor_presig = presig.clone();

    // Check Monero stagenet wallet balance and fund XMR lock if unlocked stagenet coins exist
    let xmr_primary_addr = xmr_rpc.get_address().ok();
    let xmr_unlocked = xmr_rpc.get_balance().map(|(_, u)| u).unwrap_or(0);
    let xmr_swap_amount = 5_000_000_000u64; // 0.005 XMR on stagenet
    let xmr_funding = if xmr_unlocked >= xmr_swap_amount + 2_000_000_000 {
        let info = fund_monero_lock(&xmr_rpc, &xmr_lock_addr, xmr_swap_amount)
            .expect("fund live XMR stagenet lock");
        println!(
            "[LIVE-E2E] XMR Stagenet lock funded: addr={} txid={} restore_height={}",
            xmr_lock_addr, info.txid, info.restore_height
        );
        Some(info)
    } else {
        println!(
            "[LIVE-E2E] XMR Stagenet wallet unlocked_balance={} piconero (< 0.007 XMR); skipping live XMR transfer/sweep (BTC Regtest claim + witness extraction + CSV refund will run live)",
            xmr_unlocked
        );
        None
    };

    // Persist Taker swap state to atomic journal BEFORE claim (simulates pre-crash state)
    let swap_id = mastercoin_swap::daemon::compute_swap_id(&t_secp, &t_ed, &claim_sighash);
    let taker_rec = SwapJournalRecord {
        version: JOURNAL_SCHEMA_VERSION,
        role: SwapRole::Taker,
        swap_id,
        phase: if xmr_funding.is_some() {
            SwapPhase::XmrFunded
        } else {
            SwapPhase::BtcFunded
        },
        btc_network: TaprootNetwork::Regtest,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: btc_sats,
        xmr_amount_piconero: xmr_swap_amount,
        csv_refund_blocks: csv_blocks,
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_internal_xonly: internal_x,
        btc_refund_xonly: refund_x,
        btc_p2tr_address: desc.address.clone(),
        btc_output_xonly: desc.output_xonly,
        xmr_lock_spend_pk: lock_spend_pk,
        xmr_lock_view_pk: lock_view_pk,
        xmr_lock_address: xmr_lock_addr.clone(),
        t_secp,
        t_ed,
        claim_sighash,
        presig: Some(presig.clone()),
        btc_funding_txid: Some(btc_fund.txid.clone()),
        btc_funding_vout: Some(btc_fund.vout),
        btc_funding_sats: Some(btc_fund.amount_sats),
        btc_funding_height: None,
        btc_fee_sats: 500,
        btc_claim_dest_spk: Some(claim_dest_spk),
        btc_refund_dest_spk: Some(refund_dest_spk.clone()),
        btc_claim_txid: None,
        btc_refund_txid: None,
        xmr_lock_txid: xmr_funding.as_ref().map(|f| f.txid.clone()),
        xmr_restore_height: xmr_funding.as_ref().map(|f| f.restore_height),
        xmr_claim_dest_address: xmr_primary_addr.clone(),
        xmr_sweep_txid: None,
        omni_property: None,
        shielded_swap: None,
        secrets: SwapJournalSecrets {
            adaptor_secret_be: None,
            btc_internal_sk_be: None,
            btc_refund_sk_be: Some(refund_sk.to_be_bytes()),
            xmr_view_sk_le: Some(view_sk_le),
            xmr_spend_share_le: Some(taker_xmr_share),
        },
    };
    journal.save(&taker_rec).expect("save live journal");

    // Broadcast live Taproot key-path claim tx on omnicored regtest & mine 1 block!
    let claim_res = broadcast_taproot_claim(&btc_rpc, &leg, &secret.to_secp_scalar().to_be_bytes())
        .expect("broadcast live Taproot claim");
    btc_rpc
        .generate_to_address(1, &miner_addr)
        .expect("mine btc claim block");
    println!(
        "[LIVE-E2E] BTC Regtest Taproot key-path claim CONFIRMED: txid={}",
        claim_res.txid
    );

    // Taker resumes from persisted journal after simulated crash, discovers confirmed claim tx,
    // extracts adaptor secret from the live 64-byte Taproot witness, and sweeps XMR (if funded)!
    let xmr_opt = if xmr_funding.is_some() {
        Some(&xmr_rpc)
    } else {
        None
    };
    let resumed = resume_swap_from_journal(
        &journal,
        &swap_id,
        &btc_rpc,
        xmr_opt,
        false,
        Duration::from_secs(5),
        Duration::from_secs(1800),
    )
    .expect("resume live happy-path swap");

    assert_eq!(resumed.btc_claim_txid.as_deref(), Some(claim_res.txid.as_str()));
    if xmr_funding.is_some() {
        assert_eq!(resumed.phase, SwapPhase::XmrSwept);
        println!(
            "[LIVE-E2E] XMR Stagenet lock SWEPT using witness-extracted secret: sweep_txid={}",
            resumed.xmr_sweep_txid.as_deref().unwrap_or("")
        );
    } else {
        assert_eq!(resumed.phase, SwapPhase::BtcClaimed);
        assert_eq!(
            resumed.secrets.adaptor_secret_be,
            Some(secret.to_secp_scalar().to_be_bytes())
        );
        println!(
            "[LIVE-E2E] Witness-extracted adaptor secret verified across secp256k1 <-> Ed25519!"
        );
    }

    // -----------------------------------------------------------------------
    // PART 2: LIVE BIP-68 CSV TAPSCRIPT TIMEOUT REFUND (BTC Regtest)
    // -----------------------------------------------------------------------
    let refund_fund = fund_taproot_lock(&btc_rpc, &desc, btc_sats).expect("fund refund P2TR");
    btc_rpc
        .generate_to_address(1, &miner_addr)
        .expect("mine refund funding block");
    let refund_swap_id = sha256(b"live-stage-e-csv-refund");
    let mut refund_rec = taker_rec.clone();
    refund_rec.swap_id = refund_swap_id;
    refund_rec.phase = SwapPhase::BtcFunded;
    refund_rec.btc_funding_txid = Some(refund_fund.txid.clone());
    refund_rec.btc_funding_vout = Some(refund_fund.vout);
    refund_rec.btc_funding_sats = Some(refund_fund.amount_sats);
    refund_rec.btc_claim_txid = None;
    refund_rec.xmr_lock_txid = None;
    refund_rec.xmr_sweep_txid = None;
    journal.save(&refund_rec).expect("save refund journal");

    // Must reject premature CSV refund before 6 confirmations
    let refund_leg = rebuild_taproot_leg_from_journal(&refund_rec).unwrap();
    assert!(matches!(
        execute_csv_refund(
            &btc_rpc,
            &refund_leg,
            false,
            Duration::from_millis(50),
            Duration::from_millis(100),
        ),
        Err(SwapError::InsufficientConfirmations { have: 1, need: 6 })
    ));

    // Mine 5 more blocks (total 6 confirmations == csv_blocks), then execute CSV refund from journal!
    btc_rpc
        .generate_to_address(5, &miner_addr)
        .expect("mine csv maturity blocks");
    let refunded = resume_swap_from_journal(
        &journal,
        &refund_swap_id,
        &btc_rpc,
        None,
        true,
        Duration::from_millis(100),
        Duration::from_secs(10),
    )
    .expect("execute live CSV refund");
    assert_eq!(refunded.phase, SwapPhase::BtcRefunded);
    let refund_txid = refunded.btc_refund_txid.expect("refund txid");
    btc_rpc
        .generate_to_address(1, &miner_addr)
        .expect("mine refund confirmation block");
    let refund_confs = btc_rpc
        .get_raw_transaction_confirmations(&refund_txid)
        .expect("refund confs");
    assert!(refund_confs >= 1);
    println!(
        "[LIVE-E2E] BTC Regtest BIP-68 CSV Tapscript refund CONFIRMED: funding={}:{} refund_txid={} confs={}",
        refund_fund.txid, refund_fund.vout, refund_txid, refund_confs
    );

    let _ = std::fs::remove_dir_all(&journal_dir);
}

#[test]
fn test_stage_e_failed_sweep_secret_persistence_open_wallet_retry_and_no_txindex_fast_unspent() {
    use mastercoin_swap::swap_leg::SwapLeg;
    use std::sync::atomic::AtomicUsize;

    let journal_dir =
        std::env::temp_dir().join(format!("mc-stage-e-remediation-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&journal_dir);
    let journal = SwapJournal::open(&journal_dir).unwrap();

    // 1. Mock `monero-wallet-rpc` that:
    //    - Succeeds on the 1st `generate_from_keys`, then FAILS on the 1st `sweep_all`
    //    - FAILS on the 2nd `generate_from_keys` ("Wallet already exists"), requiring `open_wallet`
    //      fallback, then succeeds on `open_wallet` + `refresh` + 2nd `sweep_all`!
    let gen_calls = Arc::new(AtomicUsize::new(0));
    let open_calls = Arc::new(AtomicUsize::new(0));
    let sweep_calls = Arc::new(AtomicUsize::new(0));
    let gen_bg = gen_calls.clone();
    let open_bg = open_calls.clone();
    let sweep_bg = sweep_calls.clone();

    let xmr_mock = MockHttpServer::start(move |body| {
        if body.contains("\"generate_from_keys\"") {
            let n = gen_bg.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                r#"{"id":"0","jsonrpc":"2.0","result":{"address":"5lock","info":"ok"}}"#.to_string()
            } else {
                r#"{"id":"0","jsonrpc":"2.0","error":{"code":-21,"message":"Wallet already exists."}}"#
                    .to_string()
            }
        } else if body.contains("\"open_wallet\"") {
            open_bg.fetch_add(1, Ordering::SeqCst);
            r#"{"id":"0","jsonrpc":"2.0","result":{}}"#.to_string()
        } else if body.contains("\"get_balance\"") {
            r#"{"id":"0","jsonrpc":"2.0","result":{"balance":50000000000,"unlocked_balance":50000000000}}"#
                .to_string()
        } else if body.contains("\"sweep_all\"") {
            let n = sweep_bg.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                r#"{"id":"0","jsonrpc":"2.0","error":{"code":-4,"message":"daemon temporarily busy"}}"#
                    .to_string()
            } else {
                r#"{"id":"0","jsonrpc":"2.0","result":{"tx_hash_list":["2222222222222222222222222222222222222222222222222222222222222222"]}}"#
                    .to_string()
            }
        } else {
            r#"{"id":"0","jsonrpc":"2.0","result":{}}"#.to_string()
        }
    });

    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"rem-internal"));
    let refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"rem-refund"));
    let view_sk_scalar = ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"rem-view")));
    let cfg = MakerConfig {
        internal_sk,
        refund_xonly: mul_g_ct(refund_sk).x_only_bytes(),
        xmr_view_pk: ed_point_to_bytes(ed_mul_g_ct(view_sk_scalar)),
        btc_network: TaprootNetwork::Regtest,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        xmr_amount_piconero: 50_000_000_000,
        csv_refund_blocks: 6,
        context: "mastercoin-swap:stage-e:rem".to_string(),
    };
    let live = MakerLiveBackend {
        journal: Some(journal.clone()),
        btc_rpc: None,
        xmr_rpc: Some(MoneroWalletRpcClient::new(xmr_mock.addr.clone())),
        refund_sk: Some(refund_sk),
        xmr_view_sk_le: Some(view_sk_scalar.to_le_bytes()),
        xmr_claim_dest_address: Some("5dest".to_string()),
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_fee_sats: 500,
    };

    let server = MakerSwapServer::start_with_live("127.0.0.1:0", cfg, live).unwrap();
    let client = TakerSwapClient::new(server.bind_addr.clone());

    let quote = client.fetch_quote().unwrap();
    let mut t_bytes = sha256(b"stage-e-rem-adaptor-t");
    t_bytes[..8].fill(0);
    let adaptor_secret = mastercoin_swap::dleq::AdaptorSecret::from_be_bytes(&t_bytes).unwrap();
    let t_scalar = Scalar::from_be_bytes_mod_n(&t_bytes);
    let (t_secp, t_ed, proof) = mastercoin_swap::dleq::prove_cross_curve_dleq(
        &adaptor_secret,
        quote.context.as_bytes(),
        mastercoin_swap::dleq::DEFAULT_DLEQ_ROUNDS,
    )
    .unwrap();
    let claim_sighash = sha256(b"stage-e-rem-claim-sighash");
    let swap_id = mastercoin_swap::daemon::compute_swap_id(&t_secp, &t_ed, &claim_sighash);
    let proposal = client
        .propose_swap(&swap_id, &t_secp, &t_ed, &proof, &claim_sighash)
        .unwrap();
    let swap_id_hex = hex::encode(&swap_id);

    // Empty /swap/fund (no btc_funding_txid or xmr_lock_txid) MUST return 400 Bad Request
    let empty_fund = post_raw_http(
        &server.bind_addr,
        "/swap/fund",
        &format!(r#"{{"swap_id":"{swap_id_hex}"}}"#),
    );
    assert!(empty_fund.starts_with("HTTP/1.1 400"), "got: {empty_fund}");

    // Complete adaptor signature
    let final_sig = mastercoin_swap::secp340::bip340_adaptor_complete(
        &proposal.presig,
        t_scalar,
        mul_g_ct(t_scalar),
    )
    .unwrap();
    let sig_hex = hex::encode(&final_sig);

    // 1st POST /swap/settle: Monero sweep fails with 502, BUT `adaptor_secret_be` MUST already be
    // durably saved under `SwapPhase::BtcClaimed` in `SwapJournal`!
    let first_settle = post_raw_http(
        &server.bind_addr,
        "/swap/settle",
        &format!(r#"{{"swap_id":"{swap_id_hex}","bip340_sig":"{sig_hex}"}}"#),
    );
    assert!(
        first_settle.starts_with("HTTP/1.1 502"),
        "expected 502 on first sweep failure, got: {first_settle}"
    );
    let mid_journal = journal.load(&swap_id).expect("journal saved pre-sweep");
    assert_eq!(mid_journal.phase, SwapPhase::BtcClaimed);
    assert_eq!(mid_journal.secrets.adaptor_secret_be, Some(t_bytes));

    // 2nd POST /swap/settle retry: `generate_from_keys` returns "Wallet already exists",
    // fallback `open_wallet` succeeds, `sweep_all` succeeds (200 OK), and secrets are scrubbed!
    let retry_settle = post_raw_http(
        &server.bind_addr,
        "/swap/settle",
        &format!(r#"{{"swap_id":"{swap_id_hex}","bip340_sig":"{sig_hex}"}}"#),
    );
    assert!(
        retry_settle.starts_with("HTTP/1.1 200"),
        "expected 200 on settle retry, got: {retry_settle}"
    );
    assert!(open_calls.load(Ordering::SeqCst) >= 1, "expected open_wallet fallback");
    let final_journal = journal.load(&swap_id).expect("journal saved post-sweep");
    assert_eq!(final_journal.phase, SwapPhase::XmrSwept);
    assert!(
        final_journal.secrets.is_empty(),
        "secrets must be scrubbed after XmrSwept"
    );

    // 2. Test `-txindex=0` `bitcoind` compatibility + 1-RPC fast-fail when UTXO is unspent!
    let desc = TaprootLockDescriptor::derive(
        TaprootNetwork::Regtest,
        mul_g_ct(internal_sk).x_only_bytes(),
        mul_g_ct(refund_sk).x_only_bytes(),
        6,
    )
    .unwrap();
    let funding_txid = "cc".repeat(32);
    let funding_outpoint = OutPoint::from_display_hex(&funding_txid, 0).unwrap();
    let claim_dest_spk = vec![0x00, 0x14, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77];
    let mut leg_for_claim = BitcoinTaprootLeg {
        descriptor: desc.clone(),
        funding_outpoint,
        funding_amount_sats: 100_000,
        funding_confirmations: 1,
        min_confs: 1,
        claim_dest_script_pubkey: claim_dest_spk.clone(),
        refund_dest_script_pubkey: claim_dest_spk.clone(),
        fee_sats: 500,
        adaptor_point: mul_g_ct(t_scalar),
        adaptor_presig: mastercoin_swap::secp340::Bip340AdaptorPreSig {
            r_compressed: [0x02; 33],
            s_hat: [0u8; 32],
            negated_t: false,
        },
        maker_refund_sk: Some(refund_sk),
    };
    let real_sighash = leg_for_claim.claim_sighash().unwrap();
    let (tweaked_sk, _) = taproot_tweak_seckey(internal_sk, Some(&desc.merkle_root)).unwrap();
    let real_presig = bip340_adaptor_presign(
        tweaked_sk,
        mul_g_ct(t_scalar),
        &real_sighash,
        &sha256(b"rem-nonce"),
    )
    .unwrap();
    leg_for_claim.adaptor_presig = real_presig.clone();
    let claim_artifact = leg_for_claim.claim_with_secret(&t_bytes).unwrap();
    let claim_raw_hex = claim_artifact.txid_or_hex;
    let claim_tx =
        mastercoin_wire::tx::Transaction::deserialize(&hex::decode(&claim_raw_hex).unwrap())
            .unwrap();
    let claim_txid = claim_tx.txid_hex();
    let confirm_block_hash = "dd".repeat(32);

    let utxo_unspent = Arc::new(AtomicBool::new(true));
    let utxo_unspent_bg = utxo_unspent.clone();
    let getblockhash_calls = Arc::new(AtomicUsize::new(0));
    let getblockhash_bg = getblockhash_calls.clone();
    let claim_txid_bg = claim_txid.clone();
    let claim_hex_bg = claim_raw_hex.clone();
    let bhash_bg = confirm_block_hash.clone();

    // Strict `-txindex=0` mock bitcoind: rejects ANY `getrawtransaction` call that omits `blockhash`!
    let btc_no_txindex = MockHttpServer::start(move |body| {
        if body.contains("\"gettxout\"") {
            if utxo_unspent_bg.load(Ordering::SeqCst) {
                r#"{"result":{"confirmations":3,"value":0.00100000,"scriptPubKey":{"hex":"512000"}},"error":null,"id":1}"#
                    .to_string()
            } else {
                r#"{"result":null,"error":null,"id":1}"#.to_string()
            }
        } else if body.contains("\"getblockcount\"") {
            r#"{"result":500,"error":null,"id":1}"#.to_string()
        } else if body.contains("\"getrawmempool\"") {
            r#"{"result":[],"error":null,"id":1}"#.to_string()
        } else if body.contains("\"getblockhash\"") {
            getblockhash_bg.fetch_add(1, Ordering::SeqCst);
            format!(r#"{{"result":"{bhash_bg}","error":null,"id":1}}"#)
        } else if body.contains("\"getblock\"") {
            format!(r#"{{"result":{{"tx":["{claim_txid_bg}"]}},"error":null,"id":1}}"#)
        } else if body.contains("\"getrawtransaction\"") {
            // Standard `-txindex=0` check: MUST include `confirm_block_hash` in params!
            if !body.contains(&bhash_bg) {
                r#"{"result":null,"error":{"code":-5,"message":"No such mempool transaction. Use -txindex or provide a block hash."},"id":1}"#
                    .to_string()
            } else if body.contains(",true,") {
                format!(
                    r#"{{"result":{{"txid":"{claim_txid_bg}","confirmations":2}},"error":null,"id":1}}"#
                )
            } else {
                format!(r#"{{"result":"{claim_hex_bg}","error":null,"id":1}}"#)
            }
        } else {
            r#"{"result":null,"error":null,"id":1}"#.to_string()
        }
    });

    let no_txindex_swap_id = sha256(b"stage-e-no-txindex-swap");
    let view_sk_le = view_sk_scalar.to_le_bytes();
    let lock_view_pk = monero_public_from_secret_le(&view_sk_le);
    let rec_no_txindex = SwapJournalRecord {
        version: JOURNAL_SCHEMA_VERSION,
        role: SwapRole::Maker,
        swap_id: no_txindex_swap_id,
        phase: SwapPhase::XmrFunded,
        btc_network: TaprootNetwork::Regtest,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        xmr_amount_piconero: 50_000_000_000,
        csv_refund_blocks: 6,
        btc_min_confs: 1,
        xmr_min_confs: 10,
        btc_internal_xonly: mul_g_ct(internal_sk).x_only_bytes(),
        btc_refund_xonly: mul_g_ct(refund_sk).x_only_bytes(),
        btc_p2tr_address: desc.address.clone(),
        btc_output_xonly: desc.output_xonly,
        xmr_lock_spend_pk: t_ed,
        xmr_lock_view_pk: lock_view_pk,
        xmr_lock_address: encode_monero_standard_address(
            MoneroNetwork::Stagenet,
            &t_ed,
            &lock_view_pk,
        ),
        t_secp,
        t_ed,
        claim_sighash: real_sighash,
        presig: Some(real_presig),
        btc_funding_txid: Some(funding_txid),
        btc_funding_vout: Some(0),
        btc_funding_sats: Some(100_000),
        btc_funding_height: Some(498),
        btc_fee_sats: 500,
        btc_claim_dest_spk: Some(claim_dest_spk.clone()),
        btc_refund_dest_spk: Some(claim_dest_spk),
        btc_claim_txid: None,
        btc_refund_txid: None,
        xmr_lock_txid: Some("ee".repeat(32)),
        xmr_restore_height: Some(100),
        xmr_claim_dest_address: Some("5dest".to_string()),
        xmr_sweep_txid: None,
        omni_property: None,
        shielded_swap: None,
        secrets: SwapJournalSecrets {
            adaptor_secret_be: None,
            btc_internal_sk_be: Some(internal_sk.to_be_bytes()),
            btc_refund_sk_be: Some(refund_sk.to_be_bytes()),
            xmr_view_sk_le: Some(view_sk_le),
            xmr_spend_share_le: None,
        },
    };
    journal.save(&rec_no_txindex).unwrap();

    let btc_rpc_no_txindex = BitcoinRpcClient::new(btc_no_txindex.addr.clone());
    let xmr_rpc_client = MoneroWalletRpcClient::new(xmr_mock.addr.clone());

    // While UTXO is unspent, `resume_swap_from_journal` MUST fail fast in 1 `gettxout` RPC call
    // with ZERO `getblockhash` scans!
    let unspent_err = resume_swap_from_journal(
        &journal,
        &no_txindex_swap_id,
        &btc_rpc_no_txindex,
        Some(&xmr_rpc_client),
        false,
        Duration::from_millis(5),
        Duration::from_millis(50),
    )
    .unwrap_err();
    assert!(unspent_err.to_string().contains("still unspent"));
    assert_eq!(
        getblockhash_calls.load(Ordering::SeqCst),
        0,
        "unspent UTXO must not trigger backward block scan"
    );

    // Once UTXO is spent, `resume_swap_from_journal` locates the claim tx in block 500 and passes
    // `confirm_block_hash` to `getrawtransaction` so `-txindex=0` succeeds end-to-end!
    utxo_unspent.store(false, Ordering::SeqCst);
    let resumed = resume_swap_from_journal(
        &journal,
        &no_txindex_swap_id,
        &btc_rpc_no_txindex,
        Some(&xmr_rpc_client),
        false,
        Duration::from_millis(5),
        Duration::from_secs(2),
    )
    .expect("resume against -txindex=0 bitcoind");
    assert_eq!(resumed.phase, SwapPhase::XmrSwept);
    assert_eq!(resumed.btc_claim_txid.as_deref(), Some(claim_txid.as_str()));
    assert!(resumed.secrets.is_empty());

    let _ = std::fs::remove_dir_all(&journal_dir);
}
