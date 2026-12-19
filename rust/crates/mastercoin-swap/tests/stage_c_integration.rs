//! Stage C end-to-end integration tests for `mastercoin-swap`:
//! - Spins up an in-process localhost mock `monero-wallet-rpc` HTTP/1.1 JSON-RPC 2.0 server.
//! - Exercises `SwapSession<BitcoinTaprootLeg, MoneroAdapterLeg>` end-to-end:
//!   1. Full atomic BTC (Taproot P2TR adaptor) <-> XMR (Stagenet `monero-wallet-rpc`) settlement
//!      with cryptographic verification of the 64-byte BIP-340 key-path witness and secret extraction.
//!   2. Rejection when Monero lock has insufficient confirmations.
//!   3. Rejection when Taproot adaptor pre-signature is tampered.
//!   4. Timeout abort & BIP-68 CSV Tapscript refund verification (witness + BIP-341 control block).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread;

use mastercoin_swap::dleq::{ed_reduce_mod_l, U256};
use mastercoin_swap::monero_leg::{
    combine_monero_spend_keys, encode_monero_standard_address, monero_public_from_secret_le,
    MoneroAdapterLeg, MoneroNetwork, MoneroWalletProvision, MoneroWalletRpcClient,
};
use mastercoin_swap::secp340::{
    bip340_adaptor_presign, bip340_verify, mul_g_ct, taproot_tweak_seckey, Scalar,
};
use mastercoin_swap::swap_leg::{
    ClaimArtifact, LockReceipt, RefundArtifact, SwapError, SwapLeg, SwapQuote, SwapSession,
    SwapState,
};
use mastercoin_swap::taproot_leg::{BitcoinTaprootLeg, TaprootLockDescriptor, TaprootNetwork};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::{OutPoint, Transaction};

struct MockMoneroRpc {
    endpoint: String,
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockMoneroRpc {
    fn start(lock_addr: String, amount_piconero: u64, confirmations: u64) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock monero-wallet-rpc");
        let addr = listener.local_addr().unwrap();
        let endpoint = format!("127.0.0.1:{}", addr.port());
        listener.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let reqs_bg = requests.clone();

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut buf = [0u8; 4096];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]).to_string();
                        reqs_bg.lock().unwrap().push(req.clone());
                        let body = if req.contains(r#""get_height""#) {
                            r#"{"id":"0","jsonrpc":"2.0","result":{"height":1543210}}"#.to_string()
                        } else if req.contains(r#""get_address""#) {
                            format!(
                                r#"{{"id":"0","jsonrpc":"2.0","result":{{"address":"{lock_addr}"}}}}"#
                            )
                        } else if req.contains(r#""get_transfers""#) {
                            format!(
                                r#"{{"id":"0","jsonrpc":"2.0","result":{{"in":[{{"txid":"aa11bb22cc33dd44ee55ff6677889900aa11bb22cc33dd44ee55ff6677889900","amount":{amount_piconero},"confirmations":{confirmations},"address":"{lock_addr}"}}]}}}}"#
                            )
                        } else if req.contains(r#""generate_from_keys""#) {
                            r#"{"id":"0","jsonrpc":"2.0","result":{"address":"","info":"Wallet has been generated successfully."}}"#.to_string()
                        } else if req.contains(r#""refresh""#) {
                            r#"{"id":"0","jsonrpc":"2.0","result":{"blocks_fetched":1,"received_money":true}}"#.to_string()
                        } else if req.contains(r#""sweep_all""#) {
                            r#"{"id":"0","jsonrpc":"2.0","result":{"tx_hash_list":["deadbeef00112233445566778899aabbccddeeff00112233445566778899aabb"]}}"#.to_string()
                        } else if req.contains(r#""transfer""#) {
                            r#"{"id":"0","jsonrpc":"2.0","result":{"tx_hash":"cafebabe00112233445566778899aabbccddeeff00112233445566778899aabb"}}"#.to_string()
                        } else {
                            r#"{"id":"0","jsonrpc":"2.0","error":{"code":-32601,"message":"Method not found"}}"#.to_string()
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            endpoint,
            requests,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockMoneroRpc {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn build_test_taproot_leg(
    adaptor_secret: Scalar,
    funding_confs: u64,
) -> (BitcoinTaprootLeg, Scalar) {
    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"stage-c-internal-sk"));
    let internal_x = mul_g_ct(internal_sk).x_only_bytes();
    let maker_sk = Scalar::from_be_bytes_mod_n(&sha256(b"stage-c-maker-refund-sk"));
    let maker_x = mul_g_ct(maker_sk).x_only_bytes();

    let descriptor =
        TaprootLockDescriptor::derive(TaprootNetwork::Signet, internal_x, maker_x, 144)
            .expect("derive taproot descriptor");
    let (tweaked_sk, tweaked_x) =
        taproot_tweak_seckey(internal_sk, Some(&descriptor.merkle_root)).expect("tweak sk");
    assert_eq!(tweaked_x, descriptor.output_xonly);

    let adaptor_point = mul_g_ct(adaptor_secret);
    let funding_outpoint = OutPoint::from_display_hex(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        0,
    )
    .unwrap();

    // Build placeholder leg to compute exact BIP-341 claim sighash
    let dummy_presig = bip340_adaptor_presign(
        tweaked_sk,
        adaptor_point,
        &[0u8; 32],
        &sha256(b"dummy-nonce"),
    )
    .unwrap();
    let mut leg = BitcoinTaprootLeg {
        descriptor: descriptor.clone(),
        funding_outpoint,
        funding_amount_sats: 100_000,
        funding_confirmations: funding_confs,
        min_confs: 1,
        claim_dest_script_pubkey: [vec![0x51, 0x20], sha256(b"taker-dest").to_vec()].concat(),
        refund_dest_script_pubkey: [vec![0x51, 0x20], sha256(b"maker-refund-dest").to_vec()]
            .concat(),
        fee_sats: 500,
        adaptor_point,
        adaptor_presig: dummy_presig,
        maker_refund_sk: Some(maker_sk),
    };

    let sighash = leg.claim_sighash().expect("claim sighash");
    leg.adaptor_presig = bip340_adaptor_presign(
        tweaked_sk,
        adaptor_point,
        &sighash,
        &sha256(b"stage-c-adaptor-nonce"),
    )
    .expect("presign claim sighash");

    (leg, maker_sk)
}

#[test]
fn test_stage_c_full_btc_taproot_xmr_stagenet_atomic_swap() {
    // Use a 192-bit cross-curve secret t < 2^192 < ED_L < N_secp
    let mut secret_bytes = [0u8; 32];
    secret_bytes[8..32].copy_from_slice(&sha256(b"stage-c-cross-curve-secret")[0..24]);
    let secret_scalar = Scalar::from_be_bytes_exact(&secret_bytes).unwrap();

    let (btc_leg, _maker_sk) = build_test_taproot_leg(secret_scalar, 2);

    // Split Monero spend key: S_lock = (x_a + t) * G_ed
    let x_a_le = ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"xmr-maker-spend-share")))
        .to_le_bytes();
    let combined_spend_le =
        combine_monero_spend_keys(Some(&x_a_le), &secret_bytes).expect("combine spend keys");
    let spend_pk = monero_public_from_secret_le(&combined_spend_le);
    let view_sk_le =
        ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"xmr-lock-view-sk"))).to_le_bytes();
    let view_pk = monero_public_from_secret_le(&view_sk_le);
    let lock_addr = encode_monero_standard_address(MoneroNetwork::Stagenet, &spend_pk, &view_pk);
    let xmr_amount: u64 = 500_000_000_000; // 0.5 XMR in piconero

    let mock = MockMoneroRpc::start(lock_addr.clone(), xmr_amount, 12);
    let rpc = MoneroWalletRpcClient::new(mock.endpoint.clone());
    assert_eq!(rpc.get_height().unwrap(), 1_543_210);
    assert_eq!(rpc.get_address().unwrap(), lock_addr);

    let xmr_leg = MoneroAdapterLeg {
        network: MoneroNetwork::Stagenet,
        lock_spend_pk: spend_pk,
        lock_view_pk: view_pk,
        local_spend_share: Some(x_a_le),
        claim_wallet_provision: Some(MoneroWalletProvision {
            view_sk_le,
            restore_height: 1_543_000,
            wallet_filename: "swap-lock-claim".to_string(),
            password: String::new(),
        }),
        claim_dest_address: lock_addr.clone(),
        refund_dest_address: lock_addr.clone(),
        refund_provision: None,
        min_confs: 10,
        rpc,
    };

    let quote = SwapQuote {
        swap_id: sha256(b"issue-30-stage-c-swap-01"),
        leg_a_asset: "BTC".to_string(),
        leg_a_amount: 100_000,
        leg_b_asset: "XMR".to_string(),
        leg_b_amount: xmr_amount,
        leg_a_refund_blocks: 144,
        leg_b_refund_blocks: 72,
    };

    let mut session = SwapSession::new(quote, btc_leg, xmr_leg);
    assert_eq!(session.state, SwapState::Negotiating);

    // 1. Confirm Leg A (Taproot P2TR + BIP-340 adaptor pre-signature)
    let rec_a = session.confirm_leg_a_lock().expect("confirm leg A");
    assert!(rec_a.lock_address.starts_with("tb1p"));
    assert_eq!(session.state, SwapState::LegALocked);

    // 2. Confirm Leg B (Monero Stagenet RPC get_transfers >= 10 confirmations)
    let rec_b = session.confirm_leg_b_lock().expect("confirm leg B");
    assert!(rec_b.lock_address.starts_with('5'));
    assert_eq!(rec_b.confirmations, 12);
    assert_eq!(session.state, SwapState::BothLocked);

    // 3. Settle atomically: Leg A (Taproot) claims first, reveals t via BIP-340 witness,
    //    then Leg B (Monero) derives (x_a + t) mod L and sweeps!
    let (claim_a, claim_b) = session
        .settle_atomic(&secret_bytes)
        .expect("atomic settlement");
    assert_eq!(session.state, SwapState::Claimed);
    // Neither leg leaks plaintext adaptor secrets in ClaimArtifact
    assert_eq!(claim_a.revealed_secret, None);
    assert_eq!(claim_b.revealed_secret, None);
    assert_eq!(
        claim_b.txid_or_hex,
        "deadbeef00112233445566778899aabbccddeeff00112233445566778899aabb"
    );
    assert!(matches!(
        session.leg_b.extract_secret_from_claim(&claim_b),
        Err(SwapError::InvalidState(_))
    ));

    // Verify monero-wallet-rpc provisioned the derived (x_a + t) mod L spend key before sweeping
    let reqs = mock.requests.lock().unwrap();
    let gen_idx = reqs
        .iter()
        .position(|r| r.contains(r#""generate_from_keys""#))
        .expect("generate_from_keys called");
    let ref_idx = reqs
        .iter()
        .position(|r| r.contains(r#""refresh""#))
        .expect("refresh called");
    let sweep_idx = reqs
        .iter()
        .position(|r| r.contains(r#""sweep_all""#))
        .expect("sweep_all called");
    assert!(gen_idx < ref_idx && ref_idx < sweep_idx);
    assert!(reqs[gen_idx].contains(&hex::encode(&combined_spend_le)));

    // Verify Leg A claim tx is a valid BIP-141 Taproot key-path spend with 1 witness item (64-byte BIP-340 sig)
    let raw_btc_tx = hex::decode(&claim_a.txid_or_hex).expect("decode btc claim tx");
    let parsed_tx = Transaction::deserialize(&raw_btc_tx).expect("deserialize btc claim tx");
    assert_eq!(parsed_tx.inputs.len(), 1);
    assert_eq!(parsed_tx.inputs[0].witness.len(), 1);
    assert_eq!(parsed_tx.inputs[0].witness[0].len(), 64);

    let mut sig64 = [0u8; 64];
    sig64.copy_from_slice(&parsed_tx.inputs[0].witness[0]);
    let sighash = session.leg_a.claim_sighash().unwrap();
    assert!(bip340_verify(
        &session.leg_a.descriptor.output_xonly,
        &sighash,
        &sig64
    ));

    // Counterparty extracts the exact 32-byte adaptor secret from the on-chain BTC Taproot claim!
    let extracted_from_btc = session
        .leg_a
        .extract_secret_from_claim(&claim_a)
        .expect("extract secret from Taproot key-path witness");
    assert_eq!(extracted_from_btc, secret_bytes);
}

struct OrderRecordingWrapper<L: SwapLeg> {
    label: &'static str,
    inner: L,
    events: Arc<Mutex<Vec<String>>>,
}

impl<L: SwapLeg> SwapLeg for OrderRecordingWrapper<L> {
    fn leg_id(&self) -> &'static str {
        self.inner.leg_id()
    }
    fn asset_symbol(&self) -> &'static str {
        self.inner.asset_symbol()
    }
    fn min_confirmations(&self) -> u64 {
        self.inner.min_confirmations()
    }
    fn lock_address(&self) -> Result<String, SwapError> {
        self.inner.lock_address()
    }
    fn verify_lock(&self, expected_amount: u64) -> Result<LockReceipt, SwapError> {
        self.inner.verify_lock(expected_amount)
    }
    fn claim_with_secret(&self, secret: &[u8; 32]) -> Result<ClaimArtifact, SwapError> {
        self.events
            .lock()
            .unwrap()
            .push(format!("{}:claim", self.label));
        self.inner.claim_with_secret(secret)
    }
    fn extract_secret_from_claim(&self, claim: &ClaimArtifact) -> Result<[u8; 32], SwapError> {
        self.events
            .lock()
            .unwrap()
            .push(format!("{}:extract", self.label));
        self.inner.extract_secret_from_claim(claim)
    }
    fn build_refund(&self) -> Result<RefundArtifact, SwapError> {
        self.inner.build_refund()
    }
}

#[test]
fn test_stage_c_settle_atomic_claims_taproot_before_monero_and_derives_spend_key() {
    let mut secret_bytes = [0u8; 32];
    secret_bytes[8..32].copy_from_slice(&sha256(b"stage-c-order-secret")[0..24]);
    let secret_scalar = Scalar::from_be_bytes_exact(&secret_bytes).unwrap();
    let (btc_leg, _) = build_test_taproot_leg(secret_scalar, 2);

    let x_a_le =
        ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"order-test-xmr-share"))).to_le_bytes();
    let combined_le = combine_monero_spend_keys(Some(&x_a_le), &secret_bytes).unwrap();
    let spend_pk = monero_public_from_secret_le(&combined_le);
    let view_sk_le =
        ed_reduce_mod_l(U256::from_be_bytes(&sha256(b"order-test-view-sk"))).to_le_bytes();
    let view_pk = monero_public_from_secret_le(&view_sk_le);
    let lock_addr = encode_monero_standard_address(MoneroNetwork::Stagenet, &spend_pk, &view_pk);
    let xmr_amount: u64 = 500_000_000_000;
    let mock = MockMoneroRpc::start(lock_addr.clone(), xmr_amount, 12);

    let xmr_leg = MoneroAdapterLeg {
        network: MoneroNetwork::Stagenet,
        lock_spend_pk: spend_pk,
        lock_view_pk: view_pk,
        local_spend_share: Some(x_a_le),
        claim_wallet_provision: Some(MoneroWalletProvision {
            view_sk_le,
            restore_height: 1_543_000,
            wallet_filename: "order-test-claim".to_string(),
            password: String::new(),
        }),
        claim_dest_address: lock_addr.clone(),
        refund_dest_address: lock_addr,
        refund_provision: None,
        min_confs: 10,
        rpc: MoneroWalletRpcClient::new(mock.endpoint.clone()),
    };

    let events = Arc::new(Mutex::new(Vec::new()));
    let quote = SwapQuote {
        swap_id: sha256(b"issue-30-stage-c-order"),
        leg_a_asset: "BTC".to_string(),
        leg_a_amount: 100_000,
        leg_b_asset: "XMR".to_string(),
        leg_b_amount: xmr_amount,
        leg_a_refund_blocks: 144,
        leg_b_refund_blocks: 72,
    };

    let mut session = SwapSession::new(
        quote,
        OrderRecordingWrapper {
            label: "btc-taproot",
            inner: btc_leg,
            events: events.clone(),
        },
        OrderRecordingWrapper {
            label: "xmr-monero",
            inner: xmr_leg,
            events: events.clone(),
        },
    );
    session.confirm_leg_a_lock().unwrap();
    session.confirm_leg_b_lock().unwrap();
    let (_claim_btc, _claim_xmr) = session.settle_atomic(&secret_bytes).unwrap();

    assert_eq!(
        *events.lock().unwrap(),
        vec![
            "btc-taproot:claim".to_string(),
            "btc-taproot:extract".to_string(),
            "xmr-monero:claim".to_string(),
        ]
    );
    let reqs = mock.requests.lock().unwrap();
    assert!(reqs
        .iter()
        .any(|r| r.contains(r#""generate_from_keys""#) && r.contains(&hex::encode(&combined_le))));
}

#[test]
fn test_stage_c_rejects_insufficient_xmr_confirmations() {
    let secret_scalar = Scalar::from_be_bytes_mod_n(&sha256(b"stage-c-low-conf-secret"));
    let (btc_leg, _) = build_test_taproot_leg(secret_scalar, 1);

    let spend_pk = sha256(b"xmr-low-conf-spend");
    let view_pk = sha256(b"xmr-low-conf-view");
    let lock_addr = encode_monero_standard_address(MoneroNetwork::Stagenet, &spend_pk, &view_pk);
    let xmr_amount = 250_000_000_000u64;

    // Only 3 confirmations when 10 are required
    let mock = MockMoneroRpc::start(lock_addr.clone(), xmr_amount, 3);
    let xmr_leg = MoneroAdapterLeg {
        network: MoneroNetwork::Stagenet,
        lock_spend_pk: spend_pk,
        lock_view_pk: view_pk,
        local_spend_share: None,
        claim_wallet_provision: None,
        claim_dest_address: lock_addr.clone(),
        refund_dest_address: lock_addr,
        refund_provision: None,
        min_confs: 10,
        rpc: MoneroWalletRpcClient::new(mock.endpoint.clone()),
    };

    let quote = SwapQuote {
        swap_id: sha256(b"issue-30-low-conf"),
        leg_a_asset: "BTC".to_string(),
        leg_a_amount: 100_000,
        leg_b_asset: "XMR".to_string(),
        leg_b_amount: xmr_amount,
        leg_a_refund_blocks: 144,
        leg_b_refund_blocks: 72,
    };

    let mut session = SwapSession::new(quote, btc_leg, xmr_leg);
    session.confirm_leg_a_lock().unwrap();
    let err = session.confirm_leg_b_lock().unwrap_err();
    assert_eq!(
        err,
        SwapError::InsufficientConfirmations { have: 3, need: 10 }
    );
    assert_eq!(session.state, SwapState::LegALocked);
}

#[test]
fn test_stage_c_rejects_tampered_adaptor_presig() {
    let secret_scalar = Scalar::from_be_bytes_mod_n(&sha256(b"stage-c-tamper-secret"));
    let (mut btc_leg, _) = build_test_taproot_leg(secret_scalar, 2);
    // Tamper with s_hat
    btc_leg.adaptor_presig.s_hat[0] ^= 0xff;

    let err = btc_leg.verify_lock(100_000).unwrap_err();
    assert!(matches!(err, SwapError::InvalidProof(_)));
}

#[test]
fn test_stage_c_taproot_csv_script_path_refund() {
    let secret_scalar = Scalar::from_be_bytes_mod_n(&sha256(b"stage-c-refund-secret"));
    let (btc_leg, _) = build_test_taproot_leg(secret_scalar, 2);

    let spend_pk = sha256(b"xmr-refund-spend");
    let view_pk = sha256(b"xmr-refund-view");
    let lock_addr = encode_monero_standard_address(MoneroNetwork::Stagenet, &spend_pk, &view_pk);
    let mock = MockMoneroRpc::start(lock_addr.clone(), 0, 0);
    let xmr_leg = MoneroAdapterLeg {
        network: MoneroNetwork::Stagenet,
        lock_spend_pk: spend_pk,
        lock_view_pk: view_pk,
        local_spend_share: None,
        claim_wallet_provision: None,
        claim_dest_address: lock_addr.clone(),
        refund_dest_address: lock_addr,
        refund_provision: None,
        min_confs: 10,
        rpc: MoneroWalletRpcClient::new(mock.endpoint.clone()),
    };

    let quote = SwapQuote {
        swap_id: sha256(b"issue-30-refund"),
        leg_a_asset: "BTC".to_string(),
        leg_a_amount: 100_000,
        leg_b_asset: "XMR".to_string(),
        leg_b_amount: 500_000_000_000,
        leg_a_refund_blocks: 144,
        leg_b_refund_blocks: 72,
    };

    let mut session = SwapSession::new(quote, btc_leg, xmr_leg);
    session.confirm_leg_a_lock().expect("confirm leg A");

    // Leg B never locks -> maker executes BIP-68 CSV Tapscript refund on Leg A
    let refund = session.refund_leg_a().expect("refund leg A");
    assert_eq!(session.state, SwapState::Refunded);

    let raw_refund = hex::decode(&refund.txid_or_hex).expect("decode refund tx");
    let tx = Transaction::deserialize(&raw_refund).expect("deserialize refund tx");
    assert_eq!(tx.inputs[0].sequence, 144);
    assert_eq!(tx.inputs[0].witness.len(), 3);
    assert_eq!(tx.inputs[0].witness[0].len(), 64); // BIP-340 sig
    assert_eq!(tx.inputs[0].witness[1], session.leg_a.descriptor.refund_script);
    assert_eq!(tx.inputs[0].witness[2], session.leg_a.descriptor.control_block);

    // Independently verify the BIP-340 signature against the BIP-341 Tapscript refund sighash
    let mut sig64 = [0u8; 64];
    sig64.copy_from_slice(&tx.inputs[0].witness[0]);
    let sighash = session.leg_a.refund_sighash().unwrap();
    assert!(bip340_verify(
        &session.leg_a.descriptor.maker_refund_xonly,
        &sighash,
        &sig64
    ));
}
