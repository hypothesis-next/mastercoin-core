//! Monero-leg refund recovery (swap audit PR #481 finding F1):
//! - Abort after XMR funding — taker recovers XMR in full without maker cooperation
//!   once the maker's Bitcoin CSV refund reveals the maker's XMR spend share on-chain
//!   (adaptor pre-signed dual-key refund leaf); abort before XMR funding moves nothing;
//!   a refund attempt without (or with a wrong) revealed share never touches the
//!   wallet RPC.
//! - Before the timeout the refund is refused: the Bitcoin refund spends are gated by
//!   the BIP-68 CSV sequence, the refund adaptor pre-signature alone reveals nothing,
//!   and the Monero leg fails closed while no share has been revealed.
//! - After a completed swap the refund path is dead on both legs.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::Duration;

use mastercoin_swap::daemon::derive_2of2_monero_lock_spend_pk;
use mastercoin_swap::dleq::{
    generate_adaptor_secret, prove_cross_curve_dleq, verify_cross_curve_dleq, DEFAULT_DLEQ_ROUNDS,
};
use mastercoin_swap::monero_leg::{
    combine_monero_spend_keys, combine_monero_spend_keys_from_shares_be,
    encode_monero_standard_address, monero_public_from_secret_le, MoneroAdapterLeg,
    MoneroNetwork, MoneroRefundProvision, MoneroWalletProvision, MoneroWalletRpcClient,
};
use mastercoin_swap::secp340::{bip340_adaptor_presign, mul_g_ct, taproot_tweak_seckey, Scalar};
use mastercoin_swap::swap_leg::{SwapError, SwapLeg, SwapQuote, SwapSession, SwapState};
use mastercoin_swap::taproot_leg::{
    build_csv_refund_tapscript_dual, complete_refund_adaptor,
    extract_maker_share_from_refund_sig, presign_refund_adaptor, verify_refund_adaptor_presig,
    BitcoinTaprootLeg, TaprootLockDescriptor, TaprootNetwork,
};
use mastercoin_wire::hash::sha256;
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
        let endpoint = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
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
                        let mut buf = [0u8; 8192];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]).to_string();
                        reqs_bg.lock().unwrap().push(req.clone());
                        let body = if req.contains(r#""get_height""#) {
                            r#"{"id":"0","jsonrpc":"2.0","result":{"height":1543210}}"#.to_string()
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
                        thread::sleep(Duration::from_millis(5));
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

    fn saw_method(&self, method: &str) -> bool {
        let needle = format!(r#""{method}""#);
        self.requests
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.contains(&needle))
    }

    fn count_method(&self, method: &str) -> usize {
        let needle = format!(r#""{method}""#);
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.contains(&needle))
            .count()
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

/// One coherent swap setup: dual-key-refund Taproot leg + 2-of-2 Monero lock.
struct Fixture {
    btc_leg: BitcoinTaprootLeg,
    taker_refund_sk: Scalar,
    taker_refund_xonly: [u8; 32],
    t_be: [u8; 32],
    maker_share_be: [u8; 32],
    maker_share_secp: [u8; 33],
    maker_share_ed: [u8; 32],
    lock_spend_pk: [u8; 32],
    view_sk_le: [u8; 32],
    view_pk: [u8; 32],
    lock_addr: String,
}

fn fixture() -> Fixture {
    // Taker adaptor secret t and per-swap maker XMR spend share: both 192-bit cross-curve.
    let (t_secret, _t_secp, t_ed) = generate_adaptor_secret();
    let t_be = t_secret.to_secp_scalar().to_be_bytes();
    let (maker_secret, maker_share_secp, maker_share_ed) = generate_adaptor_secret();
    let maker_share_be = maker_secret.to_secp_scalar().to_be_bytes();

    // Maker proves S_maker_secp / S_maker_ed are the same scalar (refund-reveal binding).
    let (p_secp, p_ed, dleq) =
        prove_cross_curve_dleq(&maker_secret, b"test:xmr-refund-share:v1", DEFAULT_DLEQ_ROUNDS)
            .expect("prove maker share DLEQ");
    assert_eq!(p_secp, maker_share_secp);
    assert_eq!(p_ed, maker_share_ed);
    assert!(verify_cross_curve_dleq(
        &maker_share_secp,
        &maker_share_ed,
        &dleq,
        b"test:xmr-refund-share:v1"
    ));
    assert!(!verify_cross_curve_dleq(
        &maker_share_secp,
        &maker_share_ed,
        &dleq,
        b"wrong-context"
    ));

    let lock_spend_pk = derive_2of2_monero_lock_spend_pk(&maker_share_ed, &t_ed).expect("2of2 pk");
    // Two-share combination must reproduce the lock key (and the legacy claim combination).
    let combined = combine_monero_spend_keys_from_shares_be(&t_be, &maker_share_be)
        .expect("combine shares");
    assert_eq!(monero_public_from_secret_le(&combined), lock_spend_pk);
    let maker_share_le = maker_secret.to_u256().to_le_bytes();
    let claim_combined =
        combine_monero_spend_keys(Some(&maker_share_le), &t_be).expect("claim combine");
    assert_eq!(claim_combined, combined, "claim path key must stay intact");

    let view_secret = generate_adaptor_secret().0;
    let view_sk_le = view_secret.to_u256().to_le_bytes();
    let view_pk = monero_public_from_secret_le(&view_sk_le);
    let lock_addr =
        encode_monero_standard_address(MoneroNetwork::Stagenet, &lock_spend_pk, &view_pk);

    // Bitcoin leg: claim adaptor on key path; dual-key CSV refund leaf on script path.
    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"refund-test-internal"));
    let maker_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"refund-test-maker-refund"));
    let taker_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"refund-test-taker-refund"));
    let taker_refund_xonly = mul_g_ct(taker_refund_sk).x_only_bytes();
    let descriptor = TaprootLockDescriptor::derive_dual_refund(
        TaprootNetwork::Signet,
        mul_g_ct(internal_sk).x_only_bytes(),
        mul_g_ct(maker_refund_sk).x_only_bytes(),
        taker_refund_xonly,
        144,
    )
    .expect("dual descriptor");
    assert_eq!(
        descriptor.refund_script,
        build_csv_refund_tapscript_dual(
            144,
            &mul_g_ct(maker_refund_sk).x_only_bytes(),
            &taker_refund_xonly
        )
    );
    let (tweaked_sk, tweaked_x) =
        taproot_tweak_seckey(internal_sk, Some(&descriptor.merkle_root)).expect("tweak");
    assert_eq!(tweaked_x, descriptor.output_xonly);
    let adaptor_point = mul_g_ct(t_secret.to_secp_scalar());
    let dummy = bip340_adaptor_presign(tweaked_sk, adaptor_point, &[0u8; 32], &sha256(b"dummy"))
        .unwrap();
    let mut btc_leg = BitcoinTaprootLeg {
        descriptor: descriptor.clone(),
        funding_outpoint: OutPoint::from_display_hex(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            0,
        )
        .unwrap(),
        funding_amount_sats: 100_000,
        funding_confirmations: 2,
        min_confs: 1,
        claim_dest_script_pubkey: [vec![0x51, 0x20], sha256(b"taker-dest").to_vec()].concat(),
        refund_dest_script_pubkey: [vec![0x51, 0x20], sha256(b"maker-refund-dest").to_vec()]
            .concat(),
        fee_sats: 500,
        adaptor_point,
        adaptor_presig: dummy,
        maker_refund_sk: Some(maker_refund_sk),
    };
    let sighash = btc_leg.claim_sighash().expect("claim sighash");
    btc_leg.adaptor_presig =
        bip340_adaptor_presign(tweaked_sk, adaptor_point, &sighash, &sha256(b"claim-nonce"))
            .unwrap();

    Fixture {
        btc_leg,
        taker_refund_sk,
        taker_refund_xonly,
        t_be,
        maker_share_be,
        maker_share_secp,
        maker_share_ed,
        lock_spend_pk,
        view_sk_le,
        view_pk,
        lock_addr,
    }
}

fn xmr_leg(fx: &Fixture, endpoint: &str, refund: Option<MoneroRefundProvision>) -> MoneroAdapterLeg {
    MoneroAdapterLeg {
        network: MoneroNetwork::Stagenet,
        lock_spend_pk: fx.lock_spend_pk,
        lock_view_pk: fx.view_pk,
        local_spend_share: None,
        claim_wallet_provision: None,
        claim_dest_address: fx.lock_addr.clone(),
        refund_dest_address: fx.lock_addr.clone(),
        refund_provision: refund,
        min_confs: 10,
        rpc: MoneroWalletRpcClient::new(endpoint),
    }
}

fn refund_provision(fx: &Fixture, extracted_share_be: [u8; 32]) -> MoneroRefundProvision {
    MoneroRefundProvision {
        wallet: MoneroWalletProvision {
            view_sk_le: fx.view_sk_le,
            restore_height: 1_543_000,
            wallet_filename: "swap-lock-refund".to_string(),
            password: String::new(),
        },
        taker_secret_be: fx.t_be,
        extracted_maker_share_be: extracted_share_be,
    }
}

fn quote() -> SwapQuote {
    SwapQuote {
        swap_id: sha256(b"xmr-refund-recovery-swap"),
        leg_a_asset: "BTC".to_string(),
        leg_a_amount: 100_000,
        leg_b_asset: "XMR".to_string(),
        leg_b_amount: 500_000_000_000,
        leg_a_refund_blocks: 144,
        leg_b_refund_blocks: 72,
    }
}

#[test]
fn abort_after_xmr_funding_recovers_taker_funds_via_btc_refund_reveal() {
    let fx = fixture();
    let maker_share_point = mul_g_ct(
        Scalar::from_be_bytes_exact(&fx.maker_share_be).expect("maker share scalar"),
    );
    assert_eq!(
        maker_share_point.to_compressed_bytes(),
        fx.maker_share_secp
    );
    let _ = fx.maker_share_ed;

    // 1. Before funding anything, taker pre-signs the refund adaptor (encrypted to
    //    S_maker_secp) and verifies it against the dual-leaf refund sighash.
    let refund_sighash = fx.btc_leg.refund_sighash().expect("refund sighash");
    let presig = presign_refund_adaptor(
        fx.taker_refund_sk,
        maker_share_point,
        &refund_sighash,
        &sha256(b"refund-adaptor-nonce"),
    )
    .expect("presign refund adaptor");
    assert!(verify_refund_adaptor_presig(
        &fx.taker_refund_xonly,
        maker_share_point,
        &refund_sighash,
        &presig
    ));

    // 2. Swap proceeds to BothLocked (BTC verified first, then XMR funding confirmed).
    let mock = MockMoneroRpc::start(fx.lock_addr.clone(), 500_000_000_000, 12);
    let leg_b = xmr_leg(&fx, &mock.endpoint, None);
    let mut session = SwapSession::new(quote(), fx.btc_leg.clone(), leg_b);
    session.confirm_leg_a_lock().expect("confirm BTC");
    session.confirm_leg_b_lock().expect("confirm XMR");

    // 3. Maker aborts the swap but reclaims its BTC after the CSV deadline: completing the
    //    taker's refund adaptor signature with s_maker is the only way to satisfy the leaf.
    let completed = complete_refund_adaptor(
        &presig,
        Scalar::from_be_bytes_exact(&fx.maker_share_be).unwrap(),
        maker_share_point,
    )
    .expect("complete refund adaptor");
    let refund_art = fx
        .btc_leg
        .build_refund_dual(&fx.taker_refund_xonly, &completed)
        .expect("build dual refund tx");
    let raw = mastercoin_wire::hex::decode(&refund_art.txid_or_hex).unwrap();
    let tx = Transaction::deserialize(&raw).expect("refund tx parses");
    assert_eq!(tx.inputs[0].sequence, 144, "CSV deadline gates the refund");
    assert_eq!(tx.inputs[0].witness.len(), 4, "[taker_sig, maker_sig, script, control]");
    assert_eq!(
        tx.inputs[0].witness[2],
        fx.btc_leg.descriptor.refund_script
    );

    // 4. Taker extracts s_maker from the on-chain refund witness — no maker cooperation —
    //    and sweeps the locked XMR to its refund address through the session API.
    let witness_taker_sig: [u8; 64] = tx.inputs[0].witness[0].clone().try_into().unwrap();
    let extracted = extract_maker_share_from_refund_sig(&presig, &witness_taker_sig, maker_share_point)
        .expect("extract maker share");
    assert_eq!(extracted, fx.maker_share_be);

    session.leg_b.refund_provision = Some(refund_provision(&fx, extracted));
    let swept = session.refund_leg_b().expect("refund leg B");
    assert_eq!(
        swept.txid_or_hex,
        "deadbeef00112233445566778899aabbccddeeff00112233445566778899aabb"
    );
    assert_eq!(session.state, SwapState::Refunded);
    assert!(mock.saw_method("generate_from_keys"));
    assert!(mock.saw_method("sweep_all"));
}

#[test]
fn abort_before_xmr_funding_moves_nothing() {
    let fx = fixture();
    let mock = MockMoneroRpc::start(fx.lock_addr.clone(), 500_000_000_000, 12);
    let leg_b = xmr_leg(&fx, &mock.endpoint, None);
    let mut session = SwapSession::new(quote(), fx.btc_leg.clone(), leg_b);

    // No leg locked yet: refund_leg_b refuses and no wallet operation happens.
    assert!(matches!(
        session.refund_leg_b(),
        Err(SwapError::InvalidState(_))
    ));
    assert_eq!(session.state, SwapState::Negotiating);

    // BTC locked but XMR never funded: still nothing to refund on leg B.
    session.confirm_leg_a_lock().expect("confirm BTC");
    assert!(matches!(
        session.refund_leg_b(),
        Err(SwapError::InvalidState(_))
    ));
    assert_eq!(session.state, SwapState::LegALocked);
    assert!(!mock.saw_method("sweep_all"));
    assert!(!mock.saw_method("generate_from_keys"));
    assert!(!mock.saw_method("transfer"));
}

#[test]
fn monero_refund_without_revealed_share_fails_closed_before_rpc() {
    let fx = fixture();
    let mock = MockMoneroRpc::start(fx.lock_addr.clone(), 500_000_000_000, 12);

    // No refund provision (maker share not yet revealed): the old unconditional
    // sweep-on-open-wallet path must not exist.
    let leg_none = xmr_leg(&fx, &mock.endpoint, None);
    assert!(matches!(
        leg_none.build_refund(),
        Err(SwapError::InvalidState(_))
    ));

    // A wrong "extracted" share is rejected cryptographically before any RPC sweep.
    let mut wrong = fx.maker_share_be;
    wrong[31] ^= 1;
    let leg_wrong = xmr_leg(&fx, &mock.endpoint, Some(refund_provision(&fx, wrong)));
    assert!(matches!(
        leg_wrong.build_refund(),
        Err(SwapError::InvalidProof(_))
    ));
    assert!(!mock.saw_method("sweep_all"));
    assert!(!mock.saw_method("generate_from_keys"));
}

#[test]
fn refund_before_timeout_is_refused_and_presig_alone_reveals_nothing() {
    let fx = fixture();
    let maker_share_point =
        mul_g_ct(Scalar::from_be_bytes_exact(&fx.maker_share_be).expect("maker share scalar"));
    let refund_sighash = fx.btc_leg.refund_sighash().expect("refund sighash");
    let presig = presign_refund_adaptor(
        fx.taker_refund_sk,
        maker_share_point,
        &refund_sighash,
        &sha256(b"refund-adaptor-nonce"),
    )
    .expect("presign refund adaptor");

    // The Bitcoin refund spend itself carries the BIP-68 CSV deadline in its input
    // sequence, so consensus rejects it before the timeout even if every signature
    // is valid. The single-key builder must not produce an unbroadcastable witness
    // for the dual-key leaf either.
    let template = fx.btc_leg.refund_tx_template().expect("refund template");
    assert_eq!(template.inputs[0].sequence, 144, "CSV deadline in nSequence");
    assert_eq!(fx.btc_leg.descriptor.refund_blocks, 144);
    assert!(matches!(
        fx.btc_leg.build_refund(),
        Err(SwapError::InvalidProof(_))
    ));

    // The held pre-signature reveals nothing early: it can only be completed with
    // the scalar matching the maker share point, a forged signature does not extract
    // the share for the lock key, and the dual refund builder rejects it. The taker
    // cannot pull the refund forward to before the maker refunds on Bitcoin.
    let wrong_share = Scalar::from_be_bytes_mod_n(&sha256(b"not-the-maker-share"));
    assert!(matches!(
        complete_refund_adaptor(&presig, wrong_share, maker_share_point),
        Err(SwapError::Crypto(_))
    ));
    let forged_sig = [7u8; 64];
    assert!(matches!(
        extract_maker_share_from_refund_sig(&presig, &forged_sig, maker_share_point),
        Err(SwapError::InvalidProof(_)) | Err(SwapError::Crypto(_))
    ));
    assert!(matches!(
        fx.btc_leg
            .build_refund_dual(&fx.taker_refund_xonly, &forged_sig),
        Err(SwapError::InvalidProof(_))
    ));

    // And while no share has been revealed, both the session and the Monero leg
    // refuse the refund without touching the wallet.
    let mock = MockMoneroRpc::start(fx.lock_addr.clone(), 500_000_000_000, 12);
    let leg_b = xmr_leg(&fx, &mock.endpoint, None);
    let mut session = SwapSession::new(quote(), fx.btc_leg.clone(), leg_b);
    session.confirm_leg_a_lock().expect("confirm BTC");
    session.confirm_leg_b_lock().expect("confirm XMR");
    assert!(matches!(
        session.refund_leg_b(),
        Err(SwapError::InvalidState(_))
    ));
    assert_eq!(session.state, SwapState::BothLocked);
    assert!(!mock.saw_method("sweep_all"));
    assert!(!mock.saw_method("generate_from_keys"));
}

#[test]
fn refund_path_is_dead_after_completed_swap() {
    let fx = fixture();
    let mock = MockMoneroRpc::start(fx.lock_addr.clone(), 500_000_000_000, 12);

    // Maker-view Monero leg for the happy path: it holds the maker spend share
    // (big-endian share reversed into Monero little-endian form) and the wallet
    // provisioning needed to import the reconstructed claim key.
    let mut maker_share_le = fx.maker_share_be;
    maker_share_le.reverse();
    let mut leg_b = xmr_leg(&fx, &mock.endpoint, None);
    leg_b.local_spend_share = Some(maker_share_le);
    leg_b.claim_wallet_provision = Some(MoneroWalletProvision {
        view_sk_le: fx.view_sk_le,
        restore_height: 1_543_000,
        wallet_filename: "swap-lock-claim".to_string(),
        password: String::new(),
    });

    let mut session = SwapSession::new(quote(), fx.btc_leg.clone(), leg_b);
    session.confirm_leg_a_lock().expect("confirm BTC");
    session.confirm_leg_b_lock().expect("confirm XMR");
    let (_claim_a, claim_b) = session
        .settle_atomic(&fx.t_be)
        .expect("happy-path settlement");
    assert_eq!(
        claim_b.txid_or_hex,
        "deadbeef00112233445566778899aabbccddeeff00112233445566778899aabb"
    );
    assert_eq!(session.state, SwapState::Claimed);
    let sweeps_after_settle = mock.count_method("sweep_all");
    assert_eq!(sweeps_after_settle, 1, "exactly the claim sweep");

    // Neither leg can be refunded once settled, and no further wallet sweep happens:
    // the settled swap cannot be clawed back through the refund path. The claim also
    // revealed only the taker secret `t`, never the maker share, so the Monero leg's
    // refund still fails closed (claim and refund are mutually exclusive spends of
    // the same Bitcoin lock UTXO, so the share-revealing refund can never confirm
    // after the claim).
    assert!(matches!(
        session.refund_leg_b(),
        Err(SwapError::InvalidState(_))
    ));
    assert!(matches!(
        session.refund_leg_a(),
        Err(SwapError::InvalidState(_))
    ));
    assert!(matches!(
        session.leg_b.build_refund(),
        Err(SwapError::InvalidState(_))
    ));
    assert_eq!(session.state, SwapState::Claimed);
    assert_eq!(mock.count_method("sweep_all"), sweeps_after_settle);
}
