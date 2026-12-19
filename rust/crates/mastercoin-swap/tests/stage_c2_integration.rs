//! Stage C.2 integration tests:
//! 1. Cross-curve `secp256k1 <-> Ed25519` DLEQ proof (`Mastercoin:CrossCurveDLEQ:v2`) + tamper/context checks.
//! 2. `BitcoinRpcClient` against a localhost mock `bitcoind` server AND through a localhost mock
//!    RFC 1928 SOCKS5 proxy (verifying Tor-style privacy transport).
//! 3. Full `OmniPropertyLeg <-> MoneroAdapterLeg` atomic swap on the pair-agnostic `SwapSession`
//!    engine, verifying Class C `OP_RETURN` Omni SimpleSend decoding, BIP-340 Taproot key-path
//!    signature, adaptor secret extraction, and CSV Tapscript Omni refund.
//! 4. End-to-end CLI smoke test for `mastercoin-swap keygen` and `derive-taproot`.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::thread;

use mastercoin_swap::btc_rpc::BitcoinRpcClient;
use mastercoin_swap::dleq::{
    generate_adaptor_secret, prove_cross_curve_dleq, verify_cross_curve_dleq, DEFAULT_DLEQ_ROUNDS,
};
use mastercoin_swap::monero_leg::{
    encode_monero_standard_address, MoneroAdapterLeg, MoneroNetwork, MoneroWalletRpcClient,
};
use mastercoin_swap::omni_leg::{OmniPropertyLeg, OMNI_REFERENCE_DUST_SATS};
use mastercoin_swap::secp340::{
    bip340_adaptor_presign, bip340_verify, mul_g_ct, taproot_tweak_seckey, Scalar,
};
use mastercoin_swap::swap_leg::{SwapLeg, SwapQuote, SwapSession, SwapState};
use mastercoin_swap::taproot_leg::{TaprootLockDescriptor, TaprootNetwork};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::payload::OmniPayload;
use mastercoin_wire::script::parse_omni_class_c_script;
use mastercoin_wire::tx::{OutPoint, Transaction};

struct MockServer {
    endpoint: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn start_mock_bitcoind() -> MockServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();

    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.contains(r#""getblockcount""#) {
                        r#"{"result":245678,"error":null,"id":"mastercoin-swap"}"#
                    } else if req.contains(r#""gettxout""#) {
                        r#"{"result":{"confirmations":3,"value":0.00100000,"scriptPubKey":{"hex":"5120abcd"}},"error":null,"id":"mastercoin-swap"}"#
                    } else if req.contains(r#""sendrawtransaction""#) {
                        r#"{"result":"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210","error":null,"id":"mastercoin-swap"}"#
                    } else {
                        r#"{"result":null,"error":{"code":-32601,"message":"not found"},"id":"mastercoin-swap"}"#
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

    MockServer {
        endpoint,
        stop,
        handle: Some(handle),
    }
}

fn start_mock_socks5_forwarder(upstream: String) -> MockServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();

    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut client, _)) => {
                    let _ = client.set_nonblocking(false);
                    let mut greet = [0u8; 3];
                    if client.read_exact(&mut greet).is_err() {
                        continue;
                    }
                    // Reply NO AUTH
                    let _ = client.write_all(&[0x05, 0x00]);
                    // Read CONNECT header
                    let mut hdr = [0u8; 4];
                    if client.read_exact(&mut hdr).is_err() {
                        continue;
                    }
                    match hdr[3] {
                        0x01 => {
                            let mut rest = [0u8; 6];
                            let _ = client.read_exact(&mut rest);
                        }
                        0x03 => {
                            let mut len = [0u8; 1];
                            let _ = client.read_exact(&mut len);
                            let mut rest = vec![0u8; (len[0] as usize) + 2];
                            let _ = client.read_exact(&mut rest);
                        }
                        _ => continue,
                    }
                    // Reply success (0x00), IPv4 127.0.0.1:0
                    let _ = client.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]);
                    if let Ok(mut up) = TcpStream::connect(&upstream) {
                        let mut req = [0u8; 4096];
                        if let Ok(n) = client.read(&mut req) {
                            let _ = up.write_all(&req[..n]);
                            let mut resp = Vec::new();
                            let _ = up.read_to_end(&mut resp);
                            let _ = client.write_all(&resp);
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    MockServer {
        endpoint,
        stop,
        handle: Some(handle),
    }
}

fn start_mock_monero_rpc(lock_addr: String, amount_piconero: u64, confirmations: u64) -> MockServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();

    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.contains(r#""get_transfers""#) {
                        format!(
                            r#"{{"id":"0","jsonrpc":"2.0","result":{{"in":[{{"txid":"1122334455667788990011223344556677889900112233445566778899001122","amount":{amount_piconero},"confirmations":{confirmations},"address":"{lock_addr}"}}]}}}}"#
                        )
                    } else if req.contains(r#""sweep_all""#) {
                        r#"{"id":"0","jsonrpc":"2.0","result":{"tx_hash_list":["9988776655443322110099887766554433221100998877665544332211009988"]}}"#.to_string()
                    } else {
                        r#"{"id":"0","jsonrpc":"2.0","result":{"height":1555555}}"#.to_string()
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

    MockServer {
        endpoint,
        stop,
        handle: Some(handle),
    }
}

#[test]
fn test_cross_curve_dleq_prove_verify_and_adversarial() {
    let (secret, t_secp, t_ed) = generate_adaptor_secret();
    let ctx = b"mastercoin-swap:issue-30:stage-c2";
    let (p_secp, p_ed, proof) =
        prove_cross_curve_dleq(&secret, ctx, DEFAULT_DLEQ_ROUNDS).expect("prove dleq");
    assert_eq!(p_secp, t_secp);
    assert_eq!(p_ed, t_ed);
    assert!(verify_cross_curve_dleq(&t_secp, &t_ed, &proof, ctx));

    // Empty context must be rejected (M8 audit F5)
    assert!(!verify_cross_curve_dleq(&t_secp, &t_ed, &proof, b""));
    // Wrong context must be rejected
    assert!(!verify_cross_curve_dleq(&t_secp, &t_ed, &proof, b"wrong-context"));
    // Tampered response must be rejected
    let mut bad_proof = proof.clone();
    bad_proof.responses[0].0[0] ^= 1;
    assert!(!verify_cross_curve_dleq(&t_secp, &t_ed, &bad_proof, ctx));
}

#[test]
fn test_bitcoind_rpc_direct_and_via_socks5_proxy() {
    let bitcoind = start_mock_bitcoind();
    let direct = BitcoinRpcClient::new(bitcoind.endpoint.clone()).with_basic_auth("user", "pass");
    assert_eq!(direct.get_block_count().unwrap(), 245_678);
    let utxo = direct
        .get_tx_out(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            0,
        )
        .unwrap()
        .expect("utxo present");
    assert_eq!(utxo.confirmations, 3);
    assert_eq!(utxo.value_sats, 100_000);
    let txid = direct.send_raw_transaction("02000000").unwrap();
    assert_eq!(txid.len(), 64);

    // Now route through a localhost RFC 1928 SOCKS5 proxy using a `.onion` target domain!
    let socks5 = start_mock_socks5_forwarder(bitcoind.endpoint.clone());
    let tor_client = BitcoinRpcClient::new("mastercoindemo123456.onion:38332")
        .with_socks5_proxy(socks5.endpoint.clone());
    assert_eq!(tor_client.get_block_count().unwrap(), 245_678);
}

#[test]
fn test_omni_property_xmr_atomic_swap_and_refund() {
    // Generate a genuine cross-curve 192-bit adaptor secret + DLEQ proof
    let (secret, t_secp_bytes, t_ed_bytes) = generate_adaptor_secret();
    let ctx = b"omni-msc-to-xmr-swap";
    let (_, _, dleq) = prove_cross_curve_dleq(&secret, ctx, DEFAULT_DLEQ_ROUNDS).unwrap();
    assert!(verify_cross_curve_dleq(&t_secp_bytes, &t_ed_bytes, &dleq, ctx));

    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"omni-internal-sk"));
    let internal_x = mul_g_ct(internal_sk).x_only_bytes();
    let maker_sk = Scalar::from_be_bytes_mod_n(&sha256(b"omni-maker-refund-sk"));
    let maker_x = mul_g_ct(maker_sk).x_only_bytes();

    let descriptor =
        TaprootLockDescriptor::derive(TaprootNetwork::Signet, internal_x, maker_x, 144).unwrap();
    let (tweaked_sk, _) =
        taproot_tweak_seckey(internal_sk, Some(&descriptor.merkle_root)).unwrap();
    let adaptor_point = mul_g_ct(secret.to_secp_scalar());

    let funding_outpoint = OutPoint::from_display_hex(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        0,
    )
    .unwrap();

    let dummy_presig = bip340_adaptor_presign(
        tweaked_sk,
        adaptor_point,
        &[0u8; 32],
        &sha256(b"omni-dummy"),
    )
    .unwrap();

    // Swap 25.00000000 MSC (Property #1) for 1.0 XMR on the exact same SwapSession!
    let msc_amount: u64 = 25 * 100_000_000;
    let mut omni_leg = OmniPropertyLeg {
        property_id: 1, // Mastercoin (MSC)
        property_amount: msc_amount,
        descriptor: descriptor.clone(),
        funding_outpoint,
        funding_btc_sats: 10_000,
        funding_confirmations: 2,
        min_confs: 1,
        claim_dest_script_pubkey: [vec![0x51, 0x20], sha256(b"taker-omni-dest").to_vec()].concat(),
        refund_dest_script_pubkey: [vec![0x51, 0x20], sha256(b"maker-omni-refund").to_vec()]
            .concat(),
        fee_sats: 500,
        adaptor_point,
        adaptor_presig: dummy_presig,
        maker_refund_sk: Some(maker_sk),
    };
    let sighash = omni_leg.claim_sighash().unwrap();
    omni_leg.adaptor_presig = bip340_adaptor_presign(
        tweaked_sk,
        adaptor_point,
        &sighash,
        &sha256(b"omni-adaptor-nonce"),
    )
    .unwrap();

    let view_pk = sha256(b"omni-xmr-view-pk");
    let xmr_lock_addr =
        encode_monero_standard_address(MoneroNetwork::Stagenet, &t_ed_bytes, &view_pk);
    let xmr_amount: u64 = 1_000_000_000_000; // 1.0 XMR
    let mock_xmr = start_mock_monero_rpc(xmr_lock_addr.clone(), xmr_amount, 10);

    let xmr_leg = MoneroAdapterLeg {
        network: MoneroNetwork::Stagenet,
        lock_spend_pk: t_ed_bytes,
        lock_view_pk: view_pk,
        local_spend_share: None,
        claim_wallet_provision: None,
        claim_dest_address: xmr_lock_addr.clone(),
        refund_dest_address: xmr_lock_addr,
        refund_provision: None,
        min_confs: 10,
        rpc: MoneroWalletRpcClient::new(mock_xmr.endpoint.clone()),
    };

    let quote = SwapQuote {
        swap_id: sha256(b"omni-xmr-swap-01"),
        leg_a_asset: "OMNI:1".to_string(),
        leg_a_amount: msc_amount,
        leg_b_asset: "XMR".to_string(),
        leg_b_amount: xmr_amount,
        leg_a_refund_blocks: 144,
        leg_b_refund_blocks: 72,
    };

    let mut session = SwapSession::new(quote, omni_leg.clone(), xmr_leg);
    session.confirm_leg_a_lock().expect("confirm Omni lock");
    session.confirm_leg_b_lock().expect("confirm XMR lock");
    let (claim_omni, claim_xmr) = session
        .settle_atomic(&secret.to_be_bytes())
        .expect("atomic OMNI<->XMR settlement");
    assert_eq!(session.state, SwapState::Claimed);
    assert_eq!(claim_omni.revealed_secret, None);
    assert_eq!(claim_xmr.revealed_secret, None);

    // Deserialize Omni claim tx and verify Class C OP_RETURN SimpleSend + highest-vout Taker + BIP-340 witness
    let raw = hex::decode(&claim_omni.txid_or_hex).unwrap();
    let tx = Transaction::deserialize(&raw).unwrap();
    assert_eq!(tx.outputs.len(), 3);
    assert_eq!(tx.outputs[0].value, 0);
    let payload_bytes =
        parse_omni_class_c_script(&tx.outputs[0].script_pubkey).expect("valid Omni Class C");
    let decoded = OmniPayload::decode(&payload_bytes).expect("valid OmniPayload");
    assert_eq!(
        decoded,
        OmniPayload::SimpleSend {
            property_id: 1,
            amount: msc_amount
        }
    );
    // Output 1: Maker BTC change precedes Taker so Taker is the highest non-OP_RETURN vout
    assert_eq!(tx.outputs[1].value, 10_000 - 500 - OMNI_REFERENCE_DUST_SATS);
    assert_eq!(tx.outputs[1].script_pubkey, omni_leg.refund_dest_script_pubkey);
    // Output 2 (highest vout): Taker Omni reference output
    assert_eq!(tx.outputs[2].value, OMNI_REFERENCE_DUST_SATS);
    assert_eq!(tx.outputs[2].script_pubkey, omni_leg.claim_dest_script_pubkey);

    let mut sig64 = [0u8; 64];
    sig64.copy_from_slice(&tx.inputs[0].witness[0]);
    assert!(bip340_verify(&descriptor.output_xonly, &sighash, &sig64));

    // Counterparty extracts the exact 192-bit secret from the on-chain Omni claim tx!
    let extracted = omni_leg.extract_secret_from_claim(&claim_omni).unwrap();
    assert_eq!(extracted, secret.to_be_bytes());

    // Also verify the CSV Tapscript Omni refund path builds & verifies cleanly
    let refund = omni_leg.build_refund().expect("omni csv refund");
    let refund_tx = Transaction::deserialize(&hex::decode(&refund.txid_or_hex).unwrap()).unwrap();
    assert_eq!(refund_tx.inputs[0].sequence, 144);
    assert_eq!(refund_tx.inputs[0].witness.len(), 3);
}

#[test]
fn test_mastercoin_swap_cli_smoke() {
    let bin = env!("CARGO_BIN_EXE_mastercoin-swap");
    let out = Command::new(bin)
        .args(["keygen", "--network", "signet", "--xmr-network", "stagenet"])
        .output()
        .expect("run mastercoin-swap keygen");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(r#""dleq_verified": true"#));
    assert!(stdout.contains("tb1p"));
}
