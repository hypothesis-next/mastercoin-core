//! Issue #30 Stage D — Interactive Maker/Taker Atomic Swap Coordination Daemon E2E tests.
//!
//! Covers:
//! 1. Full localhost quote -> 128-round `Mastercoin:CrossCurveDLEQ:v2` propose ->
//!    BIP-340 adaptor pre-signature verification -> adaptor completion -> atomic settlement
//!    and cross-curve Ed25519 scalar extraction.
//! 2. RFC 1928 SOCKS5/Tor proxy tunneling for `TakerSwapClient` -> `MakerSwapServer`.
//! 3. Adversarial negative cases: tampered DLEQ proof rejected, forged BIP-340 claim sig
//!    rejected, duplicate `swap_id` rejected.
//! 4. `mastercoin-swap --help` CLI smoke test for `maker-serve` and `taker-swap`.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::process::Command;
use std::thread;

use mastercoin_swap::daemon::{compute_swap_id, MakerConfig, MakerSwapServer, TakerSwapClient};
use mastercoin_swap::dleq::{
    ed_mul_g_ct, ed_point_to_bytes, generate_adaptor_secret, prove_cross_curve_dleq,
    DEFAULT_DLEQ_ROUNDS, U256,
};
use mastercoin_swap::monero_leg::MoneroNetwork;
use mastercoin_swap::secp340::{mul_g_ct, Scalar};
use mastercoin_swap::taproot_leg::TaprootNetwork;
use mastercoin_wire::hash::sha256;

fn test_maker_config() -> MakerConfig {
    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"stage-d-maker-internal-sk"));
    let refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"stage-d-maker-refund-sk"));
    let xmr_view_pk = ed_point_to_bytes(ed_mul_g_ct(U256::from_be_bytes(&sha256(
        b"stage-d-maker-xmr-view-sk",
    ))));
    MakerConfig {
        internal_sk,
        refund_xonly: mul_g_ct(refund_sk).x_only_bytes(),
        xmr_view_pk,
        btc_network: TaprootNetwork::Signet,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        xmr_amount_piconero: 500_000_000_000,
        csv_refund_blocks: 144,
        context: "mastercoin-swap:stage-d:test-v1".to_string(),
    }
}

/// Minimal localhost RFC 1928 SOCKS5 proxy handling `max_conns` connections for Tor routing tests.
fn spawn_test_socks5_proxy(max_conns: usize) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind socks5");
    let addr = listener.local_addr().unwrap().to_string();
    thread::spawn(move || {
        for _ in 0..max_conns {
            let Ok((mut client, _)) = listener.accept() else {
                break;
            };
            thread::spawn(move || {
                let mut greet = [0u8; 3];
                if client.read_exact(&mut greet).is_err() || greet[0] != 0x05 {
                    return;
                }
                let _ = client.write_all(&[0x05, 0x00]);
                let mut hdr = [0u8; 4];
                if client.read_exact(&mut hdr).is_err() || hdr[1] != 0x01 {
                    return;
                }
                let target = match hdr[3] {
                    0x01 => {
                        let mut b = [0u8; 6];
                        if client.read_exact(&mut b).is_err() {
                            return;
                        }
                        let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
                        let port = u16::from_be_bytes([b[4], b[5]]);
                        format!("{ip}:{port}")
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        if client.read_exact(&mut len).is_err() {
                            return;
                        }
                        let mut dom = vec![0u8; len[0] as usize + 2];
                        if client.read_exact(&mut dom).is_err() {
                            return;
                        }
                        let host = String::from_utf8_lossy(&dom[..len[0] as usize]).to_string();
                        let port = u16::from_be_bytes([dom[len[0] as usize], dom[len[0] as usize + 1]]);
                        format!("{host}:{port}")
                    }
                    _ => return,
                };
                let Ok(mut upstream) = TcpStream::connect(&target) else {
                    let _ = client.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                    return;
                };
                let _ = client.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]);
                let mut c2 = client.try_clone().unwrap();
                let mut u2 = upstream.try_clone().unwrap();
                let t1 = thread::spawn(move || {
                    let _ = std::io::copy(&mut client, &mut upstream);
                    let _ = upstream.shutdown(std::net::Shutdown::Write);
                });
                let _ = std::io::copy(&mut u2, &mut c2);
                let _ = c2.shutdown(std::net::Shutdown::Write);
                let _ = t1.join();
            });
        }
    });
    addr
}

#[test]
fn test_stage_d_maker_taker_direct_and_socks5_full_negotiation() {
    let mut maker = MakerSwapServer::start("127.0.0.1:0", test_maker_config()).expect("start maker");

    // 1. Direct negotiation
    let direct_taker = TakerSwapClient::new(maker.bind_addr.clone());
    let sighash1 = sha256(b"taproot-claim-sighash-direct");
    let (quote, proposal, settlement) = direct_taker
        .execute_full_negotiation(sighash1)
        .expect("direct full negotiation");
    assert_eq!(quote.btc_amount_sats, 100_000);
    assert_eq!(quote.xmr_amount_piconero, 500_000_000_000);
    assert!(proposal.btc_p2tr_address.starts_with("tb1p"));
    assert!(!proposal.xmr_lock_address.is_empty());
    assert_eq!(settlement.status, "claimed");
    assert!(settlement.cross_curve_secret_verified);
    assert!(maker.state.lock().unwrap().is_claimed(&proposal.swap_id));

    // 2. Same full 3-round-trip negotiation tunneled over localhost RFC 1928 SOCKS5 proxy (Tor path)
    let socks5_addr = spawn_test_socks5_proxy(4);
    let tor_taker = TakerSwapClient::new(maker.bind_addr.clone()).with_socks5_proxy(socks5_addr);
    let sighash2 = sha256(b"taproot-claim-sighash-tor-socks5");
    let (_q2, prop2, settle2) = tor_taker
        .execute_full_negotiation(sighash2)
        .expect("socks5 full negotiation");
    assert_eq!(settle2.status, "claimed");
    assert!(settle2.cross_curve_secret_verified);
    assert!(maker.state.lock().unwrap().is_claimed(&prop2.swap_id));
    assert_eq!(maker.state.lock().unwrap().active_swap_count(), 2);

    maker.stop();
}

#[test]
fn test_stage_d_rejects_tampered_dleq_forged_sig_and_duplicate_swap_id() {
    let mut maker = MakerSwapServer::start("127.0.0.1:0", test_maker_config()).expect("start maker");
    let taker = TakerSwapClient::new(maker.bind_addr.clone());
    let quote = taker.fetch_quote().expect("quote");

    let (secret, t_secp, t_ed) = generate_adaptor_secret();
    let (_, _, proof) =
        prove_cross_curve_dleq(&secret, quote.context.as_bytes(), DEFAULT_DLEQ_ROUNDS)
            .expect("prove dleq");
    let sighash = sha256(b"taproot-claim-sighash-adversarial");
    let swap_id = compute_swap_id(&t_secp, &t_ed, &sighash);

    // 0. Mismatched swap_id (replay under fresh swap_id) MUST be rejected
    let bogus_id = sha256(b"bogus-swap-id");
    assert!(
        taker.propose_swap(&bogus_id, &t_secp, &t_ed, &proof, &sighash).is_err(),
        "mismatched swap_id must be rejected"
    );

    // 1. Tamper 1 bit of DLEQ proof -> Maker MUST reject with 400 and never create a record
    let mut bad_proof = proof.clone();
    bad_proof.r_ed[0][0] ^= 0x01;
    let bad_prop = taker.propose_swap(&swap_id, &t_secp, &t_ed, &bad_proof, &sighash);
    assert!(bad_prop.is_err(), "tampered DLEQ proof must be rejected");
    assert_eq!(maker.state.lock().unwrap().active_swap_count(), 0);

    // 2. Valid proposal succeeds
    let valid_prop = taker
        .propose_swap(&swap_id, &t_secp, &t_ed, &proof, &sighash)
        .expect("valid proposal");
    assert_eq!(valid_prop.swap_id, swap_id);

    // 3. Duplicate swap_id rejected (409 Conflict)
    let dup = taker.propose_swap(&swap_id, &t_secp, &t_ed, &proof, &sighash);
    assert!(dup.is_err(), "duplicate swap_id must be rejected");

    // 4. Forged 64-byte BIP-340 claim signature rejected (400 Bad Request)
    let forged_sig = [0x42u8; 64];
    let bad_settle = taker.settle_swap(&swap_id, &forged_sig);
    assert!(bad_settle.is_err(), "forged BIP-340 sig must be rejected");
    assert!(!maker.state.lock().unwrap().is_claimed(&swap_id));

    maker.stop();
}

#[test]
fn test_stage_d_cli_help_includes_maker_and_taker() {
    let bin = env!("CARGO_BIN_EXE_mastercoin-swap");
    let out = Command::new(bin).arg("--help").output().expect("run --help");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("maker-serve"));
    assert!(stdout.contains("taker-swap"));
}
