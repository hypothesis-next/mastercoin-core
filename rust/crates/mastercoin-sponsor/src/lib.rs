//! Zero-dependency Non-Custodial Gasless Fee-Sponsor Relay & Commerce/Treasury Web Server.
//!
//! Implements the human-facing UX layer from issue #70 (iteration v2):
//! - Zero-BTC-balance users send whitelisted Omni assets by signing `vin[0]` locally while
//!   `mastercoin-sponsor` leases and co-signs `vin[1]` under strict property whitelists,
//!   per-tx satoshi cost caps, and sliding-window sender quotas.
//! - Instant mempool change-output chaining so consecutive members can transact gaslessly
//!   back-to-back without waiting for a block confirmation.
//! - Built-in HTTP server hosting the Vanilla HTML/CSS/JS Commerce & Community Dollar Desk
//!   (Gasless Pay, 2-of-3 / 3-of-5 Protected Escrow Checkout, and Live Reserve & Fee Pool).

pub mod policy;
pub mod pool;
pub mod relay;
pub mod server;

pub use policy::{SenderQuotaTracker, SponsorPolicy};
pub use pool::{SponsorLease, SponsorPool, SponsorUtxo};
pub use relay::{
    verify_unchanged_skeleton, verify_user_vin0_signature, FinalizeRequest, FinalizeResponse,
    GaslessRelay, PrepareRequest, PrepareResponse,
};
pub use server::{spawn_sponsor_server, RunningSponsorServer};

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::Arc;

    use mastercoin_tx::sighash::{sign_p2pkh_input, sign_p2sh_p2wpkh_input};
    use mastercoin_tx::{SecretKey, SpendingKind};
    use mastercoin_wire::{hex, Address, Network, OutPoint, Transaction};

    fn test_key(seed: u8) -> SecretKey {
        let mut raw = [0u8; 32];
        raw[31] = seed;
        SecretKey::from_bytes(raw, Network::Regtest).unwrap()
    }

    fn make_relay(allowed_props: Vec<u32>, max_txs_per_sender: u32) -> (Arc<GaslessRelay>, SecretKey) {
        let sponsor_sk = test_key(90);
        let utxo = SponsorUtxo {
            outpoint: OutPoint {
                txid: [0x55; 32],
                vout: 0,
            },
            value_sats: 100_000,
            kind: SpendingKind::P2pkh,
        };
        let policy = SponsorPolicy {
            allowed_properties: allowed_props,
            fee_rate_sat_vb: 5,
            max_sponsor_cost_sats: 5_000,
            max_txs_per_sender,
            window_secs: 3_600,
            lease_ttl_secs: 120,
        };
        let relay = GaslessRelay::new(
            Network::Regtest,
            sponsor_sk.clone(),
            SpendingKind::P2pkh,
            vec![utxo],
            policy,
            None,
        )
        .unwrap();
        (Arc::new(relay), sponsor_sk)
    }

    #[test]
    fn gasless_p2pkh_and_p2sh_p2wpkh_two_phase_and_mempool_chaining() {
        let (relay, _sponsor_sk) = make_relay(vec![3], 10);

        let user1_sk = test_key(11);
        let user1_addr = Address::p2pkh_from_pubkey(&user1_sk.compressed_pubkey(), Network::Regtest);

        let user2_sk = test_key(22);
        let user2_addr =
            Address::p2sh_p2wpkh_from_pubkey(&user2_sk.compressed_pubkey(), Network::Regtest);

        let merchant_sk = test_key(33);
        let merchant_addr =
            Address::p2pkh_from_pubkey(&merchant_sk.compressed_pubkey(), Network::Regtest);

        // --- Transfer 1: P2PKH user holds ONLY 1,638 sat (3 * 546) Omni dust anchor, 0 extra BTC ---
        let prep1 = relay
            .prepare(
                &PrepareRequest {
                    sender_address: user1_addr.to_base58(),
                    sender_txid: "aa".repeat(32),
                    sender_vout: 1,
                    sender_value_sats: 1_638,
                    sender_kind: SpendingKind::P2pkh,
                    property_id: 3,
                    amount: 2_500_000_000, // 25.00000000 cUSD
                    recipient_address: merchant_addr.to_base58(),
                },
                1_700_000_000,
            )
            .expect("prepare 1");

        // Because user's 1,638 sat covers the recipient's 1,638 sat P2PKH dust reference output,
        // the sponsor pays ONLY the pure miner fee!
        assert_eq!(prep1.sponsor_cost_sats, prep1.fee_sats);

        // User signs vin[0] offline
        let mut tx1 = Transaction::deserialize(&hex::decode(&prep1.unsigned_tx_hex).unwrap()).unwrap();
        sign_p2pkh_input(&mut tx1, 0, &user1_sk).expect("user1 signs vin[0]");

        let fin1 = relay
            .finalize(
                &FinalizeRequest {
                    lease_id: prep1.lease_id,
                    user_signed_tx_hex: hex::encode(&tx1.serialize()),
                    broadcast: false,
                },
                1_700_000_005,
            )
            .expect("finalize 1");
        assert_eq!(fin1.chained_change_vout, Some(1));

        // --- Transfer 2: Back-to-back P2SH-P2WPKH user immediately spends chained sponsor change! ---
        let prep2 = relay
            .prepare(
                &PrepareRequest {
                    sender_address: user2_addr.to_base58(),
                    sender_txid: "bb".repeat(32),
                    sender_vout: 1,
                    sender_value_sats: 1_620,
                    sender_kind: SpendingKind::P2shP2wpkh,
                    property_id: 3,
                    amount: 1_000_000_000,
                    recipient_address: merchant_addr.to_base58(),
                },
                1_700_000_010,
            )
            .expect("prepare 2 using chained change UTXO");

        let mut tx2 = Transaction::deserialize(&hex::decode(&prep2.unsigned_tx_hex).unwrap()).unwrap();
        sign_p2sh_p2wpkh_input(&mut tx2, 0, 1_620, &user2_sk).expect("user2 signs segwit vin[0]");

        let fin2 = relay
            .finalize(
                &FinalizeRequest {
                    lease_id: prep2.lease_id,
                    user_signed_tx_hex: hex::encode(&tx2.serialize()),
                    broadcast: false,
                },
                1_700_000_015,
            )
            .expect("finalize 2");

        let (avail, leases, rem_sats, tot_txs, tot_sats) = relay.pool_snapshot();
        assert_eq!(avail, 1);
        assert_eq!(leases, 0);
        assert_eq!(tot_txs, 2);
        assert_eq!(tot_sats, fin1.sponsor_cost_sats + fin2.sponsor_cost_sats);
        assert_eq!(rem_sats, 100_000 - tot_sats);
    }

    #[test]
    fn rejects_unwhitelisted_property_tampered_outputs_wrong_signer_and_quota_abuse() {
        let (relay, _sponsor_sk) = make_relay(vec![3], 1);
        let user_sk = test_key(15);
        let wrong_sk = test_key(16);
        let user_addr = Address::p2pkh_from_pubkey(&user_sk.compressed_pubkey(), Network::Regtest);
        let recip_addr = Address::p2pkh_from_pubkey(&wrong_sk.compressed_pubkey(), Network::Regtest);

        // 1. Unwhitelisted property #99 rejected before touching quota or pool
        let bad_prop = relay.prepare(
            &PrepareRequest {
                sender_address: user_addr.to_base58(),
                sender_txid: "cc".repeat(32),
                sender_vout: 0,
                sender_value_sats: 1_620,
                sender_kind: SpendingKind::P2pkh,
                property_id: 99,
                amount: 100_000,
                recipient_address: recip_addr.to_base58(),
            },
            1_700_000_000,
        );
        assert!(bad_prop.is_err());

        // 2. Valid prepare, then attacker tampers with output value -> rejected & UTXO returned to pool!
        let prep = relay
            .prepare(
                &PrepareRequest {
                    sender_address: user_addr.to_base58(),
                    sender_txid: "cc".repeat(32),
                    sender_vout: 0,
                    sender_value_sats: 1_620,
                    sender_kind: SpendingKind::P2pkh,
                    property_id: 3,
                    amount: 100_000,
                    recipient_address: recip_addr.to_base58(),
                },
                1_700_000_000,
            )
            .unwrap();

        // Quota=1 per hour: second prepare by same sender within window is throttled
        let throttled = relay.prepare(
            &PrepareRequest {
                sender_address: user_addr.to_base58(),
                sender_txid: "dd".repeat(32),
                sender_vout: 0,
                sender_value_sats: 1_620,
                sender_kind: SpendingKind::P2pkh,
                property_id: 3,
                amount: 100_000,
                recipient_address: recip_addr.to_base58(),
            },
            1_700_000_010,
        );
        assert!(throttled.is_err());

        let mut tampered =
            Transaction::deserialize(&hex::decode(&prep.unsigned_tx_hex).unwrap()).unwrap();
        // Attacker tries to redirect 10,000 sat from sponsor change (vout[1]) to recipient (vout[2])
        tampered.outputs[1].value -= 10_000;
        tampered.outputs[2].value += 10_000;
        sign_p2pkh_input(&mut tampered, 0, &user_sk).unwrap();

        let err = relay.finalize(
            &FinalizeRequest {
                lease_id: prep.lease_id,
                user_signed_tx_hex: hex::encode(&tampered.serialize()),
                broadcast: false,
            },
            1_700_000_005,
        );
        assert!(err.is_err());
        // Sponsor UTXO was safely rolled back to the pool
        assert_eq!(relay.pool_snapshot().0, 1);

        // 3. Wrong key signing vin[0] on a fresh sender -> rejected
        let other_addr = Address::p2pkh_from_pubkey(&test_key(44).compressed_pubkey(), Network::Regtest);
        let prep_wrong = relay
            .prepare(
                &PrepareRequest {
                    sender_address: other_addr.to_base58(),
                    sender_txid: "ee".repeat(32),
                    sender_vout: 0,
                    sender_value_sats: 1_620,
                    sender_kind: SpendingKind::P2pkh,
                    property_id: 3,
                    amount: 100_000,
                    recipient_address: recip_addr.to_base58(),
                },
                1_700_000_020,
            )
            .unwrap();
        let mut wrong_sig_tx =
            Transaction::deserialize(&hex::decode(&prep_wrong.unsigned_tx_hex).unwrap()).unwrap();
        sign_p2pkh_input(&mut wrong_sig_tx, 0, &wrong_sk).unwrap();
        assert!(relay
            .finalize(
                &FinalizeRequest {
                    lease_id: prep_wrong.lease_id,
                    user_signed_tx_hex: hex::encode(&wrong_sig_tx.serialize()),
                    broadcast: false,
                },
                1_700_000_025,
            )
            .is_err());
        assert_eq!(relay.pool_snapshot().0, 1);
    }

    #[test]
    fn http_server_serves_web_ui_escrow_draft_and_sponsor_endpoints() {
        let (relay, _sk) = make_relay(vec![1, 3], 10);
        let mut srv =
            spawn_sponsor_server("127.0.0.1:0".parse().unwrap(), Arc::clone(&relay)).unwrap();

        fn http_raw(addr: std::net::SocketAddr, req: &str) -> String {
            let mut s = TcpStream::connect(addr).unwrap();
            s.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).unwrap();
            resp
        }

        // 1. Serves Vanilla HTML UI at GET /
        let html = http_raw(
            srv.listen_addr,
            "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(html.starts_with("HTTP/1.1 200 OK"));
        assert!(html.contains("Mastercoin Commerce &amp; Community Dollar"));

        // 2. Serves GET /api/v1/status
        let st = http_raw(
            srv.listen_addr,
            "GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(st.contains("\"available_sats\":100000"));

        // 3. Serves POST /api/v1/escrow/draft (2-of-3 split)
        let escrow_body = r#"{"topology":"2of3","property_id":3,"amount":25000000000,"buyer_pubkey":"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","seller_pubkey":"02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5","agent_pubkey":"02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9","fee_bps":50,"refund_locktime":890000,"mode":"split","seller_pct":60}"#;
        let req = format!(
            "POST /api/v1/escrow/draft HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            escrow_body.len(),
            escrow_body
        );
        let es_resp = http_raw(srv.listen_addr, &req);
        assert!(es_resp.starts_with("HTTP/1.1 200 OK"), "{}", es_resp);
        assert!(es_resp.contains("\"quorum\":\"2-of-3\""));
        assert!(es_resp.contains("\"payload_type\":\"Type 7 SendToMany\""));

        srv.stop();
    }
}
