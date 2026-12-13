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

pub mod dex;
pub mod policy;
pub mod pool;
pub mod relay;
pub mod server;

pub use dex::{parse_omni_amount_str, parse_orderbook_json, simulate_metadex_swap, OrderbookEntry, SwapQuote};
pub use policy::{SenderQuotaTracker, SponsorPolicy, MAX_TRACKED_SENDERS};
pub use pool::{SponsorLease, SponsorPool, SponsorUtxo};
pub use relay::{
    verify_unchanged_skeleton, verify_user_vin0_signature, BatchRecipientSpec, FinalizeRequest,
    FinalizeResponse, GaslessRelay, PrepareBatchRequest, PrepareRequest, PrepareResponse,
    PrepareSwapRequest, MAX_USER_SIGNED_TX_HEX_LEN,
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
                    sender_value_sats: 1_638,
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
                sender_value_sats: 1_638,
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
                    sender_value_sats: 1_638,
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
        assert!(html.contains("Address Balance Lookup"));
        assert!(html.contains("tr-backend-info"));
        assert!(html.contains("Verify Arbitrator / Operator MSC (#1) Bond"));
        assert!(html.contains("tr-sponsor-bond"));

        // 2. Serves GET /api/v1/status & validates GET /api/v1/balance & GET /api/v1/operator/bond
        let st = http_raw(
            srv.listen_addr,
            "GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(st.contains("\"available_sats\":100000"));

        let bal_bad_addr = http_raw(
            srv.listen_addr,
            "GET /api/v1/balance?address=not_an_addr&property=3 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(bal_bad_addr.starts_with("HTTP/1.1 400"), "{}", bal_bad_addr);

        let bal_bad_prop = http_raw(
            srv.listen_addr,
            "GET /api/v1/balance?address=1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P&property=0 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(bal_bad_prop.starts_with("HTTP/1.1 400"), "{}", bal_bad_prop);

        let bal_no_proxy = http_raw(
            srv.listen_addr,
            "GET /api/v1/balance?address=1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P&property=3 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(bal_no_proxy.starts_with("HTTP/1.1 503"), "{}", bal_no_proxy);

        let bond_bad_bps = http_raw(
            srv.listen_addr,
            "GET /api/v1/operator/bond?address=1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P&capacity_bps=20000 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(bond_bad_bps.starts_with("HTTP/1.1 400"), "{}", bond_bad_bps);

        let bond_no_proxy = http_raw(
            srv.listen_addr,
            "GET /api/v1/operator/bond?address=1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(bond_no_proxy.starts_with("HTTP/1.1 503"), "{}", bond_no_proxy);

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
        assert!(es_resp.contains("\"payload_type\":\"Chained Type 0 SimpleSend\""));

        // 4. Serves GET /api/v1/dex/quote
        let dex_q = http_raw(
            srv.listen_addr,
            "GET /api/v1/dex/quote?sell_property=3&buy_property=1&sell_amount=500000000&min_buy_amount=100000000 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(dex_q.starts_with("HTTP/1.1 200 OK"), "{}", dex_q);
        assert!(dex_q.contains("\"resting_remainder_for_sale\":500000000"));

        srv.stop();
    }

    #[test]
    fn metadex_128bit_quote_and_gasless_swap_and_cancel() {
        // 1. Parse omni_getorderbook JSON and verify 128-bit multi-level matching + slippage bps
        let sample_rpc = r#"{"result":[
            {"address":"mMaker1","txid":"1111","amountremaining":"10.00000000","amounttofill":"20.00000000"},
            {"address":"mMaker2","txid":"2222","amountremaining":"10.00000000","amounttofill":"25.00000000"}
        ]}"#;
        let book = parse_orderbook_json(sample_rpc, true, true);
        assert_eq!(book.len(), 2);

        // Taker offers 50 cUSD (#3) wanting >= 15 OMNI (#1) (limit <= 3.33 cUSD/OMNI).
        // Crosses both levels: pays 20 + 25 = 45 cUSD, receives 20 OMNI, 5 cUSD rests on book!
        // Best ask = 2.00 cUSD/OMNI; avg paid = 45/20 = 2.25 cUSD/OMNI -> +12.50% = 1250 bps impact.
        let quote = simulate_metadex_swap(
            3,
            50_00000000,
            1,
            15_00000000,
            &book,
            true,
            true,
        )
        .unwrap();
        assert_eq!(quote.matched_orders, 2);
        assert_eq!(quote.estimated_fill_desired, 20_00000000);
        assert_eq!(quote.immediate_spent_for_sale, 45_00000000);
        assert_eq!(quote.resting_remainder_for_sale, 5_00000000);
        assert_eq!(quote.price_impact_bps, 1250);

        // 2. Non-custodial 2-phase Gasless Type 25 MetaDexTrade + Type 27 MetaDexCancelPair
        let (relay, _sk) = make_relay(vec![1, 3], 10);
        let user_sk = test_key(25);
        let user_addr = Address::p2pkh_from_pubkey(&user_sk.compressed_pubkey(), Network::Regtest);

        // Unwhitelisted desired property (#99) rejected
        assert!(relay
            .prepare_swap(
                &PrepareSwapRequest {
                    sender_address: user_addr.to_base58(),
                    sender_txid: "ab".repeat(32),
                    sender_vout: 2,
                    sender_value_sats: 1_638,
                    sender_kind: SpendingKind::P2pkh,
                    property_for_sale: 3,
                    amount_for_sale: 25_00000000,
                    property_desired: 99,
                    amount_desired: 10_00000000,
                    cancel_pair: false,
                },
                1_700_000_000,
            )
            .is_err());

        // Whitelisted #3 -> #1 gasless swap preserves user's 1,638-sat dust anchor at vout[2]!
        let prep_swap = relay
            .prepare_swap(
                &PrepareSwapRequest {
                    sender_address: user_addr.to_base58(),
                    sender_txid: "ab".repeat(32),
                    sender_vout: 2,
                    sender_value_sats: 1_638,
                    sender_kind: SpendingKind::P2pkh,
                    property_for_sale: 3,
                    amount_for_sale: 25_00000000,
                    property_desired: 1,
                    amount_desired: 10_00000000,
                    cancel_pair: false,
                },
                1_700_000_000,
            )
            .expect("prepare gasless swap");
        assert_eq!(prep_swap.sponsor_cost_sats, prep_swap.fee_sats);

        let mut swap_tx =
            Transaction::deserialize(&hex::decode(&prep_swap.unsigned_tx_hex).unwrap()).unwrap();
        // Verify vout[2] returns the 1,638-sat dust anchor back to user_addr
        assert_eq!(swap_tx.outputs[2].script_pubkey, user_addr.script_pubkey());
        assert_eq!(swap_tx.outputs[2].value, 1_638);

        sign_p2pkh_input(&mut swap_tx, 0, &user_sk).unwrap();
        let fin_swap = relay
            .finalize(
                &FinalizeRequest {
                    lease_id: prep_swap.lease_id,
                    user_signed_tx_hex: hex::encode(&swap_tx.serialize()),
                    broadcast: false,
                },
                1_700_000_005,
            )
            .expect("finalize gasless swap");

        // User immediately uses their returned vout[2] dust anchor to gaslessly cancel pair (Type 27)!
        let prep_cancel = relay
            .prepare_swap(
                &PrepareSwapRequest {
                    sender_address: user_addr.to_base58(),
                    sender_txid: fin_swap.txid,
                    sender_vout: 2,
                    sender_value_sats: 1_638,
                    sender_kind: SpendingKind::P2pkh,
                    property_for_sale: 3,
                    amount_for_sale: 0,
                    property_desired: 1,
                    amount_desired: 0,
                    cancel_pair: true,
                },
                1_700_000_010,
            )
            .expect("prepare gasless cancel-pair");
        let mut cancel_tx =
            Transaction::deserialize(&hex::decode(&prep_cancel.unsigned_tx_hex).unwrap()).unwrap();
        sign_p2pkh_input(&mut cancel_tx, 0, &user_sk).unwrap();
        relay
            .finalize(
                &FinalizeRequest {
                    lease_id: prep_cancel.lease_id,
                    user_signed_tx_hex: hex::encode(&cancel_tx.serialize()),
                    broadcast: false,
                },
                1_700_000_015,
            )
            .expect("finalize gasless cancel-pair");
    }

    #[test]
    fn adversarial_qa_regressions() {
        use crate::dex::OrderbookEntry;
        use mastercoin_issuer::ProxyRpcClient;

        // 1. Indivisible properties in omni_getorderbook JSON must NOT be inflated by 10^8,
        //    and `"result":null` with `[...]` inside `"error"` must return an empty book.
        let indiv_rpc = r#"{"result":[
            {"address":"mIndiv","txid":"aaaa","propertyidforsaleisdivisible":false,"amountremaining":"10","propertyiddesiredisdivisible":true,"amounttofill":"25.00000000"}
        ]}"#;
        let parsed = parse_orderbook_json(indiv_rpc, true, true);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].amount_remaining, 10);
        assert_eq!(parsed[0].amount_to_fill, 25_00000000);

        let err_rpc = r#"{"result":null,"error":{"code":-8,"message":"bad [{\"amountremaining\":\"99\"}]"}}"#;
        assert!(parse_orderbook_json(err_rpc, true, true).is_empty());

        // 2. mdex.cpp partial-fill parity:
        //    - unfillable indivisible order (requires 100 units for 1 indivisible token when taker offers 50)
        //      is skipped (`continue`, not `break`), allowing the next divisible order behind it to fill;
        //    - partial fill pays exact ceil(would_pay) and retains remaining rem_sale.
        let mixed_book = vec![
            OrderbookEntry {
                seller: "mBigIndiv".into(),
                txid: "01".into(),
                amount_remaining: 1,      // 1 indivisible unit
                amount_to_fill: 100,      // costs 100 sale units
            },
            OrderbookEntry {
                seller: "mSmall".into(),
                txid: "02".into(),
                amount_remaining: 10,     // 10 units
                amount_to_fill: 100,      // 10 sale units per 1 desired unit
            },
        ];
        // Taker offers 55 sale units wanting >= 5 desired units (limit <= 11 sale/desired):
        // - Level 1 (1 for 100): partial_desired = floor(55 * 1 / 100) = 0 -> skipped via `continue`!
        // - Level 2 (10 for 100): partial_desired = floor(55 * 10 / 100) = 5 -> would_pay = ceil(5 * 100 / 10) = 50!
        //   Remaining 5 sale units (`55 - 50 = 5`) rest on the book!
        let q_partial = simulate_metadex_swap(3, 55, 4, 5, &mixed_book, false, false).unwrap();
        assert_eq!(q_partial.matched_orders, 1);
        assert_eq!(q_partial.estimated_fill_desired, 5);
        assert_eq!(q_partial.immediate_spent_for_sale, 50);
        assert_eq!(q_partial.resting_remainder_for_sale, 5);

        // 3. Extreme i64::MAX-scale quantities in price_impact_bps must never overflow u128,
        //    and > i64::MAX or cross-ecosystem pairs (#3 main vs #2 test) must be rejected.
        let whale_book = vec![
            OrderbookEntry {
                seller: "w1".into(),
                txid: "w1".into(),
                amount_remaining: 200_000_000_000_000_000, // 2e17
                amount_to_fill: 200_000_000_000_000_000,
            },
            OrderbookEntry {
                seller: "w2".into(),
                txid: "w2".into(),
                amount_remaining: 200_000_000_000_000_000,
                amount_to_fill: 300_000_000_000_000_000, // 3e17
            },
        ];
        let whale_q = simulate_metadex_swap(
            3,
            500_000_000_000_000_000,
            1,
            300_000_000_000_000_000,
            &whale_book,
            true,
            true,
        )
        .unwrap();
        assert_eq!(whale_q.matched_orders, 2);
        assert_eq!(whale_q.price_impact_bps, 2500); // avg 1.25 vs best 1.00 = +25.00% = 2500 bps
        assert!(simulate_metadex_swap(3, (i64::MAX as u64) + 1, 1, 1, &[], true, true).is_err());
        assert!(simulate_metadex_swap(3, 1000, 2, 1000, &[], true, true).is_err()); // main #3 vs test #2

        // 4. Dust-top-up BTC siphon (546 sat) and excess user BTC sweep (50,000 sat) MUST be rejected,
        //    and 1,800-sat dust anchor in prepare_swap returns exact 1,800 sat at vout[2] (0 sweep).
        let (relay, sponsor_sk) = make_relay(vec![1, 2, 3], 20);
        let user_sk = test_key(77);
        let user_addr = Address::p2pkh_from_pubkey(&user_sk.compressed_pubkey(), Network::Regtest);

        // 546-sat siphon attempt via Type 27 cancel_pair -> REJECTED!
        assert!(relay
            .prepare_swap(
                &PrepareSwapRequest {
                    sender_address: user_addr.to_base58(),
                    sender_txid: "11".repeat(32),
                    sender_vout: 0,
                    sender_value_sats: 546,
                    sender_kind: SpendingKind::P2pkh,
                    property_for_sale: 3,
                    amount_for_sale: 0,
                    property_desired: 1,
                    amount_desired: 0,
                    cancel_pair: true,
                },
                1_700_000_000,
            )
            .is_err());

        // 50,000-sat accidental user BTC sweep -> REJECTED!
        assert!(relay
            .prepare_swap(
                &PrepareSwapRequest {
                    sender_address: user_addr.to_base58(),
                    sender_txid: "12".repeat(32),
                    sender_vout: 0,
                    sender_value_sats: 50_000,
                    sender_kind: SpendingKind::P2pkh,
                    property_for_sale: 3,
                    amount_for_sale: 100_000,
                    property_desired: 1,
                    amount_desired: 100_000,
                    cancel_pair: false,
                },
                1_700_000_000,
            )
            .is_err());

        // Cross-ecosystem (#3 main vs #2 test) rejected even if both are whitelisted
        assert!(relay
            .prepare_swap(
                &PrepareSwapRequest {
                    sender_address: user_addr.to_base58(),
                    sender_txid: "13".repeat(32),
                    sender_vout: 0,
                    sender_value_sats: 1_638,
                    sender_kind: SpendingKind::P2pkh,
                    property_for_sale: 3,
                    amount_for_sale: 100_000,
                    property_desired: 2,
                    amount_desired: 100_000,
                    cancel_pair: false,
                },
                1_700_000_000,
            )
            .is_err());

        // 1,800-sat user anchor returns exact 1,800 sat at vout[2] with sponsor_cost_sats == fee_sats
        let prep_1800 = relay
            .prepare_swap(
                &PrepareSwapRequest {
                    sender_address: user_addr.to_base58(),
                    sender_txid: "14".repeat(32),
                    sender_vout: 0,
                    sender_value_sats: 1_800,
                    sender_kind: SpendingKind::P2pkh,
                    property_for_sale: 3,
                    amount_for_sale: 100_000,
                    property_desired: 1,
                    amount_desired: 100_000,
                    cancel_pair: false,
                },
                1_700_000_000,
            )
            .unwrap();
        assert_eq!(prep_1800.sponsor_cost_sats, prep_1800.fee_sats);
        let tx_1800 =
            Transaction::deserialize(&hex::decode(&prep_1800.unsigned_tx_hex).unwrap()).unwrap();
        assert_eq!(tx_1800.outputs[2].value, 1_800);

        // 5. SponsorPool poisoning DoS prevention: when proxy_client is configured, finalize with
        //    broadcast: false MUST be rejected and return the real sponsor UTXO back to the pool.
        let mut live_relay = GaslessRelay::new(
            Network::Regtest,
            sponsor_sk.clone(),
            SpendingKind::P2pkh,
            vec![SponsorUtxo {
                outpoint: OutPoint::from_display_hex(&"99".repeat(32), 0).unwrap(),
                value_sats: 100_000,
                kind: SpendingKind::P2pkh,
            }],
            SponsorPolicy {
                allowed_properties: vec![1, 3],
                fee_rate_sat_vb: 5,
                max_sponsor_cost_sats: 5_000,
                max_txs_per_sender: 10,
                window_secs: 3600,
                lease_ttl_secs: 120,
            },
            None,
        )
        .unwrap();
        // Prepare lease before attaching proxy_client, then attach proxy_client to test finalize gate
        let lease_res = live_relay
            .prepare_swap(
                &PrepareSwapRequest {
                    sender_address: user_addr.to_base58(),
                    sender_txid: "15".repeat(32),
                    sender_vout: 0,
                    sender_value_sats: 1_638,
                    sender_kind: SpendingKind::P2pkh,
                    property_for_sale: 3,
                    amount_for_sale: 100_000,
                    property_desired: 1,
                    amount_desired: 100_000,
                    cancel_pair: false,
                },
                1_700_000_000,
            )
            .unwrap();
        live_relay.proxy_client = Some(ProxyRpcClient::new("127.0.0.1:9".parse().unwrap(), "k"));
        let mut signed_unbcast =
            Transaction::deserialize(&hex::decode(&lease_res.unsigned_tx_hex).unwrap()).unwrap();
        sign_p2pkh_input(&mut signed_unbcast, 0, &user_sk).unwrap();
        let poison_attempt = live_relay.finalize(
            &FinalizeRequest {
                lease_id: lease_res.lease_id,
                user_signed_tx_hex: hex::encode(&signed_unbcast.serialize()),
                broadcast: false,
            },
            1_700_000_005,
        );
        assert!(poison_attempt.is_err());
        // Real 100,000-sat sponsor UTXO is intact in SponsorPool (zero phantom outpoint chained!)
        let (avail, active, sats, txs, _) = live_relay.pool_snapshot();
        assert_eq!((avail, active, sats, txs), (1, 0, 100_000, 0));
    }

    #[test]
    fn gasless_p2wpkh_batch_payout_and_http_endpoint() {
        use mastercoin_tx::sighash::sign_p2wpkh_input;
        use mastercoin_wire::OmniPayload;

        let sponsor_sk = test_key(95);
        let sponsor_utxo = SponsorUtxo {
            outpoint: OutPoint {
                txid: [0x66; 32],
                vout: 0,
            },
            value_sats: 200_000,
            kind: SpendingKind::P2wpkh,
        };
        let relay = Arc::new(
            GaslessRelay::new(
                Network::Regtest,
                sponsor_sk,
                SpendingKind::P2wpkh,
                vec![sponsor_utxo],
                SponsorPolicy {
                    allowed_properties: vec![3],
                    fee_rate_sat_vb: 5,
                    max_sponsor_cost_sats: 15_000,
                    max_txs_per_sender: 5,
                    window_secs: 3600,
                    lease_ttl_secs: 120,
                },
                None,
            )
            .unwrap(),
        );
        let mut srv = spawn_sponsor_server("127.0.0.1:0".parse().unwrap(), Arc::clone(&relay))
            .expect("spawn sponsor server");

        let user_sk = test_key(12);
        let user_addr = Address::p2wpkh_from_pubkey(&user_sk.compressed_pubkey(), Network::Regtest);
        let r1 = Address::p2wpkh_from_pubkey(&test_key(13).compressed_pubkey(), Network::Regtest);
        let r2 = Address::p2sh_p2wpkh_from_pubkey(&test_key(14).compressed_pubkey(), Network::Regtest);
        let r3 = Address::p2pkh_from_pubkey(&test_key(15).compressed_pubkey(), Network::Regtest);

        // 1. Live HTTP POST /api/v1/sponsor/prepare-batch with native SegWit P2WPKH sender
        let req_body = format!(
            "{{\"sender_address\":\"{}\",\"sender_txid\":\"{}\",\"sender_vout\":0,\"sender_value_sats\":882,\"sender_kind\":\"p2wpkh\",\"property_id\":3,\"recipients\":[{{\"address\":\"{}\",\"amount\":10000000}},{{\"address\":\"{}\",\"amount\":20000000}},{{\"address\":\"{}\",\"amount\":30000000}}]}}",
            user_addr.encode(),
            "22".repeat(32),
            r1.encode(),
            r2.encode(),
            r3.encode()
        );
        let http_req = format!(
            "POST /api/v1/sponsor/prepare-batch HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            req_body.len(),
            req_body
        );
        let mut s = TcpStream::connect(srv.listen_addr).unwrap();
        s.write_all(http_req.as_bytes()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "unexpected response: {}", resp);
        assert!(resp.contains("\"recipients\":3"), "missing recipients count: {}", resp);

        let body_part = resp.split("\r\n\r\n").nth(1).unwrap();
        let lease_id = body_part
            .split("\"lease_id\":\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        let unsigned_hex = body_part
            .split("\"unsigned_tx_hex\":\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();

        // User signs vin[0] locally with BIP-143 native P2WPKH
        let mut tx = Transaction::deserialize(&hex::decode(unsigned_hex).unwrap()).unwrap();
        assert_eq!(tx.outputs.len(), 5); // OP_RETURN + 3 recipients + sponsor change
        sign_p2wpkh_input(&mut tx, 0, 882, &user_sk).unwrap();

        let fin = relay
            .finalize(
                &FinalizeRequest {
                    lease_id: lease_id.to_string(),
                    user_signed_tx_hex: hex::encode(&tx.serialize()),
                    broadcast: false,
                },
                1_700_000_010,
            )
            .expect("finalize gasless P2WPKH batch payout");
        assert_eq!(fin.chained_change_vout, Some(4));

        let final_tx = Transaction::deserialize(&hex::decode(&fin.raw_tx_hex).unwrap()).unwrap();
        assert!(final_tx.inputs[0].script_sig.is_empty());
        assert_eq!(final_tx.inputs[0].witness.len(), 2);
        assert!(final_tx.inputs[1].script_sig.is_empty());
        assert_eq!(final_tx.inputs[1].witness.len(), 2);
        let (_, payload) =
            mastercoin_wire::script::extract_tx_omni_class_c_payload(&final_tx).unwrap();
        assert_eq!(
            OmniPayload::decode(&payload).unwrap(),
            OmniPayload::SendToMany {
                property_id: 3,
                outputs: vec![(1, 10_000_000), (2, 20_000_000), (3, 30_000_000)],
            }
        );

        // 2. Adversarial rejections: Testnet tb1q on Regtest relay, 8 recipients, 0 amount
        let tb1q = Address::p2wpkh_from_pubkey(&test_key(16).compressed_pubkey(), Network::Testnet);
        assert!(relay
            .prepare_batch(
                &PrepareBatchRequest {
                    sender_address: user_addr.encode(),
                    sender_txid: "23".repeat(32),
                    sender_vout: 0,
                    sender_value_sats: 882,
                    sender_kind: SpendingKind::P2wpkh,
                    property_id: 3,
                    recipients: vec![BatchRecipientSpec {
                        address: tb1q.encode(),
                        amount: 100,
                    }],
                },
                1_700_000_020,
            )
            .is_err());

        let eight_recips: Vec<BatchRecipientSpec> = (0..8)
            .map(|_| BatchRecipientSpec {
                address: r1.encode(),
                amount: 100,
            })
            .collect();
        assert!(relay
            .prepare_batch(
                &PrepareBatchRequest {
                    sender_address: user_addr.encode(),
                    sender_txid: "24".repeat(32),
                    sender_vout: 0,
                    sender_value_sats: 882,
                    sender_kind: SpendingKind::P2wpkh,
                    property_id: 3,
                    recipients: eight_recips,
                },
                1_700_000_021,
            )
            .is_err());

        srv.stop();
    }

    #[test]
    fn gasless_p2tr_taproot_two_phase_relay() {
        use mastercoin_tx::{sign_p2tr_keypath_input, PrevOut};

        let sponsor_sk = test_key(96);
        let sponsor_addr =
            Address::p2tr_from_xonly(&sponsor_sk.taproot_output_xonly(), Network::Regtest);
        let relay = GaslessRelay::new(
            Network::Regtest,
            sponsor_sk,
            SpendingKind::P2tr,
            vec![SponsorUtxo {
                outpoint: OutPoint {
                    txid: [0x77; 32],
                    vout: 0,
                },
                value_sats: 150_000,
                kind: SpendingKind::P2tr,
            }],
            SponsorPolicy {
                allowed_properties: vec![3],
                fee_rate_sat_vb: 5,
                max_sponsor_cost_sats: 10_000,
                max_txs_per_sender: 5,
                window_secs: 3600,
                lease_ttl_secs: 120,
            },
            None,
        )
        .unwrap();

        let user_sk = test_key(21);
        let user_addr = Address::p2tr_from_xonly(&user_sk.taproot_output_xonly(), Network::Regtest);
        let recip_addr =
            Address::p2tr_from_xonly(&test_key(22).taproot_output_xonly(), Network::Regtest);

        let prep = relay
            .prepare(
                &PrepareRequest {
                    sender_address: user_addr.encode(),
                    sender_txid: "31".repeat(32),
                    sender_vout: 0,
                    sender_value_sats: 990,
                    sender_kind: SpendingKind::P2tr,
                    property_id: 3,
                    amount: 50_000_000,
                    recipient_address: recip_addr.encode(),
                },
                1_700_000_100,
            )
            .expect("prepare gasless P2TR transfer");

        let mut tx =
            Transaction::deserialize(&hex::decode(&prep.unsigned_tx_hex).unwrap()).unwrap();
        let prevouts = [
            PrevOut {
                value_sats: 990,
                script_pubkey: user_addr.script_pubkey(),
            },
            PrevOut {
                value_sats: 150_000,
                script_pubkey: sponsor_addr.script_pubkey(),
            },
        ];
        sign_p2tr_keypath_input(&mut tx, 0, &prevouts, &user_sk).unwrap();

        // Tampered 1-bit Schnorr sig must be rejected
        let mut bad_tx = tx.clone();
        bad_tx.inputs[0].witness[0][0] ^= 0x01;
        assert!(relay
            .finalize(
                &FinalizeRequest {
                    lease_id: prep.lease_id.clone(),
                    user_signed_tx_hex: hex::encode(&bad_tx.serialize()),
                    broadcast: false,
                },
                1_700_000_101,
            )
            .is_err());

        // Re-prepare & finalize validly
        let prep2 = relay
            .prepare(
                &PrepareRequest {
                    sender_address: user_addr.encode(),
                    sender_txid: "31".repeat(32),
                    sender_vout: 0,
                    sender_value_sats: 990,
                    sender_kind: SpendingKind::P2tr,
                    property_id: 3,
                    amount: 50_000_000,
                    recipient_address: recip_addr.encode(),
                },
                1_700_000_102,
            )
            .expect("re-prepare gasless P2TR transfer");
        let mut tx2 =
            Transaction::deserialize(&hex::decode(&prep2.unsigned_tx_hex).unwrap()).unwrap();
        sign_p2tr_keypath_input(&mut tx2, 0, &prevouts, &user_sk).unwrap();

        let fin = relay
            .finalize(
                &FinalizeRequest {
                    lease_id: prep2.lease_id,
                    user_signed_tx_hex: hex::encode(&tx2.serialize()),
                    broadcast: false,
                },
                1_700_000_103,
            )
            .expect("finalize gasless P2TR transfer");
        let final_tx = Transaction::deserialize(&hex::decode(&fin.raw_tx_hex).unwrap()).unwrap();
        assert_eq!(final_tx.inputs[0].witness.len(), 1);
        assert_eq!(final_tx.inputs[0].witness[0].len(), 64);
        assert_eq!(final_tx.inputs[1].witness.len(), 1);
        assert_eq!(final_tx.inputs[1].witness[0].len(), 64);
        assert_eq!(fin.chained_change_vout, Some(1));
    }

    #[test]
    fn adversarial_hardening_quota_cap_utxo_leak_and_network_parity() {
        // 1. SenderQuotaTracker memory cap under random-address rotation flood
        let mut tracker = SenderQuotaTracker::default();
        let cap = MAX_TRACKED_SENDERS;
        let t0 = 1_700_000_000u64;
        for i in 0..(cap + 256) {
            let addr = format!("addr_{}", i);
            tracker
                .check_and_record(&addr, t0, 5, 3_600)
                .expect("fresh sender within quota");
        }
        assert_eq!(
            tracker.tracked_senders(),
            cap,
            "tracked_senders must stay capped at MAX_TRACKED_SENDERS under active flood"
        );
        // Once the window expires, the next sender at capacity triggers full expiry pruning
        tracker
            .check_and_record("post_expiry_sender", t0 + 10_000, 5, 3_600)
            .expect("post expiry sender");
        assert_eq!(tracker.tracked_senders(), 1);

        // 2. finalize(broadcast: true) with proxy_client: None MUST NOT leak sponsor_utxo
        let (relay, _sk) = make_relay(vec![1, 3], 10);
        let user_sk = test_key(51);
        let user_addr = Address::p2pkh_from_pubkey(&user_sk.compressed_pubkey(), Network::Regtest);
        let recip_addr =
            Address::p2pkh_from_pubkey(&test_key(52).compressed_pubkey(), Network::Regtest);
        let prep = relay
            .prepare(
                &PrepareRequest {
                    sender_address: user_addr.to_base58(),
                    sender_txid: "ab".repeat(32),
                    sender_vout: 0,
                    sender_value_sats: 1_638,
                    sender_kind: SpendingKind::P2pkh,
                    property_id: 3,
                    amount: 100_000,
                    recipient_address: recip_addr.to_base58(),
                },
                1_700_000_000,
            )
            .expect("prepare");
        let mut signed =
            Transaction::deserialize(&hex::decode(&prep.unsigned_tx_hex).unwrap()).unwrap();
        sign_p2pkh_input(&mut signed, 0, &user_sk).unwrap();
        let fin_err = relay.finalize(
            &FinalizeRequest {
                lease_id: prep.lease_id,
                user_signed_tx_hex: hex::encode(&signed.serialize()),
                broadcast: true,
            },
            1_700_000_005,
        );
        assert!(fin_err.is_err());
        let (avail, active, sats, txs, _) = relay.pool_snapshot();
        assert_eq!(
            (avail, active, sats, txs),
            (1, 0, 100_000, 0),
            "sponsor UTXO leaked when finalize(broadcast=true) ran without proxy_client"
        );

        // 3. prepare_swap rejects Testnet tb1q... witness address on Regtest relay
        let tb1q = Address::p2wpkh_from_pubkey(&test_key(53).compressed_pubkey(), Network::Testnet);
        let bad_net = relay.prepare_swap(
            &PrepareSwapRequest {
                sender_address: tb1q.encode(),
                sender_txid: "cd".repeat(32),
                sender_vout: 0,
                sender_value_sats: 882,
                sender_kind: SpendingKind::P2wpkh,
                property_for_sale: 3,
                amount_for_sale: 100_000,
                property_desired: 1,
                amount_desired: 50_000,
                cancel_pair: false,
            },
            1_700_000_010,
        );
        assert!(bad_net.is_err(), "prepare_swap must reject tb1q on Regtest");

        // 4. finalize rejects 0x-prefixed or oversized user_signed_tx_hex
        assert!(relay
            .finalize(
                &FinalizeRequest {
                    lease_id: "nonexistent".to_string(),
                    user_signed_tx_hex: format!("0x{}", "00".repeat(10)),
                    broadcast: false,
                },
                1_700_000_015,
            )
            .is_err());
        assert!(relay
            .finalize(
                &FinalizeRequest {
                    lease_id: "nonexistent".to_string(),
                    user_signed_tx_hex: "aa".repeat((MAX_USER_SIGNED_TX_HEX_LEN / 2) + 1),
                    broadcast: false,
                },
                1_700_000_016,
            )
            .is_err());

        // 5. parse_omni_amount_str rejects leading '+' signs
        assert_eq!(parse_omni_amount_str("+10.00000000", true), None);
        assert_eq!(parse_omni_amount_str("+10", false), None);

        // 6. verify_user_vin0_signature on empty-input tx returns Err (no panic)
        let empty_tx = Transaction {
            version: 2,
            inputs: vec![],
            outputs: vec![],
            lock_time: 0,
        };
        assert!(verify_user_vin0_signature(&empty_tx, &user_addr, SpendingKind::P2pkh, 1_638).is_err());
    }

    #[test]
    fn adversarial_http_smuggling_json_truncation_and_query_hardening() {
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

        // 1. Transfer-Encoding rejected with 400
        let te = http_raw(
            srv.listen_addr,
            "POST /api/v1/escrow/draft HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
        );
        assert!(te.starts_with("HTTP/1.1 400"), "{}", te);

        // 2. Duplicate Content-Length rejected with 400
        let dup_cl = http_raw(
            srv.listen_addr,
            "POST /api/v1/escrow/draft HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        );
        assert!(dup_cl.starts_with("HTTP/1.1 400"), "{}", dup_cl);

        // 3. Signed Content-Length (+2) rejected with 400
        let plus_cl = http_raw(
            srv.listen_addr,
            "POST /api/v1/escrow/draft HTTP/1.1\r\nHost: localhost\r\nContent-Length: +2\r\nConnection: close\r\n\r\n{}",
        );
        assert!(plus_cl.starts_with("HTTP/1.1 400"), "{}", plus_cl);

        // 4. Content-Length > 64 KiB rejected with 413
        let big_cl = http_raw(
            srv.listen_addr,
            "POST /api/v1/escrow/draft HTTP/1.1\r\nHost: localhost\r\nContent-Length: 65537\r\nConnection: close\r\n\r\n",
        );
        assert!(big_cl.starts_with("HTTP/1.1 413"), "{}", big_cl);

        // 5. Headers > 8 KiB rejected with 431
        let huge_hdr = format!(
            "GET /healthz HTTP/1.1\r\nHost: localhost\r\nX-Pad: {}\r\nConnection: close\r\n\r\n",
            "a".repeat(9000)
        );
        let r431 = http_raw(srv.listen_addr, &huge_hdr);
        assert!(r431.starts_with("HTTP/1.1 431"), "{}", r431);

        // 6. Headers just under 8 KiB + valid JSON body MUST NOT lose body bytes!
        let valid_escrow = r#"{"topology":"2of3","property_id":3,"amount":25000000000,"buyer_pubkey":"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","seller_pubkey":"02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5","agent_pubkey":"02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9","fee_bps":50,"refund_locktime":890000,"mode":"release"}"#;
        let near_cap_hdr = format!(
            "POST /api/v1/escrow/draft HTTP/1.1\r\nHost: localhost\r\nX-Pad: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            "p".repeat(8000),
            valid_escrow.len(),
            valid_escrow
        );
        let near_resp = http_raw(srv.listen_addr, &near_cap_hdr);
        assert!(near_resp.starts_with("HTTP/1.1 200 OK"), "{}", near_resp);

        // 7. Wrong HTTP method on known route returns 405 Method Not Allowed
        let r405 = http_raw(
            srv.listen_addr,
            "DELETE /api/v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(r405.starts_with("HTTP/1.1 405"), "{}", r405);

        // 8. Integer truncation policy bypasses blocked:
        //    - fee_bps: 65537 (would truncate to 1 as u16) -> 400
        let fee_trunc = valid_escrow.replace("\"fee_bps\":50", "\"fee_bps\":65537");
        let r_fee = http_raw(
            srv.listen_addr,
            &format!(
                "POST /api/v1/escrow/draft HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                fee_trunc.len(),
                fee_trunc
            ),
        );
        assert!(r_fee.starts_with("HTTP/1.1 400"), "{}", r_fee);

        //    - property_id: 4294967299 (would truncate to 3 as u32) -> 400
        let prop_trunc = valid_escrow.replace("\"property_id\":3", "\"property_id\":4294967299");
        let r_prop = http_raw(
            srv.listen_addr,
            &format!(
                "POST /api/v1/escrow/draft HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                prop_trunc.len(),
                prop_trunc
            ),
        );
        assert!(r_prop.starts_with("HTTP/1.1 400"), "{}", r_prop);

        //    - sender_vout: 4294967296 (would truncate to 0 as u32) -> 400
        let user_addr =
            Address::p2pkh_from_pubkey(&test_key(61).compressed_pubkey(), Network::Regtest);
        let recip_addr =
            Address::p2pkh_from_pubkey(&test_key(62).compressed_pubkey(), Network::Regtest);
        let vout_trunc = format!(
            "{{\"sender_address\":\"{}\",\"sender_txid\":\"{}\",\"sender_vout\":4294967296,\"sender_value_sats\":1638,\"property_id\":3,\"amount\":1000,\"recipient_address\":\"{}\"}}",
            user_addr.to_base58(),
            "aa".repeat(32),
            recip_addr.to_base58()
        );
        let r_vout = http_raw(
            srv.listen_addr,
            &format!(
                "POST /api/v1/sponsor/prepare HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                vout_trunc.len(),
                vout_trunc
            ),
        );
        assert!(r_vout.starts_with("HTTP/1.1 400"), "{}", r_vout);

        // 9. Duplicate JSON keys rejected with 400
        let dup_key = valid_escrow.replace("\"fee_bps\":50", "\"fee_bps\":50,\"fee_bps\":10");
        let r_dup = http_raw(
            srv.listen_addr,
            &format!(
                "POST /api/v1/escrow/draft HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                dup_key.len(),
                dup_key
            ),
        );
        assert!(r_dup.starts_with("HTTP/1.1 400"), "{}", r_dup);

        // 10. 0x-prefixed pubkey rejected with 400
        let ox_pk = valid_escrow.replace(
            "\"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798\"",
            "\"0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798\"",
        );
        let r_ox = http_raw(
            srv.listen_addr,
            &format!(
                "POST /api/v1/escrow/draft HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                ox_pk.len(),
                ox_pk
            ),
        );
        assert!(r_ox.starts_with("HTTP/1.1 400"), "{}", r_ox);

        // 11. Malformed / signed / duplicate / unknown query parameters rejected with 400
        for bad_q in [
            "/api/v1/treasury/report?property=abc",
            "/api/v1/treasury/report?property=+3",
            "/api/v1/treasury/report?property=3&property=4",
            "/api/v1/treasury/report?unknown=1",
            "/api/v1/balance?address=1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P&property=+3",
            "/api/v1/balance?address=1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P&extra=1",
            "/api/v1/operator/bond?address=1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P&capacity_bps=+500",
            "/api/v1/operator/bond?address=1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P&capacity_bps=500&capacity_bps=600",
            "/api/v1/dex/quote?sell_property=+3&buy_property=1",
            "/api/v1/dex/quote?sell_property=3&buy_property=1&foo=bar",
        ] {
            let r = http_raw(
                srv.listen_addr,
                &format!("GET {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", bad_q),
            );
            assert!(r.starts_with("HTTP/1.1 400"), "expected 400 for {}, got {}", bad_q, r);
        }

        // 12. Non-OWS whitespace (\x0b vertical tab) in Content-Length rejected with 400
        let vt_cl = http_raw(
            srv.listen_addr,
            "POST /api/v1/escrow/draft HTTP/1.1\r\nHost: localhost\r\nContent-Length: \x0b2\r\nConnection: close\r\n\r\n{}",
        );
        assert!(vt_cl.starts_with("HTTP/1.1 400"), "{}", vt_cl);

        srv.stop();
    }

    #[test]
    fn qa_followup_bech32_quota_case_mixed_kind_p2tr_and_quota_edge_cases() {
        use mastercoin_tx::{sign_p2tr_keypath_input, PrevOut};

        // 1. SponsorPolicy::validate rejects window_secs == 0
        let mut bad_policy = SponsorPolicy::default();
        bad_policy.window_secs = 0;
        assert!(bad_policy.validate().is_err());

        // 2. SenderQuotaTracker edge cases: max_txs == 0 does not insert/evict; window_secs == 0 rejected; now_unix == 0 works
        let mut tracker = SenderQuotaTracker::default();
        assert!(tracker.check_and_record("alice", 100, 0, 3600).is_err());
        assert_eq!(tracker.tracked_senders(), 0);
        assert!(tracker.check_and_record("alice", 100, 1, 0).is_err());
        assert_eq!(tracker.tracked_senders(), 0);
        tracker.check_and_record("alice", 0, 1, 60).expect("now_unix == 0 first tx");
        assert!(
            tracker.check_and_record("alice", 0, 1, 60).is_err(),
            "now_unix == 0 must still enforce quota"
        );

        // 3. Bech32 uppercase vs lowercase shares a single canonical quota bucket
        let (relay_q, _sk) = make_relay(vec![3], 1);
        let segwit_sk = test_key(71);
        let segwit_addr =
            Address::p2wpkh_from_pubkey(&segwit_sk.compressed_pubkey(), Network::Regtest);
        let recip_addr =
            Address::p2pkh_from_pubkey(&test_key(72).compressed_pubkey(), Network::Regtest);
        let lower = segwit_addr.encode();
        let upper = lower.to_ascii_uppercase();
        assert_ne!(lower, upper);
        let prep_lower = relay_q.prepare(
            &PrepareRequest {
                sender_address: lower,
                sender_txid: "a1".repeat(32),
                sender_vout: 0,
                sender_value_sats: 1_638,
                sender_kind: SpendingKind::P2wpkh,
                property_id: 3,
                amount: 100_000,
                recipient_address: recip_addr.to_base58(),
            },
            1_700_000_000,
        );
        assert!(prep_lower.is_ok());
        let prep_upper = relay_q.prepare(
            &PrepareRequest {
                sender_address: upper,
                sender_txid: "a2".repeat(32),
                sender_vout: 0,
                sender_value_sats: 1_638,
                sender_kind: SpendingKind::P2wpkh,
                property_id: 3,
                amount: 100_000,
                recipient_address: recip_addr.to_base58(),
            },
            1_700_000_005,
        );
        assert!(
            prep_upper.is_err(),
            "uppercase Bech32 must not bypass sender quota"
        );

        // 4. Mixed-kind sponsor UTXO (sponsor_kind=P2pkh, UTXO kind=P2wpkh) + P2TR user succeeds
        let sponsor_sk = test_key(98);
        let sponsor_p2wpkh_addr =
            Address::p2wpkh_from_pubkey(&sponsor_sk.compressed_pubkey(), Network::Regtest);
        let mixed_relay = GaslessRelay::new(
            Network::Regtest,
            sponsor_sk,
            SpendingKind::P2pkh,
            vec![SponsorUtxo {
                outpoint: OutPoint {
                    txid: [0x88; 32],
                    vout: 0,
                },
                value_sats: 150_000,
                kind: SpendingKind::P2wpkh,
            }],
            SponsorPolicy {
                allowed_properties: vec![3],
                fee_rate_sat_vb: 5,
                max_sponsor_cost_sats: 10_000,
                max_txs_per_sender: 5,
                window_secs: 3600,
                lease_ttl_secs: 120,
            },
            None,
        )
        .unwrap();

        let p2tr_user_sk = test_key(73);
        let p2tr_user_addr =
            Address::p2tr_from_xonly(&p2tr_user_sk.taproot_output_xonly(), Network::Regtest);
        let p2tr_recip_addr =
            Address::p2tr_from_xonly(&test_key(74).taproot_output_xonly(), Network::Regtest);

        let prep = mixed_relay
            .prepare(
                &PrepareRequest {
                    sender_address: p2tr_user_addr.encode(),
                    sender_txid: "b1".repeat(32),
                    sender_vout: 0,
                    sender_value_sats: 990,
                    sender_kind: SpendingKind::P2tr,
                    property_id: 3,
                    amount: 50_000_000,
                    recipient_address: p2tr_recip_addr.encode(),
                },
                1_700_000_200,
            )
            .expect("prepare mixed-kind sponsor + P2TR user");
        let mut tx =
            Transaction::deserialize(&hex::decode(&prep.unsigned_tx_hex).unwrap()).unwrap();
        let prevouts = [
            PrevOut {
                value_sats: 990,
                script_pubkey: p2tr_user_addr.script_pubkey(),
            },
            PrevOut {
                value_sats: 150_000,
                script_pubkey: sponsor_p2wpkh_addr.script_pubkey(),
            },
        ];
        sign_p2tr_keypath_input(&mut tx, 0, &prevouts, &p2tr_user_sk).unwrap();
        let fin = mixed_relay
            .finalize(
                &FinalizeRequest {
                    lease_id: prep.lease_id,
                    user_signed_tx_hex: hex::encode(&tx.serialize()),
                    broadcast: false,
                },
                1_700_000_205,
            )
            .expect("finalize mixed-kind sponsor + P2TR user");
        assert!(!fin.raw_tx_hex.is_empty());
    }
}
