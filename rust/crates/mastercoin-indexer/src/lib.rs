//! Standalone `std`-only Rust L1 Omni/Mastercoin Indexer (`REVIVAL-ROADMAP.md` Step 15).
//!
//! Reads raw Bitcoin blocks from an unmodified `bitcoind` (or `omnicored`) node via
//! `getblock(hash, 3)`, decodes Class C Omni payloads via `mastercoin-wire`, applies
//! deterministic L1 state transitions with reorg rollback, and supports willet-for-willet
//! differential parity verification against `omnicored`.

pub mod parse;
pub mod rpc;
pub mod server;
pub mod state;

pub use parse::{decode_omni_address_bytes, parse_class_c_tx, script_pubkey_to_address, ParsedOmniTx};
pub use rpc::{parse_getblock_v3_omni_txs, BitcoinRpcClient};
pub use server::{dispatch_jsonrpc, run_http_server, sync_indexer_once, ServerConfig};
pub use state::{
    CrowdsaleInfo, IndexedTxResult, MetaDexOrder, OmniState, PropertyInfo, ReorgSafeIndexer,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use mastercoin_wire::script::{
        omni_class_c_script, p2pkh_script_pubkey, p2tr_script_pubkey, p2wpkh_script_pubkey,
    };
    use mastercoin_wire::{Address, Network, OmniPayload, OutPoint, Transaction, TxIn, TxOut};

    fn make_tx(payload: &OmniPayload, outputs: Vec<TxOut>) -> Transaction {
        let mut all_outs = vec![TxOut {
            value: 0,
            script_pubkey: omni_class_c_script(&payload.encode(), true).unwrap(),
        }];
        all_outs.extend(outputs);
        Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint {
                    txid: [0x11; 32],
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: 0xffff_fffe,
                witness: Vec::new(),
            }],
            outputs: all_outs,
            lock_time: 0,
        }
    }

    #[test]
    fn test_full_l1_state_machine_delegates_stm_metadex_freeze_and_reorg() {
        let mut idx = ReorgSafeIndexer::new(Network::Regtest, 16);

        let issuer = Address::p2pkh_from_pubkey(&[0x02; 33], Network::Regtest);
        let delegate = Address::p2wpkh_from_pubkey(&[0x03; 33], Network::Regtest);
        let taproot_user = Address::p2tr_from_xonly(&[0x44; 32], Network::Regtest);
        let exodus = Address::parse("mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv").unwrap();

        // Block 101: Issue managed #3 (RegtestUSD) & #4 (RegtestEUR)
        let issue_usd = parse_class_c_tx(
            &make_tx(
                &OmniPayload::IssuanceManaged {
                    ecosystem: 1,
                    property_type: 2,
                    previous_property_id: 0,
                    category: "Fin".into(),
                    subcategory: "USD".into(),
                    name: "RegtestUSD".into(),
                    url: String::new(),
                    data: String::new(),
                },
                vec![TxOut {
                    value: 10000,
                    script_pubkey: issuer.script_pubkey(),
                }],
            ),
            issuer.encode(),
            Network::Regtest,
        )
        .unwrap()
        .unwrap();
        let issue_eur = parse_class_c_tx(
            &make_tx(
                &OmniPayload::IssuanceManaged {
                    ecosystem: 1,
                    property_type: 2,
                    previous_property_id: 0,
                    category: "Fin".into(),
                    subcategory: "EUR".into(),
                    name: "RegtestEUR".into(),
                    url: String::new(),
                    data: String::new(),
                },
                vec![TxOut {
                    value: 10000,
                    script_pubkey: issuer.script_pubkey(),
                }],
            ),
            issuer.encode(),
            Network::Regtest,
        )
        .unwrap()
        .unwrap();

        let r101 = idx.connect_block(101, "hash101".into(), &[issue_usd, issue_eur]);
        assert!(r101.iter().all(|r| r.valid));
        assert_eq!(idx.state.properties[&3].name, "RegtestUSD");
        assert_eq!(idx.state.properties[&4].name, "RegtestEUR");

        // Block 102: AddDelegate (#3 -> delegate), then delegate mints 5.00 USD to taproot_user
        // Also verifies Exodus output is skipped for Class C reference selection!
        let add_del = parse_class_c_tx(
            &make_tx(
                &OmniPayload::AddDelegate { property_id: 3 },
                vec![
                    TxOut {
                        value: 10000,
                        script_pubkey: issuer.script_pubkey(),
                    },
                    TxOut {
                        value: 882,
                        script_pubkey: delegate.script_pubkey(),
                    },
                    TxOut {
                        value: 1638,
                        script_pubkey: exodus.script_pubkey(),
                    },
                ],
            ),
            issuer.encode(),
            Network::Regtest,
        )
        .unwrap()
        .unwrap();
        assert_eq!(add_del.reference.as_deref(), Some(delegate.encode().as_str()));

        let del_mint = parse_class_c_tx(
            &make_tx(
                &OmniPayload::Grant {
                    property_id: 3,
                    amount: 500_000_000,
                    info: String::new(),
                },
                vec![
                    TxOut {
                        value: 10000,
                        script_pubkey: delegate.script_pubkey(),
                    },
                    TxOut {
                        value: 990,
                        script_pubkey: taproot_user.script_pubkey(),
                    },
                ],
            ),
            delegate.encode(),
            Network::Regtest,
        )
        .unwrap()
        .unwrap();

        let r102 = idx.connect_block(102, "hash102".into(), &[add_del, del_mint]);
        assert!(r102.iter().all(|r| r.valid));
        assert_eq!(idx.state.balance_of(&taproot_user.encode(), 3), 500_000_000);

        let hash_before_103 = idx.state.state_hash();

        // Block 103: Taproot user sends Type 7 SendToMany (2.00 to issuer, 1.00 to delegate)
        let stm = parse_class_c_tx(
            &make_tx(
                &OmniPayload::SendToMany {
                    property_id: 3,
                    outputs: vec![(1, 200_000_000), (2, 100_000_000)],
                },
                vec![
                    TxOut {
                        value: 1638,
                        script_pubkey: issuer.script_pubkey(),
                    },
                    TxOut {
                        value: 882,
                        script_pubkey: delegate.script_pubkey(),
                    },
                    TxOut {
                        value: 5000,
                        script_pubkey: taproot_user.script_pubkey(),
                    },
                ],
            ),
            taproot_user.encode(),
            Network::Regtest,
        )
        .unwrap()
        .unwrap();

        let r103 = idx.connect_block(103, "hash103".into(), &[stm]);
        assert!(r103[0].valid);
        assert_eq!(idx.state.balance_of(&taproot_user.encode(), 3), 200_000_000);
        assert_eq!(idx.state.balance_of(&issuer.encode(), 3), 200_000_000);
        assert_eq!(idx.state.balance_of(&delegate.encode(), 3), 100_000_000);
        assert_ne!(idx.state.state_hash(), hash_before_103);

        // Block 104: MetaDEx 1:1 swap (#4 vs #3) + Freeze Taproot address (33B WITNESS_V1_BYTE)
        let mint_eur = ParsedOmniTx {
            txid: "aa".repeat(32),
            sender: issuer.encode(),
            reference: None,
            stm_outputs: BTreeMap::new(),
            payload: OmniPayload::Grant {
                property_id: 4,
                amount: 200_000_000,
                info: String::new(),
            },
        };
        let maker = ParsedOmniTx {
            txid: "bb".repeat(32),
            sender: issuer.encode(),
            reference: None,
            stm_outputs: BTreeMap::new(),
            payload: OmniPayload::MetaDexTrade {
                property_for_sale: 4,
                amount_for_sale: 200_000_000,
                property_desired: 3,
                amount_desired: 200_000_000,
            },
        };
        let taker = ParsedOmniTx {
            txid: "cc".repeat(32),
            sender: taproot_user.encode(),
            reference: None,
            stm_outputs: BTreeMap::new(),
            payload: OmniPayload::MetaDexTrade {
                property_for_sale: 3,
                amount_for_sale: 200_000_000,
                property_desired: 4,
                amount_desired: 200_000_000,
            },
        };
        let en_freeze = ParsedOmniTx {
            txid: "dd".repeat(32),
            sender: issuer.encode(),
            reference: None,
            stm_outputs: BTreeMap::new(),
            payload: OmniPayload::EnableFreezing { property_id: 3 },
        };
        let freeze_tr = ParsedOmniTx {
            txid: "ee".repeat(32),
            sender: issuer.encode(),
            reference: None,
            stm_outputs: BTreeMap::new(),
            payload: OmniPayload::freeze_tokens_for_address(3, 0, &taproot_user.encode()).unwrap(),
        };
        let r104 = idx.connect_block(
            104,
            "hash104".into(),
            &[mint_eur, maker, taker, en_freeze, freeze_tr],
        );
        assert!(r104.iter().all(|r| r.valid));
        assert_eq!(idx.state.balance_of(&taproot_user.encode(), 4), 200_000_000);
        assert_eq!(idx.state.balance_of(&issuer.encode(), 3), 400_000_000);
        assert!(idx.state.is_frozen(&taproot_user.encode(), 3));

        // Reorg rollback to before block 103 restores exact prior state_hash!
        idx.rollback_to_before(103).expect("rollback to before 103");
        assert_eq!(idx.state.state_hash(), hash_before_103);
        assert_eq!(idx.state.balance_of(&taproot_user.encode(), 3), 500_000_000);
        assert!(!idx.state.is_frozen(&taproot_user.encode(), 3));
    }

    #[test]
    fn test_script_pubkey_to_address_all_types() {
        let pkh = [0x11u8; 20];
        let xonly = [0x22u8; 32];
        assert_eq!(
            script_pubkey_to_address(&p2pkh_script_pubkey(&pkh), Network::Mainnet)
                .unwrap()
                .encode()
                .starts_with('1'),
            true
        );
        assert_eq!(
            script_pubkey_to_address(&p2wpkh_script_pubkey(&pkh), Network::Regtest)
                .unwrap()
                .encode()
                .starts_with("bcrt1q"),
            true
        );
        assert_eq!(
            script_pubkey_to_address(&p2tr_script_pubkey(&xonly), Network::Regtest)
                .unwrap()
                .encode()
                .starts_with("bcrt1p"),
            true
        );
    }

    #[test]
    fn test_qa_regressions_change_after_recipient_malformed_omni_and_utf8_chunked() {
        use crate::rpc::decode_chunked_bytes;
        use mastercoin_wire::hex;

        // 1. HIGH-1: [OP_RETURN, recipient, sender_change] must select recipient (omnicore.cpp:1114-1125)
        let sender = Address::p2wpkh_from_pubkey(&[0x02; 33], Network::Regtest);
        let recip = Address::p2tr_from_xonly(&[0x55; 32], Network::Regtest);
        let tx = make_tx(
            &OmniPayload::SimpleSend {
                property_id: 3,
                amount: 100,
            },
            vec![
                TxOut {
                    value: 990,
                    script_pubkey: recip.script_pubkey(),
                },
                TxOut {
                    value: 50_000,
                    script_pubkey: sender.script_pubkey(),
                },
            ],
        );
        let parsed = parse_class_c_tx(&tx, sender.encode(), Network::Regtest)
            .unwrap()
            .unwrap();
        assert_eq!(parsed.reference.as_deref(), Some(recip.encode().as_str()));

        // 2. HIGH-2: Malformed "omni" OP_RETURN in getblock(v3) must be skipped, not halt sync
        let bad_tx = Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint {
                    txid: [0x22; 32],
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: 0xffff_fffe,
                witness: Vec::new(),
            }],
            outputs: vec![TxOut {
                value: 0,
                // OP_RETURN + push 6 bytes: "omni" + 2 truncated garbage bytes
                script_pubkey: vec![0x6a, 0x06, b'o', b'm', b'n', b'i', 0x00, 0x00],
            }],
            lock_time: 0,
        };
        let spk_hex = hex::encode(&sender.script_pubkey());
        let block_json = format!(
            "{{\"result\":{{\"tx\":[{{\"vin\":[{{\"prevout\":{{\"scriptPubKey\":{{\"hex\":\"{}\"}}}}}}],\"hex\":\"{}\"}},{{\"vin\":[{{\"prevout\":{{\"scriptPubKey\":{{\"hex\":\"{}\"}}}}}}],\"hex\":\"{}\"}}]}} }}",
            spk_hex,
            hex::encode(&bad_tx.serialize()),
            spk_hex,
            hex::encode(&tx.serialize()),
        );
        let parsed_txs = parse_getblock_v3_omni_txs(&block_json, Network::Regtest)
            .expect("malformed omni OP_RETURN must not halt block sync");
        assert_eq!(parsed_txs.len(), 1);
        assert_eq!(parsed_txs[0].reference.as_deref(), Some(recip.encode().as_str()));

        // 3. HIGH-3: Multi-byte UTF-8 ("€" = E2 82 AC) split across chunk boundaries + chunk extension
        let mut chunked = Vec::new();
        chunked.extend_from_slice(b"2;ext=1\r\n");
        chunked.extend_from_slice(&[b'a', 0xe2]);
        chunked.extend_from_slice(b"\r\n2\r\n");
        chunked.extend_from_slice(&[0x82, 0xac]);
        chunked.extend_from_slice(b"\r\n0\r\n\r\n");
        let assembled = decode_chunked_bytes(&chunked).expect("decode split UTF-8 chunks");
        assert_eq!(String::from_utf8(assembled).unwrap(), "a€");
    }

    #[test]
    fn test_sto_crowdsale_metadex_cancels_and_snapshot_roundtrip() {
        let mut idx = ReorgSafeIndexer::new(Network::Regtest, 16);
        let issuer = Address::p2pkh_from_pubkey(&[0x02; 33], Network::Regtest).encode();
        let alice = Address::p2wpkh_from_pubkey(&[0x03; 33], Network::Regtest).encode();
        let bob = Address::p2tr_from_xonly(&[0x44; 32], Network::Regtest).encode();
        let carol = Address::p2tr_from_xonly(&[0x55; 32], Network::Regtest).encode();

        let ptx = |txid: &str, sender: &str, reference: Option<&str>, payload: OmniPayload| {
            ParsedOmniTx {
                txid: txid.to_string(),
                sender: sender.to_string(),
                reference: reference.map(|s| s.to_string()),
                stm_outputs: BTreeMap::new(),
                payload,
            }
        };

        // Block 1: Issue fixed #3 (1000 units) and fixed #4 (1000 units)
        let r1 = idx.connect_block(
            1,
            "h1".into(),
            &[
                ptx(
                    "t1",
                    &issuer,
                    None,
                    OmniPayload::IssuanceFixed {
                        ecosystem: 1,
                        property_type: 1,
                        previous_property_id: 0,
                        category: "Fin".into(),
                        subcategory: "Eq".into(),
                        name: "Shares".into(),
                        url: String::new(),
                        data: String::new(),
                        amount: 1000,
                    },
                ),
                ptx(
                    "t2",
                    &issuer,
                    None,
                    OmniPayload::IssuanceFixed {
                        ecosystem: 1,
                        property_type: 1,
                        previous_property_id: 0,
                        category: "Fin".into(),
                        subcategory: "Div".into(),
                        name: "Dividend".into(),
                        url: String::new(),
                        data: String::new(),
                        amount: 1000,
                    },
                ),
            ],
        );
        assert!(r1.iter().all(|r| r.valid));

        // Seed issuer with 10_000 OMNI (#1) to cover v1 STO transfer fees (1000 willets/receiver)
        idx.state.balances.insert((issuer.clone(), 1), 10_000);

        // Block 2: Distribute Shares (#3): Alice=2, Bob=1 (placed into MetaDEx reserve!), Carol=1
        // (total eligible = 4 including Bob's reserved share; issuer keeps 996 and is excluded).
        // Then STO 10 units of Dividend (#4) to holders of Shares (#3):
        // Omni Core DivideAndRoundUp (src/omnicore/sto.cpp:74-104):
        //   Alice = ceil(10*2/4) = 5 (rem=5)
        //   Bob   = ceil(10*1/4) = 3 (rem=2)  [Bob < Carol lexicographically or check order]
        //   Carol = min(2, ceil(10*1/4)=3) = 2 (rem=0)
        // Plus v1 STO transfer fee = 1000 * 3 = 3000 OMNI (#1) debited from issuer!
        let r2 = idx.connect_block(
            2,
            "h2".into(),
            &[
                ptx(
                    "t3",
                    &issuer,
                    Some(&alice),
                    OmniPayload::SimpleSend {
                        property_id: 3,
                        amount: 2,
                    },
                ),
                ptx(
                    "t4",
                    &issuer,
                    Some(&bob),
                    OmniPayload::SimpleSend {
                        property_id: 3,
                        amount: 1,
                    },
                ),
                // Bob puts his 1 share of #3 into MetaDEx reserve (must still count for STO!)
                ptx(
                    "t4b",
                    &bob,
                    None,
                    OmniPayload::MetaDexTrade {
                        property_for_sale: 3,
                        amount_for_sale: 1,
                        property_desired: 4,
                        amount_desired: 500,
                    },
                ),
                ptx(
                    "t5",
                    &issuer,
                    Some(&carol),
                    OmniPayload::SimpleSend {
                        property_id: 3,
                        amount: 1,
                    },
                ),
                ptx(
                    "t6",
                    &issuer,
                    None,
                    OmniPayload::SendToOwners {
                        property_id: 4,
                        amount: 10,
                        distribution_property: 3,
                    },
                ),
            ],
        );
        assert!(r2.iter().all(|r| r.valid));
        assert_eq!(idx.state.balance_of(&issuer, 1), 7_000); // 10_000 - 3*1000 fee
        assert_eq!(idx.state.balance_of(&issuer, 4), 990);
        assert_eq!(idx.state.balance_of(&alice, 4), 5);
        // Between Bob and Carol (tied at balance 1), lexicographically smaller address gets 3, other gets 2
        let (first_tied, second_tied) = if bob < carol {
            (&bob, &carol)
        } else {
            (&carol, &bob)
        };
        assert_eq!(idx.state.balance_of(first_tied, 4), 3);
        assert_eq!(idx.state.balance_of(second_tied, 4), 2);

        // Block 3: Crowdsale #5 (Type 51), duplicate rejected, then CloseCrowdsale (Type 53)
        let cs_payload = OmniPayload::IssuanceVariable {
            ecosystem: 1,
            property_type: 2,
            previous_property_id: 0,
            category: "Crowd".into(),
            subcategory: "Sale".into(),
            name: "CrowdToken".into(),
            url: String::new(),
            data: String::new(),
            property_id_desired: 3,
            amount_per_unit: 100_000_000,
            deadline: 1_900_000_000,
            early_bonus: 5,
            issuer_percentage: 10,
        };
        let r3 = idx.connect_block(
            3,
            "h3".into(),
            &[
                ptx("t7", &issuer, None, cs_payload.clone()),
                // Duplicate active crowdsale by same issuer must fail
                ptx("t8", &issuer, None, cs_payload),
                // Non-issuer cannot close crowdsale
                ptx(
                    "t9",
                    &alice,
                    None,
                    OmniPayload::CloseCrowdsale { property_id: 5 },
                ),
            ],
        );
        assert!(r3[0].valid);
        assert!(!r3[1].valid);
        assert!(!r3[2].valid);
        assert!(idx.state.crowdsales[&5].active);

        // Block 4: MetaDEx resting orders at 2 different prices, cancel-price (Type 26) cancels only 1:2,
        // leaving 1:3 resting (+ Bob's order), then close crowdsale #5, then snapshot roundtrip!
        let r4 = idx.connect_block(
            4,
            "h4".into(),
            &[
                ptx(
                    "t10",
                    &issuer,
                    None,
                    OmniPayload::MetaDexTrade {
                        property_for_sale: 4,
                        amount_for_sale: 100,
                        property_desired: 3,
                        amount_desired: 200, // price 2:1
                    },
                ),
                ptx(
                    "t11",
                    &issuer,
                    None,
                    OmniPayload::MetaDexTrade {
                        property_for_sale: 4,
                        amount_for_sale: 50,
                        property_desired: 3,
                        amount_desired: 150, // price 3:1
                    },
                ),
                // Cancel exact rational price 200/100 == 2/1 via reduced ratio 2/1
                ptx(
                    "t12",
                    &issuer,
                    None,
                    OmniPayload::MetaDexCancelPrice {
                        property_for_sale: 4,
                        amount_for_sale: 1,
                        property_desired: 3,
                        amount_desired: 2,
                    },
                ),
                ptx(
                    "t13",
                    &issuer,
                    None,
                    OmniPayload::CloseCrowdsale { property_id: 5 },
                ),
            ],
        );
        assert!(r4.iter().all(|r| r.valid));
        assert!(!idx.state.crowdsales[&5].active);
        assert_eq!(idx.state.metadex_orders.len(), 2); // Bob's + issuer's 3:1
        assert_eq!(idx.state.reserved_of(&issuer, 4), 50);
        assert_eq!(idx.state.balance_of(&issuer, 4), 940);

        // Binary snapshot roundtrip must preserve exact OmniState & state_hash
        let snap_bytes = idx.state.to_snapshot_bytes();
        let restored = OmniState::from_snapshot_bytes(&snap_bytes).expect("restore snapshot");
        assert_eq!(restored, idx.state);
        assert_eq!(restored.state_hash(), idx.state.state_hash());

        // Validly-checksummed snapshot with corrupted semantic invariant (amount_for_sale == 0)
        // must be rejected on load (preventing division-by-zero panic in apply_metadex_trade).
        let mut bad_state = idx.state.clone();
        bad_state
            .metadex_orders
            .values_mut()
            .next()
            .unwrap()
            .amount_for_sale = 0;
        let bad_snap = bad_state.to_snapshot_bytes();
        assert!(OmniState::from_snapshot_bytes(&bad_snap).is_err());

        // Tampered byte must be rejected by SHA-256 checksum
        let mut tampered = snap_bytes.clone();
        tampered[12] ^= 0x01;
        assert!(OmniState::from_snapshot_bytes(&tampered).is_err());

        // Truncated snapshot & wrong magic must be rejected
        assert!(OmniState::from_snapshot_bytes(&snap_bytes[..20]).is_err());
        let mut bad_magic = snap_bytes.clone();
        bad_magic[0] = b'X';
        assert!(OmniState::from_snapshot_bytes(&bad_magic).is_err());

        // Block 5: MetaDexCancelEcosystem (Type 28) on restored indexer clears issuer's remaining order
        let mut resumed = ReorgSafeIndexer::from_state(restored, 16);
        let r5 = resumed.connect_block(
            5,
            "h5".into(),
            &[ptx(
                "t14",
                &issuer,
                None,
                OmniPayload::MetaDexCancelEcosystem { ecosystem: 1 },
            )],
        );
        assert!(r5[0].valid);
        assert_eq!(resumed.state.metadex_orders.len(), 1); // only Bob's remains
        assert_eq!(resumed.state.reserved_of(&issuer, 4), 0);
        assert_eq!(resumed.state.balance_of(&issuer, 4), 990);
    }

    #[test]
    fn test_http_jsonrpc_server_all_omni_methods_auth_and_errors() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, RwLock};
        use std::time::Duration;

        let mut idx = ReorgSafeIndexer::new(Network::Regtest, 8);
        let issuer = Address::p2pkh_from_pubkey(&[0x02; 33], Network::Regtest).encode();
        let alice = Address::p2tr_from_xonly(&[0x44; 32], Network::Regtest).encode();

        let ptx = |txid: &str, sender: &str, reference: Option<&str>, payload: OmniPayload| {
            ParsedOmniTx {
                txid: txid.to_string(),
                sender: sender.to_string(),
                reference: reference.map(|s| s.to_string()),
                stm_outputs: BTreeMap::new(),
                payload,
            }
        };
        idx.connect_block(
            10,
            "00".repeat(32),
            &[
                ptx(
                    "t1",
                    &issuer,
                    None,
                    OmniPayload::IssuanceManaged {
                        ecosystem: 1,
                        property_type: 2,
                        previous_property_id: 0,
                        category: "Fin".into(),
                        subcategory: "USD".into(),
                        name: "ServeUSD".into(),
                        url: "https://example.org".into(),
                        data: "quote\"test".into(),
                    },
                ),
                ptx(
                    "t2",
                    &issuer,
                    Some(&alice),
                    OmniPayload::Grant {
                        property_id: 3,
                        amount: 250_000_000,
                        info: String::new(),
                    },
                ),
                ptx(
                    "t3",
                    &alice,
                    None,
                    OmniPayload::MetaDexTrade {
                        property_for_sale: 3,
                        amount_for_sale: 50_000_000,
                        property_desired: 1,
                        amount_desired: 100_000_000,
                    },
                ),
            ],
        );

        let shared = Arc::new(RwLock::new(idx));
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let addr = listener.local_addr().unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        // Empty user/pass or ':' in user must be rejected
        assert!(ServerConfig::new(addr, Some(""), Some("pw"), None).is_err());
        assert!(ServerConfig::new(addr, Some("u:1"), Some("pw"), None).is_err());
        assert!(ServerConfig::new(addr, Some("user"), Some(""), None).is_err());
        assert!(ServerConfig::new(addr, Some("user"), None, None).is_err());
        let cfg = ServerConfig::new(addr, Some("rpcuser"), Some("rpcpass"), None).unwrap();

        let srv_shared = Arc::clone(&shared);
        let srv_shutdown = Arc::clone(&shutdown);
        let handle = std::thread::spawn(move || {
            let _ = run_http_server(listener, srv_shared, cfg, srv_shutdown);
        });

        let http_call = |raw_req: &str| -> String {
            let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            s.write_all(raw_req.as_bytes()).unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).unwrap();
            resp
        };

        // 1. GET /healthz succeeds without auth
        let hz = http_call("GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        assert!(hz.starts_with("HTTP/1.1 200 OK"), "{}", hz);
        assert!(hz.contains("\"tip_height\":10"), "{}", hz);

        // 2. POST without auth rejected with 401; HTTP smuggling rejected (400 / 501)
        let unauth = http_call(
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 42\r\nConnection: close\r\n\r\n{\"jsonrpc\":\"1.0\",\"id\":1,\"method\":\"omni_getinfo\"}",
        );
        assert!(unauth.starts_with("HTTP/1.1 401 Unauthorized"), "{}", unauth);

        let dup_cl = http_call(
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 4\r\nConnection: close\r\n\r\n{}",
        );
        assert!(dup_cl.starts_with("HTTP/1.1 400 Bad Request"), "{}", dup_cl);

        let te_chunked = http_call(
            "POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
        );
        assert!(te_chunked.starts_with("HTTP/1.1 501 Not Implemented"), "{}", te_chunked);

        // 3. Authenticated JSON-RPC client calls all omni_* methods
        let client = BitcoinRpcClient::new(addr, "rpcuser", "rpcpass");
        let info = client.call("omni_getinfo", "[]").unwrap();
        assert!(info.contains("\"block\":10") && info.contains("\"mastercoin_indexer\":true"), "{}", info);

        let (bal, res) = client.omni_get_balance(&alice, 3).unwrap();
        assert_eq!(bal, "2.00000000");
        assert_eq!(res, "0.50000000");

        let by_id = client.omni_get_all_balances_for_id(3).unwrap();
        assert_eq!(by_id.len(), 1);
        assert_eq!(by_id[0], (alice.clone(), "2.00000000".into(), "0.50000000".into()));

        let by_addr = client
            .call("omni_getallbalancesforaddress", &format!("[\"{}\"]", alice))
            .unwrap();
        assert!(by_addr.contains("\"propertyid\":3") && by_addr.contains("\"name\":\"ServeUSD\""), "{}", by_addr);

        let prop = client.call("omni_getproperty", "[3]").unwrap();
        assert!(prop.contains("\"name\":\"ServeUSD\"") && prop.contains("quote\\\"test"), "{}", prop);

        let list = client.call("omni_listproperties", "[]").unwrap();
        assert!(list.contains("\"propertyid\":1") && list.contains("\"propertyid\":3"), "{}", list);

        let book = client.call("omni_getorderbook", "[3,1]").unwrap();
        assert!(book.contains("\"amountremaining\":\"0.50000000\"") && book.contains("\"status\":\"open\""), "{}", book);

        let sh = client.call("omni_getstatehash", "[]").unwrap();
        assert!(sh.contains("\"tip_height\":10") && sh.contains("\"state_hash\":\""), "{}", sh);

        // 4. Negative & adversarial security cases:
        // 4a. Unicode-escaped key & duplicate "method" key allowlist bypass MUST be rejected with 400
        let (st_esc, resp_esc) = dispatch_jsonrpc(
            "{\"\\u006dethod\":\"stop\",\"method\":\"getblockcount\",\"params\":[]}",
            &shared,
            None,
        );
        assert_eq!(st_esc, 400, "{}", resp_esc);
        assert!(resp_esc.contains("-32700"), "{}", resp_esc);

        let (st_dup, resp_dup) = dispatch_jsonrpc(
            "{\"method\":\"stop\",\"method\":\"getblockcount\",\"params\":[]}",
            &shared,
            None,
        );
        assert_eq!(st_dup, 400, "{}", resp_dup);
        assert!(resp_dup.contains("-32700"), "{}", resp_dup);

        // 4b. Disallowed admin RPC ("stop") & unknown omni_* (-32601)
        let (st_stop, resp_stop) = dispatch_jsonrpc(
            "{\"id\":7,\"method\":\"stop\",\"params\":[]}",
            &shared,
            None,
        );
        assert_eq!(st_stop, 404);
        assert!(resp_stop.contains("-32601"), "{}", resp_stop);

        let (st_u, resp_u) = dispatch_jsonrpc(
            "{\"id\":9,\"method\":\"omni_nonexistent\",\"params\":[]}",
            &shared,
            None,
        );
        assert_eq!(st_u, 404);
        assert!(resp_u.contains("-32601") && resp_u.contains("\"id\":9"), "{}", resp_u);

        // 4c. Bad params (-32602), trailing comma, and unknown property (-8)
        let (st_p, resp_p) = dispatch_jsonrpc(
            "{\"id\":\"abc\",\"method\":\"omni_getbalance\",\"params\":[\"only_one\"]}",
            &shared,
            None,
        );
        assert_eq!(st_p, 500);
        assert!(resp_p.contains("-32602") && resp_p.contains("\"id\":\"abc\""), "{}", resp_p);

        let (st_tc, resp_tc) = dispatch_jsonrpc(
            "{\"id\":3,\"method\":\"omni_getproperty\",\"params\":[3,]}",
            &shared,
            None,
        );
        assert_eq!(st_tc, 400);
        assert!(resp_tc.contains("-32602"), "{}", resp_tc);

        let (st_np, resp_np) = dispatch_jsonrpc(
            "{\"id\":2,\"method\":\"omni_getproperty\",\"params\":[999]}",
            &shared,
            None,
        );
        assert_eq!(st_np, 500);
        assert!(resp_np.contains("-8"), "{}", resp_np);

        let (st_ob, resp_ob) = dispatch_jsonrpc(
            "{\"id\":4,\"method\":\"omni_getorderbook\",\"params\":[999]}",
            &shared,
            None,
        );
        assert_eq!(st_ob, 500);
        assert!(resp_ob.contains("-8"), "{}", resp_ob);

        shutdown.store(true, Ordering::Relaxed);
        handle.join().unwrap();
    }
}
