//! Standalone `std`-only Rust L1 Omni/Mastercoin Indexer (`REVIVAL-ROADMAP.md` Step 15).
//!
//! Reads raw Bitcoin blocks from an unmodified `bitcoind` (or `omnicored`) node via
//! `getblock(hash, 3)`, decodes Class C Omni payloads via `mastercoin-wire`, applies
//! deterministic L1 state transitions with reorg rollback, and supports willet-for-willet
//! differential parity verification against `omnicored`.

pub mod parse;
pub mod pq_recovery;
pub mod rpc;
pub mod server;
pub mod state;
pub mod voting;

pub use parse::{decode_omni_address_bytes, is_allowed_input_type, is_allowed_output_type, parse_class_c_tx, script_pubkey_to_address, ParsedOmniTx};
pub use pq_recovery::{
    mcqr_scheme_name, IndexedMcqrBinding, PqRecoveryState, VerifiedClaimPropertyBalance,
    VerifiedPqClaimReport, MAX_PQ_CLAIM_SIG_HEX_LEN,
};
pub use rpc::{parse_getblock_v3_omni_txs, BitcoinRpcClient};
pub use server::{dispatch_jsonrpc, run_http_server, sync_indexer_once, ServerConfig};
pub use state::{
    calculate_fundraiser, calculate_missed_issuer_bonus, CrowdsaleInfo, IndexedTxResult,
    MetaDexOrder, NonFungibleRange, OmniState, OracleAttestation, PegState, PendingBondWithdraw,
    PropertyInfo, ReorgSafeIndexer, PROPERTY_TYPE_NONFUNGIBLE,
};
pub use voting::{IndexedProposal, IndexedVote, ProposalStatus, ProposalTally, VotingState};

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
        0,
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
        0,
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
        0,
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
        0,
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
        0,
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
        let mint_eur_payload = OmniPayload::Grant {
            property_id: 4,
            amount: 200_000_000,
            info: String::new(),
        };
        let mint_eur = ParsedOmniTx {
            txid: "aa".repeat(32),
            sender: issuer.encode(),
            reference: None,
            stm_outputs: BTreeMap::new(),
            raw_payload: mint_eur_payload.encode(),
            payload: mint_eur_payload,
        };
        let maker_payload = OmniPayload::MetaDexTrade {
            property_for_sale: 4,
            amount_for_sale: 200_000_000,
            property_desired: 3,
            amount_desired: 200_000_000,
        };
        let maker = ParsedOmniTx {
            txid: "bb".repeat(32),
            sender: issuer.encode(),
            reference: None,
            stm_outputs: BTreeMap::new(),
            raw_payload: maker_payload.encode(),
            payload: maker_payload,
        };
        let taker_payload = OmniPayload::MetaDexTrade {
            property_for_sale: 3,
            amount_for_sale: 200_000_000,
            property_desired: 4,
            amount_desired: 200_000_000,
        };
        let taker = ParsedOmniTx {
            txid: "cc".repeat(32),
            sender: taproot_user.encode(),
            reference: None,
            stm_outputs: BTreeMap::new(),
            raw_payload: taker_payload.encode(),
            payload: taker_payload,
        };
        let en_freeze_payload = OmniPayload::EnableFreezing { property_id: 3 };
        let en_freeze = ParsedOmniTx {
            txid: "dd".repeat(32),
            sender: issuer.encode(),
            reference: None,
            stm_outputs: BTreeMap::new(),
            raw_payload: en_freeze_payload.encode(),
            payload: en_freeze_payload,
        };
        let freeze_tr_payload =
            OmniPayload::freeze_tokens_for_address(3, 0, &taproot_user.encode()).unwrap();
        let freeze_tr = ParsedOmniTx {
            txid: "ee".repeat(32),
            sender: issuer.encode(),
            reference: None,
            stm_outputs: BTreeMap::new(),
            raw_payload: freeze_tr_payload.encode(),
            payload: freeze_tr_payload,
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
        let parsed = parse_class_c_tx(&tx, sender.encode(), Network::Regtest, 0)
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
        let parsed_txs = parse_getblock_v3_omni_txs(&block_json, Network::Regtest, 0)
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
            let raw_payload = payload.encode();
            ParsedOmniTx {
                txid: txid.to_string(),
                sender: sender.to_string(),
                reference: reference.map(|s| s.to_string()),
                stm_outputs: BTreeMap::new(),
                raw_payload,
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
            let raw_payload = payload.encode();
            ParsedOmniTx {
                txid: txid.to_string(),
                sender: sender.to_string(),
                reference: reference.map(|s| s.to_string()),
                stm_outputs: BTreeMap::new(),
                raw_payload,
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

    #[test]
    fn test_nft_pegged_lifecycle_rpc_and_mscsnap2() {
        use mastercoin_wire::{BondWithdrawAction, PegConfig, PegMode};
        use std::sync::{Arc, RwLock};

        let mut idx = ReorgSafeIndexer::new(Network::Regtest, 16);
        let issuer = Address::p2pkh_from_pubkey(&[0x02; 33], Network::Regtest).encode();
        let alice = Address::p2tr_from_xonly(&[0x44; 32], Network::Regtest).encode();
        let oracle1 = Address::p2wpkh_from_pubkey(&[0x03; 33], Network::Regtest).encode();
        let oracle2 = Address::p2tr_from_xonly(&[0x55; 32], Network::Regtest).encode();

        let ptx = |txid: &str, sender: &str, reference: Option<&str>, payload: OmniPayload| {
            let raw_payload = payload.encode();
            ParsedOmniTx {
                txid: txid.to_string(),
                sender: sender.to_string(),
                reference: reference.map(|s| s.to_string()),
                stm_outputs: BTreeMap::new(),
                raw_payload,
                payload,
            }
        };

        // Block 1: Issue collateral asset #3 (e.g., bridged BTC, 100.00000000) and NFT #4 (property_type=5)
        let r1 = idx.connect_block(
            1,
            "b1".into(),
            &[
                ptx(
                    "t1",
                    &issuer,
                    None,
                    OmniPayload::IssuanceFixed {
                        ecosystem: 1,
                        property_type: 2,
                        previous_property_id: 0,
                        category: "Bridge".into(),
                        subcategory: "BTC".into(),
                        name: "BridgedBTC".into(),
                        url: String::new(),
                        data: String::new(),
                        amount: 10_000_000_000, // 100 BTC
                    },
                ),
                ptx(
                    "t2",
                    &issuer,
                    None,
                    OmniPayload::IssuanceManaged {
                        ecosystem: 1,
                        property_type: PROPERTY_TYPE_NONFUNGIBLE,
                        previous_property_id: 0,
                        category: "Art".into(),
                        subcategory: "Pass".into(),
                        name: "MemberPass".into(),
                        url: String::new(),
                        data: String::new(),
                    },
                ),
                ptx(
                    "t3",
                    &issuer,
                    None,
                    OmniPayload::Grant {
                        property_id: 4,
                        amount: 10,
                        info: "gen1".into(),
                    },
                ),
            ],
        );
        assert!(r1.iter().all(|r| r.valid));
        assert_eq!(idx.state.balance_of(&issuer, 4), 10);

        // Block 2: Send NFTs [3..=5] to Alice, Alice sets holder_data on [4..=4],
        // unauthorized Alice cannot set issuer_data, issuer sets issuer_data on [3..=4]
        let r2 = idx.connect_block(
            2,
            "b2".into(),
            &[
                ptx(
                    "t4",
                    &issuer,
                    Some(&alice),
                    OmniPayload::SendNonFungible {
                        property_id: 4,
                        token_start: 3,
                        token_end: 5,
                    },
                ),
                ptx(
                    "t5",
                    &alice,
                    None,
                    OmniPayload::SetNonFungibleData {
                        property_id: 4,
                        token_start: 4,
                        token_end: 4,
                        issuer: 0,
                        data: "alice-note".into(),
                    },
                ),
                // Unauthorized issuer_data edit by Alice must fail
                ptx(
                    "t6",
                    &alice,
                    None,
                    OmniPayload::SetNonFungibleData {
                        property_id: 4,
                        token_start: 4,
                        token_end: 4,
                        issuer: 1,
                        data: "forged".into(),
                    },
                ),
                // Issuer cannot send Alice's token 4
                ptx(
                    "t7",
                    &issuer,
                    Some(&oracle1),
                    OmniPayload::SendNonFungible {
                        property_id: 4,
                        token_start: 4,
                        token_end: 4,
                    },
                ),
            ],
        );
        assert!(r2[0].valid && r2[1].valid && !r2[2].valid && !r2[3].valid);
        assert_eq!(idx.state.balance_of(&issuer, 4), 7);
        assert_eq!(idx.state.balance_of(&alice, 4), 3);

        // Block 3: Phase A pegged currency #5 bonded by BridgedBTC (#3), 1:1 ratio, delay 2 blocks
        let peg_a = PegConfig {
            mode: PegMode::PhaseA,
            bond_property: 3,
            ratio_num: 1,
            ratio_den: 1,
            coverage_buffer_bps: 0,
            epoch_blocks: 144,
            min_redeem: 10_000_000,
            withdraw_delay_blocks: 2,
            oracle_threshold: 0,
            oracles: vec![],
        };
        let r3 = idx.connect_block(
            3,
            "b3".into(),
            &[
                ptx(
                    "t8",
                    &issuer,
                    None,
                    OmniPayload::IssuanceManagedPegged {
                        ecosystem: 1,
                        property_type: 2,
                        previous_property_id: 0,
                        category: "Peg".into(),
                        subcategory: "PhaseA".into(),
                        name: "PegBTC".into(),
                        url: String::new(),
                        data: String::new(),
                        peg: peg_a,
                    },
                ),
                ptx(
                    "t9",
                    &issuer,
                    None,
                    OmniPayload::BondDeposit {
                        property_id: 5,
                        amount: 500_000_000,
                    },
                ),
                // Plain Grant must be rejected on pegged property
                ptx(
                    "t10",
                    &issuer,
                    Some(&alice),
                    OmniPayload::Grant {
                        property_id: 5,
                        amount: 100_000_000,
                        info: String::new(),
                    },
                ),
                // IssueAgainstBond within 500M coverage succeeds
                ptx(
                    "t11",
                    &issuer,
                    Some(&alice),
                    OmniPayload::IssueAgainstBond {
                        property_id: 5,
                        amount: 300_000_000,
                    },
                ),
                // Over-issuance above 500M coverage fails
                ptx(
                    "t12",
                    &issuer,
                    Some(&alice),
                    OmniPayload::IssueAgainstBond {
                        property_id: 5,
                        amount: 200_000_001,
                    },
                ),
                // Alice submits RedeemRequest (100M) and issuer requests BondWithdraw (100M)
                ptx(
                    "t13",
                    &alice,
                    None,
                    OmniPayload::RedeemRequest {
                        property_id: 5,
                        amount: 100_000_000,
                    },
                ),
                ptx(
                    "t14",
                    &issuer,
                    None,
                    OmniPayload::BondWithdraw {
                        property_id: 5,
                        amount: 100_000_000,
                        action: BondWithdrawAction::Request,
                    },
                ),
            ],
        );
        assert!(
            r3[0].valid
                && r3[1].valid
                && !r3[2].valid
                && r3[3].valid
                && !r3[4].valid
                && r3[5].valid
                && r3[6].valid
        );
        assert_eq!(idx.state.balance_of(&alice, 5), 200_000_000);
        assert_eq!(idx.state.reserved_of(&alice, 5), 100_000_000);

        // Block 4: Early BondWithdraw Execute (height 4 < 3+2) must fail; Phase B peg #6 created
        let peg_b = PegConfig {
            mode: PegMode::PhaseB,
            bond_property: 3,
            ratio_num: 0,
            ratio_den: 0,
            coverage_buffer_bps: 15_000, // 150%
            epoch_blocks: 144,
            min_redeem: 10_000_000,
            withdraw_delay_blocks: 10,
            oracle_threshold: 2,
            oracles: vec![oracle1.clone(), oracle2.clone()],
        };
        let r4 = idx.connect_block(
            4,
            "b4".into(),
            &[
                ptx(
                    "t15",
                    &issuer,
                    None,
                    OmniPayload::BondWithdraw {
                        property_id: 5,
                        amount: 0,
                        action: BondWithdrawAction::Execute,
                    },
                ),
                ptx(
                    "t16",
                    &issuer,
                    None,
                    OmniPayload::IssuanceManagedPegged {
                        ecosystem: 1,
                        property_type: 2,
                        previous_property_id: 0,
                        category: "Peg".into(),
                        subcategory: "USD".into(),
                        name: "PegUSD".into(),
                        url: String::new(),
                        data: String::new(),
                        peg: peg_b,
                    },
                ),
                ptx(
                    "t17",
                    &issuer,
                    None,
                    OmniPayload::BondDeposit {
                        property_id: 6,
                        amount: 100_000_000, // 1 BTC
                    },
                ),
                // Unauthorized oracle attestation fails
                ptx(
                    "t18",
                    &alice,
                    None,
                    OmniPayload::PriceAttestation {
                        property_id: 6,
                        price: 90_000_0000_0000, // $90,000
                        backed_supply: 0,
                    },
                ),
                // 2-of-2 oracle quorum attests $90,000/BTC -> max buffered supply = $60,000
                ptx(
                    "t19",
                    &oracle1,
                    None,
                    OmniPayload::PriceAttestation {
                        property_id: 6,
                        price: 90_000_0000_0000,
                        backed_supply: 0,
                    },
                ),
                ptx(
                    "t20",
                    &oracle2,
                    None,
                    OmniPayload::PriceAttestation {
                        property_id: 6,
                        price: 90_000_0000_0000,
                        backed_supply: 0,
                    },
                ),
                ptx(
                    "t21",
                    &issuer,
                    Some(&alice),
                    OmniPayload::IssueAgainstBond {
                        property_id: 6,
                        amount: 60_000_0000_0000, // $60,000 exact 150% coverage
                    },
                ),
            ],
        );
        assert!(
            !r4[0].valid
                && r4[1].valid
                && r4[2].valid
                && !r4[3].valid
                && r4[4].valid
                && r4[5].valid
                && r4[6].valid
        );

        // Block 5: BondWithdraw Execute MUST fail while Alice's redemption is pending;
        // once Alice cancels her RedeemRequest, Execute succeeds (leaving 400M >= 300M coverage)!
        // Also test: over-withdrawal below coverage fails, BondWithdraw Cancel works,
        // fungible txs (SimpleSend/Revoke/MetaDexTrade) fail on NFT #4, valid SetNonFungibleData(issuer=1),
        // and OracleSetUpdate (Type 62) on Phase B peg #6.
        let r5 = idx.connect_block(
            5,
            "b5".into(),
            &[
                // Blocked by Alice's pending redemption!
                ptx(
                    "t22_blocked",
                    &issuer,
                    None,
                    OmniPayload::BondWithdraw {
                        property_id: 5,
                        amount: 0,
                        action: BondWithdrawAction::Execute,
                    },
                ),
                // Alice cancels RedeemRequest
                ptx(
                    "t23",
                    &alice,
                    None,
                    OmniPayload::RedeemRequest {
                        property_id: 5,
                        amount: 0,
                    },
                ),
                // Now BondWithdraw Execute succeeds (400M reserve >= 300M supply)
                ptx(
                    "t22",
                    &issuer,
                    None,
                    OmniPayload::BondWithdraw {
                        property_id: 5,
                        amount: 0,
                        action: BondWithdrawAction::Execute,
                    },
                ),
                // Request withdrawing 200M (would leave 200M < 300M supply), then Cancel
                ptx(
                    "t24",
                    &issuer,
                    None,
                    OmniPayload::BondWithdraw {
                        property_id: 5,
                        amount: 200_000_000,
                        action: BondWithdrawAction::Request,
                    },
                ),
                // Fungible txs must be rejected on NFT #4
                ptx(
                    "t25",
                    &issuer,
                    Some(&alice),
                    OmniPayload::SimpleSend {
                        property_id: 4,
                        amount: 1,
                    },
                ),
                ptx(
                    "t26",
                    &issuer,
                    None,
                    OmniPayload::Revoke {
                        property_id: 4,
                        amount: 1,
                        memo: String::new(),
                    },
                ),
                // Valid issuer_data update on NFT #4 [3..=4]
                ptx(
                    "t27",
                    &issuer,
                    None,
                    OmniPayload::SetNonFungibleData {
                        property_id: 4,
                        token_start: 3,
                        token_end: 4,
                        issuer: 1,
                        data: "verified-gen1".into(),
                    },
                ),
                // OracleSetUpdate (Type 62) on Phase B peg #6
                ptx(
                    "t28",
                    &issuer,
                    None,
                    OmniPayload::OracleSetUpdate {
                        property_id: 6,
                        oracle_threshold: 1,
                        oracles: vec![oracle1.clone()],
                    },
                ),
            ],
        );
        assert!(
            !r5[0].valid
                && r5[1].valid
                && r5[2].valid
                && r5[3].valid
                && !r5[4].valid
                && !r5[5].valid
                && r5[6].valid
                && r5[7].valid
        );
        assert_eq!(idx.state.pegs[&5].bond_reserve, 400_000_000);
        assert_eq!(idx.state.balance_of(&alice, 5), 300_000_000);
        assert_eq!(idx.state.reserved_of(&alice, 5), 0);
        assert_eq!(idx.state.pegs[&6].oracle_attestations.len(), 1); // oracle2 pruned!

        // Block 7: Timelock passed for 200M withdrawal on #5, but Execute MUST fail (200M < 300M supply),
        // then Cancel succeeds!
        let r7 = idx.connect_block(
            7,
            "b7".into(),
            &[
                ptx(
                    "t29",
                    &issuer,
                    None,
                    OmniPayload::BondWithdraw {
                        property_id: 5,
                        amount: 0,
                        action: BondWithdrawAction::Execute,
                    },
                ),
                ptx(
                    "t30",
                    &issuer,
                    None,
                    OmniPayload::BondWithdraw {
                        property_id: 5,
                        amount: 0,
                        action: BondWithdrawAction::Cancel,
                    },
                ),
            ],
        );
        assert!(!r7[0].valid && r7[1].valid);
        assert!(idx.state.pegs[&5].pending_withdraw.is_none());

        // Verify MSCSNAP4 binary snapshot roundtrip preserves NFT ranges, Pegs, crowdsale tallies, MCQR state, and state_hash
        let snap4 = idx.state.to_snapshot_bytes();
        assert_eq!(&snap4[..8], b"MSCSNAP4");
        let restored = OmniState::from_snapshot_bytes(&snap4).expect("restore MSCSNAP4");
        assert_eq!(restored, idx.state);
        assert_eq!(restored.state_hash(), idx.state.state_hash());

        // Verify MSCSNAP3 and MSCSNAP1 backwards compatibility (empty state with v3/v1 magic + valid SHA-256)
        let empty_v4 = OmniState::new(Network::Regtest).to_snapshot_bytes();
        // Strip the 8-byte v4 trailing section (4B pq min_indexed_height=0 + 4B pq addrs len=0) and 32B checksum
        let mut v3_body = empty_v4[..empty_v4.len() - 40].to_vec();
        v3_body[7] = b'3';
        let v3_digest = mastercoin_wire::hash::sha256(&v3_body);
        v3_body.extend_from_slice(&v3_digest);
        let restored_v3 = OmniState::from_snapshot_bytes(&v3_body).expect("restore MSCSNAP3");
        assert_eq!(restored_v3, OmniState::new(Network::Regtest));

        // Strip the 8-byte v2 trailing section (4B nft_ranges len=0 + 4B pegs len=0), 8-byte v4 section, and 32B checksum
        let mut v1_body = empty_v4[..empty_v4.len() - 48].to_vec();
        v1_body[7] = b'1';
        let v1_digest = mastercoin_wire::hash::sha256(&v1_body);
        v1_body.extend_from_slice(&v1_digest);
        let restored_v1 = OmniState::from_snapshot_bytes(&v1_body).expect("restore MSCSNAP1");
        assert_eq!(restored_v1, OmniState::new(Network::Regtest));

        // Corrupted overlapping NFT range in a validly-checksummed MSCSNAP2 snapshot must be rejected
        let mut bad_nft_state = idx.state.clone();
        bad_nft_state.nft_ranges.get_mut(&4).unwrap().push(NonFungibleRange {
            start: 5,
            end: 6,
            owner: alice.clone(),
            issuer_data: String::new(),
            holder_data: String::new(),
        });
        assert!(OmniState::from_snapshot_bytes(&bad_nft_state.to_snapshot_bytes()).is_err());

        // Verify new JSON-RPC endpoints: omni_getnonfungibletokens, omni_getnonfungibletokendata, omni_getpegstatus
        let shared = Arc::new(RwLock::new(idx));
        let (st1, resp1) = dispatch_jsonrpc(
            &format!("{{\"id\":1,\"method\":\"omni_getnonfungibletokens\",\"params\":[\"{}\",4]}}", alice),
            &shared,
            None,
        );
        assert_eq!(st1, 200, "{}", resp1);
        assert!(
            resp1.contains("\"holderdata\":\"alice-note\"")
                && resp1.contains("\"issuerdata\":\"verified-gen1\""),
            "{}",
            resp1
        );

        let (st_bad_nft, resp_bad_nft) = dispatch_jsonrpc(
            &format!("{{\"id\":4,\"method\":\"omni_getnonfungibletokens\",\"params\":[\"{}\",3]}}", alice),
            &shared,
            None,
        );
        assert_eq!(st_bad_nft, 500);
        assert!(resp_bad_nft.contains("-8"), "{}", resp_bad_nft);

        let (st2, resp2) = dispatch_jsonrpc(
            "{\"id\":2,\"method\":\"omni_getnonfungibletokendata\",\"params\":[4,4,4]}",
            &shared,
            None,
        );
        assert_eq!(st2, 200, "{}", resp2);
        assert!(resp2.contains("\"tokenstart\":4") && resp2.contains("\"holderdata\":\"alice-note\""), "{}", resp2);

        let (st3, resp3) = dispatch_jsonrpc(
            "{\"id\":3,\"method\":\"omni_getpegstatus\",\"params\":[6]}",
            &shared,
            None,
        );
        assert_eq!(st3, 200, "{}", resp3);
        assert!(
            resp3.contains("\"mode\":\"phase_b\"")
                && resp3.contains("\"bond_property\":3")
                && resp3.contains("\"attestation_count\":1"),
            "{}",
            resp3
        );
    }

    fn parity_ptx(
        txid: &str,
        sender: &str,
        reference: Option<&str>,
        payload: OmniPayload,
    ) -> ParsedOmniTx {
        let raw_payload = payload.encode();
        ParsedOmniTx {
            txid: txid.to_string(),
            sender: sender.to_string(),
            reference: reference.map(String::from),
            stm_outputs: BTreeMap::new(),
            raw_payload,
            payload,
        }
    }

    fn p2pkh_addr(hash: [u8; 20], network: Network) -> String {
        Address {
            network,
            kind: mastercoin_wire::AddressKind::P2pkh(hash),
        }
        .encode()
    }

    #[test]
    fn test_parity_frozen_balance_rpc_matches_omnicored() {
        use std::sync::{Arc, RwLock};
        let issuer = p2pkh_addr([0x11; 20], Network::Regtest);
        let bob_addr = p2pkh_addr([0x22; 20], Network::Regtest);
        let mut bob_bytes = vec![0x6fu8];
        bob_bytes.extend_from_slice(&[0x22; 20]);

        let mut idx = ReorgSafeIndexer::new(Network::Regtest, 8);
        idx.connect_block(
            1,
            "b1".into(),
            &[
                parity_ptx(
                    "t1",
                    &issuer,
                    None,
                    OmniPayload::IssuanceManaged {
                        ecosystem: 1,
                        property_type: 2,
                        previous_property_id: 0,
                        category: "Fin".into(),
                        subcategory: "USD".into(),
                        name: "FrzUSD".into(),
                        url: "".into(),
                        data: "".into(),
                    },
                ),
                parity_ptx(
                    "t2",
                    &issuer,
                    Some(&bob_addr),
                    OmniPayload::Grant {
                        property_id: 3,
                        amount: 10_000_000_000,
                        info: "".into(),
                    },
                ),
                parity_ptx("t3", &issuer, None, OmniPayload::EnableFreezing { property_id: 3 }),
                parity_ptx(
                    "t4",
                    &issuer,
                    None,
                    OmniPayload::FreezeTokens {
                        property_id: 3,
                        amount: 10_000_000_000,
                        address_bytes: bob_bytes,
                    },
                ),
            ],
        );

        let shared = Arc::new(RwLock::new(idx));
        let (st1, r1) = dispatch_jsonrpc(
            &format!("{{\"id\":1,\"method\":\"omni_getbalance\",\"params\":[\"{}\",3]}}", bob_addr),
            &shared,
            None,
        );
        assert_eq!(st1, 200, "{}", r1);
        assert!(
            r1.contains("\"balance\":\"100.00000000\"")
                && r1.contains("\"reserved\":\"0.00000000\"")
                && r1.contains("\"frozen\":\"100.00000000\""),
            "{}",
            r1
        );

        let (st2, r2) = dispatch_jsonrpc(
            &format!("{{\"id\":2,\"method\":\"omni_getallbalancesforaddress\",\"params\":[\"{}\"]}}", bob_addr),
            &shared,
            None,
        );
        assert_eq!(st2, 200, "{}", r2);
        assert!(
            r2.contains("\"balance\":\"100.00000000\"") && r2.contains("\"frozen\":\"100.00000000\""),
            "{}",
            r2
        );

        let (st3, r3) = dispatch_jsonrpc(
            "{\"id\":3,\"method\":\"omni_getallbalancesforid\",\"params\":[3]}",
            &shared,
            None,
        );
        assert_eq!(st3, 200, "{}", r3);
        assert!(
            r3.contains("\"balance\":\"100.00000000\"") && r3.contains("\"frozen\":\"100.00000000\""),
            "{}",
            r3
        );
    }

    #[test]
    fn test_parity_crowdsale_participation_early_bird_issuer_pct_cap_and_expiry() {
        // Exact sp.cpp calculateFundraiser math: 2 weeks early, 5% early bonus/week -> +10% bonus
        // 5.00000000 desired * 10.00000000/unit * 1.10 = 55.00000000 user tokens, 10% issuer = 5.50000000
        let deadline = 1_800_000_000u64;
        let two_weeks_early = deadline - 2 * 604_800;
        let (user_toks, issuer_toks, closed) = calculate_fundraiser(
            false,
            500_000_000,
            5,
            deadline,
            two_weeks_early,
            1_000_000_000,
            10,
            0,
        );
        assert_eq!(user_toks, 5_500_000_000);
        assert_eq!(issuer_toks, 550_000_000);
        assert!(!closed);

        // Indivisible desired currency inflates by 10^8: 2 indivisible units * 10.00000000 = 20.00000000
        let (u_ind, i_ind, c_ind) = calculate_fundraiser(true, 2, 0, deadline, deadline, 1_000_000_000, 0, 0);
        assert_eq!(u_ind, 2_000_000_000);
        assert_eq!(i_ind, 0);
        assert!(!c_ind);

        // Hitting MAX_INT_8_BYTES caps supply and sets close_crowdsale = true;
        // total_tokens >= MAX_INT_8_BYTES (M1) must not panic!
        let max_i64 = i64::MAX as u64;
        let (u_cap, i_cap, c_cap) =
            calculate_fundraiser(false, 1_000_000_000, 0, deadline, deadline, 1_000_000_000, 10, max_i64 - 1_000);
        assert!(c_cap);
        assert_eq!(u_cap + i_cap, 1_000);
        assert_eq!(
            calculate_fundraiser(false, 1_000_000_000, 0, deadline, deadline, 1_000_000_000, 10, max_i64 + 42),
            (0, 0, true)
        );

        // End-to-end SimpleSend investment + deadline boundary (H1: active at == deadline, expires at deadline + 1)
        // + GetMissedIssuerBonus (H2) + IssuanceVariable deadline/issuer_percentage rules (H4)
        let issuer = p2pkh_addr([0x31; 20], Network::Regtest);
        let buyer = p2pkh_addr([0x32; 20], Network::Regtest);
        let mut idx = ReorgSafeIndexer::new(Network::Regtest, 8);
        let r1 = idx.connect_block_with_time(
            1,
            "b1".into(),
            two_weeks_early,
            &[
                parity_ptx(
                    "c1",
                    &buyer,
                    None,
                    OmniPayload::IssuanceFixed {
                        ecosystem: 1,
                        property_type: 2,
                        previous_property_id: 0,
                        category: "Fin".into(),
                        subcategory: "Base".into(),
                        name: "BaseUSD".into(),
                        url: "".into(),
                        data: "".into(),
                        amount: 10_000_000_000,
                    },
                ),
                // H4: past deadline rejected; > i64::MAX deadline rejected
                parity_ptx(
                    "c_past",
                    &issuer,
                    None,
                    OmniPayload::IssuanceVariable {
                        ecosystem: 1,
                        property_type: 2,
                        previous_property_id: 0,
                        category: "Fin".into(),
                        subcategory: "CS".into(),
                        name: "PastCS".into(),
                        url: "".into(),
                        data: "".into(),
                        property_id_desired: 3,
                        amount_per_unit: 1_000_000_000,
                        deadline: two_weeks_early - 1,
                        early_bonus: 0,
                        issuer_percentage: 10,
                    },
                ),
                parity_ptx(
                    "c_huge_dl",
                    &issuer,
                    None,
                    OmniPayload::IssuanceVariable {
                        ecosystem: 1,
                        property_type: 2,
                        previous_property_id: 0,
                        category: "Fin".into(),
                        subcategory: "CS".into(),
                        name: "HugeDL".into(),
                        url: "".into(),
                        data: "".into(),
                        property_id_desired: 3,
                        amount_per_unit: 1_000_000_000,
                        deadline: (i64::MAX as u64) + 1,
                        early_bonus: 0,
                        issuer_percentage: 10,
                    },
                ),
                // Valid crowdsale #4 (early_bonus=5, issuer_percentage=10)
                parity_ptx(
                    "c2",
                    &issuer,
                    None,
                    OmniPayload::IssuanceVariable {
                        ecosystem: 1,
                        property_type: 2,
                        previous_property_id: 0,
                        category: "Fin".into(),
                        subcategory: "CS".into(),
                        name: "CrowdTKN".into(),
                        url: "".into(),
                        data: "".into(),
                        property_id_desired: 3,
                        amount_per_unit: 1_000_000_000,
                        deadline,
                        early_bonus: 5,
                        issuer_percentage: 10,
                    },
                ),
                parity_ptx(
                    "c3",
                    &buyer,
                    Some(&issuer),
                    OmniPayload::SimpleSend {
                        property_id: 3,
                        amount: 500_000_000,
                    },
                ),
            ],
        );
        assert!(r1[0].valid && !r1[1].valid && !r1[2].valid && r1[3].valid && r1[4].valid);
        assert_eq!(idx.state.balance_of(&buyer, 4), 5_500_000_000);
        assert_eq!(idx.state.balance_of(&issuer, 4), 550_000_000);
        assert_eq!(idx.state.properties[&4].total_tokens, 6_050_000_000);

        // H1: At block_time == deadline, crowdsale is STILL ACTIVE (strict `>` in sp.cpp:430)!
        // Two truncating purchases (amount=3 willets at 1:1 with issuer_percentage=15 -> 0 issuer bonus each,
        // cumulative 6 * 15 / 100 = 0; let's use amount=5 -> 50 user tokens -> 5 issuer tokens, or 3 -> 30 -> 3;
        // use amount=1 willet at 10/unit -> 10 user tokens; with issuer_percentage=10: 10*10/100=1).
        // Let's send 1 willet at deadline (0 early bonus): 1 * 10 = 10 user tokens, 1 issuer token.
        idx.connect_block_with_time(
            2,
            "b2".into(),
            deadline,
            &[parity_ptx(
                "c4_at_deadline",
                &buyer,
                Some(&issuer),
                OmniPayload::SimpleSend {
                    property_id: 3,
                    amount: 1,
                },
            )],
        );
        assert!(idx.state.crowdsales[&4].active, "crowdsale must remain active at block_time == deadline");
        assert_eq!(idx.state.balance_of(&buyer, 4), 5_500_000_010);

        // H1 + H2: Block at deadline + 1 expires crowdsale cleanly; subsequent SimpleSend mints nothing!
        // Also test explicit GetMissedIssuerBonus with issuer_percentage = 150 (>100 allowed per H4!)
        let issuer2 = p2pkh_addr([0x33; 20], Network::Regtest);
        idx.connect_block_with_time(
            3,
            "b3".into(),
            deadline + 1,
            &[
                parity_ptx(
                    "c5_after_deadline",
                    &buyer,
                    Some(&issuer),
                    OmniPayload::SimpleSend {
                        property_id: 3,
                        amount: 500_000_000,
                    },
                ),
                // H4: issuer_percentage = 150 (valid uint8_t in tx.cpp) + 2 truncating purchases
                parity_ptx(
                    "c6_150pct",
                    &issuer2,
                    None,
                    OmniPayload::IssuanceVariable {
                        ecosystem: 1,
                        property_type: 2,
                        previous_property_id: 0,
                        category: "Fin".into(),
                        subcategory: "CS".into(),
                        name: "Bonus150".into(),
                        url: "".into(),
                        data: "".into(),
                        property_id_desired: 3,
                        amount_per_unit: 100_000_000, // 1:1
                        deadline: deadline + 100,
                        early_bonus: 0,
                        issuer_percentage: 150,
                    },
                ),
                // 3 willets -> user=3, issuer=floor(3*150/100)=4 (0.5 missed)
                parity_ptx(
                    "c7_buy1",
                    &buyer,
                    Some(&issuer2),
                    OmniPayload::SimpleSend { property_id: 3, amount: 3 },
                ),
                // 3 willets -> user=3, issuer=floor(3*150/100)=4 (0.5 missed; total missed = 1!)
                parity_ptx(
                    "c8_buy2",
                    &buyer,
                    Some(&issuer2),
                    OmniPayload::SimpleSend { property_id: 3, amount: 3 },
                ),
                parity_ptx(
                    "c9_close",
                    &issuer2,
                    None,
                    OmniPayload::CloseCrowdsale { property_id: 5 },
                ),
            ],
        );
        assert!(!idx.state.crowdsales[&4].active);
        assert_eq!(idx.state.balance_of(&buyer, 4), 5_500_000_010);
        // Bonus150 (#5): buyer=6, issuer=4+4 + 1 (missed bonus) = 9, total=15!
        assert_eq!(idx.state.balance_of(&buyer, 5), 6);
        assert_eq!(idx.state.balance_of(&issuer2, 5), 9);
        assert_eq!(idx.state.properties[&5].total_tokens, 15);

        // H3: Pre-GRANTEFFECTS Grant (mainnet height < 394,500) triggers crowdsale; >= 394,500 does not!
        let m_iss = p2pkh_addr([0x35; 20], Network::Mainnet);
        let m_crowd = p2pkh_addr([0x36; 20], Network::Mainnet);
        let mut midx = ReorgSafeIndexer::new(Network::Mainnet, 8);
        midx.connect_block_with_time(
            394_499,
            "gm1".into(),
            deadline,
            &[
                parity_ptx(
                    "gm_m",
                    &m_iss,
                    None,
                    OmniPayload::IssuanceManaged {
                        ecosystem: 1,
                        property_type: 2,
                        previous_property_id: 0,
                        category: "F".into(),
                        subcategory: "U".into(),
                        name: "MUSD".into(),
                        url: "".into(),
                        data: "".into(),
                    },
                ),
                parity_ptx(
                    "gm_cs",
                    &m_crowd,
                    None,
                    OmniPayload::IssuanceVariable {
                        ecosystem: 1,
                        property_type: 2,
                        previous_property_id: 0,
                        category: "F".into(),
                        subcategory: "C".into(),
                        name: "MCS".into(),
                        url: "".into(),
                        data: "".into(),
                        property_id_desired: 3,
                        amount_per_unit: 100_000_000,
                        deadline: deadline + 1000,
                        early_bonus: 0,
                        issuer_percentage: 0,
                    },
                ),
                parity_ptx(
                    "gm_grant_pre",
                    &m_iss,
                    Some(&m_crowd),
                    OmniPayload::Grant { property_id: 3, amount: 100_000_000, info: "".into() },
                ),
            ],
        );
        assert_eq!(midx.state.balance_of(&m_iss, 4), 100_000_000);
        midx.connect_block_with_time(
            394_500,
            "gm2".into(),
            deadline + 10,
            &[parity_ptx(
                "gm_grant_post",
                &m_iss,
                Some(&m_crowd),
                OmniPayload::Grant { property_id: 3, amount: 100_000_000, info: "".into() },
            )],
        );
        // At 394,500 FEATURE_GRANTEFFECTS is active -> Grant no longer mints crowdsale tokens!
        assert_eq!(midx.state.balance_of(&m_iss, 4), 100_000_000);
    }

    #[test]
    fn test_parity_mainnet_metadex_tradeallpairs_height_gate() {
        let alice = p2pkh_addr([0x41; 20], Network::Mainnet);
        let mut idx = ReorgSafeIndexer::new(Network::Mainnet, 8);
        idx.connect_block(
            438_498,
            "m1".into(),
            &[
                parity_ptx(
                    "m_p3",
                    &alice,
                    None,
                    OmniPayload::IssuanceFixed {
                        ecosystem: 1,
                        property_type: 2,
                        previous_property_id: 0,
                        category: "A".into(),
                        subcategory: "B".into(),
                        name: "P3".into(),
                        url: "".into(),
                        data: "".into(),
                        amount: 1_000_000_000,
                    },
                ),
                parity_ptx(
                    "m_p4",
                    &alice,
                    None,
                    OmniPayload::IssuanceFixed {
                        ecosystem: 1,
                        property_type: 2,
                        previous_property_id: 0,
                        category: "A".into(),
                        subcategory: "B".into(),
                        name: "P4".into(),
                        url: "".into(),
                        data: "".into(),
                        amount: 1_000_000_000,
                    },
                ),
            ],
        );
        // Before block 438,500: non-OMNI pair #3 vs #4 rejected, OMNI pair #3 vs #1 accepted
        let r_pre = idx.connect_block(
            438_499,
            "m2".into(),
            &[
                parity_ptx(
                    "m_bad",
                    &alice,
                    None,
                    OmniPayload::MetaDexTrade {
                        property_for_sale: 3,
                        amount_for_sale: 100_000_000,
                        property_desired: 4,
                        amount_desired: 100_000_000,
                    },
                ),
                parity_ptx(
                    "m_ok_omni",
                    &alice,
                    None,
                    OmniPayload::MetaDexTrade {
                        property_for_sale: 3,
                        amount_for_sale: 100_000_000,
                        property_desired: 1,
                        amount_desired: 100_000_000,
                    },
                ),
            ],
        );
        assert!(!r_pre[0].valid, "non-OMNI pair must be rejected before 438500");
        assert!(r_pre[1].valid, "OMNI pair must be accepted before 438500");

        // At block 438,500: TRADEALLPAIRS active -> #3 vs #4 accepted!
        let r_at = idx.connect_block(
            438_500,
            "m3".into(),
            &[parity_ptx(
                "m_ok_all",
                &alice,
                None,
                OmniPayload::MetaDexTrade {
                    property_for_sale: 3,
                    amount_for_sale: 100_000_000,
                    property_desired: 4,
                    amount_desired: 100_000_000,
                },
            )],
        );
        assert!(r_at[0].valid, "non-OMNI pair must be accepted at 438500");
    }
}
