//! Zero-dependency wallet-level Mastercoin escrow library implementing
//! `doc/mastercoin/COMMERCE-PRIMITIVES.md` §1.1–§1.8 (zero consensus changes).
//!
//! > *"Routine escrow mechanisms could easily be implemented to protect buyers."*
//! > — Satoshi Nakamoto, *Bitcoin: A Peer-to-Peer Electronic Cash System* (§1, Introduction)
//!
//! - Canonical BIP-67 2-of-3 (`Standard2Of3`) and 3-of-5 (`Panel3Of5`) P2SH multisig
//! - Ordinary Class C `SimpleSend` funding + pre-signed `nLockTime` buyer refund (§1.6.1)
//! - Happy-path release (agent never signs), dispute release/refund, and chained Type 0
//!   `SimpleSend` splits/fees (100% mainnet-valid on v0.12.0.1 today, zero Type 7 dependency)
//! - Portable signed `AgentCard` (JSON + compact Type 200 `AnyData`) and counterparty-signed
//!   `TradeReceipt` (§1.7 / issue #70)

pub mod dispute;
pub mod dlc;
pub mod flow;
pub mod funding_policy;
pub mod multisig;
pub mod privacy;
pub mod receipt_merkle;
pub mod reputation;
pub mod wot;
pub mod wot_mirror;
pub mod wot_pq;
pub mod wot_store;

pub use dispute::{
    compute_dispute_payout_split, DisputeError, DisputeFreezeEvent, DisputeOutcome,
    DisputePayoutSplit, DisputeResolution, HeldEscrowCoordinator, HeldEscrowState,
    SignedDisputeReceipt, DISPUTE_RECEIPT_DOMAIN, MAX_DISPUTE_EVIDENCE_HASHES,
};
pub use dlc::{
    build_single_party_refund_tx, build_split_payout_cets, build_winner_take_all_cet,
    decode_adaptor_sig, encode_adaptor_sig, extract_equivocated_oracle_key,
    finalize_dlc_input_regular, finalize_dlc_input_with_oracle_scalar, sign_dlc_input_adaptor,
    sign_dlc_input_regular, verify_dlc_input_adaptor, DlcFundingOutpoint, DlcFundingScript,
    OracleAnnouncement, OracleAttestation, OracleQuorum, ADAPTOR_SIG_BYTES, DLC_OUTCOME_TAG,
    MAX_DLC_JSON_BYTES, MAX_DLC_LABEL_BYTES, MAX_DLC_OUTCOMES, MIN_DLC_OUTCOMES,
};
pub use flow::{
    build_funding_tx, build_refund_tx, build_release_agent_fee_tx, build_release_tx,
    build_settlement_leg, finalize_escrow_spend, next_continuation_outpoint, plan_split_legs,
    sign_escrow_input, txid_of, EscrowFundingResult, EscrowSpendDraft, EscrowTerms, SettlementLeg,
    LOCKTIME_ENABLED_SEQUENCE,
};
pub use funding_policy::{
    classify_address, classify_script_pubkey, ensure_long_lived_funding_address_allowed,
    ensure_long_lived_funding_script_allowed, is_hash_locked, FundingScriptClass,
    ALLOW_TAPROOT_FUNDING_OVERRIDE_FLAG,
};
pub use multisig::{
    assemble_p2sh_multisig_script_sig, build_multisig_redeem_script,
    estimate_p2sh_multisig_input_bytes, legacy_p2sh_sighash, sign_p2sh_multisig_input,
    verify_p2sh_multisig_script_sig, EscrowScript, EscrowTopology, PartialSig,
};
pub use privacy::{
    decrypt_commerce_memo, derive_ephemeral_escrow_pubkey, derive_ephemeral_escrow_seckey,
    derive_trade_tweak, encrypt_commerce_memo, private_receipt_commitment, random_envelope_nonce,
    random_trade_nonce, EscrowRole, PrivateCommerceEnvelope, PrivateEscrowSession,
    MAX_COMMERCE_MEMO_BYTES,
};
pub use receipt_merkle::{
    compute_journal_chain_hash, export_selective_receipt_proof, leaf_hash, leaf_hash_bytes,
    node_hash, receipt_merkle_split, sign_and_export_selective_receipt_proof,
    verify_inclusion_path, verify_offline_receipt_proof, witness_pubkey_fingerprint,
    DisclosedJournalEntry, JournalEntry, JournalPostingInput, MerkleHashInput,
    OrderedTrustManifest, ReceiptMerkleTree, ReceiptProofError, SelectiveReceiptProof,
    SettlementJournal, SignedSettlementReceipt, SignedWitnessCheckpoint, TrustManifest,
    WitnessCheckpointScheme, WitnessKeyGeneration, GENESIS_CHAIN_HASH, LEAF_CHAIN_HASH_LABEL,
    MAX_WITNESS_KEY_ID_BYTES, MAX_WITNESS_PREFIX_ENTRIES,
};
pub use reputation::{AgentCard, ReceiptOutcome, TradeReceipt};
pub use wot::{
    blind_review_token_digest, AnonymousReview, AttestationKind, BlindReviewToken,
    BlindedTradeProof, IdentityCard, TrustEvaluation, TrustVerdict, WotAttestation, WotGraph,
    WotRole,
};
pub use wot_mirror::{
    broadcast_artifact_to_mirrors, load_or_new_mirror_cursors, save_mirror_cursors,
    sync_mirrors_into_graph, MirrorCursorBook, MirrorFeedPage, MirrorSyncReport,
    MultiMirrorSubmitReport, MultiMirrorSyncReport, PerMirrorSubmitResult, PerMirrorSyncResult,
    SubmitOutcome, WotMirrorClient, WotMirrorServer, MAX_CURSOR_FILE_BYTES,
    MAX_MIRROR_FEED_FILE_BYTES, MAX_MIRROR_FEED_ITEMS, MAX_MIRROR_ITEMS_PER_SIGNER,
    MAX_MIRROR_REVOCATIONS_PER_SIGNER, MAX_TRACKED_MIRRORS,
};
pub use wot_pq::{
    parse_pq_wot_artifact_json, verify_pubkey_controls_bond_address, BondCapacityLedger,
    BondDelegationProof, BondRevocationProof, PostAlgebraicMode, PqIdentityBinding, PqWotArtifact,
    PqWotAttestation, PqWotOverlay, FULL_BOND_SHARE_BPS, MAX_BOND_DELEGATIONS,
    MAX_DELEGATIONS_PER_BOND_ADDR, MAX_PQ_ARTIFACT_JSON_BYTES, MAX_PQ_ATTESTATIONS,
    MAX_PQ_IDENTITY_BINDINGS, MAX_PQ_SIG_HEX_LEN,
};
pub use wot_store::{
    export_passport_bundle_json, ingest_bundle_or_artifact_json, load_or_new_wot_graph,
    load_wot_graph, parse_verified_artifact_json, save_wot_graph, serialize_wot_graph,
    IngestReport, WotArtifact, MAX_BUNDLE_ARTIFACTS, MAX_BUNDLE_BYTES, MAX_STORE_FILE_BYTES,
};

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_tx::builder::{SpendingKind, UtxoInput};
    use mastercoin_tx::crypto::SecretKey;
    use mastercoin_wire::address::{Address, Network};
    use mastercoin_wire::payload::OmniPayload;
    use mastercoin_wire::script::parse_omni_class_c_script;
    use mastercoin_wire::tx::OutPoint;

    fn key(seed: u8) -> SecretKey {
        let mut bytes = [0u8; 32];
        bytes[31] = seed;
        SecretKey::from_bytes(bytes, Network::Regtest).expect("valid key")
    }

    fn p2pkh_addr(sk: &SecretKey, net: Network) -> Address {
        Address::p2pkh_from_pubkey(&sk.compressed_pubkey(), net)
    }

    fn sample_terms_2of3() -> (EscrowTerms, SecretKey, SecretKey, SecretKey) {
        let buyer_sk = key(11);
        let seller_sk = key(22);
        let agent_sk = key(33);
        let net = Network::Regtest;

        let terms = EscrowTerms {
            network: net,
            property_id: 1, // OMNI
            amount: 100_000_000,
            topology: EscrowTopology::Standard2Of3 {
                buyer: buyer_sk.compressed_pubkey(),
                seller: seller_sk.compressed_pubkey(),
                agent: agent_sk.compressed_pubkey(),
            },
            buyer_address: p2pkh_addr(&buyer_sk, net),
            seller_address: p2pkh_addr(&seller_sk, net),
            agent_fee_amount: 0,
            agent_fee_address: None,
            refund_locktime: 500_000,
        };
        (terms, buyer_sk, seller_sk, agent_sk)
    }

    #[test]
    fn happy_path_2of3_buyer_and_seller_agent_never_signs() {
        let (terms, buyer_sk, seller_sk, agent_sk) = sample_terms_2of3();

        // 1. Fund escrow
        let buyer_utxo = UtxoInput {
            outpoint: OutPoint {
                txid: [0xaa; 32],
                vout: 0,
            },
            value_sats: 50_000,
            kind: SpendingKind::P2pkh,
            secret_key: Some(buyer_sk.clone()),
        };
        let funded = build_funding_tx(
            &terms,
            vec![buyer_utxo],
            vec![],
            terms.buyer_address.clone(),
            5,
            Some(20_000),
        )
        .expect("funding tx");
        assert!(funded.built.signed);
        assert_eq!(funded.escrow_script.redeem_script.len(), 105);
        // With buyer BTC change present, vout[0]=OP_RETURN, vout[1]=change, vout[2]=escrow P2SH
        assert_eq!(funded.escrow_outpoint.vout, 2);
        assert_eq!(
            funded.built.tx.outputs[funded.escrow_outpoint.vout as usize].script_pubkey,
            funded.escrow_script.script_pubkey
        );

        // 2. Happy-path release: buyer + seller co-sign, agent never touches it
        let draft = build_release_tx(
            &terms,
            funded.escrow_outpoint,
            funded.escrow_output_value_sats,
            None,
            &terms.seller_address,
            5,
        )
        .expect("release draft");

        let sig_buyer = sign_escrow_input(&draft, &buyer_sk).expect("buyer sig");
        let sig_seller = sign_escrow_input(&draft, &seller_sk).expect("seller sig");
        let finalized =
            finalize_escrow_spend(&draft, &[sig_seller, sig_buyer], None).expect("finalize");

        // Verify OP_CHECKMULTISIG independently
        let signers =
            verify_p2sh_multisig_script_sig(&finalized, 0, &funded.escrow_script.script_pubkey)
                .expect("valid 2-of-3 scriptSig");
        assert_eq!(signers.len(), 2);
        assert!(!signers.contains(&agent_sk.compressed_pubkey()));

        // Verify Omni Class C SimpleSend payload
        let raw_payload =
            parse_omni_class_c_script(&finalized.outputs[0].script_pubkey).expect("class C");
        assert_eq!(
            OmniPayload::decode(&raw_payload).expect("decode"),
            OmniPayload::SimpleSend {
                property_id: 1,
                amount: 100_000_000,
            }
        );
    }

    #[test]
    fn release_with_agent_fee_uses_chained_type0_and_fee_utxo() {
        let (mut terms, buyer_sk, seller_sk, agent_sk) = sample_terms_2of3();
        terms.agent_fee_amount = 1_000_000; // 1%
        terms.agent_fee_address = Some(p2pkh_addr(&agent_sk, Network::Regtest));

        let escrow_script = terms.validate_and_script().unwrap();
        let fee_sk = key(99);
        let fee_addr = p2pkh_addr(&fee_sk, Network::Regtest);
        let fee_utxo = UtxoInput {
            outpoint: OutPoint {
                txid: [0xbb; 32],
                vout: 2,
            },
            value_sats: 15_000,
            kind: SpendingKind::P2shP2wpkh,
            secret_key: Some(fee_sk.clone()),
        };

        // Leg 1: Escrow holds only Omni dust (1620 sat), fee_utxo funds both legs
        let leg1 = build_release_tx(
            &terms,
            OutPoint {
                txid: [0xcc; 32],
                vout: 1,
            },
            1_620,
            Some(fee_utxo),
            &fee_addr,
            5,
        )
        .expect("release leg 1 draft");
        assert_eq!(leg1.continuation_vout, Some(1));

        let s1 = sign_escrow_input(&leg1, &buyer_sk).unwrap();
        let s2 = sign_escrow_input(&leg1, &seller_sk).unwrap();
        let tx1 = finalize_escrow_spend(&leg1, &[s1, s2], Some(&fee_sk)).unwrap();

        verify_p2sh_multisig_script_sig(&tx1, 0, &escrow_script.script_pubkey).unwrap();
        assert_eq!(tx1.inputs.len(), 2);
        assert!(!tx1.inputs[1].witness.is_empty());
        // vout[1] = escrow continuation, vout[2] (highest) = seller reference output
        assert_eq!(tx1.outputs[1].script_pubkey, escrow_script.script_pubkey);
        assert_eq!(
            tx1.outputs.last().unwrap().script_pubkey,
            terms.seller_address.script_pubkey()
        );
        let raw1 = parse_omni_class_c_script(&tx1.outputs[0].script_pubkey).unwrap();
        assert_eq!(
            OmniPayload::decode(&raw1).unwrap(),
            OmniPayload::SimpleSend {
                property_id: 1,
                amount: 99_000_000,
            }
        );

        // Leg 2: spends leg 1's continuation UTXO to pay agent fee and sweep BTC change to fee_addr
        let (cont_op, cont_sats) = next_continuation_outpoint(&tx1, &leg1).unwrap();
        let leg2 = build_release_agent_fee_tx(&terms, cont_op, cont_sats, None, &fee_addr, 5)
            .expect("release leg 2 draft");
        assert_eq!(leg2.continuation_vout, None);

        let a1 = sign_escrow_input(&leg2, &buyer_sk).unwrap();
        let a2 = sign_escrow_input(&leg2, &seller_sk).unwrap();
        let tx2 = finalize_escrow_spend(&leg2, &[a1, a2], None).unwrap();

        verify_p2sh_multisig_script_sig(&tx2, 0, &escrow_script.script_pubkey).unwrap();
        // Recipient (agent) MUST be last vout even when fee_addr receives BTC change at vout[1]
        assert_eq!(tx2.outputs[1].script_pubkey, fee_addr.script_pubkey());
        assert_eq!(
            tx2.outputs.last().unwrap().script_pubkey,
            terms.agent_fee_address.as_ref().unwrap().script_pubkey()
        );
        let raw2 = parse_omni_class_c_script(&tx2.outputs[0].script_pubkey).unwrap();
        assert_eq!(
            OmniPayload::decode(&raw2).unwrap(),
            OmniPayload::SimpleSend {
                property_id: 1,
                amount: 1_000_000,
            }
        );
    }

    #[test]
    fn presigned_nlocktime_refund_enforces_locktime_and_sequence() {
        let (terms, buyer_sk, seller_sk, _agent_sk) = sample_terms_2of3();
        let escrow_script = terms.validate_and_script().unwrap();

        let draft = build_refund_tx(
            &terms,
            OutPoint {
                txid: [0xdd; 32],
                vout: 1,
            },
            20_000,
            None,
            &terms.buyer_address,
            5,
            None,
        )
        .expect("refund draft");

        assert_eq!(draft.tx.lock_time, 500_000);
        assert_eq!(draft.tx.inputs[0].sequence, LOCKTIME_ENABLED_SEQUENCE);

        let s1 = sign_escrow_input(&draft, &buyer_sk).unwrap();
        let s2 = sign_escrow_input(&draft, &seller_sk).unwrap();
        let finalized = finalize_escrow_spend(&draft, &[s1, s2], None).unwrap();

        verify_p2sh_multisig_script_sig(&finalized, 0, &escrow_script.script_pubkey).unwrap();
        assert_eq!(
            finalized.outputs.last().unwrap().script_pubkey,
            terms.buyer_address.script_pubkey()
        );
    }

    #[test]
    fn dispute_split_and_agent_resolution() {
        let (mut terms, buyer_sk, _seller_sk, agent_sk) = sample_terms_2of3();
        terms.agent_fee_address = Some(p2pkh_addr(&agent_sk, Network::Regtest));
        let escrow_script = terms.validate_and_script().unwrap();

        let legs = plan_split_legs(&terms, 60_000_000, 39_000_000, 1_000_000)
            .expect("valid 3-leg split plan");
        assert_eq!(legs.len(), 3);

        let mut cur_op = OutPoint {
            txid: [0xee; 32],
            vout: 1,
        };
        let mut cur_sats = 25_000u64;
        let expected_amounts = [60_000_000u64, 39_000_000, 1_000_000];
        let expected_spks = [
            terms.buyer_address.script_pubkey(),
            terms.seller_address.script_pubkey(),
            terms.agent_fee_address.as_ref().unwrap().script_pubkey(),
        ];

        for (idx, leg) in legs.iter().enumerate() {
            let is_final = idx + 1 == legs.len();
            let draft = build_settlement_leg(
                &terms,
                leg,
                is_final,
                cur_op.clone(),
                cur_sats,
                None,
                &terms.buyer_address,
                5,
            )
            .expect("split leg draft");

            // Agent + buyer co-sign each leg of the ruling
            let s_agent = sign_escrow_input(&draft, &agent_sk).unwrap();
            let s_buyer = sign_escrow_input(&draft, &buyer_sk).unwrap();
            let tx = finalize_escrow_spend(&draft, &[s_agent, s_buyer], None).unwrap();

            let signers =
                verify_p2sh_multisig_script_sig(&tx, 0, &escrow_script.script_pubkey).unwrap();
            assert!(signers.contains(&agent_sk.compressed_pubkey()));
            assert!(signers.contains(&buyer_sk.compressed_pubkey()));
            assert_eq!(tx.outputs.last().unwrap().script_pubkey, expected_spks[idx]);

            let raw = parse_omni_class_c_script(&tx.outputs[0].script_pubkey).unwrap();
            assert_eq!(
                OmniPayload::decode(&raw).unwrap(),
                OmniPayload::SimpleSend {
                    property_id: 1,
                    amount: expected_amounts[idx],
                }
            );

            if !is_final {
                let (next_op, next_sats) = next_continuation_outpoint(&tx, &draft).unwrap();
                cur_op = next_op;
                cur_sats = next_sats;
            } else {
                assert_eq!(draft.continuation_vout, None);
            }
        }
    }

    #[test]
    fn panel_3of5_requires_three_signers_and_rejects_two() {
        let buyer_sk = key(1);
        let seller_sk = key(2);
        let a1 = key(3);
        let a2 = key(4);
        let a3 = key(5);
        let net = Network::Mainnet;

        let terms = EscrowTerms {
            network: net,
            property_id: 31,
            amount: 500_000_000,
            topology: EscrowTopology::Panel3Of5 {
                buyer: buyer_sk.compressed_pubkey(),
                seller: seller_sk.compressed_pubkey(),
                agents: [
                    a1.compressed_pubkey(),
                    a2.compressed_pubkey(),
                    a3.compressed_pubkey(),
                ],
            },
            buyer_address: p2pkh_addr(&buyer_sk, net),
            seller_address: p2pkh_addr(&seller_sk, net),
            agent_fee_amount: 0,
            agent_fee_address: None,
            refund_locktime: 900_000,
        };
        let escrow_script = terms.validate_and_script().unwrap();
        assert_eq!(escrow_script.redeem_script.len(), 173);
        assert!(escrow_script.address.to_base58().starts_with('3'));

        let draft = build_release_tx(
            &terms,
            OutPoint {
                txid: [0x11; 32],
                vout: 1,
            },
            30_000,
            None,
            &terms.seller_address,
            5,
        )
        .unwrap();

        // 2 sigs must fail
        let s_seller = sign_escrow_input(&draft, &seller_sk).unwrap();
        let s_a1 = sign_escrow_input(&draft, &a1).unwrap();
        assert!(finalize_escrow_spend(&draft, &[s_seller.clone(), s_a1.clone()], None).is_err());

        // 3 sigs (seller + 2 agents) succeeds
        let s_a3 = sign_escrow_input(&draft, &a3).unwrap();
        let finalized = finalize_escrow_spend(&draft, &[s_a3, s_seller, s_a1], None).unwrap();
        let signers =
            verify_p2sh_multisig_script_sig(&finalized, 0, &escrow_script.script_pubkey).unwrap();
        assert_eq!(signers.len(), 3);
    }

    #[test]
    fn negative_security_checks() {
        let (terms, buyer_sk, seller_sk, _agent_sk) = sample_terms_2of3();
        let escrow_script = terms.validate_and_script().unwrap();

        // Duplicate pubkey rejected
        let dup = EscrowTopology::Standard2Of3 {
            buyer: buyer_sk.compressed_pubkey(),
            seller: buyer_sk.compressed_pubkey(),
            agent: seller_sk.compressed_pubkey(),
        };
        assert!(dup.to_escrow_script(Network::Regtest).is_err());

        let draft = build_release_tx(
            &terms,
            OutPoint {
                txid: [0x22; 32],
                vout: 1,
            },
            20_000,
            None,
            &terms.seller_address,
            5,
        )
        .unwrap();

        // Non-member key rejected
        let outsider = key(77);
        assert!(sign_escrow_input(&draft, &outsider).is_err());

        // Duplicate signer rejected
        let s_buyer = sign_escrow_input(&draft, &buyer_sk).unwrap();
        assert!(finalize_escrow_spend(&draft, &[s_buyer.clone(), s_buyer.clone()], None).is_err());

        // Tampered transaction fails verify_p2sh_multisig_script_sig
        let s_seller = sign_escrow_input(&draft, &seller_sk).unwrap();
        let mut finalized = finalize_escrow_spend(&draft, &[s_buyer, s_seller], None).unwrap();
        finalized.outputs[1].value += 1;
        assert!(verify_p2sh_multisig_script_sig(
            &finalized,
            0,
            &escrow_script.script_pubkey
        )
        .is_err());
    }

    #[test]
    fn agent_card_and_trade_receipt_roundtrip_and_verify() {
        let buyer_sk = key(10);
        let seller_sk = key(20);
        let agent_sk = key(30);

        let card = AgentCard::create_signed(
            &agent_sk,
            50, // 0.50%
            Some(p2pkh_addr(&agent_sk, Network::Mainnet).to_base58()),
            "https://escrow.example/v1".to_string(),
        )
        .expect("signed card");
        assert!(card.verify().unwrap());
        assert!(card.to_json().contains("\"bond_is_reputational_only\":true"));

        // AnyData Type 200 compact roundtrip
        let anydata = card.to_anydata_payload().expect("anydata");
        let encoded = anydata.encode();
        let decoded_payload = OmniPayload::decode(&encoded).unwrap();
        let decoded_card = AgentCard::from_anydata_payload(&decoded_payload).unwrap();
        assert_eq!(decoded_card.pubkey, card.pubkey);
        assert_eq!(decoded_card.fee_bps, 50);
        assert_eq!(decoded_card.terms_uri, "https://escrow.example/v1");

        // Tampered card fails verification
        let mut tampered = card.clone();
        tampered.fee_bps = 500;
        assert!(!tampered.verify().unwrap());

        // Happy-path TradeReceipt: buyer + seller sign, agent never needed
        let mut receipt = TradeReceipt::new(
            [0xaa; 32],
            [0xbb; 32],
            1,
            100_000_000,
            buyer_sk.compressed_pubkey(),
            seller_sk.compressed_pubkey(),
            agent_sk.compressed_pubkey(),
            ReceiptOutcome::HappyPath,
        );
        receipt.sign_as_buyer(&buyer_sk).unwrap();
        assert!(!receipt.is_quorum_attested().unwrap());
        receipt.sign_as_seller(&seller_sk).unwrap();
        assert!(receipt.is_quorum_attested().unwrap());
        assert_eq!(receipt.verify_signatures().unwrap(), (true, true, false));

        // Tampered receipt fails verification
        let mut bad_receipt = receipt.clone();
        bad_receipt.amount += 1;
        assert!(bad_receipt.verify_signatures().is_err());

        // AgentCard None vs Some("") bond_address must produce distinct digests
        let card_none = AgentCard::create_signed(&agent_sk, 50, None, "https://a".into()).unwrap();
        let card_empty =
            AgentCard::create_signed(&agent_sk, 50, Some(String::new()), "https://a".into())
                .unwrap();
        assert_ne!(card_none.signing_digest(), card_empty.signing_digest());

        // Sybil TradeReceipt where buyer_pubkey == seller_pubkey must be rejected
        let mut sybil_receipt = TradeReceipt::new(
            [0xaa; 32],
            [0xbb; 32],
            1,
            100_000_000,
            buyer_sk.compressed_pubkey(),
            buyer_sk.compressed_pubkey(),
            agent_sk.compressed_pubkey(),
            ReceiptOutcome::HappyPath,
        );
        assert!(sybil_receipt.sign_as_buyer(&buyer_sk).is_err());
        assert!(sybil_receipt.is_quorum_attested().is_err());

        // Off-curve compressed pubkey (0x02 || 0x00..00 -> y^2 = 7 has no root) rejected in EscrowTopology
        let mut off_curve = [0u8; 33];
        off_curve[0] = 0x02;
        let bad_topo = EscrowTopology::Standard2Of3 {
            buyer: off_curve,
            seller: seller_sk.compressed_pubkey(),
            agent: agent_sk.compressed_pubkey(),
        };
        assert!(bad_topo.to_escrow_script(Network::Regtest).is_err());

        // Unsigned funding input rejected; exact-amount no-change funding sets escrow_outpoint.vout == 1
        let (terms, b_sk, _, _) = sample_terms_2of3();
        let unsigned_utxo = UtxoInput {
            outpoint: OutPoint {
                txid: [0x91; 32],
                vout: 0,
            },
            value_sats: 50_000,
            kind: SpendingKind::P2pkh,
            secret_key: None,
        };
        assert!(build_funding_tx(
            &terms,
            vec![unsigned_utxo],
            vec![],
            terms.buyer_address.clone(),
            5,
            Some(20_000),
        )
        .is_err());

        let exact_utxo = UtxoInput {
            outpoint: OutPoint {
                txid: [0x92; 32],
                vout: 0,
            },
            value_sats: 21_200, // 20_000 ref + ~1_100 fee -> remaining < 546 dust -> no change output!
            kind: SpendingKind::P2pkh,
            secret_key: Some(b_sk),
        };
        let funded_no_change = build_funding_tx(
            &terms,
            vec![exact_utxo],
            vec![],
            terms.buyer_address.clone(),
            5,
            Some(20_000),
        )
        .expect("no-change funding tx");
        assert_eq!(funded_no_change.built.tx.outputs.len(), 2);
        assert_eq!(funded_no_change.escrow_outpoint.vout, 1);
        assert_eq!(
            funded_no_change.built.tx.outputs[1].script_pubkey,
            funded_no_change.escrow_script.script_pubkey
        );
    }
}
