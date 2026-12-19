//! Unit/integration tests for the #306 L1 wiring (`exit_l1`):
//! serializer round-trip + malformed-descriptor refusals, and the
//! confirmed-block evidence producer's wrong-block / unconfirmed /
//! reorged-out refusals against an in-memory fake chain. The live
//! regtest end-to-end (real node, real blocks) is
//! `tests/exit_l1_regtest_e2e.rs`.

use std::collections::BTreeMap;

use mastercoin_shielded::exit_l1::*;
use mastercoin_shielded::force_exit::*;
use mastercoin_shielded::sha256::sha256;
use mastercoin_tx::SecretKey;
use mastercoin_wire::hash::hash160;
use mastercoin_wire::tx::{write_compact_size, OutPoint as WireOutPoint, Transaction, TxIn, TxOut};
use mastercoin_wire::Network;

const FUNDING_HEIGHT: u32 = 800_000;

fn holder_secret() -> [u8; 32] {
    sha256(b"exit-l1 test holder secret (regtest only)")
}
fn holder_pubkey() -> [u8; 33] {
    SecretKey::from_bytes(holder_secret(), Network::Regtest)
        .unwrap()
        .compressed_pubkey()
}
fn ops() -> [[u8; 33]; 3] {
    [
        synthetic_pubkey(b"op1"),
        synthetic_pubkey(b"op2"),
        synthetic_pubkey(b"op3"),
    ]
}
fn p2wpkh(pubkey: &[u8; 33]) -> Vec<u8> {
    let mut s = vec![0x00, 0x14];
    s.extend_from_slice(&hash160(pubkey));
    s
}
fn payout_spk() -> Vec<u8> {
    p2wpkh(&holder_pubkey())
}

fn make_pkg(label: &[u8], denomination: u64) -> ExitPackage {
    let preimage = sha256(label);
    let vault = VaultDescriptor::new(
        VaultOuterForm::default_form(),
        denomination,
        holder_pubkey(),
        ops(),
        FUNDING_HEIGHT,
        sha256(&preimage),
    )
    .unwrap();
    let mut seed = label.to_vec();
    seed.extend_from_slice(b"/outpoint");
    let op = Outpoint {
        tx_hash: sha256(&seed),
        vout: 0,
    };
    let mut note = [0u8; 33];
    note[0] = 0x02;
    seed.extend_from_slice(b"/note");
    note[1..].copy_from_slice(&sha256(&seed));
    let nullifier = derive_nullifier(&note, &op);
    ExitPackage::new(op, vault, preimage, nullifier, note).unwrap()
}

fn make_exit(pkg: &ExitPackage) -> ExitTx {
    build_unilateral_exit(pkg, 2, pkg.vault.cltv_height()).unwrap()
}

// --- Serializer ---

#[test]
fn serializer_round_trip_and_accounting() {
    let pkg = make_pkg(b"vault-a", 100_000);
    let exit = make_exit(&pkg);
    let ser =
        serialize_exit_tx(&exit, &pkg, &holder_secret(), &payout_spk(), &payout_spk()).unwrap();
    // Exact accounting: fee is paid from the vault.
    assert_eq!(ser.payout_sats + ser.anchor_sats + ser.fee_sats, 100_000);
    assert_eq!(ser.fee_sats, 360); // build_unilateral_exit: 180 vB * 2 sat/vB
    assert_eq!(ser.payout_sats, 100_000 - 360 - CPFP_ANCHOR_SATS);
    // Parse the raw bytes back: identical descriptor + witness.
    let tx = Transaction::deserialize(&ser.raw).unwrap();
    assert_eq!(tx, ser.tx);
    assert_eq!(tx.txid_hex(), ser.txid_hex);
    let parsed = parse_exit_transaction(&tx).unwrap();
    assert_eq!(parsed.to_exit_tx(100_000).unwrap(), exit);
    assert_eq!(parsed.preimage, pkg.preimage);
    assert_eq!(parsed.witness_script, pkg.vault.witness_script());
    assert_eq!(parsed.locktime, pkg.vault.cltv_height());
    // Production witness rules, checked on the wire bytes.
    let w = &tx.inputs[0].witness;
    assert_eq!(w.len(), 4);
    assert!(
        w[2].is_empty(),
        "OP_IF selector must be the empty vector (MINIMALIF)"
    );
    assert_eq!(tx.inputs[0].sequence, EXIT_SEQUENCE);
    assert_eq!(tx.version, 2);
    assert_eq!(tx.outputs[1].value, 0);
    assert_eq!(
        parse_mcex_opreturn(&tx.outputs[1].script_pubkey),
        Some(exit.nullifier)
    );
    // build_and_serialize_exit is the same path end to end.
    let via_wallet = build_and_serialize_exit(
        &pkg,
        &holder_secret(),
        2,
        pkg.vault.cltv_height(),
        &payout_spk(),
        &payout_spk(),
    )
    .unwrap();
    assert_eq!(via_wallet.raw, ser.raw);
}

#[test]
fn serializer_refuses_mutated_descriptors() {
    let pkg = make_pkg(b"vault-mut", 100_000);
    let good = make_exit(&pkg);
    let run = |exit: &ExitTx| {
        serialize_exit_tx(exit, &pkg, &holder_secret(), &payout_spk(), &payout_spk())
    };
    assert!(run(&good).is_ok());

    let mut e = good.clone();
    e.sequence = 0xFFFF_FFFF; // would disable the CLTV locktime
    assert_eq!(run(&e), Err(ExitL1Error::SequenceMismatch));

    let mut e = good.clone();
    e.sequence = 0;
    assert_eq!(run(&e), Err(ExitL1Error::SequenceMismatch));

    let mut e = good.clone();
    e.locktime -= 1;
    assert_eq!(run(&e), Err(ExitL1Error::LocktimeMismatch));

    let mut e = good.clone();
    e.vault_outpoint.vout = 9;
    assert_eq!(run(&e), Err(ExitL1Error::VaultOutpointMismatch));

    let mut e = good.clone();
    e.nullifier[0] ^= 1;
    assert_eq!(run(&e), Err(ExitL1Error::NullifierMismatch));

    let mut e = good.clone();
    e.nullifier_opreturn.truncate(10);
    assert_eq!(run(&e), Err(ExitL1Error::OpReturnMismatch));

    let mut e = good.clone();
    e.nullifier_opreturn = b"XXXX".to_vec();
    e.nullifier_opreturn.extend_from_slice(&e.nullifier);
    assert_eq!(run(&e), Err(ExitL1Error::OpReturnMismatch));

    let mut e = good.clone();
    e.anchor_sats = 999;
    assert_eq!(run(&e), Err(ExitL1Error::AnchorMismatch));

    let mut e = good.clone();
    e.payout_sats += 1; // now overpays: sum != denomination
    assert_eq!(run(&e), Err(ExitL1Error::AmountMismatch));

    let mut e = good.clone();
    e.fee_sats = 0;
    e.payout_sats += good.fee_sats;
    assert_eq!(run(&e), Err(ExitL1Error::ZeroFee));

    let mut e = good.clone();
    e.payout_sats = 545;
    e.fee_sats = 100_000 - 545 - e.anchor_sats;
    assert_eq!(run(&e), Err(ExitL1Error::DustPayout));
}

#[test]
fn serializer_refuses_bad_key_material_and_scripts() {
    let pkg = make_pkg(b"vault-key", 100_000);
    let exit = make_exit(&pkg);
    // Wrong holder secret.
    let other = sha256(b"not the holder");
    assert_eq!(
        serialize_exit_tx(&exit, &pkg, &other, &payout_spk(), &payout_spk()),
        Err(ExitL1Error::BadHolderKey)
    );
    // Zero secret.
    assert_eq!(
        serialize_exit_tx(&exit, &pkg, &[0u8; 32], &payout_spk(), &payout_spk()),
        Err(ExitL1Error::BadHolderKey)
    );
    // Non-standard payout script.
    assert_eq!(
        serialize_exit_tx(&exit, &pkg, &holder_secret(), &[0x51, 0xac], &payout_spk()),
        Err(ExitL1Error::NonStandardScript("payout scriptPubKey"))
    );
    // Package with a mutated preimage fails the package re-check.
    let mut bad_pkg = pkg.clone();
    bad_pkg.preimage[0] ^= 1;
    assert_eq!(
        serialize_exit_tx(
            &exit,
            &bad_pkg,
            &holder_secret(),
            &payout_spk(),
            &payout_spk()
        ),
        Err(ExitL1Error::ForceExit(ForceExitError::BadPreimage))
    );
    // Package with a swapped nullifier fails pair re-derivation.
    let mut bad_pkg = pkg.clone();
    bad_pkg.nullifier[0] ^= 1;
    assert!(matches!(
        serialize_exit_tx(
            &exit,
            &bad_pkg,
            &holder_secret(),
            &payout_spk(),
            &payout_spk()
        ),
        Err(ExitL1Error::ForceExit(ForceExitError::BindingMismatch))
    ));
    // Exit built pre-CLTV is refused by the wallet-path helper.
    assert!(matches!(
        build_and_serialize_exit(
            &pkg,
            &holder_secret(),
            2,
            FUNDING_HEIGHT,
            &payout_spk(),
            &payout_spk()
        ),
        Err(ExitL1Error::ForceExit(ForceExitError::CltvNotMature))
    ));
}

#[test]
fn strict_parser_rejects_non_exit_shapes() {
    let pkg = make_pkg(b"vault-parse", 100_000);
    let ser = build_and_serialize_exit(
        &pkg,
        &holder_secret(),
        2,
        pkg.vault.cltv_height(),
        &payout_spk(),
        &payout_spk(),
    )
    .unwrap();
    // Death-drill defect class: 0x00 OP_IF selector.
    let mut tx = ser.tx.clone();
    tx.inputs[0].witness[2] = vec![0x00];
    assert!(matches!(
        parse_exit_transaction(&tx),
        Err(ExitL1Error::NotAnExitTx(_))
    ));
    // Missing witnessScript.
    let mut tx = ser.tx.clone();
    tx.inputs[0].witness.truncate(3);
    assert!(matches!(
        parse_exit_transaction(&tx),
        Err(ExitL1Error::NotAnExitTx(_))
    ));
    // Final sequence.
    let mut tx = ser.tx.clone();
    tx.inputs[0].sequence = 0xFFFF_FFFF;
    assert!(matches!(
        parse_exit_transaction(&tx),
        Err(ExitL1Error::NotAnExitTx(_))
    ));
    // Valued OP_RETURN.
    let mut tx = ser.tx.clone();
    tx.outputs[1].value = 1;
    assert!(matches!(
        parse_exit_transaction(&tx),
        Err(ExitL1Error::NotAnExitTx(_))
    ));
    // Wrong sighash type.
    let mut tx = ser.tx.clone();
    let n = tx.inputs[0].witness[0].len();
    tx.inputs[0].witness[0][n - 1] = 0x81;
    assert!(matches!(
        parse_exit_transaction(&tx),
        Err(ExitL1Error::NotAnExitTx(_))
    ));
}

// --- Evidence producer over a fake chain ---

fn coinbase_tx(height: u32) -> Transaction {
    let mut ss = vec![0x03];
    ss.extend_from_slice(&height.to_le_bytes()[..3]);
    Transaction {
        version: 1,
        inputs: vec![TxIn {
            previous_output: WireOutPoint {
                txid: [0u8; 32],
                vout: 0xFFFF_FFFF,
            },
            script_sig: ss,
            sequence: 0xFFFF_FFFF,
            witness: Vec::new(),
        }],
        outputs: vec![TxOut {
            value: 5_000_000_000,
            script_pubkey: payout_spk(),
        }],
        lock_time: 0,
    }
}

fn make_raw_block(prev: [u8; 32], txs: &[Transaction], nonce: u32) -> Vec<u8> {
    let txids: Vec<[u8; 32]> = txs.iter().map(|t| t.txid_bytes()).collect();
    let header = BlockHeader {
        version: 1,
        prev_block_hash: prev,
        merkle_root: merkle_root(&txids),
        time: 1_700_000_000,
        bits: 0x207f_ffff,
        nonce,
    };
    let mut raw = header.serialize().to_vec();
    write_compact_size(&mut raw, txs.len());
    for t in txs {
        raw.extend_from_slice(&t.serialize());
    }
    raw
}

#[derive(Default)]
struct FakeChain {
    /// height -> (hash, raw block)
    blocks: BTreeMap<u32, ([u8; 32], Vec<u8>)>,
}

impl FakeChain {
    /// Append a block of `txs` on top of the current tip; returns its hash.
    fn append(&mut self, txs: &[Transaction], nonce: u32) -> [u8; 32] {
        let height = self.blocks.keys().max().map(|h| h + 1).unwrap_or(0);
        let prev = if height == 0 {
            [0u8; 32]
        } else {
            self.blocks[&(height - 1)].0
        };
        let mut all = vec![coinbase_tx(height)];
        all.extend_from_slice(txs);
        let raw = make_raw_block(prev, &all, nonce);
        let hash = parse_block(&raw).unwrap().block_hash;
        self.blocks.insert(height, (hash, raw));
        hash
    }
    fn raw_at(&self, height: u32) -> Vec<u8> {
        self.blocks[&height].1.clone()
    }
    /// Reorg: replace the block at `height` (and drop above) with a
    /// different block, as if the original forked away.
    fn reorg_replace(&mut self, height: u32, txs: &[Transaction], nonce: u32) {
        let prev = self.blocks[&(height - 1)].0;
        self.blocks.retain(|h, _| *h < height);
        let mut all = vec![coinbase_tx(height)];
        all.extend_from_slice(txs);
        let raw = make_raw_block(prev, &all, nonce);
        let hash = parse_block(&raw).unwrap().block_hash;
        self.blocks.insert(height, (hash, raw));
    }
}

impl ConfirmedChainView for FakeChain {
    fn tip_height(&self) -> Result<u32, String> {
        Ok(*self.blocks.keys().max().unwrap_or(&0))
    }
    fn block_hash_at_height(&self, height: u32) -> Result<Option<[u8; 32]>, String> {
        Ok(self.blocks.get(&height).map(|(h, _)| *h))
    }
    fn raw_block(&self, block_hash: &[u8; 32]) -> Result<Option<Vec<u8>>, String> {
        Ok(self
            .blocks
            .values()
            .find(|(h, _)| h == block_hash)
            .map(|(_, r)| r.clone()))
    }
}

fn registry_with(pkg: &ExitPackage) -> BindingRegistry {
    let mut r = BindingRegistry::new(0);
    r.bind(
        &pkg.note_commitment,
        &pkg.vault_outpoint,
        pkg.vault.denomination_sats(),
    )
    .unwrap();
    r
}

fn signed_exit_tx(pkg: &ExitPackage) -> Transaction {
    build_and_serialize_exit(
        pkg,
        &holder_secret(),
        2,
        pkg.vault.cltv_height(),
        &payout_spk(),
        &payout_spk(),
    )
    .unwrap()
    .tx
}

/// Chain: 0..=1 filler, exit at 2, tip extended to 7 (6 confs).
fn chain_with_exit(pkg: &ExitPackage) -> (FakeChain, u32) {
    let mut chain = FakeChain::default();
    chain.append(&[], 1);
    chain.append(&[], 2);
    chain.append(&[signed_exit_tx(pkg)], 3); // height 2
    for n in 4..=8 {
        chain.append(&[], n);
    }
    (chain, 2)
}

#[test]
fn producer_happy_path_and_double_import_refused() {
    let pkg = make_pkg(b"vault-evid", 100_000);
    let registry = registry_with(&pkg);
    let (chain, exit_height) = chain_with_exit(&pkg);
    let scan = scan_block_at_height(&chain, exit_height, &registry, 6).unwrap();
    assert_eq!(scan.exits.len(), 1);
    assert!(scan.ignored.is_empty());
    let scanned = &scan.exits[0];
    assert_eq!(scanned.evidence.vault_outpoint, pkg.vault_outpoint);
    assert_eq!(scanned.evidence.nullifier, pkg.nullifier);
    assert_eq!(scanned.confirmations_at_scan, 6);

    let mut ledger = ExitLedger::new();
    assert_eq!(
        import_scanned_exit(&mut ledger, &registry, &chain, scanned, 6),
        Ok(true)
    );
    assert!(ledger.is_note_spent(&pkg.note_commitment));
    assert!(ledger.is_nullifier_spent(&pkg.nullifier));
    // No double-import of the same evidence.
    assert_eq!(
        import_scanned_exit(&mut ledger, &registry, &chain, scanned, 6),
        Err(ExitL1Error::ForceExit(ForceExitError::DoubleClaim))
    );
    // Blocks without the exit produce nothing.
    let empty = scan_block_at_height(&chain, 1, &registry, 6).unwrap();
    assert!(empty.exits.is_empty());
}

#[test]
fn producer_refuses_wrong_block_unconfirmed_and_shallow() {
    let pkg = make_pkg(b"vault-wrongblk", 100_000);
    let registry = registry_with(&pkg);
    let (chain, exit_height) = chain_with_exit(&pkg);
    let raw_exit_block = chain.raw_at(exit_height);

    // The exit block's BYTES presented at a different height.
    assert_eq!(
        scan_confirmed_block(&chain, exit_height - 1, &raw_exit_block, &registry, 1),
        Err(ExitL1Error::WrongBlock)
    );
    assert_eq!(
        scan_confirmed_block(&chain, exit_height + 1, &raw_exit_block, &registry, 1),
        Err(ExitL1Error::WrongBlock)
    );
    // Height beyond the tip: not confirmed at all.
    let tip = chain.tip_height().unwrap();
    assert_eq!(
        scan_block_at_height(&chain, tip + 1, &registry, 1),
        Err(ExitL1Error::UnconfirmedHeight)
    );
    assert_eq!(
        scan_confirmed_block(&chain, tip + 5, &raw_exit_block, &registry, 1),
        Err(ExitL1Error::UnconfirmedHeight)
    );
    // Too shallow for the stated policy (exit block has 6 confs here).
    assert_eq!(
        scan_block_at_height(&chain, exit_height, &registry, 7),
        Err(ExitL1Error::InsufficientConfirmations { have: 6, need: 7 })
    );
    // min_confirmations must be stated.
    assert_eq!(
        scan_block_at_height(&chain, exit_height, &registry, 0),
        Err(ExitL1Error::InvalidMinConfirmations)
    );
    // Tampered tx set under the real header: merkle root catches it.
    let mut tampered = raw_exit_block.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    assert!(matches!(
        scan_confirmed_block(&chain, exit_height, &tampered, &registry, 1),
        Err(ExitL1Error::MerkleMismatch) | Err(ExitL1Error::MalformedBlock(_))
    ));
}

#[test]
fn producer_reorged_out_exit_not_importable() {
    let pkg = make_pkg(b"vault-reorg", 100_000);
    let registry = registry_with(&pkg);
    let (mut chain, exit_height) = chain_with_exit(&pkg);
    let scanned = scan_block_at_height(&chain, exit_height, &registry, 6)
        .unwrap()
        .exits[0]
        .clone();
    let orphaned_raw = chain.raw_at(exit_height);

    // Reorg: the exit block is replaced by a block without the exit.
    chain.reorg_replace(exit_height, &[], 99);
    for n in 100..=104 {
        chain.append(&[], n);
    }
    // Import of the previously scanned evidence is refused...
    let mut ledger = ExitLedger::new();
    assert_eq!(
        import_scanned_exit(&mut ledger, &registry, &chain, &scanned, 6),
        Err(ExitL1Error::ReorgedOut)
    );
    assert!(!ledger.is_note_spent(&pkg.note_commitment));
    // ...and re-scanning the orphaned bytes no longer verifies.
    assert_eq!(
        scan_confirmed_block(&chain, exit_height, &orphaned_raw, &registry, 1),
        Err(ExitL1Error::WrongBlock)
    );
    // The replacement block scans clean with no exits.
    let scan = scan_block_at_height(&chain, exit_height, &registry, 6).unwrap();
    assert!(scan.exits.is_empty());
}

#[test]
fn producer_ignores_non_exit_and_mismatched_spends() {
    let pkg = make_pkg(b"vault-ignored", 100_000);
    let other = make_pkg(b"vault-other", 100_000);
    let mut registry = registry_with(&pkg);
    registry
        .bind(
            &other.note_commitment,
            &other.vault_outpoint,
            other.vault.denomination_sats(),
        )
        .unwrap();

    // (a) Vault spent with NO MCEX marker (cooperative-style spend).
    let mut no_marker = signed_exit_tx(&pkg);
    no_marker.outputs[1].script_pubkey = vec![0x6a, 0x04, 0xde, 0xad, 0xbe, 0xef];
    // (b) Vault spent publishing ANOTHER vault's nullifier.
    let mut wrong_nullifier = signed_exit_tx(&pkg);
    wrong_nullifier.outputs[1].script_pubkey = nullifier_opreturn_script(&other.nullifier);
    // (c) MCEX with the right nullifier, but no bound-vault input at all.
    let mut bare_marker = signed_exit_tx(&other);
    bare_marker.inputs[0].previous_output = WireOutPoint {
        txid: sha256(b"unbound"),
        vout: 0,
    };
    // (d) Two MCEX markers in one tx spending the bound vault.
    let mut two_markers = signed_exit_tx(&pkg);
    two_markers.outputs.push(TxOut {
        value: 0,
        script_pubkey: nullifier_opreturn_script(&pkg.nullifier),
    });

    let mut chain = FakeChain::default();
    chain.append(&[], 1);
    chain.append(&[no_marker, wrong_nullifier, bare_marker, two_markers], 2);
    for n in 3..=7 {
        chain.append(&[], n);
    }
    let scan = scan_block_at_height(&chain, 1, &registry, 6).unwrap();
    assert!(
        scan.exits.is_empty(),
        "no importable evidence may be produced: {:?}",
        scan.exits
    );
    let reasons: Vec<IgnoredReason> = scan.ignored.iter().map(|i| i.reason).collect();
    assert_eq!(
        reasons,
        vec![
            IgnoredReason::VaultSpendWithoutMarker,
            IgnoredReason::NullifierMismatch,
            IgnoredReason::MultipleMarkers,
        ]
    );
    // Nothing was burned by scanning alone.
    let ledger = ExitLedger::new();
    assert!(!ledger.is_note_spent(&pkg.note_commitment));
    assert!(!ledger.is_note_spent(&other.note_commitment));
}

#[test]
fn producer_two_exits_one_block() {
    let a = make_pkg(b"vault-two-a", 100_000);
    let b = make_pkg(b"vault-two-b", 1_000_000);
    let mut registry = registry_with(&a);
    registry
        .bind(
            &b.note_commitment,
            &b.vault_outpoint,
            b.vault.denomination_sats(),
        )
        .unwrap();
    let mut chain = FakeChain::default();
    chain.append(&[], 1);
    chain.append(&[signed_exit_tx(&a), signed_exit_tx(&b)], 2);
    for n in 3..=7 {
        chain.append(&[], n);
    }
    let scan = scan_block_at_height(&chain, 1, &registry, 6).unwrap();
    assert_eq!(scan.exits.len(), 2);
    let mut ledger = ExitLedger::new();
    for s in &scan.exits {
        assert_eq!(
            import_scanned_exit(&mut ledger, &registry, &chain, s, 6),
            Ok(true)
        );
    }
    assert!(ledger.is_note_spent(&a.note_commitment));
    assert!(ledger.is_note_spent(&b.note_commitment));
}

#[test]
fn block_parser_never_panics_on_malformed_bytes() {
    let pkg = make_pkg(b"vault-fuzz", 100_000);
    let (chain, exit_height) = chain_with_exit(&pkg);
    let raw = chain.raw_at(exit_height);
    // Every truncation must be a clean error (never Ok, never panic).
    for len in 0..raw.len() {
        assert!(
            parse_block(&raw[..len]).is_err(),
            "truncation at {len} must be refused"
        );
    }
    assert!(parse_block(&raw).is_ok());
    // Trailing garbage.
    let mut padded = raw.clone();
    padded.push(0x00);
    assert!(parse_block(&padded).is_err());
    // Single-byte flips in the header change the hash / merkle root.
    for i in (0..BLOCK_HEADER_LEN).step_by(7) {
        let mut flipped = raw.clone();
        flipped[i] ^= 0x01;
        let _ = parse_block(&flipped); // must not panic; Ok only for nonce/time flips
        if i >= 36 && i < 68 {
            assert_eq!(parse_block(&flipped), Err(ExitL1Error::MerkleMismatch));
        }
    }
    // Absurd tx count.
    let mut absurd = raw.clone();
    absurd[BLOCK_HEADER_LEN] = 0xfe;
    assert!(parse_block(&absurd).is_err());
}

// --- Importer must verify caller-built evidence itself (P3) ---

fn evidence_for(vault: Outpoint, nullifier: [u8; 32]) -> ConfirmedExitEvidence {
    let mut payload = EXIT_MARKER.to_vec();
    payload.extend_from_slice(&nullifier);
    ConfirmedExitEvidence::from_l1_observation(vault, payload).unwrap()
}

/// P3 regression: a lying caller fabricates a `ScannedExit` from
/// registry-public data (bound vault, pair-derived nullifier, a
/// real block hash/height) with NO exit transaction on chain.
/// The importer must refuse and burn nothing; the genuine exit
/// for the same note must still import afterwards.
#[test]
fn importer_refuses_forged_scanned_evidence() {
    let pkg = make_pkg(b"vault-forge", 100_000);
    let other = make_pkg(b"vault-forge-other", 100_000);
    let mut registry = registry_with(&pkg);
    registry
        .bind(
            &other.note_commitment,
            &other.vault_outpoint,
            other.vault.denomination_sats(),
        )
        .unwrap();
    // Genuine exits for BOTH vaults in one block at height 2.
    let mut chain = FakeChain::default();
    chain.append(&[], 1);
    chain.append(&[], 2);
    chain.append(&[signed_exit_tx(&pkg), signed_exit_tx(&other)], 3);
    for n in 4..=8 {
        chain.append(&[], n);
    }
    let exit_height = 2;
    let scan = scan_block_at_height(&chain, exit_height, &registry, 6).unwrap();
    assert_eq!(scan.exits.len(), 2);
    let genuine = scan
        .exits
        .iter()
        .find(|s| s.evidence.vault_outpoint == pkg.vault_outpoint)
        .unwrap()
        .clone();
    let other_exit = scan
        .exits
        .iter()
        .find(|s| s.evidence.vault_outpoint == other.vault_outpoint)
        .unwrap()
        .clone();
    let mut ledger = ExitLedger::new();
    let refused = |ledger: &mut ExitLedger, forged: &ScannedExit| {
        import_scanned_exit(ledger, &registry, &chain, forged, 6)
    };

    // (a) Forged txid: no transaction with this txid is in the block.
    let mut forged = genuine.clone();
    forged.txid = [0xAB; 32];
    assert!(matches!(
        refused(&mut ledger, &forged),
        Err(ExitL1Error::NotAnExitTx(_))
    ));

    // (b) Real txid in the block, but not an exit for this vault:
    // the block's coinbase.
    let coinbase_txid = parse_block(&chain.raw_at(exit_height)).unwrap().txs[0].txid_bytes();
    let mut forged = genuine.clone();
    forged.txid = coinbase_txid;
    assert_eq!(
        refused(&mut ledger, &forged),
        Err(ExitL1Error::VaultOutpointMismatch)
    );

    // (c) Real txid, but it is the OTHER vault's exit, claimed
    // against this vault's evidence.
    let mut forged = genuine.clone();
    forged.txid = other_exit.txid;
    assert_eq!(
        refused(&mut ledger, &forged),
        Err(ExitL1Error::VaultOutpointMismatch)
    );

    // (d) Wrong height, right hash: the genuine block hash
    // presented one height too low.
    let mut forged = genuine.clone();
    forged.block_height = exit_height - 1;
    assert_eq!(refused(&mut ledger, &forged), Err(ExitL1Error::ReorgedOut));

    // (e) Right height, wrong hash: another real block's hash.
    let mut forged = genuine.clone();
    forged.block_hash = chain.blocks[&(exit_height - 1)].0;
    assert_eq!(refused(&mut ledger, &forged), Err(ExitL1Error::ReorgedOut));

    // (f) The original P3 shape: evidence built purely from
    // registry-public data against an EMPTY (exit-free) block.
    let empty_height = 1;
    let forged = ScannedExit {
        evidence: evidence_for(pkg.vault_outpoint, pkg.nullifier),
        block_hash: chain.blocks[&empty_height].0,
        block_height: empty_height,
        txid: [0xAB; 32],
        confirmations_at_scan: 6,
    };
    assert!(matches!(
        refused(&mut ledger, &forged),
        Err(ExitL1Error::NotAnExitTx(_))
    ));

    // No refusal above consumed anything, and the honest path is
    // unchanged: the genuine scanned exit imports exactly once.
    assert!(!ledger.is_note_spent(&pkg.note_commitment));
    assert!(!ledger.is_nullifier_spent(&pkg.nullifier));
    assert_eq!(
        import_scanned_exit(&mut ledger, &registry, &chain, &genuine, 6),
        Ok(true)
    );
    assert!(ledger.is_note_spent(&pkg.note_commitment));
}

/// A real on-chain vault spend whose MCEX marker carries a
/// DIFFERENT note's nullifier must refuse at import, whether the
/// presented evidence repeats the wrong on-chain nullifier or
/// asserts the correct pair-derived one the tx never published.
#[test]
fn importer_refuses_real_tx_with_wrong_nullifier() {
    let pkg = make_pkg(b"vault-wrongnull", 100_000);
    let other = make_pkg(b"vault-wrongnull-other", 100_000);
    let registry = registry_with(&pkg);
    let mut wrong_nullifier = signed_exit_tx(&pkg);
    wrong_nullifier.outputs[1].script_pubkey = nullifier_opreturn_script(&other.nullifier);
    let bad_txid = wrong_nullifier.txid_bytes();
    let mut no_marker = signed_exit_tx(&pkg);
    no_marker.outputs[1].script_pubkey = vec![0x6a, 0x04, 0xde, 0xad, 0xbe, 0xef];
    let no_marker_txid = no_marker.txid_bytes();

    let mut chain = FakeChain::default();
    chain.append(&[], 1);
    chain.append(&[wrong_nullifier, no_marker], 2); // height 1
    for n in 3..=7 {
        chain.append(&[], n);
    }
    let height = 1;
    let hash = chain.blocks[&height].0;
    let mut ledger = ExitLedger::new();
    let claim = |txid: [u8; 32], nullifier: [u8; 32]| ScannedExit {
        evidence: evidence_for(pkg.vault_outpoint, nullifier),
        block_hash: hash,
        block_height: height,
        txid,
        confirmations_at_scan: 6,
    };
    // Evidence asserts the correct pair nullifier; the tx
    // published a different note's.
    assert_eq!(
        import_scanned_exit(
            &mut ledger,
            &registry,
            &chain,
            &claim(bad_txid, pkg.nullifier),
            6
        ),
        Err(ExitL1Error::NullifierMismatch)
    );
    // Evidence repeats the tx's wrong nullifier; the importer's
    // own pair derivation still refuses it.
    assert_eq!(
        import_scanned_exit(
            &mut ledger,
            &registry,
            &chain,
            &claim(bad_txid, other.nullifier),
            6
        ),
        Err(ExitL1Error::NullifierMismatch)
    );
    // A real vault spend publishing no MCEX marker at all.
    assert!(matches!(
        import_scanned_exit(
            &mut ledger,
            &registry,
            &chain,
            &claim(no_marker_txid, pkg.nullifier),
            6
        ),
        Err(ExitL1Error::NotAnExitTx(_))
    ));
    assert!(!ledger.is_note_spent(&pkg.note_commitment));
    assert!(!ledger.is_nullifier_spent(&pkg.nullifier));
    assert!(!ledger.is_nullifier_spent(&other.nullifier));
}
