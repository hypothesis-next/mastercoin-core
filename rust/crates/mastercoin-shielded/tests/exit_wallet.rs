//! Holder exit-wallet tests for #306 (`exit_wallet`): deterministic
//! unsigned construction from position + vault state, byte-stable
//! round-trips, exact amount/destination accounting, strict refusal
//! of malformed serializations, and the payout floor the fee can
//! never eat below.

use mastercoin_shielded::exit_l1::*;
use mastercoin_shielded::exit_wallet::*;
use mastercoin_shielded::force_exit::*;
use mastercoin_shielded::sha256::sha256;
use mastercoin_tx::{bip143_p2wsh_sighash, SecretKey};
use mastercoin_wire::address::Address;
use mastercoin_wire::tx::Transaction;
use mastercoin_wire::Network;

const FUNDING_HEIGHT: u32 = 800_000;

fn holder_secret() -> [u8; 32] {
    sha256(b"exit-wallet test holder secret (regtest only)")
}
fn pubkey_of(secret: &[u8; 32]) -> [u8; 33] {
    SecretKey::from_bytes(*secret, Network::Regtest)
        .unwrap()
        .compressed_pubkey()
}
fn holder_pubkey() -> [u8; 33] {
    pubkey_of(&holder_secret())
}
fn ops() -> [[u8; 33]; 3] {
    [
        pubkey_of(&sha256(b"op1")),
        pubkey_of(&sha256(b"op2")),
        pubkey_of(&sha256(b"op3")),
    ]
}
/// The holder's fresh L1 payout address: deliberately a *different*
/// key than the vault holder key, so the destination assertions
/// prove the wallet pays the address the position names.
fn payout_address() -> Address {
    Address::p2wpkh_from_pubkey(
        &pubkey_of(&sha256(b"exit-wallet test payout secret")),
        Network::Regtest,
    )
}
fn anchor_address() -> Address {
    Address::p2wpkh_from_pubkey(
        &pubkey_of(&sha256(b"exit-wallet test anchor secret")),
        Network::Regtest,
    )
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
        vout: 1,
    };
    let mut note = [0u8; 33];
    note[0] = 0x02;
    seed.extend_from_slice(b"/note");
    note[1..].copy_from_slice(&sha256(&seed));
    let nullifier = derive_nullifier(&note, &op);
    ExitPackage::new(op, vault, preimage, nullifier, note).unwrap()
}

fn position(pkg: ExitPackage) -> ExitPosition {
    ExitPosition::new(pkg, payout_address(), anchor_address(), Network::Regtest).unwrap()
}

fn live_state(pos: &ExitPosition) -> VaultUtxoState {
    VaultUtxoState {
        outpoint: pos.package.vault_outpoint,
        value_sats: pos.pegged_amount_sats(),
        script_pubkey: pos.package.vault.script_pubkey().unwrap(),
        spent: false,
    }
}

fn mature_height(pos: &ExitPosition) -> u32 {
    pos.package.vault.cltv_height()
}

// (a) Round-trip serialization is byte-stable; (b) amount and
// destination equal the position exactly.
#[test]
fn unsigned_build_is_deterministic_and_round_trips() {
    let pos = position(make_pkg(b"wallet-vault-a", 100_000));
    let state = live_state(&pos);
    let at = mature_height(&pos);

    let a = build_unsigned_exit(&pos, &state, 2, at).unwrap();
    let b = build_unsigned_exit(&pos, &state, 2, at).unwrap();
    assert_eq!(a, b, "identical inputs must give identical unsigned exits");

    // Exact accounting against the pegged amount.
    assert_eq!(pos.pegged_amount_sats(), 100_000);
    assert_eq!(a.fee_sats, EXIT_TX_MAX_VSIZE_VB * 2); // force_exit: true-vsize bound (540-F4)
    assert_eq!(a.anchor_sats, CPFP_ANCHOR_SATS);
    assert_eq!(a.payout_sats, 100_000 - a.fee_sats - a.anchor_sats);
    assert_eq!(a.payout_sats + a.anchor_sats + a.fee_sats, a.pegged_sats);

    // Destinations are exactly the holder addresses the position names.
    let tx = Transaction::deserialize(&a.raw).unwrap();
    assert_eq!(tx.outputs[0].value, a.payout_sats);
    assert_eq!(
        tx.outputs[0].script_pubkey,
        payout_address().script_pubkey()
    );
    assert_eq!(tx.outputs[2].value, CPFP_ANCHOR_SATS);
    assert_eq!(
        tx.outputs[2].script_pubkey,
        anchor_address().script_pubkey()
    );
    assert_eq!(tx.outputs[1].value, 0);
    assert_eq!(
        parse_mcex_opreturn(&tx.outputs[1].script_pubkey),
        Some(pos.package.nullifier)
    );

    // Absolute CLTV pinning: height locktime + EXIT_SEQUENCE, no CSV.
    assert_eq!(tx.lock_time, pos.package.vault.cltv_height());
    assert!(tx.lock_time < LOCKTIME_HEIGHT_THRESHOLD);
    assert_eq!(tx.inputs[0].sequence, EXIT_SEQUENCE);
    assert_eq!(tx.version, 2);
    assert!(tx.inputs[0].witness.is_empty());
    assert_eq!(
        tx.inputs[0].previous_output.txid,
        pos.package.vault_outpoint.tx_hash
    );
    assert_eq!(
        tx.inputs[0].previous_output.vout,
        pos.package.vault_outpoint.vout
    );

    // Parse the raw bytes back: every field identical, and the
    // re-serialization of the parsed transaction is byte-identical.
    let parsed = parse_unsigned_exit_raw(&a.raw).unwrap();
    assert_eq!(parsed.to_exit_tx(100_000).unwrap(), a.exit);
    assert_eq!(parsed.payout_script_pubkey, payout_address().script_pubkey());
    assert_eq!(parsed.anchor_script_pubkey, anchor_address().script_pubkey());
    assert_eq!(tx.serialize(), a.raw);

    // The exposed sighash is the BIP143 sighash of exactly this tx.
    let expect = bip143_p2wsh_sighash(
        &tx,
        0,
        &pos.package.vault.witness_script(),
        100_000,
    )
    .unwrap();
    assert_eq!(a.sighash, expect);
}

#[test]
fn signed_wallet_path_is_deterministic_and_audits() {
    let pos = position(make_pkg(b"wallet-vault-signed", 1_000_000));
    let state = live_state(&pos);
    let at = mature_height(&pos);

    let s1 = build_signed_exit(&pos, &state, &holder_secret(), 3, at).unwrap();
    let s2 = build_signed_exit(&pos, &state, &holder_secret(), 3, at).unwrap();
    assert_eq!(s1.raw, s2.raw, "RFC6979 signing must be deterministic");
    assert_eq!(s1.txid_hex, s2.txid_hex);
    assert_eq!(s1.payout_sats + s1.anchor_sats + s1.fee_sats, 1_000_000);

    // Signed bytes strict-parse and audit clean against the position.
    let audited = audit_signed_exit(&pos, &s1.raw).unwrap();
    assert_eq!(audited.payout_sats, s1.payout_sats);
    assert_eq!(
        audited.payout_script_pubkey,
        payout_address().script_pubkey()
    );
    assert_eq!(audited.preimage, pos.package.preimage);
    assert_eq!(audited.witness_script, pos.package.vault.witness_script());
    let parsed = parse_signed_exit_raw(&s1.raw).unwrap();
    assert_eq!(parsed, audited);

    // The signed tx stripped of its witness is the unsigned tx.
    let unsigned = build_unsigned_exit(&pos, &state, 3, at).unwrap();
    let mut stripped = s1.tx.clone();
    stripped.inputs[0].witness.clear();
    assert_eq!(stripped.serialize(), unsigned.raw);
    // finalize of the standalone unsigned gives the same signed bytes.
    let fin = finalize_exit(&unsigned, &pos, &holder_secret()).unwrap();
    assert_eq!(fin.raw, s1.raw);
}

// (c) Malformed/truncated serializations are refused, never repaired.
#[test]
fn malformed_serializations_are_refused_never_repaired() {
    let pos = position(make_pkg(b"wallet-vault-mal", 100_000));
    let state = live_state(&pos);
    let at = mature_height(&pos);
    let unsigned = build_unsigned_exit(&pos, &state, 2, at).unwrap();
    let raw = &unsigned.raw;

    // Empty and truncated at several lengths.
    for cut in [0usize, 3, 10, raw.len() / 2, raw.len() - 1] {
        assert!(
            matches!(
                parse_unsigned_exit_raw(&raw[..cut]),
                Err(ExitWalletError::MalformedSerialization(_))
            ),
            "truncation at {cut} bytes must be refused"
        );
    }
    // Trailing garbage.
    let mut trailed = raw.clone();
    trailed.push(0x00);
    assert!(matches!(
        parse_unsigned_exit_raw(&trailed),
        Err(ExitWalletError::MalformedSerialization(_))
    ));
    // Non-canonical CompactSize for the input count (0xfd 0x01 0x00).
    let mut noncanon = raw[..4].to_vec();
    noncanon.extend_from_slice(&[0xfd, 0x01, 0x00]);
    noncanon.extend_from_slice(&raw[5..]);
    assert!(parse_unsigned_exit_raw(&noncanon).is_err());
    // A flipped byte inside the payout script length region.
    let mut flipped = raw.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 0xff;
    assert!(parse_unsigned_exit_raw(&flipped).is_err());

    // Signed bytes fed to the unsigned parser (witness present).
    let signed = build_signed_exit(&pos, &state, &holder_secret(), 2, at).unwrap();
    assert!(matches!(
        parse_unsigned_exit_raw(&signed.raw),
        Err(ExitWalletError::NotAnExitTx(_))
    ));
    // Unsigned bytes fed to the signed parser (no witness).
    assert!(parse_signed_exit_raw(raw).is_err());
    // Signed bytes truncated / trailed.
    assert!(matches!(
        parse_signed_exit_raw(&signed.raw[..signed.raw.len() - 5]),
        Err(ExitWalletError::MalformedSerialization(_))
    ));
    let mut trailed = signed.raw.clone();
    trailed.extend_from_slice(&[1, 2, 3]);
    assert!(parse_signed_exit_raw(&trailed).is_err());
}

// (d) The fee can never eat the payout below the documented floor.
#[test]
fn fee_cannot_eat_payout_below_floor() {
    // Floor: MIN_PAYOUT_SATS = 5_460 (10x conservative dust).
    assert_eq!(MIN_PAYOUT_SATS, 5_460);
    assert_eq!(max_fee_sats(100_000), Some(100_000 - 1_000 - 5_460));

    let pos = position(make_pkg(b"wallet-vault-fee", 100_000));
    let state = live_state(&pos);
    let at = mature_height(&pos);
    // fee = 267 * rate. rate 350 -> fee 93_450, payout 5_550 (>= floor).
    let ok = build_unsigned_exit(&pos, &state, 350, at).unwrap();
    assert_eq!(ok.payout_sats, 5_550);
    assert!(ok.payout_sats >= MIN_PAYOUT_SATS);
    // rate 351 -> fee 93_717, payout 5_283 (< floor): refused, with
    // the exact remaining fee budget stated — never clamped.
    assert_eq!(
        build_unsigned_exit(&pos, &state, 351, at),
        Err(ExitWalletError::FeeEatsPayoutFloor {
            payout_sats: 5_283,
            floor_sats: MIN_PAYOUT_SATS,
            max_fee_sats: 93_540,
        })
    );
    // An absurd rate is refused the same way (force_exit underflow
    // surfaces as its own error once the fee exceeds the whole peg;
    // either way no transaction is built).
    assert!(build_unsigned_exit(&pos, &state, 10_000, at).is_err());
    // Zero rate is refused, not silently raised to 1 sat/vB.
    assert_eq!(
        build_unsigned_exit(&pos, &state, 0, at),
        Err(ExitWalletError::ZeroFeeRate)
    );

    // The smallest denomination obeys the same floor:
    // peg 10_000 -> max fee 3_540; rate 13 ok (payout 5_529), 14 refused.
    let small = position(make_pkg(b"wallet-vault-fee-small", 10_000));
    let sstate = live_state(&small);
    let sat_h = mature_height(&small);
    assert_eq!(max_fee_sats(10_000), Some(3_540));
    assert!(build_unsigned_exit(&small, &sstate, 13, sat_h).is_ok());
    assert!(matches!(
        build_unsigned_exit(&small, &sstate, 14, sat_h),
        Err(ExitWalletError::FeeEatsPayoutFloor { .. })
    ));

    // A signed exit that pays out below the floor (built through the
    // lower-level serializer, bypassing the wallet) fails audit.
    let greedy = {
        // rate 351 through exit_l1: payout 5_283 (above 546 dust, so
        // the bare serializer accepts; the wallet floor must not).
        build_and_serialize_exit(
            &pos.package,
            &holder_secret(),
            351,
            at,
            &payout_address().script_pubkey(),
            &anchor_address().script_pubkey(),
        )
        .unwrap()
    };
    assert!(matches!(
        audit_signed_exit(&pos, &greedy.raw),
        Err(ExitWalletError::PositionMismatch(_))
    ));
}

// Vault-state pinning: a stale or mismatched observation never builds.
#[test]
fn builder_refuses_stale_or_mismatched_vault_state() {
    let pos = position(make_pkg(b"wallet-vault-state", 100_000));
    let good = live_state(&pos);
    let at = mature_height(&pos);
    assert!(build_unsigned_exit(&pos, &good, 2, at).is_ok());

    let mut spent = good.clone();
    spent.spent = true;
    assert_eq!(
        build_unsigned_exit(&pos, &spent, 2, at),
        Err(ExitWalletError::VaultSpent)
    );
    let mut moved = good.clone();
    moved.outpoint.vout = 7;
    assert_eq!(
        build_unsigned_exit(&pos, &moved, 2, at),
        Err(ExitWalletError::VaultOutpointMismatch)
    );
    let mut underfunded = good.clone();
    underfunded.value_sats = 99_999;
    assert_eq!(
        build_unsigned_exit(&pos, &underfunded, 2, at),
        Err(ExitWalletError::VaultValueMismatch {
            expected: 100_000,
            actual: 99_999
        })
    );
    let mut rewired = good.clone();
    rewired.script_pubkey = payout_address().script_pubkey();
    assert_eq!(
        build_unsigned_exit(&pos, &rewired, 2, at),
        Err(ExitWalletError::VaultScriptMismatch)
    );
    // CLTV not yet mature.
    assert_eq!(
        build_unsigned_exit(&pos, &good, 2, FUNDING_HEIGHT),
        Err(ExitWalletError::ForceExit(ForceExitError::CltvNotMature))
    );
    // A package corrupted in holder storage (preimage mutated).
    let mut bad_pkg = pos.package.clone();
    bad_pkg.preimage[0] ^= 1;
    let bad_pos = ExitPosition {
        package: bad_pkg,
        payout_address: payout_address(),
        anchor_address: anchor_address(),
        expected_network: Network::Regtest,
    };
    assert_eq!(
        build_unsigned_exit(&bad_pos, &good, 2, at),
        Err(ExitWalletError::ForceExit(ForceExitError::BadPreimage))
    );
}

// Finalize/audit pinning: tampered bytes and foreign destinations.
#[test]
fn finalize_and_audit_refuse_tampering() {
    let pos = position(make_pkg(b"wallet-vault-tamper", 100_000));
    let state = live_state(&pos);
    let at = mature_height(&pos);
    let unsigned = build_unsigned_exit(&pos, &state, 2, at).unwrap();

    // Wrong holder secret cannot finalize.
    let other_secret = sha256(b"not the holder");
    assert!(matches!(
        finalize_exit(&unsigned, &pos, &other_secret),
        Err(ExitWalletError::L1(ExitL1Error::BadHolderKey))
    ));
    // Bytes swapped under the descriptor (different fee): refused.
    let other_unsigned = build_unsigned_exit(&pos, &state, 5, at).unwrap();
    let swapped = UnsignedExit {
        raw: other_unsigned.raw.clone(),
        tx: other_unsigned.tx.clone(),
        ..unsigned.clone()
    };
    assert!(matches!(
        finalize_exit(&swapped, &pos, &holder_secret()),
        Err(ExitWalletError::PositionMismatch(_))
    ));
    // Finalizing against a position with a different payout address.
    let other_pos = ExitPosition::new(
        pos.package.clone(),
        Address::p2wpkh_from_pubkey(&holder_pubkey(), Network::Regtest),
        anchor_address(),
        Network::Regtest,
    )
    .unwrap();
    assert!(matches!(
        finalize_exit(&unsigned, &other_pos, &holder_secret()),
        Err(ExitWalletError::PositionMismatch(_))
    ));
    // A validly signed exit to someone else's address fails audit.
    let foreign = build_and_serialize_exit(
        &pos.package,
        &holder_secret(),
        2,
        at,
        &Address::p2wpkh_from_pubkey(&holder_pubkey(), Network::Regtest).script_pubkey(),
        &anchor_address().script_pubkey(),
    )
    .unwrap();
    assert!(matches!(
        audit_signed_exit(&pos, &foreign.raw),
        Err(ExitWalletError::PositionMismatch(_))
    ));
}
