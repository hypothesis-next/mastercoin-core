//! Adversarial follow-ups stacked on PR #598 (`b552921be3`):
//!
//! * 540-F3 — `ExitPosition::validate` must refuse a holder or
//!   operator pubkey that is not on secp256k1 (`is_on_curve`),
//!   and `build_unsigned_exit` must refuse the same package
//!   instead of emitting an unsignable `UnsignedExit` that
//!   SegWit `STRICTENC` would reject. Mutation check: deleting
//!   the `require_on_curve_pubkey` calls in `validate` makes
//!   `validate_and_build_refuse_off_curve_pubkeys` fail — the
//!   off-curve packages below then validate and build.
//! * Verify-pack gap 1 (#662) — mutating the *raw signed bytes*
//!   after signing (payout output, nullifier `OP_RETURN`, or
//!   witness signature byte) must be refused directly by
//!   `audit_signed_exit`, with the genuine signature attached.
//! * Verify-pack gap 2 (#662) — end-to-end signed-exit bytes
//!   built for Testnet, fed into a Mainnet `audit_signed_exit`,
//!   must be refused at the audit entry point. BIP-143 carries
//!   no network byte, so the refusal must come from the
//!   position's bound `expected_network` / pinned destination
//!   scripts, never from guessing a network off the bytes.

use mastercoin_shielded::exit_l1::*;
use mastercoin_shielded::exit_wallet::*;
use mastercoin_shielded::force_exit::*;
use mastercoin_shielded::secp256k1::AffinePoint;
use mastercoin_shielded::sha256::sha256;
use mastercoin_tx::SecretKey;
use mastercoin_wire::address::Address;
use mastercoin_wire::Network;

const FUNDING_HEIGHT: u32 = 800_000;

fn holder_secret() -> [u8; 32] {
    sha256(b"598-curve-attack holder secret (test only)")
}
fn pubkey_of(secret: &[u8; 32]) -> [u8; 33] {
    SecretKey::from_bytes(*secret, Network::Regtest)
        .unwrap()
        .compressed_pubkey()
}
fn holder_pubkey() -> [u8; 33] {
    pubkey_of(&holder_secret())
}
fn real_pubkey(label: &[u8]) -> [u8; 33] {
    pubkey_of(&sha256(label))
}
fn ops() -> [[u8; 33]; 3] {
    [
        real_pubkey(b"598-attack-op1"),
        real_pubkey(b"598-attack-op2"),
        real_pubkey(b"598-attack-op3"),
    ]
}
fn addr(label: &[u8], network: Network) -> Address {
    Address::p2wpkh_from_pubkey(&pubkey_of(&sha256(label)), network)
}
fn payout_address(network: Network) -> Address {
    addr(b"598-attack payout secret", network)
}
fn anchor_address(network: Network) -> Address {
    addr(b"598-attack anchor secret", network)
}

/// A 33-byte `0x02 || x` slot whose `x` has no curve point:
/// `x^3 + 7` is a quadratic non-residue mod p, so
/// `AffinePoint::from_bytes` cannot lift it and no `y` satisfies
/// `is_on_curve`. Found by search so the test does not hard-code
/// an `x` whose residue status a reader must take on faith.
fn off_curve_pubkey() -> [u8; 33] {
    for i in 0u8..=255 {
        let mut label = b"598-off-curve-candidate-".to_vec();
        label.push(i);
        let k = synthetic_pubkey(&label);
        if AffinePoint::from_bytes(&k).is_err() {
            return k;
        }
    }
    panic!("no off-curve candidate found");
}

fn make_pkg_with(
    label: &[u8],
    denomination: u64,
    holder: [u8; 33],
    operators: [[u8; 33]; 3],
) -> ExitPackage {
    let preimage = sha256(label);
    let vault = VaultDescriptor::new(
        VaultOuterForm::default_form(),
        denomination,
        holder,
        operators,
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

fn make_pkg(label: &[u8], denomination: u64) -> ExitPackage {
    make_pkg_with(label, denomination, holder_pubkey(), ops())
}

/// Build a position by struct literal, bypassing
/// `ExitPosition::new`'s validation — the attacker's route for
/// smuggling a corrupted mirrored package past construction.
/// Every entry point that matters (`validate`,
/// `build_unsigned_exit`, `audit_signed_exit`) re-validates.
fn unchecked_position(
    pkg: ExitPackage,
    payout: Address,
    anchor: Address,
    network: Network,
) -> ExitPosition {
    ExitPosition {
        package: pkg,
        payout_address: payout,
        anchor_address: anchor,
        expected_network: network,
    }
}

fn position_on(pkg: ExitPackage, network: Network) -> ExitPosition {
    ExitPosition::new(
        pkg,
        payout_address(network),
        anchor_address(network),
        network,
    )
    .unwrap()
}

fn live_state(pos: &ExitPosition) -> VaultUtxoState {
    VaultUtxoState {
        outpoint: pos.package.vault_outpoint,
        value_sats: pos.pegged_amount_sats(),
        script_pubkey: pos.package.vault.script_pubkey().unwrap(),
        spent: false,
    }
}

fn signed_exit(pos: &ExitPosition, fee_rate: u64) -> SerializedExit {
    build_signed_exit(
        pos,
        &live_state(pos),
        &holder_secret(),
        fee_rate,
        pos.package.vault.cltv_height(),
    )
    .unwrap()
}

/// Byte offset of `needle` inside `haystack` (first match).
fn find_subslice(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("needle must occur in the signed raw bytes")
}

// 540-F3 attack: a mirrored package whose holder (or any
// operator) pubkey is off-curve, `x >= p`, `0x04`-prefixed, or
// the all-zero infinity encoding must be refused by
// `validate` — and, end to end, `build_unsigned_exit` must
// refuse rather than emit unsignable unsigned bytes.
#[test]
fn validate_and_build_refuse_off_curve_pubkeys() {
    let at = FUNDING_HEIGHT + CLTV_INITIAL_DELAY;
    let bad_keys: [(&str, [u8; 33]); 4] = [
        ("off-curve x", off_curve_pubkey()),
        ("x >= p", {
            let mut k = [0xffu8; 33];
            k[0] = 0x02;
            k
        }),
        ("uncompressed 0x04 prefix in 33-byte slot", {
            let mut k = holder_pubkey();
            k[0] = 0x04;
            k
        }),
        ("all-zero infinity encoding", [0u8; 33]),
    ];
    for (kind, bad) in bad_keys {
        // Sanity: the bad slot is really not a usable point.
        assert!(
            AffinePoint::from_bytes(&bad)
                .map(|pt| pt.infinity || !pt.is_on_curve())
                .unwrap_or(true),
            "{kind}: test key must not be an on-curve point"
        );
        // Attack 1: off-curve holder.
        let pkg = make_pkg_with(b"598-f3-holder", 1_000_000, bad, ops());
        let pos = unchecked_position(
            pkg,
            payout_address(Network::Regtest),
            anchor_address(Network::Regtest),
            Network::Regtest,
        );
        assert_eq!(
            pos.validate(),
            Err(ExitWalletError::InvalidPubkey("holder pubkey")),
            "{kind}: holder pubkey must be refused by validate"
        );
        assert_eq!(
            build_unsigned_exit(&pos, &live_state(&pos), 2, at),
            Err(ExitWalletError::InvalidPubkey("holder pubkey")),
            "{kind}: no UnsignedExit may be emitted for an off-curve holder"
        );
        // Attack 2: off-curve operator, in each of the 3 slots.
        for slot in 0..3 {
            let mut bad_ops = ops();
            bad_ops[slot] = bad;
            // Keep the quorum distinctness check satisfiable so
            // the refusal observed is the curve check, not M1.
            if bad_ops.contains(&holder_pubkey()) {
                continue;
            }
            let pkg = make_pkg_with(b"598-f3-op", 1_000_000, holder_pubkey(), bad_ops);
            let pos = unchecked_position(
                pkg,
                payout_address(Network::Regtest),
                anchor_address(Network::Regtest),
                Network::Regtest,
            );
            assert_eq!(
                pos.validate(),
                Err(ExitWalletError::InvalidPubkey("operator pubkey")),
                "{kind}: operator slot {slot} must be refused by validate"
            );
            assert!(
                build_unsigned_exit(&pos, &live_state(&pos), 2, at).is_err(),
                "{kind}: no UnsignedExit may be emitted for off-curve operator slot {slot}"
            );
        }
    }
    // Control: the same shape with genuine on-curve keys in
    // every slot validates and builds.
    let pos = position_on(make_pkg(b"598-f3-ok", 1_000_000), Network::Regtest);
    assert!(pos.validate().is_ok());
    assert!(build_unsigned_exit(&pos, &live_state(&pos), 2, at).is_ok());
}

// #662 gap 1: sign a genuine exit, then mutate the raw bytes
// themselves (no re-serialization through the tx struct, the
// genuine witness stays attached). `audit_signed_exit` must
// refuse every mutated copy directly.
#[test]
fn audit_refuses_post_signing_raw_byte_mutation() {
    let pos = position_on(make_pkg(b"598-raw-mutation", 1_000_000), Network::Regtest);
    let signed = signed_exit(&pos, 3);
    // Control: the untouched signed bytes pass the audit.
    assert!(audit_signed_exit(&pos, &signed.raw).is_ok());

    // (a) Payout output mutation: flip one byte of the payout
    // scriptPubKey inside the raw signed bytes. The parsed
    // destination no longer matches the holder-reviewed one.
    let payout_spk = pos.payout_script_pubkey();
    let at = find_subslice(&signed.raw, &payout_spk);
    let mut raw = signed.raw.clone();
    raw[at + payout_spk.len() - 1] ^= 0x01;
    assert!(
        audit_signed_exit(&pos, &raw).is_err(),
        "post-signing payout-script byte flip must fail audit"
    );

    // (b) Payout amount mutation: the 8 little-endian value
    // bytes sit immediately before the payout scriptPubKey's
    // length prefix. Stealing one sat post-signing must fail —
    // the sighash covers the amount and the fee accounting is
    // pinned to the peg.
    assert!(at >= 9, "payout value+prefix must precede the script");
    let mut raw = signed.raw.clone();
    raw[at - 9] ^= 0x01;
    assert!(
        audit_signed_exit(&pos, &raw).is_err(),
        "post-signing payout-value byte flip must fail audit"
    );

    // (c) Nullifier mutation: flip one byte of the nullifier
    // inside the `OP_RETURN "MCEX" || nullifier` output, so the
    // exit would burn a different (note, vault) nullifier than
    // the audited position's.
    let nullifier = pos.package.nullifier;
    let at = find_subslice(&signed.raw, &nullifier);
    let mut raw = signed.raw.clone();
    raw[at] ^= 0x80;
    assert!(
        audit_signed_exit(&pos, &raw).is_err(),
        "post-signing nullifier byte flip must fail audit"
    );

    // (d) Witness signature mutation: flip one byte in the
    // middle of the genuine DER signature (length and trailing
    // SIGHASH_ALL untouched). ECDSA over the recomputed BIP-143
    // sighash must refuse it as `InvalidSignature`.
    let sig = signed.tx.inputs[0].witness[0].clone();
    assert!(sig.len() > 12);
    let at = find_subslice(&signed.raw, &sig);
    let mut raw = signed.raw.clone();
    raw[at + sig.len() / 2] ^= 0x01;
    assert_eq!(
        audit_signed_exit(&pos, &raw),
        Err(ExitWalletError::InvalidSignature),
        "post-signing witness-signature byte flip must fail audit as InvalidSignature"
    );

    // (e) Witness-script mutation: flip one byte of the vault
    // witness script revealed in the witness, keeping the
    // signature bytes genuine. The script no longer hashes to
    // this vault / no longer matches the position.
    let witness_script = pos.package.vault.witness_script();
    let at = find_subslice(&signed.raw, &witness_script);
    let mut raw = signed.raw.clone();
    raw[at + witness_script.len() - 1] ^= 0x01;
    assert!(
        audit_signed_exit(&pos, &raw).is_err(),
        "post-signing witness-script byte flip must fail audit"
    );

    // (f) Truncation and extension of the signed bytes: strict
    // canonical parsing refuses both, never repairs them.
    let truncated = &signed.raw[..signed.raw.len() - 1];
    assert!(
        audit_signed_exit(&pos, truncated).is_err(),
        "truncated signed bytes must fail audit"
    );
    let mut extended = signed.raw.clone();
    extended.push(0x00);
    assert!(
        audit_signed_exit(&pos, &extended).is_err(),
        "signed bytes with a trailing byte must fail audit"
    );
}

// #662 gap 2: signed-exit bytes genuinely built end to end
// for Testnet must be refused when fed, unchanged, into
// `audit_signed_exit` for a Mainnet position.
#[test]
fn audit_refuses_testnet_signed_bytes_under_mainnet() {
    let pkg = make_pkg(b"598-cross-network", 1_000_000);

    // Build and sign the complete exit for Testnet, and prove
    // the bytes are genuinely valid there (control).
    let testnet_pos = position_on(pkg.clone(), Network::Testnet);
    let signed = signed_exit(&testnet_pos, 2);
    assert!(
        audit_signed_exit(&testnet_pos, &signed.raw).is_ok(),
        "control: testnet audit must accept the testnet-built bytes"
    );

    // Attack 1 (direct entry-point network binding): a Mainnet
    // position object still carrying the Testnet destination
    // `Address` values the bytes were built for. The scripts
    // are byte-identical across networks, so only the bound
    // `expected_network` can refuse this — and it must, at
    // `audit_signed_exit` itself, as `NetworkMismatch`.
    let mainnet_pos = unchecked_position(
        pkg.clone(),
        payout_address(Network::Testnet),
        anchor_address(Network::Testnet),
        Network::Mainnet,
    );
    assert!(
        matches!(
            audit_signed_exit(&mainnet_pos, &signed.raw),
            Err(ExitWalletError::NetworkMismatch(_))
        ),
        "testnet-built bytes under a mainnet expectation must fail audit as NetworkMismatch"
    );

    // Attack 2: a well-formed Mainnet position (mainnet
    // destinations under different keys). The testnet bytes pay
    // the testnet position's scripts, not this position's, so
    // the audit's destination pinning must refuse them.
    let mainnet_pos = ExitPosition::new(
        pkg,
        addr(b"598 mainnet payout secret", Network::Mainnet),
        addr(b"598 mainnet anchor secret", Network::Mainnet),
        Network::Mainnet,
    )
    .unwrap();
    assert!(
        audit_signed_exit(&mainnet_pos, &signed.raw).is_err(),
        "testnet-built bytes must fail audit against a mainnet position"
    );

    // And the mirror image: the same bytes remain valid for
    // the Testnet position they were built for, proving the
    // refusals above are the network/destination binding and
    // not a broken fixture.
    assert!(audit_signed_exit(&testnet_pos, &signed.raw).is_ok());
}
