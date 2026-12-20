//! Adversarial tests for the #540 follow-up (540-F1..F4): the
//! pre-broadcast audit must verify the holder ECDSA signature over
//! the BIP-143 sighash, the position must bind a network and only
//! accept on-curve compressed pubkeys, and the fee must cover the
//! signed transaction's true vsize at the requested rate.

use mastercoin_shielded::exit_l1::*;
use mastercoin_shielded::exit_wallet::*;
use mastercoin_shielded::force_exit::*;
use mastercoin_shielded::sha256::sha256;
use mastercoin_tx::crypto::encode_der_sig;
use mastercoin_tx::{bip143_p2wsh_sighash, validate_compressed_pubkey, SecretKey};
use mastercoin_wire::address::Address;
use mastercoin_wire::tx::Transaction;
use mastercoin_wire::Network;

const FUNDING_HEIGHT: u32 = 800_000;

fn holder_secret() -> [u8; 32] {
    sha256(b"540-audit test holder secret (regtest only)")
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
        real_pubkey(b"540-op1"),
        real_pubkey(b"540-op2"),
        real_pubkey(b"540-op3"),
    ]
}
fn addr(label: &[u8], network: Network) -> Address {
    Address::p2wpkh_from_pubkey(&pubkey_of(&sha256(label)), network)
}
fn payout_address() -> Address {
    addr(b"540 payout secret", Network::Regtest)
}
fn anchor_address() -> Address {
    addr(b"540 anchor secret", Network::Regtest)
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

fn signed_exit(pos: &ExitPosition, fee_rate: u64) -> SerializedExit {
    let state = live_state(pos);
    build_signed_exit(
        pos,
        &state,
        &holder_secret(),
        fee_rate,
        pos.package.vault.cltv_height(),
    )
    .unwrap()
}

/// Re-serialize `signed` with its witness signature replaced.
fn with_signature(signed: &SerializedExit, sig: Vec<u8>) -> Vec<u8> {
    let mut tx = signed.tx.clone();
    tx.inputs[0].witness[0] = sig;
    tx.serialize()
}

/// secp256k1 group order.
const SECP_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

fn sub_be(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let v = a[i] as i16 - b[i] as i16 - borrow;
        if v < 0 {
            out[i] = (v + 256) as u8;
            borrow = 1;
        } else {
            out[i] = v as u8;
            borrow = 0;
        }
    }
    assert_eq!(borrow, 0);
    out
}

fn der_int_32(der: &[u8], pos: &mut usize) -> [u8; 32] {
    assert_eq!(der[*pos], 0x02);
    let len = der[*pos + 1] as usize;
    *pos += 2;
    let slice = &der[*pos..*pos + len];
    *pos += len;
    let trimmed = if slice[0] == 0 { &slice[1..] } else { slice };
    let mut out = [0u8; 32];
    out[32 - trimmed.len()..].copy_from_slice(trimmed);
    out
}

/// Turn a valid low-S DER signature into its high-S malleation.
fn high_s_malleation(der_with_sighash: &[u8]) -> Vec<u8> {
    let der = &der_with_sighash[..der_with_sighash.len() - 1];
    assert_eq!(der[0], 0x30);
    let mut pos = 2usize;
    let r = der_int_32(der, &mut pos);
    let s = der_int_32(der, &mut pos);
    let s_high = sub_be(&SECP_N, &s);
    let mut out = encode_der_sig(&r, &s_high);
    out.push(0x01); // SIGHASH_ALL
    out
}

fn off_curve_pubkey() -> [u8; 33] {
    for i in 0u8..=255 {
        let mut label = b"540-off-curve-candidate-".to_vec();
        label.push(i);
        let k = synthetic_pubkey(&label);
        if validate_compressed_pubkey(&k).is_err() {
            return k;
        }
    }
    panic!("no off-curve candidate found");
}

// 540-F1: garbage DER, high-S and wrong-key signatures must all be
// refused by the pre-broadcast audit, while the genuine signature
// passes.
#[test]
fn audit_refuses_garbage_high_s_and_wrong_key_signatures() {
    let pos = position(make_pkg(b"540-f1", 1_000_000));
    let signed = signed_exit(&pos, 3);
    assert!(audit_signed_exit(&pos, &signed.raw).is_ok());

    // Garbage DER (right shape for the strict parser: >=9 bytes,
    // trailing SIGHASH_ALL) is not a signature at all.
    let mut garbage = vec![0xaau8; 20];
    garbage.push(0x01);
    let raw = with_signature(&signed, garbage);
    assert_eq!(
        audit_signed_exit(&pos, &raw),
        Err(ExitWalletError::InvalidSignature),
        "garbage DER must fail audit"
    );

    // High-S malleation of the genuine signature.
    let genuine = signed.tx.inputs[0].witness[0].clone();
    let raw = with_signature(&signed, high_s_malleation(&genuine));
    assert_eq!(
        audit_signed_exit(&pos, &raw),
        Err(ExitWalletError::InvalidSignature),
        "high-S signature must fail audit"
    );

    // A well-formed low-S signature by the wrong key over the same
    // BIP-143 sighash.
    let sighash = bip143_p2wsh_sighash(
        &signed.tx,
        0,
        &pos.package.vault.witness_script(),
        pos.pegged_amount_sats(),
    )
    .unwrap();
    let other = SecretKey::from_bytes(sha256(b"540 not the holder"), Network::Regtest).unwrap();
    let mut wrong = other.sign_ecdsa_der(&sighash);
    wrong.push(0x01);
    let raw = with_signature(&signed, wrong);
    assert_eq!(
        audit_signed_exit(&pos, &raw),
        Err(ExitWalletError::InvalidSignature),
        "wrong-key signature must fail audit"
    );

    // A genuine holder signature over a *different* sighash (e.g. a
    // signature lifted from another exit) must also fail: flip a
    // payout byte's worth of sighash by signing a tampered copy.
    let mut tampered_tx: Transaction = signed.tx.clone();
    tampered_tx.outputs[0].value -= 1;
    let other_sighash = bip143_p2wsh_sighash(
        &tampered_tx,
        0,
        &pos.package.vault.witness_script(),
        pos.pegged_amount_sats(),
    )
    .unwrap();
    let holder = SecretKey::from_bytes(holder_secret(), Network::Regtest).unwrap();
    let mut lifted = holder.sign_ecdsa_der(&other_sighash);
    lifted.push(0x01);
    let raw = with_signature(&signed, lifted);
    assert_eq!(
        audit_signed_exit(&pos, &raw),
        Err(ExitWalletError::InvalidSignature),
        "signature over a different sighash must fail audit"
    );
}

// 540-F2: payout and anchor addresses must both be on the
// position's expected network.
#[test]
fn position_refuses_wrong_network_payout_or_anchor() {
    let pkg = make_pkg(b"540-f2", 100_000);
    // Mainnet payout into a regtest position.
    assert!(
        matches!(
            ExitPosition::new(
                pkg.clone(),
                addr(b"540 payout secret", Network::Mainnet),
                anchor_address(),
                Network::Regtest,
            ),
            Err(ExitWalletError::NetworkMismatch(_))
        ),
        "wrong-network payout must be refused"
    );
    // Mainnet anchor into a regtest position.
    assert!(
        matches!(
            ExitPosition::new(
                pkg.clone(),
                payout_address(),
                addr(b"540 anchor secret", Network::Mainnet),
                Network::Regtest,
            ),
            Err(ExitWalletError::NetworkMismatch(_))
        ),
        "wrong-network anchor must be refused"
    );
    // Testnet is not regtest either, even though the scriptPubKeys
    // are byte-identical: swapping *both* destinations does not
    // move the bound expectation.
    assert!(
        ExitPosition::new(
            pkg.clone(),
            addr(b"540 payout secret", Network::Testnet),
            addr(b"540 anchor secret", Network::Testnet),
            Network::Regtest,
        )
        .is_err(),
        "testnet addresses must be refused for a regtest position"
    );
    // The binding is independent: regtest addresses under a
    // mainnet expectation are refused too.
    assert!(
        ExitPosition::new(pkg, payout_address(), anchor_address(), Network::Mainnet).is_err(),
        "regtest addresses must be refused for a mainnet position"
    );
}

// 540-F3: holder and operator pubkeys must be valid compressed
// secp256k1 points (on-curve, 0x02/0x03 prefix).
#[test]
fn position_refuses_off_curve_or_uncompressed_pubkeys() {
    // Off-curve holder.
    let pkg = make_pkg_with(b"540-f3-holder", 100_000, off_curve_pubkey(), ops());
    assert!(
        matches!(
            ExitPosition::new(pkg, payout_address(), anchor_address(), Network::Regtest),
            Err(ExitWalletError::InvalidPubkey("holder pubkey"))
        ),
        "off-curve holder pubkey must be refused"
    );
    // Uncompressed-prefix holder (0x04 in a 33-byte slot).
    let mut uncompressed = holder_pubkey();
    uncompressed[0] = 0x04;
    let pkg = make_pkg_with(b"540-f3-uncomp", 100_000, uncompressed, ops());
    assert!(
        ExitPosition::new(pkg, payout_address(), anchor_address(), Network::Regtest).is_err(),
        "uncompressed-prefix holder pubkey must be refused"
    );
    // Off-curve operator.
    let mut bad_ops = ops();
    bad_ops[1] = off_curve_pubkey();
    let pkg = make_pkg_with(b"540-f3-op", 100_000, holder_pubkey(), bad_ops);
    assert!(
        matches!(
            ExitPosition::new(pkg, payout_address(), anchor_address(), Network::Regtest),
            Err(ExitWalletError::InvalidPubkey("operator pubkey"))
        ),
        "off-curve operator pubkey must be refused"
    );
    // A position whose stored package is corrupted after
    // construction is refused by validate() (and hence by every
    // build/audit entry point, which all call it).
    let pos = position(make_pkg(b"540-f3-ok", 100_000));
    assert!(pos.validate().is_ok());
    let mut swapped = pos.clone();
    swapped.payout_address = addr(b"540 payout secret", Network::Mainnet);
    assert!(
        matches!(
            swapped.validate(),
            Err(ExitWalletError::NetworkMismatch(_))
        ),
        "post-construction network swap must be refused by validate"
    );
}

// 540-F4: the fee must cover the signed transaction's true vsize
// at the requested rate, and an underpaid signed exit must fail
// audit even when its signature is genuine.
#[test]
fn fee_covers_true_vsize_and_underfee_fails_audit() {
    let pos = position(make_pkg(b"540-f4", 1_000_000));
    for rate in [1u64, 2, 5] {
        let signed = signed_exit(&pos, rate);
        assert!(
            signed.vsize <= EXIT_TX_MAX_VSIZE_VB,
            "measured vsize {} must stay within the fee bound {}",
            signed.vsize,
            EXIT_TX_MAX_VSIZE_VB
        );
        assert_eq!(signed.fee_sats, EXIT_TX_MAX_VSIZE_VB * rate);
        assert!(
            signed.fee_sats >= signed.vsize * rate,
            "fee {} must cover vsize {} at rate {}",
            signed.fee_sats,
            signed.vsize,
            rate
        );
        assert!(audit_signed_exit(&pos, &signed.raw).is_ok());
        assert!(audit_signed_exit_with_fee_rate(&pos, &signed.raw, rate).is_ok());
    }
    // An exit built at 1 sat/vB does not satisfy a 5 sat/vB audit:
    // the rate-aware audit refuses what the 1 sat/vB audit accepts.
    let cheap_rate = signed_exit(&pos, 1);
    assert!(audit_signed_exit(&pos, &cheap_rate.raw).is_ok());
    assert!(
        matches!(
            audit_signed_exit_with_fee_rate(&pos, &cheap_rate.raw, 5),
            Err(ExitWalletError::FeeBelowTrueVsize { .. })
        ),
        "exit underpaying the audited rate must be refused"
    );
    assert_eq!(
        audit_signed_exit_with_fee_rate(&pos, &cheap_rate.raw, 0),
        Err(ExitWalletError::ZeroFeeRate)
    );

    // Hand-built descriptor paying a 10-sat fee (genuinely signed
    // through the L1 serializer, which does not rate-check): the
    // audit must refuse it, because 10 sats cannot relay a
    // ~230 vB transaction at even 1 sat/vB.
    let at = pos.package.vault.cltv_height();
    let mut exit = build_unilateral_exit(&pos.package, 1, at).unwrap();
    exit.payout_sats += exit.fee_sats - 10;
    exit.fee_sats = 10;
    let cheap = serialize_exit_tx(
        &exit,
        &pos.package,
        &holder_secret(),
        &payout_address().script_pubkey(),
        &anchor_address().script_pubkey(),
    )
    .unwrap();
    assert!(cheap.fee_sats < cheap.vsize);
    assert!(
        matches!(
            audit_signed_exit(&pos, &cheap.raw),
            Err(ExitWalletError::FeeBelowTrueVsize { .. })
        ),
        "underpaid exit (fee < true vsize at 1 sat/vB) must fail audit"
    );
}
