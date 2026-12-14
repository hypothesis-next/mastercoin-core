//! Phase 4 security gate **P4-F8** integration tests for `rust/crates/mastercoin-shielded`:
//! 1. Volatile memory zeroization (`SecretBytes`, `SecretScalar`) + redacted `Debug` + `ct_eq_bytes`.
//! 2. Branchless constant-time `Fe`, `JacPoint::add_ct`, `JacPoint::double_ct`, `mul_g_ct`, and `scalar_mul_ct` parity across all edge cases (`0`, `1`, `2`, `P+P`, `P+(-P)`, `N-1`, random).
//! 3. Multi-threaded Rust 2-of-3 `OperatorSignerServer` + `QuorumCoordinator` checkpoint signing
//!    (3/3 online, 1/3 offline tolerance, 2/3 offline rejection, wrong Bearer token 401 rejection).
//! 4. End-to-end M2 single-nullifier Triptych blinded multi-asset transfer + WAL crash-truncate recovery.

use std::collections::BTreeMap;
use std::io::Write;
use std::process::Command;

use mastercoin_shielded::operator::{OperatorEndpoint, OperatorSigner, OperatorSignerServer, QuorumCoordinator};
use mastercoin_shielded::secp256k1::{
    generator_h, mul_g, mul_g_ct, pedersen_commit_asset, random_scalar_from_urandom, scalar_mul,
    scalar_mul_ct, AffinePoint, JacPoint, Scalar,
};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::shielded_m2::{
    prove_transfer_m2, verify_transfer_m2, BlindedOutputSpecM2, DecoyInputWitnessM2,
    ShieldedTransferM2,
};
use mastercoin_shielded::wal::{append_wal_record, recover_wal_truncate, replay_wal, WAL_MAGIC};
use mastercoin_shielded::zeroize::{ct_eq_bytes, zeroize_bytes, SecretBytes, SecretScalar};
use mastercoin_wire::hex;

#[test]
fn test_p4_f8_zeroize_and_ct_eq() {
    let mut raw = [0xAAu8; 32];
    zeroize_bytes(&mut raw);
    assert_eq!(raw, [0u8; 32]);

    let mut sb = SecretBytes::new([0x55u8; 32]);
    assert_eq!(format!("{:?}", sb), "SecretBytes<32>([redacted])");
    sb.zeroize();
    assert_eq!(sb.as_bytes(), &[0u8; 32]);

    let mut ss = SecretScalar::new(Scalar::from_u64(0xdead_beef));
    assert_eq!(ss, SecretScalar::new(Scalar::from_u64(0xdead_beef)));
    assert_ne!(ss, SecretScalar::new(Scalar::from_u64(0xdead_beee)));
    assert_eq!(format!("{:?}", ss), "SecretScalar([redacted])");
    ss.zeroize();
    assert!(ss.expose_ref().is_zero());

    assert!(ct_eq_bytes(b"token-abc", b"token-abc"));
    assert!(!ct_eq_bytes(b"token-abc", b"token-abd"));
    assert!(!ct_eq_bytes(b"short", b"longer"));
}

#[test]
fn test_p4_f8_branchless_ct_jacobian_and_scalar_mul_parity() {
    let g_jac = AffinePoint::G.to_jac();
    let neg_g_jac = AffinePoint::G.neg().to_jac();

    // Exceptional cases: P + INF, INF + P, P + P (doubling), P + (-P) (infinity)
    assert_eq!(g_jac.add_ct(JacPoint::INFINITY).to_affine(), AffinePoint::G);
    assert_eq!(JacPoint::INFINITY.add_ct(g_jac).to_affine(), AffinePoint::G);
    assert_eq!(g_jac.add_ct(g_jac).to_affine(), g_jac.double_ct().to_affine());
    assert!(g_jac.add_ct(neg_g_jac).to_affine().infinity);
    assert!(JacPoint::INFINITY.double_ct().to_affine().infinity);

    // Full scalar parity across edge scalars
    let h = generator_h();
    let scalars = [
        Scalar::ZERO,
        Scalar::ONE,
        Scalar::from_u64(2),
        Scalar::ZERO.sub(Scalar::ONE),
        random_scalar_from_urandom(),
        random_scalar_from_urandom(),
    ];
    for &s in &scalars {
        assert_eq!(mul_g_ct(s), mul_g(s));
        assert_eq!(scalar_mul_ct(s, h), scalar_mul(s, h));
    }
}

#[test]
fn test_p4_f8_rust_2of3_operator_quorum_and_auth() {
    let tok1 = sha256(b"op1-token");
    let tok2 = sha256(b"op2-token");
    let tok3 = sha256(b"op3-token");

    let mut s1 = OperatorSignerServer::start(
        "127.0.0.1:0",
        OperatorSigner::new("op1", random_scalar_from_urandom(), tok1).unwrap(),
    )
    .unwrap();
    let mut s2 = OperatorSignerServer::start(
        "127.0.0.1:0",
        OperatorSigner::new("op2", random_scalar_from_urandom(), tok2).unwrap(),
    )
    .unwrap();
    let mut s3 = OperatorSignerServer::start(
        "127.0.0.1:0",
        OperatorSigner::new("op3", random_scalar_from_urandom(), tok3).unwrap(),
    )
    .unwrap();

    let endpoints = vec![
        OperatorEndpoint {
            operator_id: "op1".to_string(),
            addr: s1.bind_addr.clone(),
            pubkey_bytes: s1.pubkey_bytes,
            bearer_token_hex: hex::encode(&tok1),
        },
        OperatorEndpoint {
            operator_id: "op2".to_string(),
            addr: s2.bind_addr.clone(),
            pubkey_bytes: s2.pubkey_bytes,
            bearer_token_hex: hex::encode(&tok2),
        },
        OperatorEndpoint {
            operator_id: "op3".to_string(),
            addr: s3.bind_addr.clone(),
            pubkey_bytes: s3.pubkey_bytes,
            bearer_token_hex: hex::encode(&tok3),
        },
    ];
    let mut pubkeys = BTreeMap::new();
    for ep in &endpoints {
        pubkeys.insert(ep.operator_id.clone(), ep.pubkey_bytes);
    }

    let pool_id = sha256(b"p4-f8-pool");
    let root = sha256(b"p4-f8-state-root");

    // 1. All 3 online -> 3/3 attestations collected and verified against 2-of-3 quorum
    let coord = QuorumCoordinator::new(endpoints.clone(), 2);
    let (cp, errs) = coord.collect_checkpoint(pool_id, 1, root).expect("3/3 online");
    assert!(errs.is_empty());
    assert_eq!(cp.attestations.len(), 3);
    assert!(cp.verify_quorum(&pubkeys, 2));

    // 2. Wrong Bearer token on op1 & op2 -> quorum rejected (401 Unauthorized)
    let mut bad_eps = endpoints.clone();
    bad_eps[0].bearer_token_hex = hex::encode(&[0u8; 32]);
    bad_eps[1].bearer_token_hex = hex::encode(&[0u8; 32]);
    let bad_coord = QuorumCoordinator::new(bad_eps, 2);
    assert!(bad_coord.collect_checkpoint(pool_id, 2, root).is_err());

    // 3. Stop 1 operator (op3 offline) -> 2-of-3 quorum STILL succeeds
    s3.stop();
    let (cp2, errs2) = coord.collect_checkpoint(pool_id, 3, root).expect("2/3 online");
    assert_eq!(cp2.attestations.len(), 2);
    assert_eq!(errs2.len(), 1);
    assert!(cp2.verify_quorum(&pubkeys, 2));

    // 4. Stop 2nd operator (op2 offline) -> only 1/3 online, quorum MUST fail
    s2.stop();
    assert!(coord.collect_checkpoint(pool_id, 4, root).is_err());

    s1.stop();
}

#[test]
fn test_p4_f8_m2_single_nullifier_and_wal_recovery() {
    let pool_id = sha256(b"p4-f8-m2-pool");
    let assets = [1u32, 31u32];
    let sk = random_scalar_from_urandom();
    let pk = mul_g_ct(sk);
    let bl = random_scalar_from_urandom();
    let amt = 500_000_000u64;

    let mut notes = Vec::new();
    for i in 0..8 {
        if i == 3 {
            notes.push((pedersen_commit_asset(amt, bl, 1), pk));
        } else {
            notes.push((
                pedersen_commit_asset(1000 + i, random_scalar_from_urandom(), 1),
                mul_g_ct(random_scalar_from_urandom()),
            ));
        }
    }

    let witness = DecoyInputWitnessM2 {
        ring_indices: vec![0, 1, 2, 3, 4, 5, 6, 7],
        secret_pos_in_ring: 3,
        amount: amt,
        asset_id: 1,
        blinding: bl,
        note_sk: sk,
    };
    let out_spec = BlindedOutputSpecM2 {
        amount: amt,
        asset_id: 1,
        note_pk: mul_g_ct(random_scalar_from_urandom()).to_bytes(),
        envelope_bytes: vec![0u8; 96],
        r_a: None,
        r_v: None,
    };

    let (tx, _) = prove_transfer_m2(&notes, pool_id, &assets, &[witness], &[out_spec], &[]).unwrap();
    let raw = tx.serialize();
    let decoded = ShieldedTransferM2::deserialize(&raw).unwrap();
    verify_transfer_m2(&notes, &pool_id, &assets, &decoded).unwrap();

    // Persist to WAL, inject crash tail, recover_wal_truncate, append again
    let tmp = std::env::temp_dir().join("mastercoin_shielded_p4_f8_wal.bin");
    let _ = std::fs::remove_file(&tmp);
    append_wal_record(&tmp, &raw).unwrap();
    {
        let mut f = std::fs::OpenOptions::new().append(true).open(&tmp).unwrap();
        f.write_all(&WAL_MAGIC).unwrap();
        f.write_all(&123u32.to_be_bytes()).unwrap();
        f.write_all(b"torn").unwrap();
    }
    let (recs, torn) = recover_wal_truncate(&tmp).unwrap();
    assert_eq!(recs.len(), 1);
    assert_eq!(torn, 12);
    append_wal_record(&tmp, b"epoch-1-checkpoint").unwrap();
    let (recs2, tail2) = replay_wal(&tmp).unwrap();
    assert_eq!(tail2, 0);
    assert_eq!(recs2.len(), 2);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn test_p4_f8_operator_binary_help_smoke() {
    let bin = env!("CARGO_BIN_EXE_mastercoin-shielded-operator");
    let out = Command::new(bin).arg("--help").output().expect("run --help");
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("mastercoin-shielded-operator"));
}
