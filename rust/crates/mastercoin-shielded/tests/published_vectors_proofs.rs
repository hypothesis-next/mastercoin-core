//! Differential + negative coverage for the zero-knowledge proof
//! primitives in `mastercoin-shielded`: Bulletproofs (`bulletproofs`),
//! Triptych (`triptych`), and asset surjection proofs (`surjection`).
//!
//! Published-vector status per primitive (checked 2026-12-20):
//! - Bulletproofs (Buenz et al. 2018): the reference vectors published by
//!   `dalek-cryptography/bulletproofs` are over Ristretto255 with a SHA-512
//!   transcript. This crate implements the same protocol over secp256k1 with
//!   Mastercoin domain separators and hash-to-curve generators, so no
//!   published byte vector can apply. Coverage here is therefore
//!   differential: randomized prove/verify round-trips where the verifier's
//!   commitment is rebuilt through the independent `pedersen_commit` path,
//!   plus systematic field-by-field tampering.
//! - Triptych (Groth-Kohlweiss 2015 / Noether 2020): the reference
//!   implementations (Monero/Sarang) are over Ed25519. This crate is a
//!   secp256k1 port with its own NUMS generators and Fiat-Shamir domains,
//!   so again no published byte vector applies. Coverage is differential
//!   round-trips at depths 1..=3 plus an independent nullifier relation
//!   check (sk * J == U) recomputed with the generic scalar ladder.
//! - Asset surjection (Mueller / Elements-style 1-of-K AOS ring over
//!   blinded asset tags): no published vectors exist for this
//!   domain-separated variant. Differential round-trips over K and secret
//!   position, with the tag relation (tag - H_asset == r_a * G) checked
//!   through the non-CT path.
//!
//! Every negative case must be a clean rejection (`false` / `Err`), never
//! a panic; several malformed-encodings tests exist solely to pin that.

use mastercoin_shielded::bulletproofs::{
    prove_bulletproof_64, prove_bulletproof_64_with_base, verify_bulletproof_64,
    verify_bulletproof_64_with_base, BulletproofRangeProof,
};
use mastercoin_shielded::secp256k1::{
    asset_generator, generator_h, mul_g, pedersen_commit, point_add, point_sub, scalar_mul,
    to_be_bytes as limbs_to_be, AffinePoint, Fe, Scalar, N,
};
use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::surjection::{
    blind_asset_tag, prove_asset_surjection, verify_asset_surjection, AssetSurjectionProof,
};
use mastercoin_shielded::triptych::{
    compute_triptych_nullifier, generator_u, padded_triptych_ring, prove_triptych, verify_triptych,
    TriptychProof, MAX_DEPTH,
};

/// Deterministic scalar from a seed string, via SHA-256 (never zero here;
/// asserted at each use site that relies on it).
fn det_scalar(seed: &str) -> Scalar {
    Scalar::from_be_bytes_mod_n(&sha256(seed.as_bytes()))
}
fn n_bytes() -> [u8; 32] {
    limbs_to_be(&N)
}

// ---------------------------------------------------------------------------
// Bulletproofs
// ---------------------------------------------------------------------------

#[test]
fn bulletproofs_roundtrip_boundary_values() {
    let ctx = b"published-vectors:bp:ctx";
    for (i, value) in [0u64, 1, 2, u64::MAX, 0x0123_4567_89ab_cdef]
        .iter()
        .enumerate()
    {
        let gamma = det_scalar(&format!("bp-gamma-{i}"));
        assert!(!gamma.is_zero());
        let proof = prove_bulletproof_64(*value, gamma, ctx);
        // Commitment rebuilt through the independent Pedersen helper.
        let commit = pedersen_commit(*value, gamma);
        assert!(verify_bulletproof_64(commit, &proof, ctx), "value {value}");
        // Wrong value / wrong blinding / wrong context must all reject.
        assert!(!verify_bulletproof_64(
            pedersen_commit(value.wrapping_add(1), gamma),
            &proof,
            ctx
        ));
        assert!(!verify_bulletproof_64(
            pedersen_commit(*value, gamma.add(Scalar::ONE)),
            &proof,
            ctx
        ));
        assert!(!verify_bulletproof_64(commit, &proof, b"other-context"));
        // Serialization round-trip preserves acceptance.
        let bytes = proof.serialize();
        assert_eq!(bytes.len(), BulletproofRangeProof::BYTE_LEN);
        assert_eq!(bytes.len(), 688);
        let decoded = BulletproofRangeProof::deserialize(&bytes).expect("round-trip decode");
        assert!(verify_bulletproof_64(commit, &decoded, ctx));
    }
}

#[test]
fn bulletproofs_asset_base_variant() {
    let ctx = b"published-vectors:bp:asset";
    let base = asset_generator(7);
    let gamma = det_scalar("bp-asset-gamma");
    let value = 1_000_000u64;
    let proof = prove_bulletproof_64_with_base(value, gamma, base, ctx);
    // Commitment under the asset base, expanded via the generic ladder.
    let commit = point_add(scalar_mul(Scalar::from_u64(value), base), mul_g(gamma));
    assert!(verify_bulletproof_64_with_base(commit, base, &proof, ctx));
    assert!(
        !verify_bulletproof_64_with_base(commit, asset_generator(8), &proof, ctx),
        "wrong base rejects"
    );
    assert!(
        !verify_bulletproof_64(commit, &proof, ctx),
        "default H base must not accept an asset-base proof"
    );
}

#[test]
fn bulletproofs_tampered_fields_reject() {
    let ctx = b"published-vectors:bp:tamper";
    let gamma = det_scalar("bp-tamper-gamma");
    let proof = prove_bulletproof_64(42, gamma, ctx);
    let commit = pedersen_commit(42, gamma);
    assert!(verify_bulletproof_64(commit, &proof, ctx));

    let mut p = proof.clone();
    p.tau_x = p.tau_x.add(Scalar::ONE);
    assert!(!verify_bulletproof_64(commit, &p, ctx), "tau_x + 1");
    let mut p = proof.clone();
    p.mu = p.mu.add(Scalar::ONE);
    assert!(!verify_bulletproof_64(commit, &p, ctx), "mu + 1");
    let mut p = proof.clone();
    p.t_hat = p.t_hat.add(Scalar::ONE);
    assert!(!verify_bulletproof_64(commit, &p, ctx), "t_hat + 1");
    let mut p = proof.clone();
    p.ipa_a = p.ipa_a.add(Scalar::ONE);
    assert!(!verify_bulletproof_64(commit, &p, ctx), "ipa_a + 1");
    let mut p = proof.clone();
    p.ipa_b = p.ipa_b.add(Scalar::ONE);
    assert!(!verify_bulletproof_64(commit, &p, ctx), "ipa_b + 1");
    // Swap two L points and an L with an R.
    let mut p = proof.clone();
    p.l_vec.swap(0, 1);
    assert!(!verify_bulletproof_64(commit, &p, ctx), "L swap");
    let mut p = proof.clone();
    std::mem::swap(&mut p.l_vec[0], &mut p.r_vec[0]);
    assert!(!verify_bulletproof_64(commit, &p, ctx), "L/R swap");
    // Replace each leading point with G and with the infinity encoding.
    let g_bytes = AffinePoint::G.to_bytes();
    for slot in 0..4 {
        let mut p = proof.clone();
        match slot {
            0 => p.a_pt = g_bytes,
            1 => p.s_pt = g_bytes,
            2 => p.t1_pt = g_bytes,
            _ => p.t2_pt = g_bytes,
        }
        assert!(
            !verify_bulletproof_64(commit, &p, ctx),
            "point slot {slot} := G"
        );
        let mut p = proof.clone();
        match slot {
            0 => p.a_pt = [0u8; 33],
            1 => p.s_pt = [0u8; 33],
            2 => p.t1_pt = [0u8; 33],
            _ => p.t2_pt = [0u8; 33],
        }
        assert!(
            !verify_bulletproof_64(commit, &p, ctx),
            "point slot {slot} := infinity"
        );
    }
    // Off-curve / malformed point bytes inside a proof: clean false.
    let mut p = proof.clone();
    p.a_pt = [0x02; 33]; // x = 0x0202.. may or may not lift; either way no panic
    let _ = verify_bulletproof_64(commit, &p, ctx);
    let mut p = proof.clone();
    p.a_pt[0] = 0x04;
    assert!(!verify_bulletproof_64(commit, &p, ctx), "bad prefix");
    // Infinity / off-curve verifier inputs.
    assert!(!verify_bulletproof_64(AffinePoint::INFINITY, &proof, ctx));
    let off_curve = AffinePoint {
        x: Fe::ZERO,
        y: Fe::from_u64(1),
        infinity: false,
    };
    assert!(!off_curve.is_on_curve());
    assert!(!verify_bulletproof_64(off_curve, &proof, ctx));
    assert!(!verify_bulletproof_64_with_base(
        commit,
        AffinePoint::INFINITY,
        &proof,
        ctx
    ));
    // H itself is on curve (guard against a broken NUMS derivation).
    assert!(generator_h().is_on_curve());
}

#[test]
fn bulletproofs_deserialize_negatives_no_panic() {
    let gamma = det_scalar("bp-de-gamma");
    let proof = prove_bulletproof_64(7, gamma, b"ctx");
    let bytes = proof.serialize();
    for bad_len in [
        0usize,
        1,
        100,
        bytes.len() - 1,
        bytes.len() + 1,
        2 * bytes.len(),
    ] {
        let mut buf = vec![0u8; bad_len];
        let take = bad_len.min(bytes.len());
        buf[..take].copy_from_slice(&bytes[..take]);
        assert!(
            BulletproofRangeProof::deserialize(&buf).is_err(),
            "len {bad_len}"
        );
    }
    // Out-of-range scalars at each scalar slot (offsets: 4*33 = 132, then
    // tau_x, mu, t_hat; ipa_a/ipa_b trail the 12 IPA points).
    let scalar_offsets = [132usize, 164, 196, 624, 656];
    for off in scalar_offsets {
        let mut bad = bytes.clone();
        bad[off..off + 32].copy_from_slice(&n_bytes());
        assert!(
            BulletproofRangeProof::deserialize(&bad).is_err(),
            "scalar == N at {off}"
        );
        let mut bad = bytes.clone();
        bad[off..off + 32].copy_from_slice(&[0xff; 32]);
        assert!(
            BulletproofRangeProof::deserialize(&bad).is_err(),
            "scalar == 2^256-1 at {off}"
        );
    }
    // All-zero and all-0xff buffers of the right length: clean outcomes.
    assert!(BulletproofRangeProof::deserialize(&vec![0xff; bytes.len()]).is_err());
    let zeros = BulletproofRangeProof::deserialize(&vec![0u8; bytes.len()])
        .expect("zero scalars are in range");
    let commit = pedersen_commit(7, gamma);
    assert!(
        !verify_bulletproof_64(commit, &zeros, b"ctx"),
        "zero proof never verifies"
    );
}

// ---------------------------------------------------------------------------
// Triptych
// ---------------------------------------------------------------------------

struct RingFixture {
    ring: Vec<(AffinePoint, AffinePoint)>,
    secret_index: usize,
    sk: Scalar,
    delta: Scalar,
    c_in: AffinePoint,
    j: AffinePoint,
}

fn triptych_fixture(depth: usize, secret_index: usize, tag: &str) -> RingFixture {
    let n = 1usize << depth;
    let mut ring = Vec::with_capacity(n);
    let mut secret = None;
    for i in 0..n {
        let sk_i = det_scalar(&format!("{tag}-sk-{i}"));
        let blind_i = det_scalar(&format!("{tag}-blind-{i}"));
        let p_i = mul_g(sk_i);
        let c_i = pedersen_commit(100 + i as u64, blind_i);
        if i == secret_index {
            secret = Some((sk_i, c_i));
        }
        ring.push((c_i, p_i));
    }
    let (sk, c_l) = secret.unwrap();
    let delta = det_scalar(&format!("{tag}-delta"));
    let c_in = point_add(c_l, mul_g(delta));
    let j = compute_triptych_nullifier(sk);
    RingFixture {
        ring,
        secret_index,
        sk,
        delta,
        c_in,
        j,
    }
}

#[test]
fn triptych_nullifier_relation_independent() {
    // J = sk^-1 * U, so sk * J must recover U via the generic ladder -
    // a relation independent of the nullifier helper's own code path.
    let sk = det_scalar("trip-nf-sk");
    let j = compute_triptych_nullifier(sk);
    assert!(j.is_on_curve());
    assert_eq!(scalar_mul(sk, j), generator_u());
    assert_eq!(compute_triptych_nullifier(sk), j, "deterministic");
    assert_ne!(compute_triptych_nullifier(det_scalar("trip-nf-sk-2")), j);
    // sk = 0 has no inverse; the ladder defines inv(0) = 0, yielding the
    // point at infinity - pinned here as no-panic behaviour, and every
    // verifier entry point rejects infinity as a nullifier (see below).
    assert_eq!(
        compute_triptych_nullifier(Scalar::ZERO),
        AffinePoint::INFINITY
    );
}

#[test]
fn triptych_roundtrip_small_depths() {
    let msg = b"published-vectors:triptych:msg";
    for (depth, idx) in [(1usize, 1usize), (2, 0), (2, 3), (3, 5)] {
        let fx = triptych_fixture(depth, idx, &format!("trip-d{depth}-i{idx}"));
        let proof = prove_triptych(
            &fx.ring,
            depth,
            fx.secret_index,
            fx.delta,
            fx.sk,
            fx.c_in,
            fx.j,
            msg,
        )
        .expect("prove");
        assert!(
            verify_triptych(&fx.ring, fx.c_in, fx.j, msg, &proof),
            "depth {depth}"
        );
        // Wrong message / nullifier / blinded commitment reject.
        assert!(!verify_triptych(
            &fx.ring,
            fx.c_in,
            fx.j,
            b"other-msg",
            &proof
        ));
        let j_wrong = compute_triptych_nullifier(det_scalar("trip-wrong-sk"));
        assert!(!verify_triptych(&fx.ring, fx.c_in, j_wrong, msg, &proof));
        let c_wrong = point_add(fx.c_in, AffinePoint::G);
        assert!(!verify_triptych(&fx.ring, c_wrong, fx.j, msg, &proof));
        assert!(
            !verify_triptych(&fx.ring, fx.c_in, AffinePoint::INFINITY, msg, &proof),
            "infinity nullifier rejects"
        );
        assert!(!verify_triptych(
            &fx.ring,
            AffinePoint::INFINITY,
            fx.j,
            msg,
            &proof
        ));
        // Swapping two ring members breaks the Fiat-Shamir binding.
        if fx.ring.len() >= 2 {
            let mut bad_ring = fx.ring.clone();
            bad_ring.swap(0, 1);
            assert!(
                !verify_triptych(&bad_ring, fx.c_in, fx.j, msg, &proof),
                "ring swap"
            );
        }
        // Wrong ring size for the proof depth.
        assert!(!verify_triptych(
            &fx.ring[..fx.ring.len() - 1],
            fx.c_in,
            fx.j,
            msg,
            &proof
        ));
        assert!(!verify_triptych(&[], fx.c_in, fx.j, msg, &proof));
        // Serialization: exact size formula + round-trip acceptance.
        let bytes = proof.serialize();
        assert_eq!(bytes.len(), 1 + (4 + 3 * depth) * 33 + (4 + depth) * 32);
        let decoded = TriptychProof::deserialize(&bytes).expect("decode");
        assert!(verify_triptych(&fx.ring, fx.c_in, fx.j, msg, &decoded));
    }
}

#[test]
fn triptych_tampered_fields_reject() {
    let msg = b"published-vectors:triptych:tamper";
    let fx = triptych_fixture(2, 2, "trip-tamper");
    let proof = prove_triptych(
        &fx.ring,
        2,
        fx.secret_index,
        fx.delta,
        fx.sk,
        fx.c_in,
        fx.j,
        msg,
    )
    .unwrap();
    assert!(verify_triptych(&fx.ring, fx.c_in, fx.j, msg, &proof));
    let mut p = proof.clone();
    p.z_sk = p.z_sk.add(Scalar::ONE);
    assert!(
        !verify_triptych(&fx.ring, fx.c_in, fx.j, msg, &p),
        "z_sk + 1"
    );
    let mut p = proof.clone();
    p.z_delta = p.z_delta.add(Scalar::ONE);
    assert!(
        !verify_triptych(&fx.ring, fx.c_in, fx.j, msg, &p),
        "z_delta + 1"
    );
    let mut p = proof.clone();
    p.z_a = p.z_a.add(Scalar::ONE);
    assert!(
        !verify_triptych(&fx.ring, fx.c_in, fx.j, msg, &p),
        "z_a + 1"
    );
    let mut p = proof.clone();
    p.z_c = p.z_c.add(Scalar::ONE);
    assert!(
        !verify_triptych(&fx.ring, fx.c_in, fx.j, msg, &p),
        "z_c + 1"
    );
    let mut p = proof.clone();
    p.f_scalars[0] = p.f_scalars[0].add(Scalar::ONE);
    assert!(
        !verify_triptych(&fx.ring, fx.c_in, fx.j, msg, &p),
        "f[0] + 1"
    );
    let mut p = proof.clone();
    p.a_pt = AffinePoint::G.to_bytes();
    assert!(!verify_triptych(&fx.ring, fx.c_in, fx.j, msg, &p), "A := G");
    let mut p = proof.clone();
    p.x_pts[0] = [0u8; 33];
    assert!(
        !verify_triptych(&fx.ring, fx.c_in, fx.j, msg, &p),
        "X0 := infinity"
    );
    // Struct-level length mismatches (bypassing deserialize) still reject.
    let mut p = proof.clone();
    p.x_pts.pop();
    assert!(
        !verify_triptych(&fx.ring, fx.c_in, fx.j, msg, &p),
        "short x_pts"
    );
    let mut p = proof.clone();
    p.f_scalars.push(Scalar::ONE);
    assert!(
        !verify_triptych(&fx.ring, fx.c_in, fx.j, msg, &p),
        "long f_scalars"
    );
    let mut p = proof.clone();
    p.depth = 0;
    assert!(
        !verify_triptych(&fx.ring, fx.c_in, fx.j, msg, &p),
        "depth 0"
    );
    let mut p = proof.clone();
    p.depth = (MAX_DEPTH + 1) as u8;
    assert!(
        !verify_triptych(&fx.ring, fx.c_in, fx.j, msg, &p),
        "depth > MAX"
    );
    // Off-curve ring member rejects instead of panicking.
    let off_curve = AffinePoint {
        x: Fe::ZERO,
        y: Fe::from_u64(1),
        infinity: false,
    };
    let mut bad_ring = fx.ring.clone();
    bad_ring[0].1 = off_curve;
    assert!(
        !verify_triptych(&bad_ring, fx.c_in, fx.j, msg, &proof),
        "off-curve ring P"
    );
}

#[test]
fn triptych_prove_and_deserialize_negatives_no_panic() {
    let msg = b"neg";
    let fx = triptych_fixture(2, 1, "trip-neg");
    // prove_* input validation: clean Err, never panic.
    assert!(
        prove_triptych(&fx.ring, 0, 0, fx.delta, fx.sk, fx.c_in, fx.j, msg).is_err(),
        "depth 0"
    );
    assert!(
        prove_triptych(
            &fx.ring,
            MAX_DEPTH + 1,
            0,
            fx.delta,
            fx.sk,
            fx.c_in,
            fx.j,
            msg
        )
        .is_err(),
        "depth > MAX"
    );
    assert!(
        prove_triptych(&fx.ring, 3, 0, fx.delta, fx.sk, fx.c_in, fx.j, msg).is_err(),
        "ring len != 2^depth"
    );
    assert!(
        prove_triptych(&fx.ring, 2, 4, fx.delta, fx.sk, fx.c_in, fx.j, msg).is_err(),
        "secret_index >= N"
    );
    assert!(
        prove_triptych(&[], 1, 0, fx.delta, fx.sk, fx.c_in, fx.j, msg).is_err(),
        "empty ring"
    );
    assert!(
        prove_triptych(
            &fx.ring,
            2,
            1,
            fx.delta,
            fx.sk,
            AffinePoint::INFINITY,
            fx.j,
            msg
        )
        .is_err(),
        "infinity c_in"
    );
    let mut bad_ring = fx.ring.clone();
    bad_ring[0].0 = AffinePoint {
        x: Fe::ZERO,
        y: Fe::from_u64(1),
        infinity: false,
    };
    assert!(
        prove_triptych(&bad_ring, 2, 1, fx.delta, fx.sk, fx.c_in, fx.j, msg).is_err(),
        "off-curve ring C"
    );
    // deserialize validation.
    let proof = prove_triptych(
        &fx.ring,
        2,
        fx.secret_index,
        fx.delta,
        fx.sk,
        fx.c_in,
        fx.j,
        msg,
    )
    .unwrap();
    let bytes = proof.serialize();
    assert!(TriptychProof::deserialize(&[]).is_err());
    for bad_depth in [0u8, (MAX_DEPTH + 1) as u8, 255] {
        let mut bad = bytes.clone();
        bad[0] = bad_depth;
        assert!(
            TriptychProof::deserialize(&bad).is_err(),
            "depth byte {bad_depth}"
        );
    }
    assert!(
        TriptychProof::deserialize(&bytes[..bytes.len() - 1]).is_err(),
        "truncated"
    );
    let mut long = bytes.clone();
    long.push(0);
    assert!(TriptychProof::deserialize(&long).is_err(), "overlong");
    // Scalar >= N in the first f slot: offset 1 + (4 + 3*2)*33 = 331.
    let mut bad = bytes.clone();
    bad[331..363].copy_from_slice(&n_bytes());
    assert!(TriptychProof::deserialize(&bad).is_err(), "f[0] == N");
    let mut bad = bytes.clone();
    let last = bad.len() - 32;
    bad[last..].copy_from_slice(&[0xff; 32]);
    assert!(
        TriptychProof::deserialize(&bad).is_err(),
        "z_delta == 2^256-1"
    );
}

#[test]
fn triptych_padded_ring_cases() {
    let one = vec![(
        pedersen_commit(1, det_scalar("pad-b")),
        mul_g(det_scalar("pad-s")),
    )];
    let (padded, depth) = padded_triptych_ring(&one).expect("pad single");
    assert_eq!((padded.len(), depth), (2, 1));
    assert_eq!(padded[0], one[0]);
    assert!(
        padded[1].0.is_on_curve() && padded[1].1.is_on_curve(),
        "NUMS padding on curve"
    );
    let three: Vec<_> = (0..3)
        .map(|i| {
            (
                pedersen_commit(i, det_scalar("pad3-b")),
                mul_g(det_scalar(&format!("pad3-s{i}"))),
            )
        })
        .collect();
    let (padded, depth) = padded_triptych_ring(&three).unwrap();
    assert_eq!((padded.len(), depth), (4, 2));
    // Padding is deterministic.
    assert_eq!(padded_triptych_ring(&three).unwrap().0, padded);
    assert!(padded_triptych_ring(&[]).is_err(), "empty ring");
    let off_curve = AffinePoint {
        x: Fe::ZERO,
        y: Fe::from_u64(1),
        infinity: false,
    };
    assert!(padded_triptych_ring(&[(off_curve, AffinePoint::G)]).is_err());
    assert!(padded_triptych_ring(&[(AffinePoint::INFINITY, AffinePoint::G)]).is_err());
}

// ---------------------------------------------------------------------------
// Asset surjection
// ---------------------------------------------------------------------------

fn det_tag(asset_id: u32, r_a: Scalar) -> AffinePoint {
    point_add(asset_generator(asset_id), mul_g(r_a))
}

#[test]
fn surjection_roundtrip_over_k_and_position() {
    let ctx = b"published-vectors:surjection:ctx";
    let cases: [(Vec<u32>, usize); 6] = [
        (vec![7], 0),
        (vec![7, 8], 0),
        (vec![7, 8], 1),
        (vec![1, 2, 3, 4], 2),
        (vec![10, 20, 30, 40, 50, 60, 70, 80], 7),
        (vec![0, u32::MAX, 42], 1),
    ];
    for (allowed, pos) in &cases {
        let r_a = det_scalar(&format!("surj-r-{}-{pos}", allowed.len()));
        let tag = det_tag(allowed[*pos], r_a);
        // Independent tag relation via point subtraction.
        assert_eq!(point_sub(tag, asset_generator(allowed[*pos])), mul_g(r_a));
        let proof = prove_asset_surjection(allowed, *pos, r_a, tag, ctx).expect("prove");
        assert!(
            verify_asset_surjection(allowed, tag, ctx, &proof),
            "K={} pos={pos}",
            allowed.len()
        );
        assert!(
            !verify_asset_surjection(allowed, tag, b"other-ctx", &proof),
            "context binding"
        );
        // A tag for an asset outside the allowed set must not verify with
        // this proof, and proving for it under a wrong position fails too.
        let alien = det_tag(999_999, r_a);
        assert!(!verify_asset_surjection(allowed, alien, ctx, &proof));
        let wrong =
            prove_asset_surjection(allowed, *pos, det_scalar("surj-wrong-r"), tag, ctx).unwrap();
        assert!(
            !verify_asset_surjection(allowed, tag, ctx, &wrong),
            "wrong r_a"
        );
        // Serialized form round-trips.
        let bytes = proof.serialize();
        assert_eq!(bytes.len(), 34 + allowed.len() * 32);
        let decoded = AssetSurjectionProof::deserialize(&bytes).unwrap();
        assert!(verify_asset_surjection(allowed, tag, ctx, &decoded));
    }
    // The randomized helper agrees with the deterministic tag relation.
    let (tag, r_a) = blind_asset_tag(55);
    assert_eq!(point_sub(tag, asset_generator(55)), mul_g(r_a));
    let proof = prove_asset_surjection(&[54, 55, 56], 1, r_a, tag, ctx).unwrap();
    assert!(verify_asset_surjection(&[54, 55, 56], tag, ctx, &proof));
}

#[test]
fn surjection_negatives_no_panic() {
    let ctx = b"surj-neg";
    let allowed = [5u32, 6, 7];
    let r_a = det_scalar("surj-neg-r");
    let tag = det_tag(6, r_a);
    let proof = prove_asset_surjection(&allowed, 1, r_a, tag, ctx).unwrap();
    // prove_* validation.
    assert!(
        prove_asset_surjection(&[], 0, r_a, tag, ctx).is_err(),
        "empty set"
    );
    assert!(
        prove_asset_surjection(&allowed, 3, r_a, tag, ctx).is_err(),
        "pos >= K"
    );
    // verify_* validation.
    assert!(!verify_asset_surjection(&[], tag, ctx, &proof));
    assert!(!verify_asset_surjection(
        &allowed,
        AffinePoint::INFINITY,
        ctx,
        &proof
    ));
    assert!(
        !verify_asset_surjection(&[5, 6], tag, ctx, &proof),
        "K mismatch (short)"
    );
    assert!(
        !verify_asset_surjection(&[5, 6, 7, 8], tag, ctx, &proof),
        "K mismatch (long)"
    );
    assert!(
        !verify_asset_surjection(&[5, 6, 99], tag, ctx, &proof),
        "different set"
    );
    let mut p = proof.clone();
    p.c0 = Scalar::ZERO;
    assert!(!verify_asset_surjection(&allowed, tag, ctx, &p), "c0 == 0");
    let mut p = proof.clone();
    p.c0 = p.c0.add(Scalar::ONE);
    assert!(!verify_asset_surjection(&allowed, tag, ctx, &p), "c0 + 1");
    for i in 0..3 {
        let mut p = proof.clone();
        p.responses[i] = p.responses[i].add(Scalar::ONE);
        assert!(
            !verify_asset_surjection(&allowed, tag, ctx, &p),
            "response {i} + 1"
        );
    }
    // deserialize validation.
    let bytes = proof.serialize();
    assert!(AssetSurjectionProof::deserialize(&[]).is_err());
    assert!(
        AssetSurjectionProof::deserialize(&bytes[..33]).is_err(),
        "too short"
    );
    assert!(
        AssetSurjectionProof::deserialize(&bytes[..bytes.len() - 1]).is_err(),
        "truncated"
    );
    let mut long = bytes.clone();
    long.push(0);
    assert!(
        AssetSurjectionProof::deserialize(&long).is_err(),
        "overlong"
    );
    let mut bad = bytes.clone();
    bad[2..34].copy_from_slice(&n_bytes());
    assert!(AssetSurjectionProof::deserialize(&bad).is_err(), "c0 == N");
    let mut bad = bytes.clone();
    bad[34..66].copy_from_slice(&[0xff; 32]);
    assert!(
        AssetSurjectionProof::deserialize(&bad).is_err(),
        "response >= N"
    );
    // Header claiming a huge K against a short buffer: clean Err.
    let mut bad = bytes.clone();
    bad[0..2].copy_from_slice(&u16::MAX.to_be_bytes());
    assert!(
        AssetSurjectionProof::deserialize(&bad).is_err(),
        "K header overflow"
    );
    // K = 0 encoding decodes to an empty proof that never verifies.
    let mut zero_k = vec![0u8, 0];
    zero_k.extend_from_slice(&proof.c0.to_be_bytes());
    let empty = AssetSurjectionProof::deserialize(&zero_k).expect("K=0 decodes");
    assert!(empty.responses.is_empty());
    assert!(!verify_asset_surjection(&allowed, tag, ctx, &empty));
}
