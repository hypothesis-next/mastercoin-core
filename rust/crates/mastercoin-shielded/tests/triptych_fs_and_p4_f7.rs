//! Adversarial regression tests for:
//! 1. Triptych strong Fiat-Shamir ring binding (rejecting rogue-note forgeries and decoy tampering).
//! 2. `ShieldedTransferM2::digest` and `ShieldedTransferV2::digest` binding of referenced ring
//!    note commitments and note pubkeys `(C_i, P_i)`.
//! 3. Full `P4-F7` closure on `verify_transfer_v2` (retiring `InputProofV2::Linear` across ALL
//!    ring sizes so a note can never be double-spent across Linear vs Triptych nullifier domains).

use mastercoin_shielded::bulletproofs::prove_bulletproof_64_with_base;
use mastercoin_shielded::secp256k1::{
    asset_generator, compute_nullifier, generator_h, hash_scalar, hash_to_curve, mul_g, mul_g_ct,
    pedersen_commit, pedersen_commit_asset, point_add, point_sub, random_scalar_from_urandom,
    scalar_mul, AffinePoint, Scalar,
};
use mastercoin_shielded::shielded::{prove_ring_spend, prove_schnorr, RingProof, SchnorrProof};
use mastercoin_shielded::shielded_m2::{
    prove_transfer_m2, verify_transfer_m2, BlindedOutputSpecM2, DecoyInputWitnessM2,
};
use mastercoin_shielded::shielded_v2::{
    prove_transfer_v2, verify_transfer_v2, InputProofV2, InputWitnessV2, OutputSpecV2,
    ShieldedInputV2, ShieldedOutputV2, ShieldedTransferV2, WIRE_VERSION_V2,
};
use mastercoin_shielded::triptych::{
    compute_triptych_nullifier, prove_triptych, verify_triptych, TriptychProof,
};

#[test]
fn test_triptych_fiat_shamir_rejects_rogue_note_and_ring_tamper() {
    let depth = 2usize; // N = 4
    let n = 1usize << depth;
    let message = b"rogue-note-attack";
    let rogue_idx = 1usize;
    let mut ring: Vec<(AffinePoint, AffinePoint)> = (0..n)
        .map(|i| {
            (
                pedersen_commit(1000 + i as u64, random_scalar_from_urandom()),
                mul_g(random_scalar_from_urandom()),
            )
        })
        .collect();

    let gens: Vec<AffinePoint> = (0..depth)
        .map(|i| hash_to_curve(b"Mastercoin:Triptych:BitG:v1", &(i as u32).to_be_bytes()))
        .collect();
    let mut a_masks = vec![Scalar::ZERO; depth];
    let mut c_coeffs = vec![Scalar::ZERO; depth];
    let mut d_coeffs = vec![Scalar::ZERO; depth];
    for j in 0..depth {
        let aj = random_scalar_from_urandom();
        a_masks[j] = aj;
        c_coeffs[j] = aj;
        d_coeffs[j] = Scalar::ZERO.sub(aj.mul(aj));
    }
    let r_a = random_scalar_from_urandom();
    let r_b = random_scalar_from_urandom();
    let r_c = random_scalar_from_urandom();
    let r_d = random_scalar_from_urandom();
    let mut acc_a = mul_g(r_a);
    let mut acc_c = mul_g(r_c);
    let mut acc_d = mul_g(r_d);
    for j in 0..depth {
        acc_a = point_add(acc_a, scalar_mul(a_masks[j], gens[j]));
        acc_c = point_add(acc_c, scalar_mul(c_coeffs[j], gens[j]));
        acc_d = point_add(acc_d, scalar_mul(d_coeffs[j], gens[j]));
    }
    let a_pt = acc_a.to_bytes();
    let b_pt = mul_g(r_b).to_bytes();
    let c_pt = acc_c.to_bytes();
    let d_pt = acc_d.to_bytes();

    let sk_fake = random_scalar_from_urandom();
    let j_fake = compute_triptych_nullifier(sk_fake);
    let c_in_blinded = pedersen_commit(1_000_000_000, random_scalar_from_urandom());

    let mut rho = Vec::with_capacity(depth);
    let mut x_pts_aff = Vec::with_capacity(depth);
    let mut w_pts_aff = Vec::with_capacity(depth);
    let mut x_pts = Vec::with_capacity(depth);
    let mut y_pts = Vec::with_capacity(depth);
    let mut w_pts = Vec::with_capacity(depth);
    for _ in 0..depth {
        let rk = random_scalar_from_urandom();
        let xk = mul_g(random_scalar_from_urandom());
        let yk = scalar_mul(rk, j_fake);
        let wk = mul_g(random_scalar_from_urandom());
        rho.push(rk);
        x_pts_aff.push(xk);
        w_pts_aff.push(wk);
        x_pts.push(xk.to_bytes());
        y_pts.push(yk.to_bytes());
        w_pts.push(wk.to_bytes());
    }

    let c_in_b = c_in_blinded.to_bytes();
    let j_b = j_fake.to_bytes();
    let mut parts: Vec<&[u8]> = vec![message, &c_in_b, &j_b, &a_pt, &b_pt, &c_pt, &d_pt];
    for k in 0..depth {
        parts.push(&x_pts[k]);
        parts.push(&y_pts[k]);
        parts.push(&w_pts[k]);
    }
    let x = hash_scalar(b"Mastercoin:Triptych:x:v1", &parts);

    let f_scalars = a_masks;
    let z_a = r_b.mul(x).add(r_a);
    let z_c = r_c.mul(x).add(r_d);
    let mut x_pow = Scalar::ONE;
    let mut rho_eval = Scalar::ZERO;
    let mut sum_x = AffinePoint::INFINITY;
    let mut sum_w = AffinePoint::INFINITY;
    for k in 0..depth {
        rho_eval = rho_eval.add(rho[k].mul(x_pow));
        sum_x = point_add(sum_x, scalar_mul(x_pow, x_pts_aff[k]));
        sum_w = point_add(sum_w, scalar_mul(x_pow, w_pts_aff[k]));
        x_pow = x_pow.mul(x);
    }
    let z_sk = sk_fake.mul(x_pow).sub(rho_eval);
    let z_delta = random_scalar_from_urandom();

    let mut p_eval = vec![Scalar::ONE; n];
    for j in 0..depth {
        let f1 = f_scalars[j];
        let f0 = x.sub(f1);
        let step = 1usize << j;
        for i in 0..n {
            p_eval[i] = p_eval[i].mul(if (i & step) != 0 { f1 } else { f0 });
        }
    }
    let mut other_p = AffinePoint::INFINITY;
    let mut other_q = AffinePoint::INFINITY;
    for i in 0..n {
        if i == rogue_idx {
            continue;
        }
        other_p = point_add(other_p, scalar_mul(p_eval[i], ring[i].1));
        other_q = point_add(other_q, scalar_mul(p_eval[i], point_sub(c_in_blinded, ring[i].0)));
    }
    let inv_pr = p_eval[rogue_idx].inv();
    let p_rogue = scalar_mul(inv_pr, point_sub(point_add(mul_g(z_sk), sum_x), other_p));
    let q_rogue = scalar_mul(inv_pr, point_sub(point_add(mul_g(z_delta), sum_w), other_q));
    ring[rogue_idx] = (point_sub(c_in_blinded, q_rogue), p_rogue);

    let forged = TriptychProof {
        depth: depth as u8,
        a_pt,
        b_pt,
        c_pt,
        d_pt,
        x_pts,
        y_pts,
        w_pts,
        f_scalars,
        z_a,
        z_c,
        z_sk,
        z_delta,
    };
    assert!(
        !verify_triptych(&ring, c_in_blinded, j_fake, message, &forged),
        "weak-FS rogue-note Triptych forgery must be rejected"
    );

    // Honest proof must reject tampering of ANY decoy note commitment or pubkey
    let sk = random_scalar_from_urandom();
    let bl = random_scalar_from_urandom();
    let c0 = pedersen_commit(50_000, bl);
    let p0 = mul_g(sk);
    ring[0] = (c0, p0);
    let delta = random_scalar_from_urandom();
    let c_in = point_add(c0, mul_g(delta));
    let nf = compute_triptych_nullifier(sk);
    let honest = prove_triptych(&ring, depth, 0, delta, sk, c_in, nf, message).unwrap();
    assert!(verify_triptych(&ring, c_in, nf, message, &honest));

    let mut bad_c_ring = ring.clone();
    bad_c_ring[2].0 = point_add(bad_c_ring[2].0, generator_h());
    assert!(!verify_triptych(&bad_c_ring, c_in, nf, message, &honest));

    let mut bad_p_ring = ring.clone();
    bad_p_ring[2].1 = point_add(bad_p_ring[2].1, AffinePoint::G);
    assert!(!verify_triptych(&bad_p_ring, c_in, nf, message, &honest));
}

#[test]
fn test_m2_and_v2_digest_bind_note_commitments_and_pubkeys() {
    let pool_id = [0x55u8; 32];
    let assets = [1u32];
    let sk = random_scalar_from_urandom();
    let bl = random_scalar_from_urandom();
    let amt = 100_000u64;
    let pool_notes = vec![
        (pedersen_commit_asset(amt, bl, 1), mul_g(sk)),
        (
            pedersen_commit_asset(100, random_scalar_from_urandom(), 1),
            mul_g(random_scalar_from_urandom()),
        ),
        (
            pedersen_commit_asset(200, random_scalar_from_urandom(), 1),
            mul_g(random_scalar_from_urandom()),
        ),
        (
            pedersen_commit_asset(300, random_scalar_from_urandom(), 1),
            mul_g(random_scalar_from_urandom()),
        ),
    ];

    let witness_m2 = DecoyInputWitnessM2 {
        ring_indices: vec![0, 1, 2, 3],
        secret_pos_in_ring: 0,
        amount: amt,
        asset_id: 1,
        blinding: bl,
        note_sk: sk,
    };
    let out_m2 = BlindedOutputSpecM2 {
        amount: amt,
        asset_id: 1,
        note_pk: mul_g(random_scalar_from_urandom()).to_bytes(),
        envelope_bytes: vec![0u8; 96],
        r_a: None,
        r_v: None,
    };
    let (tx_m2, _) =
        prove_transfer_m2(&pool_notes, pool_id, &assets, &[witness_m2], &[out_m2], &[]).unwrap();
    let d_m2_orig = tx_m2.digest(&pool_notes).unwrap();

    let mut notes_c_changed = pool_notes.clone();
    notes_c_changed[2].0 = point_add(notes_c_changed[2].0, generator_h());
    assert_ne!(tx_m2.digest(&notes_c_changed).unwrap(), d_m2_orig);
    assert!(verify_transfer_m2(&notes_c_changed, &pool_id, &assets, &tx_m2).is_err());

    let mut notes_p_changed = pool_notes.clone();
    notes_p_changed[2].1 = point_add(notes_p_changed[2].1, AffinePoint::G);
    assert_ne!(tx_m2.digest(&notes_p_changed).unwrap(), d_m2_orig);
    assert!(verify_transfer_m2(&notes_p_changed, &pool_id, &assets, &tx_m2).is_err());

    let out_v2 = OutputSpecV2 {
        amount: amt,
        asset_id: 1,
        blinding: random_scalar_from_urandom(),
        note_pk: mul_g(random_scalar_from_urandom()).to_bytes(),
        envelope_bytes: vec![0u8; 96],
    };
    let tx_v2 = prove_transfer_v2(
        &pool_notes,
        pool_id,
        &[InputWitnessV2 {
            secret_index: 0,
            ring_size: 4,
            amount: amt,
            asset_id: 1,
            blinding: bl,
            note_sk: sk,
        }],
        &[out_v2],
        &[],
    )
    .unwrap();
    let d_v2_orig = tx_v2.digest(&pool_notes).unwrap();
    assert_ne!(tx_v2.digest(&notes_c_changed).unwrap(), d_v2_orig);
    assert_ne!(tx_v2.digest(&notes_p_changed).unwrap(), d_v2_orig);
    assert!(verify_transfer_v2(&notes_c_changed, &pool_id, &assets, &tx_v2).is_err());
    assert!(verify_transfer_v2(&notes_p_changed, &pool_id, &assets, &tx_v2).is_err());
}

#[test]
fn test_p4_f7_v2_rejects_linear_and_prevents_dual_nullifier_double_spend() {
    let pool_id = [0x42u8; 32];
    let asset_id = 1u32;
    let sk = random_scalar_from_urandom();
    let pk = mul_g_ct(sk);
    let bl = random_scalar_from_urandom();
    let amt = 500_000u64;
    let c0 = pedersen_commit_asset(amt, bl, asset_id);

    let ring = vec![
        (c0, pk),
        (
            pedersen_commit_asset(100, random_scalar_from_urandom(), asset_id),
            mul_g_ct(random_scalar_from_urandom()),
        ),
        (
            pedersen_commit_asset(200, random_scalar_from_urandom(), asset_id),
            mul_g_ct(random_scalar_from_urandom()),
        ),
        (
            pedersen_commit_asset(300, random_scalar_from_urandom(), asset_id),
            mul_g_ct(random_scalar_from_urandom()),
        ),
    ];

    // Spend on ring_size = 4 (power-of-two) -> Triptych nullifier J
    let out4 = OutputSpecV2 {
        amount: amt,
        asset_id,
        blinding: random_scalar_from_urandom(),
        note_pk: mul_g_ct(random_scalar_from_urandom()).to_bytes(),
        envelope_bytes: vec![0u8; 96],
    };
    let tx_ring4 = prove_transfer_v2(
        &ring,
        pool_id,
        &[InputWitnessV2 {
            secret_index: 0,
            ring_size: 4,
            amount: amt,
            asset_id,
            blinding: bl,
            note_sk: sk,
        }],
        &[out4],
        &[],
    )
    .unwrap();
    assert!(matches!(tx_ring4.inputs[0].proof, InputProofV2::Triptych(_)));
    assert!(verify_transfer_v2(&ring, &pool_id, &[asset_id], &tx_ring4).is_ok());

    // Spend same note on ring_size = 3 (non-power-of-two) -> MUST use padded Triptych
    // and produce the EXACT SAME canonical nullifier J = sk^-1 * U!
    let out3 = OutputSpecV2 {
        amount: amt,
        asset_id,
        blinding: random_scalar_from_urandom(),
        note_pk: mul_g_ct(random_scalar_from_urandom()).to_bytes(),
        envelope_bytes: vec![0u8; 96],
    };
    let tx_ring3 = prove_transfer_v2(
        &ring,
        pool_id,
        &[InputWitnessV2 {
            secret_index: 0,
            ring_size: 3,
            amount: amt,
            asset_id,
            blinding: bl,
            note_sk: sk,
        }],
        &[out3],
        &[],
    )
    .unwrap();
    assert!(matches!(tx_ring3.inputs[0].proof, InputProofV2::Triptych(_)));
    assert_eq!(tx_ring3.inputs[0].nullifier, tx_ring4.inputs[0].nullifier);
    assert!(verify_transfer_v2(&ring, &pool_id, &[asset_id], &tx_ring3).is_ok());

    // Hand-craft a cryptographically valid InputProofV2::Linear spend on non-power-of-two
    // ring_size = 3 using Linear nullifier I = sk * H_p(P) != J -> MUST be rejected!
    let delta = random_scalar_from_urandom();
    let c_in = point_add(c0, mul_g_ct(delta));
    let nf_linear = compute_nullifier(sk, pk);
    assert_ne!(nf_linear.to_bytes(), tx_ring4.inputs[0].nullifier);

    let out_bl = bl.add(delta);
    let out_pk = mul_g_ct(random_scalar_from_urandom()).to_bytes();
    let c_out = pedersen_commit_asset(amt, out_bl, asset_id);
    let h_a = asset_generator(asset_id);
    let mut rp_ctx = Vec::new();
    rp_ctx.extend_from_slice(&pool_id);
    rp_ctx.extend_from_slice(&nf_linear.to_bytes());
    rp_ctx.extend_from_slice(&0u16.to_be_bytes());
    rp_ctx.extend_from_slice(&out_pk);
    let bp = prove_bulletproof_64_with_base(amt, out_bl, h_a, &rp_ctx);

    let mut forged_linear_n3 = ShieldedTransferV2 {
        version: WIRE_VERSION_V2,
        pool_id,
        inputs: vec![ShieldedInputV2 {
            ring_size: 3,
            c_in_blinded: c_in.to_bytes(),
            nullifier: nf_linear.to_bytes(),
            proof: InputProofV2::Linear(RingProof {
                c0: Scalar::ONE,
                responses: vec![],
            }),
        }],
        outputs: vec![ShieldedOutputV2 {
            commitment: c_out.to_bytes(),
            asset_tag: h_a.to_bytes(),
            note_pk: out_pk,
            envelope_bytes: vec![0u8; 96],
            range_proof: bp,
        }],
        exits: vec![],
        balance_proof: SchnorrProof {
            r_point: [0u8; 33],
            s: Scalar::ZERO,
        },
    };
    let msg = forged_linear_n3.digest(&ring).unwrap();
    let mut inp_msg = Vec::with_capacity(34);
    inp_msg.extend_from_slice(&msg);
    inp_msg.extend_from_slice(&0u16.to_be_bytes());
    forged_linear_n3.inputs[0].proof = InputProofV2::Linear(prove_ring_spend(
        &ring[..3],
        0,
        delta,
        sk,
        c_in,
        nf_linear,
        &inp_msg,
    ));
    forged_linear_n3.balance_proof = prove_schnorr(Scalar::ZERO, &msg);

    assert!(
        verify_transfer_v2(&ring, &pool_id, &[asset_id], &forged_linear_n3).is_err(),
        "P4-F7: verify_transfer_v2 must reject InputProofV2::Linear on ring_size = 3"
    );
}
